use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use concord_common::{FlowKey, Network, ProcessInfo};
use socket2::{Domain, Protocol, Socket, Type};

use super::batch::Batch;
use super::procnet::{self, ProcNetEntry};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = libc::NLMSG_ERROR as u16;
const NLMSG_DONE: u16 = libc::NLMSG_DONE as u16;
const NLM_F_REQUEST: u16 = libc::NLM_F_REQUEST as u16;
const NLM_F_REQUEST_DUMP: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
const NLM_F_MULTI: u16 = libc::NLM_F_MULTI as u16;
const HEADER: usize = 16;
const DIAG_MSG: usize = 72;
const DIAG_TIMEOUT: Duration = Duration::from_millis(100);
const DIAG_BUF: usize = 64 * 1024;
const HOLDERS_LIFETIME: Duration = Duration::from_secs(1);

fn request(family: u8, protocol: u8, port: u16) -> Vec<u8> {
    let mut message = Vec::with_capacity(HEADER + 56);
    message.extend_from_slice(&((HEADER + 56) as u32).to_ne_bytes());
    message.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    message.extend_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&[family, protocol, 0, 0]);
    message.extend_from_slice(&u32::MAX.to_ne_bytes());
    message.extend_from_slice(&port.to_be_bytes());
    message.extend_from_slice(&[0; 38]);
    message.extend_from_slice(&[0xff; 8]);
    message
}

/// Asks for the socket between `src` and `dst`. The kernel's `udp_dump_one` reads the ends reversed.
fn exact_request(network: Network, src: SocketAddr, dst: SocketAddr) -> Option<Vec<u8>> {
    let mut message = request(if src.is_ipv4() { 2 } else { 10 }, protocol_of(network), 0);
    message[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    let ends = match network {
        Network::Tcp => [src, dst],
        Network::Udp => [dst, src],
    };
    for (at, end) in ends.into_iter().enumerate() {
        message[24 + 2 * at..][..2].copy_from_slice(&end.port().to_be_bytes());
        let addr = &mut message[28 + 16 * at..];
        match end.ip() {
            IpAddr::V4(ip) => addr[..4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => addr[..16].copy_from_slice(&ip.octets()),
        }
    }
    (src.is_ipv4() == dst.is_ipv4()).then_some(message)
}

fn protocol_of(network: Network) -> u8 {
    match network {
        Network::Tcp => libc::IPPROTO_TCP as u8,
        Network::Udp => libc::IPPROTO_UDP as u8,
    }
}

fn parse_diag(data: &[u8]) -> Option<ProcNetEntry> {
    let data = data.get(..DIAG_MSG)?;
    let port = u16::from_be_bytes(data.get(4..6)?.try_into().ok()?);
    let ip = match *data.first()? {
        2 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data.get(8..12)?).ok()?)),
        10 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data.get(8..24)?).ok()?)),
        _ => return None,
    };
    Some(ProcNetEntry {
        local: SocketAddr::new(ip, port),
        uid: u32::from_ne_bytes(data.get(64..68)?.try_into().ok()?),
        inode: u32::from_ne_bytes(data.get(68..72)?.try_into().ok()?).into(),
    })
}

fn open_diag_socket() -> Option<Socket> {
    let socket = Socket::new(
        Domain::from(libc::AF_NETLINK),
        Type::RAW,
        Some(Protocol::from(libc::NETLINK_SOCK_DIAG)),
    )
    .ok()?;
    socket.set_write_timeout(Some(DIAG_TIMEOUT)).ok()?;
    socket.set_read_timeout(Some(DIAG_TIMEOUT)).ok()?;
    Some(socket)
}

/// Leaves the netlink socket in `kept` for the next request, but only after a whole answer: what is
/// left of another would be read as the next one's.
fn ask(kept: &mut Option<Socket>, request: &[u8]) -> Option<Vec<ProcNetEntry>> {
    let socket = kept.take().or_else(open_diag_socket)?;
    (&socket).write_all(request).ok()?;

    let mut found = Vec::new();
    let mut buf = vec![0u8; DIAG_BUF];
    loop {
        let read = (&socket).read(&mut buf).ok()?;
        let mut rest = buf.get(..read)?;
        while rest.len() >= HEADER {
            let length = u32::from_ne_bytes(rest.get(..4)?.try_into().ok()?) as usize;
            let kind = u16::from_ne_bytes(rest.get(4..6)?.try_into().ok()?);
            let flags = u16::from_ne_bytes(rest.get(6..8)?.try_into().ok()?);
            if length < HEADER || length > rest.len() {
                break;
            }
            if kind == SOCK_DIAG_BY_FAMILY {
                found.extend(rest.get(HEADER..length).and_then(parse_diag));
            }
            if matches!(kind, NLMSG_DONE | NLMSG_ERROR) || flags & NLM_F_MULTI == 0 {
                *kept = Some(socket);
                return (kind != NLMSG_ERROR).then_some(found);
            }
            rest = rest.get(length.next_multiple_of(4).min(rest.len())..)?;
        }
        if read == 0 {
            return Some(found);
        }
    }
}

fn sock_diag(kept: &mut Option<Socket>, flow: &FlowKey) -> Option<ProcNetEntry> {
    let FlowKey { network, src, dst } = *flow;
    let exact = exact_request(network, src, dst).and_then(|request| ask(kept, &request));
    let exact = procnet::select(exact.into_iter().flatten().filter(procnet::held), src);
    // Without such a connection the kernel names a TCP listener on the source's port.
    let bound = |entry: &ProcNetEntry| {
        network == Network::Udp || procnet::mapped_or_equal(entry.local.ip(), src.ip())
    };
    if let Some(entry) = exact.filter(bound) {
        return Some(entry);
    }
    let families: &[u8] = if src.is_ipv4() { &[2, 10] } else { &[10] };
    let entries = families.iter().flat_map(|&family| {
        ask(kept, &request(family, protocol_of(network), src.port())).unwrap_or_default()
    });
    procnet::select(entries.filter(procnet::held), src)
}

/// The processes of `uid` by the inodes of the sockets they hold, read until all `wanted` are found.
fn holders(uid: u32, mut wanted: HashSet<u64>) -> HashMap<u64, u32> {
    let mut holders = HashMap::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if wanted.is_empty() {
            break;
        }
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        if entry.metadata().map(|meta| meta.uid()).ok() != Some(uid) {
            continue;
        }
        let fds = std::fs::read_dir(entry.path().join("fd"));
        for fd in fds.into_iter().flatten().flatten() {
            let target = std::fs::read_link(fd.path()).unwrap_or_default();
            if let Some(inode) = target.to_str().and_then(socket_inode) {
                holders.entry(inode).or_insert(pid);
                wanted.remove(&inode);
            }
        }
    }
    holders
}

fn socket_inode(link: &str) -> Option<u64> {
    let inode = link.strip_prefix("socket:[")?.strip_suffix(']')?;
    inode.parse().ok()
}

#[derive(Default)]
struct Sockets {
    diag: Option<Socket>,
    holders: HashMap<u32, (Instant, HashMap<u64, u32>)>,
}

impl Sockets {
    fn expire(&mut self) {
        self.holders
            .retain(|_, (read, _)| read.elapsed() < HOLDERS_LIFETIME);
    }

    fn owners(&mut self, flows: &[FlowKey]) -> Vec<Option<ProcessInfo>> {
        self.expire();
        let sockets: Vec<_> = flows
            .iter()
            .map(|flow| {
                sock_diag(&mut self.diag, flow)
                    .or_else(|| procnet::lookup_held(flow.network, flow.src))
            })
            .collect();
        let asked = Instant::now();
        sockets
            .iter()
            .map(|socket| self.process((*socket)?, asked, &sockets))
            .collect()
    }

    /// A table read since `asked` was read for all of `sockets`, so a miss there is final.
    fn process(
        &mut self,
        socket: ProcNetEntry,
        asked: Instant,
        sockets: &[Option<ProcNetEntry>],
    ) -> Option<ProcessInfo> {
        let ProcNetEntry { uid, inode, .. } = socket;
        let exe = |(_, pids): &(Instant, HashMap<u64, u32>)| {
            std::fs::read_link(format!("/proc/{}/exe", pids.get(&inode)?)).ok()
        };
        let kept = self.holders.get(&uid);
        let path = match kept.and_then(exe) {
            None if kept.is_none_or(|(read, _)| *read < asked) => {
                let of_user = sockets.iter().flatten().filter(|socket| socket.uid == uid);
                let wanted = of_user.map(|socket| socket.inode).collect();
                let read = (Instant::now(), holders(uid, wanted));
                exe(self.holders.entry(uid).insert_entry(read).get())?
            }
            found => found?,
        };
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        Some(ProcessInfo {
            uid: Some(uid),
            name,
            path: path.to_string_lossy().into_owned(),
        })
    }
}

#[derive(Default)]
pub struct Owners(Batch<FlowKey, Option<ProcessInfo>, Sockets>);

impl Owners {
    pub async fn find(&self, flow: &FlowKey) -> Option<ProcessInfo> {
        let read = |kept: &mut Sockets, flows: &[_]| kept.owners(flows);
        self.0
            .ask_keeping(*flow, HOLDERS_LIFETIME, Sockets::expire, read)
            .await
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::path::Path;

    use super::*;

    fn find(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
        let dst = SocketAddr::new(src.ip(), 0);
        let flow = FlowKey { network, src, dst };
        Sockets::default().owners(&[flow]).pop().flatten()
    }

    #[test]
    fn the_request_is_a_dump_of_one_family() {
        let message = request(2, 6, 8080);
        assert_eq!(message.len(), 72);
        assert_eq!(u32::from_ne_bytes(message[..4].try_into().unwrap()), 72);
        assert_eq!(&message[16..20], &[2, 6, 0, 0]);
        assert_eq!(&message[24..26], &8080u16.to_be_bytes());
    }

    #[test]
    fn a_diag_message_is_decoded() {
        let mut data = vec![0u8; DIAG_MSG];
        data[0] = 2;
        data[4..6].copy_from_slice(&8080u16.to_be_bytes());
        data[8..12].copy_from_slice(&[10, 1, 2, 3]);
        data[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        data[68..72].copy_from_slice(&4242u32.to_ne_bytes());
        assert_eq!(
            parse_diag(&data),
            Some(ProcNetEntry {
                local: "10.1.2.3:8080".parse().unwrap(),
                uid: 1000,
                inode: 4242
            })
        );
        assert_eq!(parse_diag(&data[..40]), None);
    }

    #[test]
    fn this_process_owns_its_listening_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let info = find(Network::Tcp, listener.local_addr().unwrap()).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(Path::new(&info.path).file_name(), exe.file_name());
        assert_eq!(info.name, exe.file_name().unwrap().to_string_lossy());
        assert_eq!(
            info.uid,
            Some(std::fs::metadata("/proc/self").unwrap().uid())
        );
    }

    #[test]
    fn a_closed_socket_on_the_same_port_is_not_the_owner() {
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let reusable = || {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            socket.set_reuse_address(true).unwrap();
            socket
        };
        let closed = reusable();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        closed.bind(&any.into()).unwrap();
        closed.connect(&first.local_addr().unwrap().into()).unwrap();
        let src = closed.local_addr().unwrap().as_socket().unwrap();
        let _peer = first.accept().unwrap();
        drop(closed);

        let live = reusable();
        live.bind(&src.into()).unwrap();
        live.connect(&second.local_addr().unwrap().into()).unwrap();

        let info = find(Network::Tcp, src).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(Path::new(&info.path).file_name(), exe.file_name());
    }

    #[test]
    fn an_unresolvable_holder_leaves_no_owner() {
        let socket = ProcNetEntry {
            local: "127.0.0.1:1".parse().unwrap(),
            uid: u32::MAX,
            inode: u64::MAX,
        };
        let mut sockets = Sockets::default();
        let asked = Instant::now();
        assert!(sockets.process(socket, asked, &[Some(socket)]).is_none());
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "the test connects to its own loopback listener"
    )]
    fn kept_tables_answer_known_connections_and_are_read_again_for_new_ones() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = listener.local_addr().unwrap();
        let connect = || std::net::TcpStream::connect(dst).unwrap();
        let flow = |client: &std::net::TcpStream| FlowKey {
            network: Network::Tcp,
            src: client.local_addr().unwrap(),
            dst,
        };
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        let mut sockets = Sockets::default();
        let mut read_for = |flows: &[FlowKey]| {
            assert!(sockets.owners(flows).iter().all(Option::is_some));
            assert!(sockets.diag.is_some());
            sockets.holders[&uid].0
        };

        let known: Vec<_> = (0..50).map(|_| connect()).collect();
        let known: Vec<_> = known.iter().map(|client| (flow(client), client)).collect();
        let first = read_for(&[known[0].0]);
        let flows: Vec<_> = known.iter().map(|(flow, _)| *flow).collect();
        assert_eq!(read_for(&flows), first);
        let new = connect();
        assert!(read_for(&[flow(&new)]) > first);
    }

    #[test]
    fn diag_socket_sets_read_and_write_timeouts() {
        let socket = open_diag_socket().unwrap();
        assert_eq!(socket.read_timeout().unwrap(), Some(DIAG_TIMEOUT));
        assert_eq!(socket.write_timeout().unwrap(), Some(DIAG_TIMEOUT));
    }

    #[test]
    fn procnet_fallback_resolves_owner_when_sock_diag_returns_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = procnet::lookup_held(Network::Tcp, listener.local_addr().unwrap()).unwrap();
        let info = Sockets::default()
            .process(socket, Instant::now(), &[Some(socket)])
            .unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(Path::new(&info.path).file_name(), exe.file_name());
        assert_eq!(
            info.uid,
            Some(std::fs::metadata("/proc/self").unwrap().uid())
        );
    }
}
