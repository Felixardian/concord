mod snapshot;

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use concord_common::{FlowKey, Network, ProcessInfo};

use self::snapshot::{SNAPSHOT_LIFETIME, Snapshots, Tables};
use super::batch::Batch;

const XSO_SOCKET: u32 = 0x1;
const XSO_INPCB: u32 = 0x10;
const INP_IPV4: u8 = 0x1;
const INP_IPV6: u8 = 0x2;
const MIN_INPCB: usize = 80;
const MIN_SOCKET: usize = 88;
const SS_NOFDREF: u16 = 0x1;
const SOF_MP_SUBFLOW: u32 = 0x0100_0000;
const PATH_MAX: usize = 4096;
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
const SOCKINFO_IN: u32 = 1;
const SOCKINFO_TCP: u32 = 2;
const SOCKET_FDINFO: usize = 792;
const SOI_PROTOCOL: usize = 24 + 156;
const SOI_KIND: usize = 24 + 232;
const INSI: usize = 24 + 240;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pcb {
    local: End,
    remote: End,
    pid: u32,
}

/// One end of a socket, as `xinpcb_n` and `in_sockinfo` both keep it: an IPv4 address sits in
/// the last four bytes. A dual-stack socket has both families until it is connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct End {
    port: u16,
    families: u8,
    addr: [u8; 16],
}

impl End {
    fn read(port: &[u8], families: u8, addr: &[u8]) -> Option<Self> {
        if families & (INP_IPV4 | INP_IPV6) == 0 {
            return None;
        }
        Some(Self {
            port: u16::from_be_bytes(port.try_into().ok()?),
            families,
            addr: addr.try_into().ok()?,
        })
    }

    fn ip(self, like: SocketAddr) -> Option<IpAddr> {
        match like.ip() {
            IpAddr::V4(_) if self.families & INP_IPV4 != 0 => {
                let [.., a, b, c, d] = self.addr;
                Some(IpAddr::from([a, b, c, d]))
            }
            IpAddr::V6(_) if self.families & INP_IPV6 != 0 => Some(IpAddr::from(self.addr)),
            _ => None,
        }
    }

    fn is(self, addr: SocketAddr) -> bool {
        self.port == addr.port() && self.ip(addr) == Some(addr.ip())
    }
}

/// The likeliest owner first. `Elsewhere` is for the UDP listeners that do not learn where a datagram was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    Connected,
    Bound,
    Wildcard,
    Elsewhere,
}

impl Pcb {
    fn fit(&self, flow: &FlowKey) -> Option<Fit> {
        let FlowKey { network, src, dst } = *flow;
        let alone = self.remote.port == 0;
        let any = self.local.port == src.port()
            && self.local.ip(src).is_some_and(|ip| ip.is_unspecified());
        Some(match self.local.is(src) {
            true if self.remote.is(dst) => Fit::Connected,
            true if alone => Fit::Bound,
            true => Fit::Elsewhere,
            false if network == Network::Udp && alone && any => Fit::Wildcard,
            false => return None,
        })
    }
}

fn word(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

/// `pcblist_n` is a stream of `{len, kind, ..}` records per socket after an `xinpgen`
/// header, each padded to 8 bytes, so the walk does not depend on per-release struct sizes.
fn parse_pcblist(buf: &[u8]) -> impl Iterator<Item = Pcb> {
    let mut pending = None;
    let mut at = word(buf, 0).unwrap_or(0) as usize;
    std::iter::from_fn(move || {
        loop {
            let len = word(buf, at)? as usize;
            let kind = word(buf, at + 4)?;
            let record = buf.get(at..at + len).filter(|_| len >= 8)?;
            at += len.next_multiple_of(8);
            if kind == XSO_INPCB && len >= MIN_INPCB {
                pending = parse_inpcb(record);
            } else if kind == XSO_SOCKET
                && len >= MIN_SOCKET
                && let (Some([local, remote]), Some(pid)) = (pending.take(), word(record, 68))
                && has_descriptor(record)
            {
                return Some(Pcb { local, remote, pid });
            }
        }
    })
}

/// A closed socket lingering on a live socket's address keeps its last pid. MPTCP subflows never
/// have a descriptor; xnu's `soreceive` exempts them the same way. `pack(4)` puts `so_flags` at 84.
fn has_descriptor(socket: &[u8]) -> bool {
    let state = socket
        .get(26..28)
        .map_or(0, |b| u16::from_ne_bytes([b[0], b[1]]));
    let flags = word(socket, 84).unwrap_or(0);
    state & SS_NOFDREF == 0 || flags & SOF_MP_SUBFLOW != 0
}

fn parse_inpcb(record: &[u8]) -> Option<[End; 2]> {
    let end = |port, addr| End::read(port, *record.get(44)?, addr);
    let local = end(record.get(18..20)?, record.get(64..80)?)?;
    Some([local, end(record.get(16..18)?, record.get(48..64)?)?])
}

fn select(sockets: &[Pcb], flow: &FlowKey) -> Option<u32> {
    let fits = sockets
        .iter()
        .filter_map(|pcb| Some((pcb.fit(flow)?, pcb.pid)));
    fits.min_by_key(|(fit, _)| *fit).map(|(_, pid)| pid)
}

fn read_pcblist(network: Network) -> Option<Vec<u8>> {
    let name = match network {
        Network::Tcp => c"net.inet.tcp.pcblist_n",
        Network::Udp => c"net.inet.udp.pcblist_n",
    };
    let mut cap = 0usize;
    loop {
        let mut len = 0usize;
        // SAFETY: a null buffer only asks for the size.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        cap = super::next_capacity(cap, len, isize::MAX as usize)?;
        let mut buf = vec![0u8; cap];
        let mut size = buf.len();
        // SAFETY: `buf` is writable for `size` bytes, which the call updates to the bytes written.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(size);
            return Some(buf);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return None;
        }
    }
}

fn path_of(pid: u32) -> Option<String> {
    pid_path(pid).or_else(|| exec_path(&read_procargs(pid)?))
}

/// `KERN_PROCARGS2` starts with the argument count and the path the process was started by,
/// which stays readable once the executable is replaced or removed, as an update does.
fn exec_path(procargs: &[u8]) -> Option<String> {
    let path = procargs.get(size_of::<libc::c_int>()..)?;
    let path = path.split(|byte| *byte == 0).next()?;
    (!path.is_empty())
        .then(|| String::from_utf8(path.to_vec()).ok())
        .flatten()
}

fn read_procargs(pid: u32) -> Option<Vec<u8>> {
    let mut mib = [
        libc::CTL_KERN,
        libc::KERN_PROCARGS2,
        libc::c_int::try_from(pid).ok()?,
    ];
    let mut sysctl = |buf: *mut libc::c_void, len: &mut usize| {
        // SAFETY: `mib` holds the 3 names passed, and `buf` is null or writable for `len` bytes.
        let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf, len, std::ptr::null_mut(), 0) };
        (rc == 0).then_some(())
    };
    let mut len = 0usize;
    sysctl(std::ptr::null_mut(), &mut len)?;
    let mut buf = vec![0u8; len];
    sysctl(buf.as_mut_ptr().cast(), &mut len)?;
    buf.truncate(len);
    Some(buf)
}

fn pid_path(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; PATH_MAX];
    // SAFETY: `buf` is writable for the PATH_MAX bytes passed.
    let written =
        unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), PATH_MAX as u32) };
    let written = usize::try_from(written).ok().filter(|len| *len > 0)?;
    buf.truncate(written);
    String::from_utf8(buf).ok()
}

fn process(pid: u32) -> Option<ProcessInfo> {
    let path = path_of(pid)?;
    let name = Path::new(&path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Some(ProcessInfo {
        uid: None,
        name,
        path,
    })
}

#[derive(Default)]
pub struct Owners {
    tcp: Batch<FlowKey, Option<ProcessInfo>, Snapshots>,
    udp: Batch<FlowKey, Option<ProcessInfo>, Snapshots>,
}

impl Owners {
    pub async fn find(&self, flow: &FlowKey) -> Option<ProcessInfo> {
        let network = flow.network;
        let batch = match network {
            Network::Tcp => &self.tcp,
            Network::Udp => &self.udp,
        };
        let read = move |kept: &mut Snapshots, flows: &[_]| kept.owners(flows, &System(network));
        batch
            .ask_keeping(*flow, SNAPSHOT_LIFETIME, Snapshots::expire, read)
            .await
            .flatten()
    }
}

struct System(Network);

impl Tables for System {
    fn listed(&self) -> Vec<Pcb> {
        read_pcblist(self.0).map_or_else(Vec::new, |dump| parse_pcblist(&dump).collect())
    }

    fn pids(&self) -> Vec<u32> {
        let pids = all_pids().into_iter().filter(|pid| *pid > 0);
        pids.map(|pid| pid as u32).collect()
    }

    fn held_by(&self, pid: u32) -> Vec<Pcb> {
        let (mut fds, mut info) = (Vec::new(), vec![0; SOCKET_FDINFO]);
        list_fds(pid as i32, &mut fds);
        fds.retain(|fd| i64::from(fd.proc_fdtype) == i64::from(libc::PROX_FDTYPE_SOCKET));
        fds.iter()
            .filter_map(|fd| {
                let [local, remote] = socket(&mut info, self.0, pid as i32, fd.proc_fd)?;
                Some(Pcb { local, remote, pid })
            })
            .collect()
    }

    fn process(&self, pid: u32) -> Option<ProcessInfo> {
        process(pid)
    }
}

/// The local and the remote end of an Internet socket of `network`, read into `info` as `struct socket_fdinfo`.
fn socket(info: &mut [u8], network: Network, pid: i32, fd: i32) -> Option<[End; 2]> {
    let size = libc::c_int::try_from(info.len()).ok()?;
    // SAFETY: `info` is writable for the `size` bytes passed.
    let written = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if usize::try_from(written).ok() != Some(SOCKET_FDINFO) {
        return None;
    }
    parse_fdinfo(info, network)
}

fn parse_fdinfo(info: &[u8], network: Network) -> Option<[End; 2]> {
    let kind = word(info, SOI_KIND)?;
    let ours = match network {
        Network::Tcp => kind == SOCKINFO_TCP,
        Network::Udp => {
            kind == SOCKINFO_IN
                && i64::from(word(info, SOI_PROTOCOL)?) == i64::from(libc::IPPROTO_UDP)
        }
    };
    if !ours {
        return None;
    }
    // in_sockinfo: insi_fport at 0 and insi_lport at 4 keep the ports in network order, insi_vflag
    // at 24 takes the INP_IPV4/INP_IPV6 values, insi_faddr is at 32 and insi_laddr at 48.
    let info = info.get(INSI..)?;
    let end = |port, addr| End::read(port, *info.get(24)?, addr);
    let local = end(info.get(4..6)?, info.get(48..64)?)?;
    Some([local, end(info.get(0..2)?, info.get(32..48)?)?])
}

fn all_pids() -> Vec<i32> {
    let max_cap = libc::c_int::MAX as usize / size_of::<i32>();
    // SAFETY: a null buffer only asks for the count.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    let Ok(count) = usize::try_from(count) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    let mut cap = 0usize;
    let mut needed = count.saturating_add(1);
    while let Some(next_cap) = super::next_capacity(cap, needed, max_cap) {
        cap = next_cap;
        pids.resize(cap, 0);
        let bytes = (cap * size_of::<i32>()) as libc::c_int;
        // SAFETY: `pids` is writable for the `bytes` passed.
        let listed = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        let Ok(listed) = usize::try_from(listed) else {
            return Vec::new();
        };
        if listed < cap || cap == max_cap {
            pids.truncate(listed);
            return pids;
        }
        needed = cap.saturating_add(1);
    }
    pids
}

/// Fills `fds` with the descriptors of `pid`, or empties it when `pid` is gone or another user's.
pub(crate) fn list_fds(pid: i32, fds: &mut Vec<libc::proc_fdinfo>) {
    const EMPTY: libc::proc_fdinfo = libc::proc_fdinfo {
        proc_fd: 0,
        proc_fdtype: 0,
    };
    let entry = size_of::<libc::proc_fdinfo>();
    let max_cap = libc::c_int::MAX as usize / entry;
    let mut cap = 0usize;
    loop {
        // SAFETY: a null buffer only asks for the size.
        let needed =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        let Ok(needed) = usize::try_from(needed) else {
            fds.clear();
            return;
        };
        let want = (needed / entry).saturating_add(1);
        let Some(next_cap) = super::next_capacity(cap, want, max_cap) else {
            return;
        };
        cap = next_cap;
        fds.clear();
        fds.resize(cap, EMPTY);
        let bytes = (cap * entry) as libc::c_int;
        // SAFETY: `fds` is writable for the `bytes` passed.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                bytes,
            )
        };
        let count = usize::try_from(written).map_or(0, |written| written / entry);
        if count < cap || cap == max_cap {
            fds.truncate(count);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream, UdpSocket};

    use socket2::{Domain, Socket, Type};

    use super::*;

    #[allow(
        clippy::disallowed_methods,
        reason = "tests bind loopback sockets directly"
    )]
    fn bind_udp(addr: &str) -> UdpSocket {
        UdpSocket::bind(addr).unwrap()
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "tests connect to a loopback listener directly"
    )]
    fn connect_tcp(addr: SocketAddr) -> TcpStream {
        TcpStream::connect(addr).unwrap()
    }

    fn record(kind: u32, len: usize, fill: &[(usize, &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0u8; len.next_multiple_of(8)];
        bytes[..4].copy_from_slice(&(len as u32).to_ne_bytes());
        bytes[4..8].copy_from_slice(&kind.to_ne_bytes());
        for (at, value) in fill {
            bytes[*at..*at + value.len()].copy_from_slice(value);
        }
        bytes
    }

    #[test]
    fn records_pair_a_pcb_with_the_following_socket() {
        let header = record(0, 24, &[]);
        let inpcb = record(
            XSO_INPCB,
            104,
            &[
                (18, &8080u16.to_be_bytes()),
                (44, &[INP_IPV4]),
                (76, &[10, 0, 0, 7]),
            ],
        );
        let socket = record(XSO_SOCKET, 120, &[(68, &4321u32.to_ne_bytes())]);
        let ignored = record(0x20, 204, &[]);
        let trailer = record(0x10, 24, &[]);

        let dump = [header, inpcb, socket, ignored, trailer].concat();
        let sockets: Vec<_> = parse_pcblist(&dump).collect();
        assert_eq!(sockets, vec![pcb("10.0.0.7:8080", 4321)]);
        assert_eq!(owner(&sockets, Network::Tcp, "10.0.0.7:8080"), Some(4321));
        assert_eq!(owner(&sockets, Network::Tcp, "10.0.0.8:8080"), None);
    }

    #[test]
    fn streaming_selection_matches_the_list_at_every_truncation() {
        let mut dump = record(0, 24, &[]);
        let mut complete = Vec::new();
        for (ip, pid) in [([0, 0, 0, 0], 1u32), ([10, 0, 0, 7], 2), ([10, 0, 0, 7], 3)] {
            dump.extend(record(
                XSO_INPCB,
                104,
                &[(18, &8080u16.to_be_bytes()), (44, &[INP_IPV4]), (76, &ip)],
            ));
            dump.extend(record(XSO_SOCKET, 120, &[(68, &pid.to_ne_bytes())]));
            complete.push((
                dump.len(),
                pcb(&SocketAddr::from((ip, 8080)).to_string(), pid),
            ));
        }
        for end in 0..=dump.len() {
            for network in [Network::Tcp, Network::Udp] {
                for addr in ["10.0.0.7:8080", "10.0.0.8:8080"] {
                    let whole = complete.iter().filter(|(len, _)| *len <= end);
                    let listed: Vec<_> = whole.map(|(_, pcb)| *pcb).collect();
                    let parsed: Vec<_> = parse_pcblist(&dump[..end]).collect();
                    assert_eq!(
                        owner(&parsed, network, addr),
                        owner(&listed, network, addr),
                        "end={end}"
                    );
                }
            }
        }
    }

    fn local(addr: &str) -> End {
        let addr: SocketAddr = addr.parse().unwrap();
        let (families, bytes) = match addr.ip() {
            IpAddr::V4(ip) => (INP_IPV4, ip.to_ipv6_compatible().octets()),
            IpAddr::V6(ip) => (INP_IPV6, ip.octets()),
        };
        End {
            port: addr.port(),
            families,
            addr: bytes,
        }
    }

    fn pcb(addr: &str, pid: u32) -> Pcb {
        let local = local(addr);
        let remote = End {
            port: 0,
            addr: [0; 16],
            ..local
        };
        Pcb { local, remote, pid }
    }

    fn owner(sockets: &[Pcb], network: Network, src: &str) -> Option<u32> {
        select(sockets, &from(network, src.parse().unwrap()))
    }

    fn from(network: Network, src: SocketAddr) -> FlowKey {
        let dst = SocketAddr::new(src.ip(), 0);
        FlowKey { network, src, dst }
    }

    fn find(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
        let mut owners = Snapshots::default().owners(&[from(network, src)], &System(network));
        owners.pop().flatten()
    }

    fn find_by_descriptors(network: Network, src: SocketAddr) -> Option<u32> {
        let system = System(network);
        let pids = system.pids().into_iter();
        let held: Vec<_> = pids.flat_map(|pid| system.held_by(pid)).collect();
        select(&held, &from(network, src))
    }

    #[test]
    fn a_socket_on_another_port_or_address_is_not_the_owner() {
        let sockets = [pcb("10.0.0.7:8080", 1)];
        for network in [Network::Tcp, Network::Udp] {
            assert_eq!(owner(&[], network, "10.0.0.7:8080"), None);
            assert_eq!(owner(&sockets, network, "10.0.0.7:8081"), None);
            assert_eq!(owner(&sockets, network, "10.0.0.8:8080"), None);
        }
    }

    #[test]
    fn udp_falls_back_to_the_wildcard_socket() {
        let any = [pcb("0.0.0.0:5353", 9)];
        assert_eq!(owner(&any, Network::Udp, "192.168.1.5:5353"), Some(9));
        assert_eq!(owner(&any, Network::Tcp, "192.168.1.5:5353"), None);
        assert_eq!(owner(&any, Network::Udp, "192.168.1.5:5354"), None);
        assert_eq!(owner(&any, Network::Udp, "[fe80::1]:5353"), None);
        let any_v6 = [pcb("[::]:5353", 9)];
        assert_eq!(owner(&any_v6, Network::Udp, "192.168.1.5:5353"), None);

        let both = [pcb("0.0.0.0:5353", 9), pcb("192.168.1.5:5353", 10)];
        assert_eq!(owner(&both, Network::Udp, "192.168.1.5:5353"), Some(10));
    }

    #[test]
    fn a_descriptor_answers_only_for_its_own_protocol() {
        let fdinfo = |kind: u32, protocol: libc::c_int| {
            let mut info = vec![0u8; SOCKET_FDINFO];
            info[SOI_KIND..SOI_KIND + 4].copy_from_slice(&kind.to_ne_bytes());
            info[SOI_PROTOCOL..SOI_PROTOCOL + 4].copy_from_slice(&protocol.to_ne_bytes());
            info[INSI + 4..INSI + 6].copy_from_slice(&8080u16.to_be_bytes());
            info[INSI + 24] = INP_IPV4;
            info[INSI + 60..INSI + 64].copy_from_slice(&[127, 0, 0, 1]);
            info
        };
        let Pcb { local, remote, .. } = pcb("127.0.0.1:8080", 7);
        let local = Some([local, remote]);

        let tcp = fdinfo(SOCKINFO_TCP, libc::IPPROTO_TCP);
        assert_eq!(parse_fdinfo(&tcp, Network::Tcp), local);
        assert_eq!(parse_fdinfo(&tcp, Network::Udp), None);
        let udp = fdinfo(SOCKINFO_IN, libc::IPPROTO_UDP);
        assert_eq!(parse_fdinfo(&udp, Network::Udp), local);
        assert_eq!(parse_fdinfo(&udp, Network::Tcp), None);
        let icmp = fdinfo(SOCKINFO_IN, libc::IPPROTO_ICMP);
        assert_eq!(parse_fdinfo(&icmp, Network::Udp), None);
    }

    #[test]
    fn a_process_whose_executable_is_gone_keeps_its_path() {
        use std::io::Read as _;
        use std::process::{Command, Stdio};

        const CHILD: &str = "CONCORD_TEST_EXECUTABLE_GONE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
            return;
        }
        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().canonicalize().unwrap().join("copy");
        // macOS kills a copied system program, and any program removed while it still launches.
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "owner::darwin::tests::a_process_whose_executable_is_gone_keeps_its_path",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = child.stdout.as_mut().unwrap();
        output.read_exact(&mut [0]).unwrap();
        std::fs::remove_file(&exe).unwrap();
        let (by_pid, found) = (pid_path(child.id()), path_of(child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(by_pid, None);
        assert_eq!(found.as_deref(), exe.to_str());
    }

    #[test]
    fn procargs_give_the_path_after_the_argument_count() {
        let args = |path: &[u8]| [&2i32.to_ne_bytes()[..], path, b"\0\0\0argv0\0"].concat();
        assert_eq!(exec_path(&args(b"/bin/a b")).as_deref(), Some("/bin/a b"));
        assert_eq!(exec_path(&args(b"")), None);
        for short in [&[][..], &[1, 0, 0], &[1, 0, 0, 0]] {
            assert_eq!(exec_path(short), None);
        }
    }

    #[test]
    fn this_process_owns_its_sockets() {
        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        let exe = std::env::current_exe().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = connect_tcp(listener.local_addr().unwrap());
        let udp = bind_udp("127.0.0.1:0");

        for (network, addr) in [
            (Network::Tcp, listener.local_addr().unwrap()),
            (Network::Tcp, client.local_addr().unwrap()),
            (Network::Udp, udp.local_addr().unwrap()),
        ] {
            let info =
                find(network, addr).unwrap_or_else(|| panic!("no owner for {network} {addr}"));
            assert_eq!(Path::new(&info.path).file_name(), exe.file_name());
            assert_eq!(info.name, exe.file_name().unwrap().to_string_lossy());
        }
    }

    #[test]
    fn a_socket_without_a_descriptor_is_skipped_unless_it_is_a_subflow() {
        let inpcb = record(
            XSO_INPCB,
            104,
            &[
                (18, &8080u16.to_be_bytes()),
                (44, &[INP_IPV4]),
                (76, &[127, 0, 0, 1]),
            ],
        );
        let socket = |pid: u32, state: u16, flags: u32| {
            record(
                XSO_SOCKET,
                104,
                &[
                    (26, &state.to_ne_bytes()),
                    (68, &pid.to_ne_bytes()),
                    (84, &flags.to_ne_bytes()),
                ],
            )
        };
        let dump = [
            record(0, 24, &[]),
            inpcb.clone(),
            socket(1, SS_NOFDREF, 0),
            inpcb.clone(),
            socket(2, SS_NOFDREF, SOF_MP_SUBFLOW),
            inpcb,
            socket(3, 0, 0),
        ]
        .concat();
        let pids: Vec<u32> = parse_pcblist(&dump).map(|pcb| pcb.pid).collect();
        assert_eq!(pids, [2, 3]);
    }

    #[test]
    fn a_closed_socket_on_the_same_port_is_not_listed() {
        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        // Newer than the live socket, the closed one comes first in the list until its peer closes.
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let reusable = || {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            socket.set_reuse_address(true).unwrap();
            socket
        };
        let live = reusable();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        live.bind(&any.into()).unwrap();
        live.connect(&second.local_addr().unwrap().into()).unwrap();
        let src = live.local_addr().unwrap().as_socket().unwrap();
        let closed = reusable();
        closed.bind(&src.into()).unwrap();
        closed.connect(&first.local_addr().unwrap().into()).unwrap();
        let _peer = first.accept().unwrap();
        drop(closed);

        // Under load the kernel can list a just-closed socket with its descriptor for a moment;
        // one that was never filtered stays listed while its peer is open, so it still fails.
        let own = std::process::id();
        let listed = || {
            parse_pcblist(&read_pcblist(Network::Tcp).unwrap())
                .filter(|pcb| pcb.local.is(src) && pcb.pid == own)
                .count()
        };
        let mut seen = listed();
        for _ in 0..100 {
            if seen == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            seen = listed();
        }
        assert_eq!(seen, 1);
    }

    #[test]
    fn descriptors_name_the_process_holding_a_socket() {
        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut nc = std::process::Command::new("/usr/bin/nc")
            .arg("127.0.0.1")
            .arg(listener.local_addr().unwrap().port().to_string())
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (_peer, src) = listener.accept().unwrap();
        assert_eq!(find_by_descriptors(Network::Tcp, src), Some(nc.id()));
        nc.kill().unwrap();
        nc.wait().unwrap();
    }

    #[test]
    fn descriptors_fall_back_to_a_wildcard_udp_socket() {
        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        let own = std::process::id();
        let exact = bind_udp("127.0.0.1:0");
        let addr = exact.local_addr().unwrap();
        assert_eq!(find_by_descriptors(Network::Udp, addr), Some(own));

        let any = bind_udp("0.0.0.0:0");
        // No process can bind a documentation address, so none holds `src` exactly.
        let src = SocketAddr::new(
            "192.0.2.1".parse().unwrap(),
            any.local_addr().unwrap().port(),
        );
        assert_eq!(find_by_descriptors(Network::Udp, src), Some(own));
    }

    #[test]
    fn a_dual_stack_udp_socket_owns_its_flows_of_either_family() {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        let any: SocketAddr = "[::]:0".parse().unwrap();
        socket.bind(&any.into()).unwrap();
        let port = socket.local_addr().unwrap().as_socket().unwrap().port();
        let own = std::env::current_exe().unwrap();
        for ip in ["::1", "127.0.0.1"] {
            let src = SocketAddr::new(ip.parse().unwrap(), port);
            let owner = find(Network::Udp, src).unwrap();
            assert_eq!(owner.path, own.to_str().unwrap(), "{src}");
        }
    }
}
