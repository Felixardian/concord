//! What the node reaches outside itself, all of it through the profile's own environment.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::mesh::TAILSCALE;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Initiator, IpVersion, PacketSession, SockOpts,
};
use concord_net::Sockets;
use concord_proxy::stack::{Congestion, SessionTunnel, StackSession};
use concord_tailscale::{DeviceDns, Env};
use concord_tls::TrustStore;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

use crate::slot::GenerationEnv;
use crate::tunnel::{DNS_TIMEOUT, Tunnel};

/// mihomo's TCP dial timeout, for one address.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Go's `pingTimeoutDuration`.
const PING_WAIT: Duration = Duration::from_secs(5);

static NEXT_ECHO: AtomicU16 = AtomicU16::new(1);

pub(crate) struct NodeEnv {
    proxy: Option<Arc<str>>,
    gen_env: GenerationEnv,
    /// The device itself, which `SocketFactory` does not show: its DNS servers and its echoes.
    sockets: Arc<Sockets>,
    trust: Arc<TrustStore>,
    /// The stack on the node's addresses, while there is one.
    stack: Mutex<Weak<Tunnel>>,
}

impl NodeEnv {
    /// `proxy` is the profile's `dialer-proxy`.
    pub(crate) fn new(
        proxy: Option<Arc<str>>,
        gen_env: GenerationEnv,
        trust: Arc<TrustStore>,
        sockets: Arc<Sockets>,
    ) -> Self {
        Self {
            proxy,
            gen_env,
            sockets,
            trust,
            stack: Mutex::new(Weak::new()),
        }
    }

    /// Makes later connections to the tailnet on `tunnel`.
    pub(crate) fn carry_on(&self, tunnel: &Arc<Tunnel>) {
        *lock(&self.stack) = Arc::downgrade(tunnel);
    }

    fn tunnel(&self) -> io::Result<Arc<Tunnel>> {
        lock(&self.stack)
            .upgrade()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    /// The interface, the mark and protection are all the node's sockets take from the options.
    fn opts(&self) -> SockOpts {
        let mut opts = self.gen_env.env.load().sock_opts.clone();
        opts.tfo = false;
        opts.mptcp = false;
        opts
    }

    async fn dial_through(&self, proxy: &str, host: &str, port: u16) -> io::Result<BoxStream> {
        let env = self.gen_env.env.load_full();
        let cx = DialCx::new(&env, Initiator::Proxy, None).barring(TAILSCALE);
        env.nodes
            .dial_via(proxy, &cx, &Address::new(host, port))
            .await
    }

    async fn dial_direct(&self, host: &str, port: u16, family: IpVersion) -> io::Result<BoxStream> {
        let env = self.gen_env.env.load_full();
        let opts = self.opts();
        let mut failed = None;
        for ip in self.resolve(host, family).await? {
            let connect = env
                .sockets
                .connect_endpoint(SocketAddr::new(ip, port), &opts);
            match timeout(OPEN_TIMEOUT, connect).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => {
                    failed.get_or_insert(err);
                }
                Err(elapsed) => {
                    failed.get_or_insert(elapsed.into());
                }
            }
        }
        Err(failed.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()))
    }

    /// Control and relay hosts resolve as a proxy server's do.
    async fn resolve(&self, host: &str, family: IpVersion) -> io::Result<Vec<IpAddr>> {
        if let Some(ip) = Address::new(host, 0).ip() {
            return Ok(vec![ip]);
        }
        // An address with a zone, which a resolver would only be asked for in vain.
        if host.contains('%') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let env = self.gen_env.env.load_full();
        let lookup = env.resolver.lookup(host, family, Initiator::Proxy);
        let found = timeout(DNS_TIMEOUT, lookup).await??;
        if found.is_empty() {
            return Err(CoreError::IpNotFound(host.to_string()).into());
        }
        Ok(found.v4.into_iter().chain(found.v6).collect())
    }
}

#[async_trait]
impl Env for NodeEnv {
    /// A dialer-proxy that fails is the answer: nothing is dialed around it.
    async fn dial(&self, host: &str, port: u16, family: IpVersion) -> io::Result<BoxStream> {
        match &self.proxy {
            Some(proxy) => self.dial_through(proxy, host, port).await,
            None => self.dial_direct(host, port, family).await,
        }
    }

    fn by_proxy(&self) -> bool {
        self.proxy.is_some()
    }

    async fn bind_udp(&self, v6: bool, port: u16) -> io::Result<UdpSocket> {
        let any = if v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let mut opts = self.opts();
        opts.tunnel_udp_buffers = true;
        let env = self.gen_env.env.load_full();
        env.sockets.bind_udp_at(SocketAddr::new(any, port), &opts)
    }

    fn gateway(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        self.sockets.platform().gateway()
    }

    async fn dial_gateway(&self, to: SocketAddr) -> io::Result<BoxStream> {
        let env = self.gen_env.env.load_full();
        env.sockets.connect_endpoint(to, &self.opts()).await
    }

    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.resolve(host, IpVersion::Dual).await
    }

    async fn dial_tailnet(&self, to: SocketAddr) -> io::Result<BoxStream> {
        let tunnel = self.tunnel()?;
        let connect = tunnel
            .stack
            .connect(to, Congestion::default(), Some(OPEN_TIMEOUT));
        Ok(Box::new(connect.await?))
    }

    async fn udp_tailnet(&self) -> io::Result<Arc<dyn PacketSession>> {
        let tunnel = self.tunnel()?;
        let port = tunnel.stack.bind_udp()?;
        Ok(Arc::new(StackSession::new(port, ByAddress(tunnel))))
    }

    async fn ping(&self, to: IpAddr) -> io::Result<Duration> {
        let message = echo_request(to.is_ipv6(), NEXT_ECHO.fetch_add(1, Ordering::Relaxed));
        let sent = Instant::now();
        self.sockets
            .ping(to, &message, &self.opts(), PING_WAIT)
            .await?;
        Ok(sent.elapsed())
    }

    fn trust(&self) -> &Arc<TrustStore> {
        &self.trust
    }

    /// An app on Android is named no server; one on iOS has none to ask, as in Go. Go looks the
    /// name up on Windows, which asks every server; elsewhere it asks the first.
    fn device_dns(&self) -> DeviceDns {
        if cfg!(target_os = "android") {
            return DeviceDns::Lookup;
        }
        let mut servers = self.sockets.platform().system_dns().unwrap_or_default();
        if !cfg!(windows) {
            servers.truncate(1);
        }
        DeviceDns::Servers(servers)
    }
}

/// An echo request without its IP header. The system sums an `ICMPv6` one itself.
fn echo_request(v6: bool, sequence: u16) -> [u8; 8] {
    let kind: u8 = if v6 { 128 } else { 8 };
    let [_, _, id0, id1] = std::process::id().to_be_bytes();
    let [seq0, seq1] = sequence.to_be_bytes();
    let mut sum: u32 = [[kind, 0], [id0, id1], [seq0, seq1]]
        .map(|word| u32::from(u16::from_be_bytes(word)))
        .iter()
        .sum();
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let [_, _, sum0, sum1] = (!sum).to_be_bytes();
    [kind, 0, sum0, sum1, id0, id1, seq0, seq1]
}

/// The node names a tailnet destination by address, so its sessions resolve nothing.
struct ByAddress(Arc<Tunnel>);

impl SessionTunnel for ByAddress {
    fn resolve(&self, _: String) -> impl Future<Output = io::Result<IpAddr>> + Send + 'static {
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn usable(&self) -> bool {
        self.0.usable()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use concord_common::{DialEnv, HostResolver, LookupIps, NodeDialer, SocketFactory};
    use tokio::net::TcpStream;

    use super::*;
    use crate::testing::{test_env, test_host};

    #[derive(Default)]
    struct Device {
        opts: Mutex<Vec<SockOpts>>,
        lookups: AtomicUsize,
        families: Mutex<Vec<IpVersion>>,
        connects: Mutex<Vec<SocketAddr>>,
        bound: Mutex<Vec<SocketAddr>>,
    }

    #[async_trait]
    impl HostResolver for Device {
        async fn lookup(
            &self,
            host: &str,
            family: IpVersion,
            _: Initiator,
        ) -> io::Result<LookupIps> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            lock(&self.families).push(family);
            let v4 = |last: &[u8]| -> Vec<IpAddr> {
                let addresses = last.iter().map(|&last| [192, 0, 2, last].into());
                addresses.collect()
            };
            let (v4, v6) = match host {
                "slow.test" => (v4(&[3, 2]), Vec::new()),
                "hung.test" => (v4(&[4, 2]), Vec::new()),
                "dual.test" => (v4(&[2]), vec!["2001:db8::2".parse().unwrap()]),
                "missing.test" => (Vec::new(), Vec::new()),
                _ => (v4(&[1, 2]), Vec::new()),
            };
            Ok(LookupIps { v4, v6 })
        }
    }

    /// Of 192.0.2.0/24 it refuses .1, is slow to take .3 and never answers for .4.
    #[async_trait]
    impl SocketFactory for Device {
        async fn connect_tcp(&self, _: SocketAddr, _: &SockOpts) -> io::Result<TcpStream> {
            Err(io::ErrorKind::Unsupported.into())
        }

        async fn connect_endpoint(&self, to: SocketAddr, opts: &SockOpts) -> io::Result<BoxStream> {
            lock(&self.connects).push(to);
            lock(&self.opts).push(opts.clone());
            let at = |last| to.ip() == IpAddr::from([192, 0, 2, last]);
            if at(1) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            if at(3) {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            if at(4) {
                std::future::pending::<()>().await;
            }
            Ok(Box::new(tokio::io::duplex(8).0))
        }

        fn bind_udp(&self, _: IpAddr, _: &SockOpts) -> io::Result<UdpSocket> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn bind_udp_at(&self, local: SocketAddr, _: &SockOpts) -> io::Result<UdpSocket> {
            lock(&self.bound).push(local);
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[derive(Default)]
    struct FailingHop(Mutex<Vec<Address>>);

    #[async_trait]
    impl NodeDialer for FailingHop {
        async fn dial_via(&self, _: &str, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
            assert_eq!(cx.barred(), Some(TAILSCALE));
            lock(&self.0).push(dst.clone());
            Err(io::ErrorKind::ConnectionReset.into())
        }

        async fn associate_via(
            &self,
            _: &str,
            _: &DialCx<'_>,
            dst: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            lock(&self.0).push(dst.clone());
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn env(proxy: Option<&str>, device: &Arc<Device>, hop: &Arc<FailingHop>) -> NodeEnv {
        let dial = DialEnv {
            sockets: device.clone(),
            resolver: device.clone(),
            nodes: hop.clone(),
            ..test_env()
        };
        NodeEnv::new(
            proxy.map(Arc::from),
            GenerationEnv::new(dial),
            TrustStore::new(&[], Vec::new()),
            test_host().sockets,
        )
    }

    #[tokio::test]
    async fn a_failing_dialer_proxy_is_not_dialed_around() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(Some("hop"), &device, &hop);
        let err = env
            .dial("control.example", 443, IpVersion::Dual)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(
            *lock(&hop.0),
            [Address::Domain("control.example".into(), 443)]
        );
        assert_eq!(device.lookups.load(Ordering::SeqCst), 0);
        assert!(lock(&device.connects).is_empty());
    }

    #[tokio::test]
    async fn the_home_router_is_dialed_from_the_device_and_not_by_the_proxy() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(Some("hop"), &device, &hop);
        let router = "192.0.2.2:5000".parse().unwrap();
        assert!(env.dial_gateway(router).await.is_ok());
        assert_eq!(*lock(&device.connects), [router]);
        assert!(lock(&hop.0).is_empty());
    }

    #[tokio::test]
    async fn without_one_the_name_is_resolved_and_each_address_tried() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        assert!(
            env.dial("control.example", 443, IpVersion::Dual)
                .await
                .is_ok()
        );
        assert_eq!(device.lookups.load(Ordering::SeqCst), 1);
        assert_eq!(
            *lock(&device.connects),
            [
                "192.0.2.1:443".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap()
            ]
        );
        assert!(lock(&hop.0).is_empty());
    }

    #[tokio::test]
    async fn a_tailnet_dial_without_a_stack_is_not_connected() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        let to = SocketAddr::from(([100, 64, 0, 2], 53));
        let err = env.dial_tailnet(to).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn an_echo_request_carries_its_checksum() {
        let message = echo_request(false, 0xfffe);
        let mut sum: u32 = message
            .chunks(2)
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum();
        sum = (sum & 0xffff) + (sum >> 16);
        assert_eq!(sum, 0xffff);
        assert_eq!(message[0], 8);
        assert_eq!(echo_request(true, 1)[0], 128);
    }

    #[tokio::test]
    async fn an_address_is_dialed_without_a_lookup() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        assert!(env.dial("192.0.2.2", 443, IpVersion::Dual).await.is_ok());
        assert!(env.dial("2001:db8::1", 443, IpVersion::Dual).await.is_ok());
        assert_eq!(device.lookups.load(Ordering::SeqCst), 0);
        assert_eq!(
            *lock(&device.connects),
            [
                "192.0.2.2:443".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn the_dial_after_a_change_takes_the_new_interface_and_mark() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        assert!(env.dial("192.0.2.2", 443, IpVersion::Dual).await.is_ok());
        let mut changed = DialEnv::clone(&env.gen_env.env.load());
        changed.sock_opts.interface = Some("wan1".into());
        changed.sock_opts.routing_mark = Some(42);
        env.gen_env.swap(&changed);
        assert!(env.dial("192.0.2.2", 443, IpVersion::Dual).await.is_ok());
        let opts = lock(&device.opts);
        let used = opts
            .iter()
            .map(|opts| (opts.interface.as_deref(), opts.routing_mark));
        assert!(used.eq([(None, None), (Some("wan1"), Some(42))]));
    }

    #[tokio::test]
    async fn a_zoned_ipv6_address_is_not_looked_up() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        // Whether such an address can be dialed is the system's to say.
        let _ = env.dial("::1%1", 443, IpVersion::Dual).await;
        assert_eq!(device.lookups.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_first_address_is_waited_for() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        assert!(env.dial("slow.test", 443, IpVersion::Dual).await.is_ok());
        assert_eq!(*lock(&device.connects), ["192.0.2.3:443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn the_families_a_dial_wants_are_asked_for_and_ipv4_comes_first() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        let found = env.lookup("dual.test").await.unwrap();
        let both: [IpAddr; 2] = ["192.0.2.2".parse().unwrap(), "2001:db8::2".parse().unwrap()];
        assert_eq!(found, both);
        assert!(env.dial("dual.test", 443, IpVersion::Dual).await.is_ok());
        let _ = env.dial("dual.test", 443, IpVersion::Ipv6).await;
        assert_eq!(
            *lock(&device.families),
            [IpVersion::Dual, IpVersion::Dual, IpVersion::Ipv6]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_without_an_address_fails_and_a_dropped_dial_goes_no_further() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(None, &device, &hop);
        assert!(
            env.dial("missing.test", 443, IpVersion::Dual)
                .await
                .is_err()
        );
        assert_eq!(device.lookups.load(Ordering::SeqCst), 1);
        assert!(lock(&device.connects).is_empty());

        let dialing = env.dial("hung.test", 443, IpVersion::Dual);
        assert!(timeout(Duration::from_secs(1), dialing).await.is_err());
        assert_eq!(*lock(&device.connects), ["192.0.2.4:443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn a_dialer_proxy_is_given_relay_hosts_as_the_map_names_them() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(Some("hop"), &device, &hop);
        for host in ["derp.example", "192.0.2.7", "2001:db8::7"] {
            assert!(env.dial(host, 34443, IpVersion::Dual).await.is_err());
        }
        assert_eq!(
            *lock(&hop.0),
            [
                Address::Domain("derp.example".into(), 34443),
                Address::Socket("192.0.2.7:34443".parse().unwrap()),
                Address::Socket("[2001:db8::7]:34443".parse().unwrap()),
            ]
        );
        assert_eq!(device.lookups.load(Ordering::SeqCst), 0);
        assert!(lock(&device.connects).is_empty());
    }

    #[tokio::test]
    async fn udp_is_bound_on_the_device_whatever_the_dialer_proxy() {
        let (device, hop) = (Arc::default(), Arc::default());
        let env = env(Some("hop"), &device, &hop);
        assert!(env.bind_udp(false, 41641).await.is_err());
        assert!(env.bind_udp(true, 0).await.is_err());
        assert_eq!(
            *lock(&device.bound),
            ["0.0.0.0:41641".parse().unwrap(), "[::]:0".parse().unwrap()]
        );
        assert!(lock(&hop.0).is_empty());
    }
}
