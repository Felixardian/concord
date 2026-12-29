//! An [`Env`] that opens real sockets and lets none of them leave loopback.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{BoxStream, CoreError, IpVersion, PacketSession};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

use super::{relay, until_changed};
use crate::types::{DeviceDns, Env};

type Answer<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;
type Hook<A, T> = Arc<dyn Fn(A) -> Answer<T> + Send + Sync>;

#[derive(Clone, Copy)]
enum Block {
    Refuse,
    Hang,
}

#[derive(Default)]
struct Inner {
    hosts: BTreeMap<String, Vec<IpAddr>>,
    blocked: BTreeMap<String, Block>,
    dialed: Vec<(String, u16)>,
    dial_tailnet: Option<Hook<SocketAddr, BoxStream>>,
    udp_tailnet: Option<Hook<SocketAddr, Arc<dyn PacketSession>>>,
    ping: Option<Hook<IpAddr, Duration>>,
    device_dns: Option<DeviceDns>,
    router: Option<(Ipv4Addr, Ipv4Addr)>,
    no_udp: bool,
}

pub struct TestEnv {
    tls: TlsConnector,
    inner: watch::Sender<Inner>,
}

impl Default for TestEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl TestEnv {
    /// Trusts no certificate.
    pub fn new() -> Self {
        Self::trusting("")
    }

    /// Trusts the certificates in `pem` and no others.
    pub fn trusting(pem: &str) -> Self {
        let trust = TrustStore::from_parts(Vec::new(), pem.as_bytes(), Vec::new());
        let tls = TlsConnector::new(TlsOptions::default(), trust).expect("default TLS options");
        Self::with_tls(tls)
    }

    pub fn with_tls(tls: TlsConnector) -> Self {
        let loopback = vec![IpAddr::from(Ipv4Addr::LOCALHOST)];
        let hosts = ["localhost", relay::HOST]
            .map(|name| (name.to_owned(), loopback.clone()))
            .into();
        let inner = Inner {
            hosts,
            ..Inner::default()
        };
        Self {
            tls,
            inner: watch::Sender::new(inner),
        }
    }

    /// What `host` resolves to. A dial takes the first address and refuses one off loopback.
    pub fn set_host(&self, host: &str, addresses: &[IpAddr]) {
        self.inner.send_modify(|inner| {
            inner.hosts.insert(host.to_owned(), addresses.to_vec());
        });
    }

    pub fn refuse(&self, host: &str) {
        self.block(host, Some(Block::Refuse));
    }

    /// Dials of `host`, a name or an address, made from now on never finish.
    pub fn hang(&self, host: &str) {
        self.block(host, Some(Block::Hang));
    }

    pub fn unblock(&self, host: &str) {
        self.block(host, None);
    }

    fn block(&self, host: &str, how: Option<Block>) {
        self.inner.send_modify(|inner| match how {
            Some(how) => {
                inner.blocked.insert(host.to_owned(), how);
            }
            None => {
                inner.blocked.remove(host);
            }
        });
    }

    /// Every dial so far, failed ones too, with the name as it was given.
    pub fn dialed(&self) -> Vec<(String, u16)> {
        self.inner.borrow().dialed.clone()
    }

    pub fn dials(&self, host: &str) -> usize {
        let inner = self.inner.borrow();
        inner.dialed.iter().filter(|(to, _)| to == host).count()
    }

    pub fn on_dial_tailnet<F>(&self, answer: impl Fn(SocketAddr) -> F + Send + Sync + 'static)
    where
        F: Future<Output = io::Result<BoxStream>> + Send + 'static,
    {
        let answer = hook(answer);
        self.inner
            .send_modify(|inner| inner.dial_tailnet = Some(answer));
    }

    pub fn on_udp_tailnet<F>(&self, answer: impl Fn(SocketAddr) -> F + Send + Sync + 'static)
    where
        F: Future<Output = io::Result<Arc<dyn PacketSession>>> + Send + 'static,
    {
        let answer = hook(answer);
        self.inner
            .send_modify(|inner| inner.udp_tailnet = Some(answer));
    }

    /// No UDP socket can be opened from now on.
    pub fn refuse_udp(&self) {
        self.inner.send_modify(|inner| inner.no_udp = true);
    }

    /// Unset, the device has none.
    pub fn set_device_dns(&self, dns: DeviceDns) {
        self.inner.send_modify(|inner| inner.device_dns = Some(dns));
    }

    /// The home router, and the device's address beside it. Unset, there is none.
    pub fn set_router(&self, router: Option<(Ipv4Addr, Ipv4Addr)>) {
        self.inner.send_modify(|inner| inner.router = router);
    }

    /// Resolves once `done` holds, looking again after every dial and change of a setting.
    pub async fn until(&self, done: impl FnMut() -> bool) {
        until_changed(&self.inner, done).await;
    }

    fn addresses(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse() {
            return Ok(vec![ip]);
        }
        let inner = self.inner.borrow();
        let found = inner.hosts.get(host).filter(|found| !found.is_empty());
        found
            .cloned()
            .ok_or_else(|| CoreError::IpNotFound(host.to_owned()).into())
    }
}

fn hook<A, T, F>(answer: impl Fn(A) -> F + Send + Sync + 'static) -> Hook<A, T>
where
    T: 'static,
    F: Future<Output = io::Result<T>> + Send + 'static,
{
    Arc::new(move |to| -> Answer<T> { Box::pin(answer(to)) })
}

fn unset(what: &str) -> io::Error {
    let why = format!("TestEnv has no answer for {what}");
    io::Error::new(io::ErrorKind::Unsupported, why)
}

#[expect(
    clippy::disallowed_methods,
    reason = "a loopback test peer is never protected"
)]
async fn connect(to: SocketAddr) -> io::Result<TcpStream> {
    TcpStream::connect(to).await
}

#[expect(
    clippy::disallowed_methods,
    reason = "a loopback test socket is never protected"
)]
async fn bind(at: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(at).await
}

#[async_trait]
impl Env for TestEnv {
    async fn dial(&self, host: &str, port: u16, family: IpVersion) -> io::Result<BoxStream> {
        self.inner
            .send_modify(|inner| inner.dialed.push((host.to_owned(), port)));
        let mut found = self.addresses(host)?;
        found.retain(|ip| match family {
            IpVersion::Ipv4 => ip.is_ipv4(),
            IpVersion::Ipv6 => ip.is_ipv6(),
            _ => true,
        });
        let ip = *found.first().ok_or(io::ErrorKind::AddrNotAvailable)?;
        let blocked = {
            let blocked = &self.inner.borrow().blocked;
            blocked
                .get(host)
                .or_else(|| blocked.get(&ip.to_string()))
                .copied()
        };
        match blocked {
            Some(Block::Refuse) => return Err(io::ErrorKind::ConnectionRefused.into()),
            Some(Block::Hang) => std::future::pending::<()>().await,
            None => {}
        }
        if !ip.is_loopback() {
            let why = format!("TestEnv dials loopback only, not {ip}");
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
        }
        Ok(Box::new(connect(SocketAddr::new(ip, port)).await?))
    }

    fn by_proxy(&self) -> bool {
        false
    }

    async fn bind_udp(&self, v6: bool, port: u16) -> io::Result<UdpSocket> {
        if self.inner.borrow().no_udp {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let ip = if v6 {
            IpAddr::from(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::from(Ipv4Addr::LOCALHOST)
        };
        bind(SocketAddr::new(ip, port)).await
    }

    fn gateway(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        self.inner.borrow().router
    }

    async fn dial_gateway(&self, to: SocketAddr) -> io::Result<BoxStream> {
        if !to.ip().is_loopback() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Box::new(connect(to).await?))
    }

    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.addresses(host)
    }

    async fn dial_tailnet(&self, to: SocketAddr) -> io::Result<BoxStream> {
        let answer = self.inner.borrow().dial_tailnet.clone();
        match answer {
            Some(answer) => answer(to).await,
            None => Err(unset("dial_tailnet")),
        }
    }

    async fn udp_tailnet(&self, to: SocketAddr) -> io::Result<Arc<dyn PacketSession>> {
        let answer = self.inner.borrow().udp_tailnet.clone();
        match answer {
            Some(answer) => answer(to).await,
            None => Err(unset("udp_tailnet")),
        }
    }

    async fn ping(&self, to: IpAddr) -> io::Result<Duration> {
        let answer = self.inner.borrow().ping.clone();
        match answer {
            Some(answer) => answer(to).await,
            None => Err(unset("ping")),
        }
    }

    fn tls(&self) -> &TlsConnector {
        &self.tls
    }

    fn device_dns(&self) -> DeviceDns {
        let dns = self.inner.borrow().device_dns.clone();
        dns.unwrap_or(DeviceDns::Servers(Vec::new()))
    }
}
