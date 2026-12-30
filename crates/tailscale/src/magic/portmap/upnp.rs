//! UPnP's Internet Gateway Device: finding the router's services and asking them for a mapping
//! (<http://upnp.org/specs/gw/UPnP-gw-WANIPConnection-v2-Service.pdf>). Every request goes to the
//! gateway itself, whatever address the router's description or a redirect names.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, HOST, HeaderMap, LOCATION};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use quick_xml::events::Event;
use quick_xml::{Reader, escape};
use tokio::time::timeout;
use url::{Host, Position, Url};

use super::LIFETIME;
use crate::types::Env;

pub(super) const DISCOVERY_PORT: u16 = 1900;
pub(super) const DISCOVERY_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
/// Some devices answer the first with something other than a gateway.
pub(super) const SEARCHES: [&str; 2] = [
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all\r\n\
     MAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n",
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
     ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
     MAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n",
];

const DESCRIPTION_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_BODY_BYTES: usize = 1 << 20;
const MAX_HOPS: usize = 10;
const LABEL: &str = "tailscale-portmap";
/// The first can choose another port itself. The last two are older than the standard.
const SERVICES: [&str; 5] = [
    ANY_PORT_SERVICE,
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "urn:dslforum-org:service:WANPPPConnection:1",
    "urn:dslforum-org:service:WANIPConnection:1",
];
const ANY_PORT_SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const INVALID_ARGS: u16 = 402;
const ONLY_PERMANENT_LEASES: u16 = 725;
const FIRST_OPEN_PORT: u16 = 1024;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Offer {
    usn: String,
    location: String,
    server: String,
}

impl Offer {
    pub(super) fn parse(packet: &[u8]) -> Option<Self> {
        let text = String::from_utf8_lossy(packet);
        if !text.contains(":InternetGatewayDevice:") {
            return None;
        }
        let mut lines = text.lines();
        lines.next().filter(|first| first.starts_with("HTTP/"))?;
        let mut offer = Self {
            usn: String::new(),
            location: String::new(),
            server: String::new(),
        };
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            let field = match name.to_ascii_lowercase().as_str() {
                "usn" => &mut offer.usn,
                "location" => &mut offer.location,
                "server" => &mut offer.server,
                _ => continue,
            };
            value.trim().clone_into(field);
        }
        Some(offer)
    }

    /// In an order that stays from one search to the next, the later version of a device first.
    pub(super) fn sort(offers: &mut Vec<Self>) {
        offers.sort_by(|a, b| {
            let later = b.usn.cmp(&a.usn);
            later.then_with(|| (&a.location, &a.server).cmp(&(&b.location, &b.server)))
        });
        offers.dedup_by(|a, b| a.location == b.location && a.server == b.server);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Service {
    kind: &'static str,
    control: Url,
}

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("the router answered with HTTP status {0}")]
    Status(StatusCode),
    #[error("the router refused with UPnP error {0}")]
    Refused(u16),
}

impl From<Failure> for io::Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Io(err) => err,
            other => io::Error::other(other),
        }
    }
}

pub(super) struct Gateway<'a> {
    pub(super) env: &'a dyn Env,
    pub(super) address: Ipv4Addr,
}

impl Gateway<'_> {
    /// The services an offer's description lists, the preferred first. An address other than the
    /// gateway's is taken for another of the router's own.
    pub(super) async fn services(&self, offer: &Offer) -> io::Result<Vec<Service>> {
        let mut place = Url::parse(&offer.location).map_err(io::Error::other)?;
        place
            .set_ip_host(self.address.into())
            .map_err(|()| no_place(&offer.location))?;
        let asked = self.follow(&place, Method::GET, HeaderMap::new(), String::new());
        let answer = timeout(DESCRIPTION_TIMEOUT, asked).await??;
        if answer.status() != StatusCode::OK {
            return Err(Failure::Status(answer.status()).into());
        }
        self.listed(&place, answer.body())
    }

    fn listed(&self, described_at: &Url, description: &[u8]) -> io::Result<Vec<Service>> {
        let (mut kind, mut control) = (None, String::new());
        let mut base = Some(described_at.clone());
        let mut found = Vec::new();
        for (name, text) in elements(description)? {
            match name.as_str() {
                "URLBase" if !text.is_empty() => base = self.resolve(described_at, &text),
                "serviceType" => kind = SERVICES.into_iter().find(|known| *known == text),
                "controlURL" => control = text,
                "service" => {
                    let control = std::mem::take(&mut control);
                    found.extend(kind.take().map(|kind| (kind, control)));
                }
                _ => {}
            }
        }
        let known = SERVICES.into_iter().flat_map(|kind| {
            let of_kind = found.iter().filter(move |(found, _)| *found == kind);
            of_kind.filter_map(|(kind, control)| {
                let control = self.resolve(base.as_ref()?, control)?;
                Some(Service { kind, control })
            })
        });
        Ok(known.collect())
    }

    /// `None` for a place that is not on the gateway.
    fn resolve(&self, base: &Url, reference: &str) -> Option<Url> {
        let place = base.join(reference).ok()?;
        let is_here = place.host() == Some(Host::Ipv4(self.address));
        (is_here && place.scheme() == "http").then_some(place)
    }

    /// Maps a port with the first of `services` that is online with a public address, or else
    /// the best there is. `wanted` is the external port to ask for, 0 for any.
    pub(super) async fn map(
        &self,
        services: &[Service],
        own: SocketAddr,
        wanted: u16,
    ) -> io::Result<(SocketAddr, Service)> {
        let (service, address) = self
            .choose(services)
            .await
            .ok_or_else(|| io::Error::other("the router has no service that maps ports"))?;
        // Before the mapping is made: one that is made and then not used may last for ever.
        let address = match address {
            Some(address) => address,
            None => self.external(service).await?,
        };
        if address.is_unspecified() || address.is_loopback() {
            let why = format!("the router gives {address} as its external address");
            return Err(io::Error::other(why));
        }
        let port = match self.add(service, own, wanted, LIFETIME).await {
            Err(Failure::Refused(INVALID_ARGS | ONLY_PERMANENT_LEASES)) => {
                self.add(service, own, wanted, 0).await
            }
            other => other,
        }?;
        Ok((SocketAddr::new(address.into(), port), service.clone()))
    }

    async fn choose<'s>(&self, services: &'s [Service]) -> Option<(&'s Service, Option<Ipv4Addr>)> {
        if let [only] = services {
            return Some((only, None));
        }
        let (mut private, mut online) = (None, None);
        for service in services {
            let status = self.ask(service, "GetStatusInfo", "", "NewConnectionStatus");
            if !matches!(status.await.as_deref(), Ok("Connected" | "Up")) {
                continue;
            }
            match self.external(service).await {
                Ok(address) if !address.is_private() => return Some((service, Some(address))),
                Ok(address) => private = private.or(Some((service, Some(address)))),
                Err(_) => online = online.or(Some((service, None))),
            }
        }
        let first = || services.first().map(|service| (service, None));
        private.or(online).or_else(first)
    }

    async fn external(&self, service: &Service) -> Result<Ipv4Addr, Failure> {
        let address = self.ask(service, "GetExternalIPAddress", "", "NewExternalIPAddress");
        let address = address.await?;
        let parsed = address.parse();
        parsed.map_err(|_| io::Error::other(format!("no IPv4 address: {address:?}")).into())
    }

    async fn add(
        &self,
        service: &Service,
        own: SocketAddr,
        wanted: u16,
        lifetime: u32,
    ) -> Result<u16, Failure> {
        // Port 0 would be every port of the router's, and some keep the privileged ones.
        let port = if wanted < FIRST_OPEN_PORT {
            rand::random_range(FIRST_OPEN_PORT..=u16::MAX)
        } else {
            wanted
        };
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort>\
             <NewProtocol>UDP</NewProtocol><NewInternalPort>{}</NewInternalPort>\
             <NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>{LABEL}</NewPortMappingDescription>\
             <NewLeaseDuration>{lifetime}</NewLeaseDuration>",
            own.port(),
            own.ip()
        );
        if service.kind != ANY_PORT_SERVICE {
            self.ask(service, "AddPortMapping", &arguments, "").await?;
            return Ok(port);
        }
        let got = self.ask(service, "AddAnyPortMapping", &arguments, "NewReservedPort");
        let got = got.await?;
        let parsed = got.parse();
        parsed.map_err(|_| io::Error::other(format!("no port: {got:?}")).into())
    }

    pub(super) async fn withdraw(&self, service: &Service, port: u16) -> io::Result<()> {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort>\
             <NewProtocol>UDP</NewProtocol>"
        );
        self.ask(service, "DeletePortMapping", &arguments, "")
            .await?;
        Ok(())
    }

    /// Calls `action` and returns the text of the answer's element `wanted`, empty without one.
    async fn ask(
        &self,
        service: &Service,
        action: &str,
        arguments: &str,
        wanted: &str,
    ) -> Result<String, Failure> {
        let kind = service.kind;
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
             <u:{action} xmlns:u=\"{kind}\">{arguments}</u:{action}></s:Body></s:Envelope>"
        );
        let mut headers = HeaderMap::new();
        let action = format!("\"{kind}#{action}\"");
        headers.insert("soapaction", action.parse().map_err(io::Error::other)?);
        let xml = http::HeaderValue::from_static("text/xml; charset=\"utf-8\"");
        headers.insert(CONTENT_TYPE, xml);
        let answer = self
            .follow(&service.control, Method::POST, headers, body)
            .await?;
        let status = answer.status();
        let answered = match elements(answer.body()) {
            Ok(elements) if elements.last().is_some_and(|(name, _)| name == "Envelope") => elements,
            Ok(_) => return Err(io::Error::other("the router did not answer in SOAP").into()),
            Err(_) if status != StatusCode::OK => return Err(Failure::Status(status)),
            Err(err) => return Err(err.into()),
        };
        let fault = answered.iter().any(|(name, _)| name == "Fault");
        let mut value = String::new();
        for (name, text) in answered {
            if name == "errorCode"
                && let Ok(code) = text.parse()
            {
                return Err(Failure::Refused(code));
            }
            if name == wanted {
                value = text;
            }
        }
        if status != StatusCode::OK {
            Err(Failure::Status(status))
        } else if fault {
            Err(io::Error::other("the router answered with a SOAP fault").into())
        } else {
            Ok(value)
        }
    }

    /// Redirects are followed as by Go's client: by `GET` where the status drops the body, and
    /// not where a body would have to be sent again.
    async fn follow(
        &self,
        at: &Url,
        mut method: Method,
        headers: HeaderMap,
        mut body: String,
    ) -> io::Result<Response<Bytes>> {
        let mut at = at.clone();
        for _ in 0..MAX_HOPS {
            let answer = self.exchange(&at, method.clone(), headers.clone(), body.clone());
            let answer = answer.await?;
            match answer.status().as_u16() {
                301..=303 => (method, body) = (Method::GET, String::new()),
                307 | 308 if body.is_empty() => {}
                _ => return Ok(answer),
            }
            let Some(to) = answer.headers().get(LOCATION) else {
                return Ok(answer);
            };
            let to = to.to_str().map_err(io::Error::other)?;
            at = self.resolve(&at, to).ok_or_else(|| no_place(to))?;
        }
        Err(io::Error::other("the router redirects without end"))
    }

    async fn exchange(
        &self,
        at: &Url,
        method: Method,
        headers: HeaderMap,
        body: String,
    ) -> io::Result<Response<Bytes>> {
        let to = SocketAddr::new(
            self.address.into(),
            at.port_or_known_default().unwrap_or(80),
        );
        let mut request = Request::new(Full::new(Bytes::from(body)));
        *request.method_mut() = method;
        let path = &at[Position::BeforePath..Position::AfterQuery];
        *request.uri_mut() = path.parse().map_err(io::Error::other)?;
        *request.headers_mut() = headers;
        let host = to.to_string().parse().map_err(io::Error::other)?;
        request.headers_mut().insert(HOST, host);
        let close = http::HeaderValue::from_static("close");
        request.headers_mut().insert(CONNECTION, close);

        let stream = self.env.dial_gateway(to).await?;
        let (mut sender, connection) = http1::Builder::new()
            .title_case_headers(true)
            .allow_obsolete_multiline_headers_in_responses(true)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let exchange = async move {
            let response = sender.send_request(request).await;
            let (head, body) = response.map_err(io::Error::other)?.into_parts();
            let body = Limited::new(body, MAX_BODY_BYTES).collect().await;
            let body = body.map_err(io::Error::other)?.to_bytes();
            Ok(Response::from_parts(head, body))
        };
        let mut exchange = pin!(exchange);
        tokio::select! {
            answer = &mut exchange => answer,
            // What the connection read before it ended is still there to take.
            _ = connection => exchange.await,
        }
    }
}

fn no_place(url: &str) -> io::Error {
    io::Error::other(format!("{url:?} is no place on the gateway"))
}

/// Each element by its local name, with the text in it since the tag before its end. They come as
/// they end, the root last. What follows the root is not read, as by Go's decoder.
fn elements(document: &[u8]) -> io::Result<Vec<(String, String)>> {
    let mut reader = Reader::from_reader(document);
    reader.config_mut().expand_empty_elements = true;
    let (mut found, mut text, mut depth) = (Vec::new(), String::new(), 0);
    loop {
        match reader.read_event() {
            Ok(Event::Text(part)) => text.push_str(&part.decode().unwrap_or_default()),
            Ok(Event::CData(part)) => text.push_str(&part.decode().unwrap_or_default()),
            Ok(Event::GeneralRef(part)) => {
                if let Ok(Some(char)) = part.resolve_char_ref() {
                    text.push(char);
                } else if let Ok(name) = part.decode() {
                    text.push_str(escape::resolve_xml_entity(&name).unwrap_or_default());
                }
            }
            Ok(Event::Start(_)) => {
                depth += 1;
                text.clear();
            }
            Ok(Event::End(tag)) => {
                let name = String::from_utf8_lossy(tag.local_name().into_inner()).into_owned();
                found.push((name, text.trim().to_owned()));
                text.clear();
                depth -= 1;
                if depth == 0 {
                    return Ok(found);
                }
            }
            Ok(Event::Eof) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Err(err) => return Err(io::Error::other(err)),
            Ok(_) => {}
        }
    }
}
