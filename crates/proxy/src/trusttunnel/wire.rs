use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_common::{Address, CORE_NAME, PacketBuf};
use http::header::{HeaderValue, PROXY_AUTHORIZATION, USER_AGENT};
use http::{Method, Request};

use crate::ctx::BuildError;
use crate::dgram::{Decoded, Decoder, Encoder};
use crate::util::invalid_data;

#[cfg(feature = "server")]
pub(crate) mod server;

pub(crate) const UDP_HOST: &str = "_udp2";
pub(crate) const CHECK_HOST: &str = "_check";

const LENGTH: usize = 4;
const IP: usize = 16;
pub(crate) const ENDPOINT: usize = IP + 2;
const MAX_PAYLOAD: usize = 65535;

/// The requests a node sends, each a CONNECT with its credentials (mihomo
/// `transport/trusttunnel/protocol.go:37-58`).
pub(super) struct Requests {
    authorization: HeaderValue,
    tcp_agent: HeaderValue,
    udp_agent: HeaderValue,
    check_agent: HeaderValue,
}

/// The platform as Go names it, which is how the protocol's `user-agent` starts.
fn platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

impl Requests {
    pub(super) fn new(username: &str, password: &str) -> Result<Requests, BuildError> {
        let platform = platform();
        let version = env!("CARGO_PKG_VERSION");
        let value = |text: String| {
            HeaderValue::try_from(text)
                .map_err(|err| BuildError::invalid(format!("trusttunnel header: {err}")))
        };
        let token = STANDARD.encode(format!("{username}:{password}"));
        Ok(Requests {
            authorization: value(format!("Basic {token}"))?,
            tcp_agent: value(format!("{platform} {CORE_NAME}/{version}"))?,
            udp_agent: value(format!("{platform} {UDP_HOST}"))?,
            check_agent: value(platform.to_owned())?,
        })
    }

    fn connect(&self, authority: &str, agent: &HeaderValue) -> io::Result<Request<()>> {
        Request::builder()
            .method(Method::CONNECT)
            .uri(authority)
            .header(USER_AGENT, agent)
            .header(PROXY_AUTHORIZATION, &self.authorization)
            .body(())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
    }

    pub(super) fn tcp(&self, dst: &Address) -> io::Result<Request<()>> {
        self.connect(&dst.to_string(), &self.tcp_agent)
    }

    pub(super) fn udp(&self) -> io::Result<Request<()>> {
        self.connect(UDP_HOST, &self.udp_agent)
    }

    pub(super) fn check(&self) -> io::Result<Request<()>> {
        self.connect(CHECK_HOST, &self.check_agent)
    }
}

/// An IPv4 address follows twelve zero octets; `::1` alone among IPv6 addresses starts so too.
fn read_endpoint(bytes: &[u8; ENDPOINT]) -> SocketAddr {
    let [ip @ .., hi, lo] = *bytes;
    let v6 = Ipv6Addr::from(ip);
    let ip = match ip {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d] if !v6.is_loopback() => {
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }
        _ => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, u16::from_be_bytes([hi, lo]))
}

fn write_endpoint(addr: SocketAddr) -> [u8; ENDPOINT] {
    let mut out = [0; ENDPOINT];
    let [ip @ .., hi, lo] = &mut out;
    match addr.ip() {
        IpAddr::V4(v4) => {
            let [.., a, b, c, d] = ip;
            [*a, *b, *c, *d] = v4.octets();
        }
        IpAddr::V6(v6) => *ip = v6.octets(),
    }
    [*hi, *lo] = addr.port().to_be_bytes();
    out
}

/// `len4 | source | destination | app-name length | app name | payload`, the length not counting
/// itself. The source stays zero, as mihomo leaves it (`packet.go:123`).
pub(super) struct ToServer;

impl Encoder for ToServer {
    fn headroom(&self) -> usize {
        LENGTH + 2 * ENDPOINT + 1 + CORE_NAME.len()
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let &Address::Socket(dst) = dst else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "trusttunnel sends UDP to an IP address only",
            ));
        };
        let after_length = self.headroom() - LENGTH + pkt.len();
        let length = u32::try_from(after_length).map_err(io::Error::other)?;
        let name = u8::try_from(CORE_NAME.len()).map_err(io::Error::other)?;
        pkt.prepend(CORE_NAME.len())
            .copy_from_slice(CORE_NAME.as_bytes());
        pkt.prepend(1).copy_from_slice(&[name]);
        pkt.prepend(ENDPOINT).copy_from_slice(&write_endpoint(dst));
        pkt.prepend(ENDPOINT).fill(0);
        pkt.prepend(LENGTH).copy_from_slice(&length.to_be_bytes());
        Ok(())
    }
}

/// `len4 | source | destination | payload`. A length no packet has ends the stream, as in mihomo
/// (`packet.go:104-109`).
pub(super) struct FromServer;

impl Decoder for FromServer {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some((length, rest)) = input.split_first_chunk::<LENGTH>() else {
            return Ok(Decoded::NeedMore);
        };
        let payload = usize::try_from(u32::from_be_bytes(*length))
            .ok()
            .and_then(|length| length.checked_sub(2 * ENDPOINT))
            .filter(|&payload| payload <= MAX_PAYLOAD)
            .ok_or_else(|| invalid_data("invalid trusttunnel udp length"))?;
        let start = LENGTH + 2 * ENDPOINT;
        let Some((source, _)) = rest.split_first_chunk::<ENDPOINT>() else {
            return Ok(Decoded::NeedMore);
        };
        let addr = Address::Socket(read_endpoint(source));
        if input.len() < start + payload {
            return Ok(Decoded::NeedMore);
        }
        Ok(Decoded::Packet {
            addr: Some(addr),
            payload: start..start + payload,
            consumed: start + payload,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests use fixed wire shapes"
    )]

    use super::*;

    fn reply(length: u32, source: &[u8; ENDPOINT], payload: &[u8]) -> Vec<u8> {
        let mut frame = length.to_be_bytes().to_vec();
        frame.extend_from_slice(source);
        frame.extend_from_slice(&[0; ENDPOINT]);
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn a_datagram_to_the_server_is_laid_out_as_the_protocol_says() {
        for (dst, ip) in [
            (
                "192.0.2.7:53",
                [[0; 12].as_slice(), &[192, 0, 2, 7]].concat(),
            ),
            (
                "[2001:db8::1]:53",
                [[0x20, 1, 0xd, 0xb8].as_slice(), &[0; 11], &[1]].concat(),
            ),
        ] {
            let mut pkt = PacketBuf::with_headroom(ToServer.headroom());
            pkt.extend_from_slice(b"abc");
            ToServer
                .encode(&mut pkt, &Address::Socket(dst.parse().unwrap()))
                .unwrap();
            let mut expected = vec![0, 0, 0, 47];
            expected.extend([0; 18]);
            expected.extend(ip);
            expected.extend([0, 53, 7]);
            expected.extend(b"concordabc");
            assert_eq!(pkt.as_slice(), expected);
        }
        let mut pkt = PacketBuf::from_slice(b"abc");
        assert!(
            ToServer
                .encode(&mut pkt, &Address::new("a.example", 53))
                .is_err()
        );
    }

    #[test]
    fn a_reply_is_read_only_once_whole() {
        let source = "203.0.113.9:5353".parse().unwrap();
        let mut frame = reply(39, &write_endpoint(source), b"abc");
        let whole = frame.len();
        for cut in 0..whole {
            let read = FromServer.decode(&mut frame[..cut]).unwrap();
            assert!(matches!(read, Decoded::NeedMore), "{cut}");
        }
        frame.extend_from_slice(b"next");
        let Decoded::Packet {
            addr,
            payload,
            consumed,
        } = FromServer.decode(&mut frame).unwrap()
        else {
            panic!("expected a packet");
        };
        assert_eq!(addr, Some(Address::Socket(source)));
        assert_eq!((&frame[payload], consumed), (&b"abc"[..], whole));
    }

    #[test]
    fn a_length_no_packet_has_ends_the_stream_before_its_payload_is_awaited() {
        let source = [0; ENDPOINT];
        let most = u32::try_from(2 * ENDPOINT + MAX_PAYLOAD).unwrap();
        for length in [0, 35, most + 1, u32::MAX] {
            let mut frame = reply(length, &source, b"");
            assert!(FromServer.decode(&mut frame).is_err(), "{length}");
        }
        for length in [36, most] {
            let mut frame = reply(length, &source, b"");
            assert!(FromServer.decode(&mut frame).is_ok(), "{length}");
        }
    }

    #[test]
    fn addresses_round_trip_and_the_ipv6_loopback_is_not_ipv4() {
        for addr in [
            "192.0.2.7:1",
            "[::1]:2",
            "[2001:db8::9]:3",
            "[::ffff:192.0.2.7]:4",
        ] {
            let addr: SocketAddr = addr.parse().unwrap();
            assert_eq!(read_endpoint(&write_endpoint(addr)), addr);
        }
    }

    #[test]
    fn requests_name_the_target_or_the_service_and_carry_the_credentials() {
        let requests = Requests::new("user", "pa:ss").unwrap();
        let tcp = requests.tcp(&Address::new("a.example.com", 443)).unwrap();
        let v6 = Address::Socket("[2001:db8::1]:8443".parse().unwrap());
        assert_eq!(requests.tcp(&v6).unwrap().uri(), "[2001:db8::1]:8443");
        let (platform, version) = (platform(), env!("CARGO_PKG_VERSION"));
        for (request, authority, agent) in [
            (
                tcp,
                "a.example.com:443",
                format!("{platform} concord/{version}"),
            ),
            (
                requests.udp().unwrap(),
                "_udp2",
                format!("{platform} _udp2"),
            ),
            (requests.check().unwrap(), "_check", platform.to_owned()),
        ] {
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(request.uri(), authority);
            assert_eq!(request.headers()[USER_AGENT], agent);
            assert_eq!(
                request.headers()[PROXY_AUTHORIZATION],
                "Basic dXNlcjpwYTpzcw=="
            );
            assert_eq!(request.headers().len(), 2);
        }
    }
}
