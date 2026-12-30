//! Disco: the sealed messages by which two nodes find a direct path.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crypto_box::SalsaBox;
use crypto_box::aead::Aead as _;
use ts_keys::{DiscoKeyPair, DiscoPublicKey, NodePublicKey};
use ts_packet::PacketMut;

use super::path::TxId;

const MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac"; // disco/disco.go:35
const KEY_LEN: usize = 32; // disco/disco.go:37
const NONCE_LEN: usize = 24; // disco/disco.go:40
const HEADER_LEN: usize = MAGIC.len() + KEY_LEN + NONCE_LEN;
const ENDPOINT_LEN: usize = 18; // disco/disco.go:219

const PING: u8 = 1; // disco/disco.go:45-47
const PONG: u8 = 2; // disco/disco.go:45-47
const CALL_ME_MAYBE: u8 = 3; // disco/disco.go:45-47
const VERSION: u8 = 0; // disco/disco.go:56

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Message {
    /// `node` is none in a ping from a node too old to say.
    Ping {
        tx: TxId,
        node: Option<NodePublicKey>,
    },
    /// `seen` is where the ping came from.
    Pong {
        tx: TxId,
        seen: SocketAddr,
    },
    CallMeMaybe(Vec<SocketAddr>),
}

pub(super) struct Disco {
    key: DiscoKeyPair,
    /// The key agreement costs far more than a message, so it is done once a peer.
    pub(super) shared: HashMap<DiscoPublicKey, SalsaBox>,
}

impl Disco {
    pub(super) fn new() -> Self {
        Self {
            key: DiscoKeyPair::random(),
            shared: HashMap::new(),
        }
    }

    pub(super) fn public(&self) -> &DiscoPublicKey {
        &self.key.public
    }

    pub(super) fn is_disco(packet: &[u8]) -> bool {
        packet.len() >= HEADER_LEN && packet.starts_with(MAGIC)
    }

    pub(super) fn seal(&mut self, to: &DiscoPublicKey, message: &Message) -> PacketMut {
        self.seal_bytes(to, &marshal(message))
    }

    fn seal_bytes(&mut self, to: &DiscoPublicKey, plain: &[u8]) -> PacketMut {
        let nonce: [u8; NONCE_LEN] = rand::random();
        let sealed = self
            .shared(to)
            .encrypt(&nonce.into(), plain)
            .expect("a box takes any message this short");
        let mut packet = PacketMut::with_capacity(HEADER_LEN + sealed.len());
        packet.extend_from_slice(MAGIC);
        packet.extend_from_slice(self.key.public.to_crypto_box().as_bytes());
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&sealed);
        packet
    }

    /// Opens only what one of `known` sealed. The sender's name in the clear picks the key.
    pub(super) fn open(
        &mut self,
        packet: PacketMut,
        known: impl Fn(&DiscoPublicKey) -> bool,
    ) -> Option<(DiscoPublicKey, Message)> {
        let rest = packet.as_ref().strip_prefix(MAGIC.as_slice())?;
        let (sender, rest) = rest.split_first_chunk::<KEY_LEN>()?;
        let (nonce, sealed) = rest.split_first_chunk::<NONCE_LEN>()?;
        let sender = DiscoPublicKey::from_bytes(*sender);
        if !known(&sender) {
            return None;
        }
        let plain = self
            .shared(&sender)
            .decrypt(&(*nonce).into(), sealed)
            .ok()?;
        Some((sender, parse(&plain)?))
    }

    /// Forgets the shared keys of senders for which `keep` is false.
    pub(super) fn retain(&mut self, keep: impl Fn(&DiscoPublicKey) -> bool) {
        self.shared.retain(|key, _| keep(key));
    }

    fn shared(&mut self, peer: &DiscoPublicKey) -> &SalsaBox {
        self.shared.entry(*peer).or_insert_with(|| {
            SalsaBox::new(&peer.to_crypto_box(), &self.key.private.to_crypto_box())
        })
    }
}

fn marshal(message: &Message) -> Vec<u8> {
    let mut plain = Vec::new();
    match message {
        Message::Ping { tx, node } => {
            plain.extend_from_slice(&[PING, VERSION]);
            plain.extend_from_slice(tx);
            let node = node.as_ref().map(NodePublicKey::to_crypto_box);
            if let Some(node) = node.filter(|node| node.as_bytes() != &[0; KEY_LEN]) {
                plain.extend_from_slice(node.as_bytes());
            }
        }
        Message::Pong { tx, seen } => {
            plain.extend_from_slice(&[PONG, VERSION]);
            plain.extend_from_slice(tx);
            push_endpoint(&mut plain, *seen);
        }
        Message::CallMeMaybe(endpoints) => {
            plain.extend_from_slice(&[CALL_ME_MAYBE, VERSION]);
            for endpoint in endpoints {
                push_endpoint(&mut plain, *endpoint);
            }
        }
    }
    plain
}

/// Bytes past what a message needs are a later version's, and are ignored. Of another version a
/// call has no list to read, and the other messages still count, as in Go.
fn parse(plain: &[u8]) -> Option<Message> {
    let [kind, version, body @ ..] = plain else {
        return None;
    };
    match *kind {
        PING => {
            let (tx, rest) = body.split_first_chunk()?;
            let node = rest
                .first_chunk::<KEY_LEN>()
                .filter(|key| **key != [0; KEY_LEN])
                .map(|key| NodePublicKey::from_bytes(*key));
            Some(Message::Ping { tx: *tx, node })
        }
        PONG => {
            let (tx, rest) = body.split_first_chunk()?;
            let seen = endpoint(rest.first_chunk()?);
            Some(Message::Pong { tx: *tx, seen })
        }
        CALL_ME_MAYBE => {
            // A list of a length that cannot be one still asks to be called.
            let (endpoints, rest) = body.as_chunks::<ENDPOINT_LEN>();
            let endpoints = if rest.is_empty() && *version == VERSION {
                endpoints
            } else {
                &[]
            };
            Some(Message::CallMeMaybe(
                endpoints.iter().map(endpoint).collect(),
            ))
        }
        _ => None,
    }
}

fn push_endpoint(into: &mut Vec<u8>, addr: SocketAddr) {
    let ip = match addr.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    into.extend_from_slice(&ip.octets());
    into.extend_from_slice(&addr.port().to_be_bytes());
}

fn endpoint(bytes: &[u8; ENDPOINT_LEN]) -> SocketAddr {
    let mut ip = [0; 16];
    ip.copy_from_slice(&bytes[..16]);
    let port = u16::from_be_bytes([bytes[16], bytes[17]]);
    SocketAddr::new(Ipv6Addr::from(ip).to_canonical(), port)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX: TxId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    fn hex(text: &str) -> Vec<u8> {
        text.split_whitespace()
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect()
    }

    fn node_key() -> NodePublicKey {
        let mut key = [0; 32];
        (key[1], key[2], key[30], key[31]) = (1, 2, 30, 31);
        NodePublicKey::from_bytes(key)
    }

    #[test]
    fn messages_match_go_byte_for_byte() {
        let ping = "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c";
        let key = "00 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 \
                   00 00 00 00 00 00 00 00 00 00 00 00 00 00 1e 1f";
        let pong = "02 00 01 02 03 04 05 06 07 08 09 0a 0b 0c";
        let cases = [
            (Message::Ping { tx: TX, node: None }, ping.to_owned()),
            (
                Message::Ping {
                    tx: TX,
                    node: Some(node_key()),
                },
                format!("{ping} {key}"),
            ),
            (
                Message::Pong {
                    tx: TX,
                    seen: "2.3.4.5:1234".parse().unwrap(),
                },
                format!("{pong} 00 00 00 00 00 00 00 00 00 00 ff ff 02 03 04 05 04 d2"),
            ),
            (
                Message::Pong {
                    tx: TX,
                    seen: "[fed0::12]:6666".parse().unwrap(),
                },
                format!("{pong} fe d0 00 00 00 00 00 00 00 00 00 00 00 00 00 12 1a 0a"),
            ),
            (Message::CallMeMaybe(Vec::new()), "03 00".to_owned()),
            (
                Message::CallMeMaybe(vec![
                    "1.2.3.4:567".parse().unwrap(),
                    "[2001::3456]:789".parse().unwrap(),
                ]),
                "03 00 00 00 00 00 00 00 00 00 00 00 ff ff 01 02 03 04 02 37 \
                 20 01 00 00 00 00 00 00 00 00 00 00 00 00 34 56 03 15"
                    .to_owned(),
            ),
        ];
        for (message, wire) in cases {
            assert_eq!(marshal(&message), hex(&wire), "{message:?}");
            assert_eq!(parse(&hex(&wire)), Some(message));
        }
    }

    #[test]
    fn a_sealed_message_opens_for_its_receiver() {
        let (mut a, mut b) = (Disco::new(), Disco::new());
        let message = Message::Ping {
            tx: TX,
            node: Some(node_key()),
        };
        let from = *a.public();
        let packet = a.seal(b.public(), &message);
        assert!(Disco::is_disco(packet.as_ref()));
        assert_eq!(
            b.open(packet.clone(), |key| *key == from),
            Some((from, message.clone()))
        );
        assert_ne!(a.seal(b.public(), &message), packet, "a nonce was reused");
        assert_eq!(Disco::new().open(packet, |_| true), None);
    }

    #[test]
    fn an_unknown_sender_costs_no_key_agreement() {
        let (mut a, mut b) = (Disco::new(), Disco::new());
        let packet = a.seal(b.public(), &Message::CallMeMaybe(Vec::new()));
        assert_eq!(b.open(packet, |_| false), None);
        assert!(b.shared.is_empty());
    }

    #[test]
    fn a_forgotten_sender_has_no_shared_key() {
        let mut a = Disco::new();
        let to = DiscoPublicKey::random();
        a.seal(&to, &Message::CallMeMaybe(Vec::new()));
        a.retain(|_| true);
        assert_eq!(a.shared.len(), 1);
        a.retain(|key| *key != to);
        assert!(a.shared.is_empty());
    }

    #[test]
    fn damaged_packets_are_refused() {
        let (mut a, mut b) = (Disco::new(), Disco::new());
        let message = Message::Pong {
            tx: TX,
            seen: "2.3.4.5:1234".parse().unwrap(),
        };
        let packet = a.seal(b.public(), &message);
        for length in 0..packet.len() {
            let short = PacketMut::from(&packet.as_ref()[..length]);
            assert_eq!(Disco::is_disco(short.as_ref()), length >= HEADER_LEN);
            assert_eq!(b.open(short, |_| true), None, "{length}");
        }
        for at in [0, HEADER_LEN - 1, HEADER_LEN, packet.len() - 1] {
            let mut bytes = packet.as_ref().to_vec();
            bytes[at] ^= 1;
            assert_eq!(b.open(PacketMut::from(bytes), |_| true), None, "{at}");
        }
    }

    #[test]
    fn what_cannot_be_read_is_ignored() {
        let (mut a, mut b) = (Disco::new(), Disco::new());
        for plain in ["", "01", "04 00 00", "ff 00", "01 01"] {
            let packet = a.seal_bytes(b.public(), &hex(plain));
            assert_eq!(b.open(packet, |_| true), None, "{plain}");
        }
        let whole = marshal(&Message::Pong {
            tx: TX,
            seen: "2.3.4.5:1234".parse().unwrap(),
        });
        for length in 0..whole.len() {
            assert_eq!(parse(&whole[..length]), None);
        }
    }

    #[test]
    fn odd_lengths_are_taken_as_go_takes_them() {
        let ping = marshal(&Message::Ping {
            tx: TX,
            node: Some(node_key()),
        });
        for length in 0..ping.len() {
            let node = None;
            let expected = (length >= 14).then_some(Message::Ping { tx: TX, node });
            assert_eq!(parse(&ping[..length]), expected, "{length}");
        }
        let mut padded = marshal(&Message::Ping { tx: TX, node: None });
        padded.resize(100, 0);
        assert_eq!(parse(&padded), Some(Message::Ping { tx: TX, node: None }));
        let mut call = marshal(&Message::CallMeMaybe(vec!["1.2.3.4:5".parse().unwrap()]));
        call.push(0);
        assert_eq!(parse(&call), Some(Message::CallMeMaybe(Vec::new())));
    }
}
