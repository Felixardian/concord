use std::io;
use std::time::{Duration, Instant};

use argon2::{Argon2, Params, Version};
use aws_lc_rs::aead::{
    AES_128_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use bytes::BytesMut;
use concord_common::stream_buffer::BufferRequirements;

use super::codec::{Decode, Encode};
use crate::util::{invalid_data, open_into, seal_append};

pub(crate) const MAX_CHUNK: usize = 0x3FFF;
const SALT: usize = 16;
const TAG: usize = 16;
const NONCE: usize = 12;
const V4_HEADER: usize = 7;
const V4_FRAME: usize = 1460;
const V4_PADDING_MIN: usize = 0x100;
const V4_PADDING_SPAN: usize = 0x100;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Scheme {
    Chacha,
    Aes,
    V4,
}

impl Scheme {
    /// `None` for version 6, which has a codec of its own, and for one that does not exist.
    pub(crate) fn of(version: u32) -> Option<Scheme> {
        match version {
            1 => Some(Scheme::Chacha),
            2 | 3 => Some(Scheme::Aes),
            4 | 5 => Some(Scheme::V4),
            _ => None,
        }
    }

    fn algorithm(self) -> &'static Algorithm {
        match self {
            Scheme::Chacha => &CHACHA20_POLY1305,
            Scheme::Aes | Scheme::V4 => &AES_128_GCM,
        }
    }
}

fn derive(psk: &[u8], salt: &[u8], len: usize) -> io::Result<Vec<u8>> {
    let params = Params::new(8, 3, 1, Some(32)).map_err(|err| io::Error::other(err.to_string()))?;
    let mut key = [0u8; 32];
    Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(psk, salt, &mut key)
        .map_err(|err| io::Error::other(err.to_string()))?;
    Ok(key.get(..len).unwrap_or_default().to_vec())
}

/// Every snell version counts its nonces up from zero, little-endian.
pub(super) struct Aead {
    key: LessSafeKey,
    nonce: [u8; NONCE],
}

impl Aead {
    pub(super) fn new(algorithm: &'static Algorithm, psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let raw = derive(psk, salt, algorithm.key_len())?;
        let unbound =
            UnboundKey::new(algorithm, &raw).map_err(|_| io::Error::other("snell key"))?;
        Ok(Aead {
            key: LessSafeKey::new(unbound),
            nonce: [0; NONCE],
        })
    }

    fn step(&mut self) -> Nonce {
        let current = Nonce::assume_unique_for_key(self.nonce);
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        current
    }

    pub(super) fn append(&mut self, out: &mut Vec<u8>, plain: &[u8], aad: &[u8]) -> io::Result<()> {
        let nonce = self.step();
        seal_append(&self.key, nonce, aad, plain, out).map_err(|_| io::Error::other("snell seal"))
    }

    /// Opens `sealed` into `plain`, which is [`TAG`] bytes shorter.
    pub(super) fn open_to(
        &mut self,
        sealed: &[u8],
        plain: &mut [u8],
        aad: &[u8],
    ) -> io::Result<()> {
        let nonce = self.step();
        open_into(&self.key, nonce, aad, sealed, plain)
            .map_err(|_| invalid_data("snell authentication failed"))
    }

    pub(super) fn open<'a>(
        &mut self,
        sealed: &'a mut [u8],
        aad: &[u8],
    ) -> io::Result<&'a mut [u8]> {
        let nonce = self.step();
        self.key
            .open_in_place(nonce, Aad::from(aad), sealed)
            .map_err(|_| invalid_data("snell authentication failed"))
    }
}

pub(crate) struct Sealer {
    scheme: Scheme,
    psk: Vec<u8>,
    state: Option<Aead>,
    salt: [u8; SALT],
    salt_sent: bool,
    initial_padding: usize,
    payload_limit: usize,
    last_write: Option<Instant>,
}

const PADDING_RESET_IDLE: Duration = Duration::from_secs(30);

impl Sealer {
    pub(crate) fn new(scheme: Scheme, psk: &[u8]) -> Self {
        let mut salt = [0u8; SALT];
        rand::fill(&mut salt[..]);
        Sealer {
            scheme,
            psk: psk.to_vec(),
            state: None,
            salt,
            salt_sent: false,
            initial_padding: V4_PADDING_MIN + rand::random_range(0..V4_PADDING_SPAN),
            payload_limit: 0,
            last_write: None,
        }
    }

    fn aead(&mut self) -> io::Result<&mut Aead> {
        if self.state.is_none() {
            self.state = Some(Aead::new(self.scheme.algorithm(), &self.psk, &self.salt)?);
        }
        self.state
            .as_mut()
            .ok_or_else(|| io::Error::other("snell key"))
    }

    fn put_salt(&mut self, out: &mut Vec<u8>) {
        if !self.salt_sent {
            out.extend_from_slice(&self.salt);
            self.salt_sent = true;
        }
    }

    fn next_payload_limit(&mut self) -> usize {
        let now = Instant::now();
        let limit = match self.last_write {
            None => V4_FRAME - 55 - self.initial_padding,
            Some(last) if now.duration_since(last) > PADDING_RESET_IDLE => V4_FRAME - 39,
            Some(_) => self.payload_limit,
        };
        self.last_write = Some(now);
        self.payload_limit = if limit < MAX_CHUNK {
            (limit + V4_FRAME - 39).min(MAX_CHUNK)
        } else {
            MAX_CHUNK
        };
        limit
    }

    fn v4_frame(&mut self, out: &mut Vec<u8>, payload: &[u8], padding: usize) -> io::Result<()> {
        if payload.is_empty() && padding != 0 {
            return Err(invalid_data("snell v4 zero chunk with padding"));
        }
        let mut header = [0u8; V4_HEADER];
        header[0] = 4;
        header[3..5].copy_from_slice(&u16::try_from(padding).unwrap_or(0).to_be_bytes());
        header[5..7].copy_from_slice(&u16::try_from(payload.len()).unwrap_or(0).to_be_bytes());
        self.put_salt(out);
        let aead = self.aead()?;
        aead.append(out, &header, &[])?;
        if payload.is_empty() {
            return Ok(());
        }
        let start = out.len();
        out.resize(start + padding, 0);
        aead.append(out, payload, &[])?;
        if padding > 0 {
            let (pad, sealed) = out.split_at_mut(start).1.split_at_mut(padding);
            pad.copy_from_slice(&v4_padding(sealed, padding));
            swap_padding(pad, sealed);
        }
        Ok(())
    }
}

impl Encode for Sealer {
    fn seal_stream(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        if self.scheme != Scheme::V4 {
            for chunk in data.chunks(MAX_CHUNK) {
                self.seal_chunk(out, chunk)?;
            }
            return Ok(());
        }
        let mut rest = data;
        while !rest.is_empty() {
            let limit = self.next_payload_limit().clamp(1, MAX_CHUNK);
            let (now, later) = rest.split_at(limit.min(rest.len()));
            self.seal_chunk(out, now)?;
            rest = later;
        }
        Ok(())
    }

    fn seal_chunk(&mut self, out: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_CHUNK {
            return Err(invalid_data("snell chunk too large"));
        }
        if self.scheme == Scheme::V4 {
            let padding = if self.salt_sent {
                0
            } else {
                self.initial_padding
            };
            return self.v4_frame(out, payload, padding);
        }
        self.put_salt(out);
        let len = u16::try_from(payload.len()).unwrap_or(0).to_be_bytes();
        let aead = self.aead()?;
        aead.append(out, &len, &[])?;
        aead.append(out, payload, &[])
    }

    fn seal_zero(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        if self.scheme == Scheme::V4 {
            return self.v4_frame(out, &[], 0);
        }
        self.put_salt(out);
        self.aead()?.append(out, &[0, 0], &[])
    }

    fn write_requirements(&self) -> BufferRequirements {
        let header = if self.scheme == Scheme::V4 {
            V4_HEADER
        } else {
            2
        };
        let initial = if self.salt_sent {
            0
        } else {
            SALT + if self.scheme == Scheme::V4 {
                self.initial_padding
            } else {
                0
            }
        };
        BufferRequirements {
            mtu: MAX_CHUNK,
            front: header + TAG + initial,
            rear: TAG,
            ..BufferRequirements::default()
        }
    }
}

fn swap_padding(padding: &mut [u8], sealed: &mut [u8]) {
    for (a, b) in padding.iter_mut().zip(sealed.iter_mut()).step_by(2) {
        std::mem::swap(a, b);
    }
}

fn v4_padding(sealed: &[u8], length: usize) -> Vec<u8> {
    let ones: usize = sealed
        .get(..sealed.len() & !3)
        .unwrap_or_default()
        .iter()
        .map(|byte| byte.count_ones() as usize)
        .sum();
    let zeros = 8 * sealed.len() - ones;
    let random = || {
        let mut pad = vec![0u8; length];
        rand::fill(&mut pad[..]);
        pad
    };
    if zeros == 0 {
        return random();
    }
    let ratio = ones as f64 / zeros as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        return random();
    }
    let base = if zeros < ones { 0.4 } else { 1.6 };
    let target = base + rand::random::<f64>() / 10.0;
    let total = 8 * (length + sealed.len());
    let want = (total as f64 * (target / (target + 1.0)) - ones as f64) as i64;
    let Ok(want) = usize::try_from(want) else {
        return random();
    };
    if want > 8 * length {
        return random();
    }
    let mut bits = vec![0u8; 8 * length];
    for slot in bits.iter_mut().take(want) {
        *slot = 1;
    }
    for i in (1..bits.len()).rev() {
        bits.swap(i, rand::random_range(0..=i));
    }
    let mut pad = vec![0u8; length];
    for (i, bit) in bits.iter().enumerate() {
        if *bit == 1
            && let Some(byte) = pad.get_mut(i / 8)
        {
            *byte |= 1 << (i % 8);
        }
    }
    pad
}

pub(crate) struct Opener {
    scheme: Scheme,
    psk: Vec<u8>,
    state: Option<Aead>,
    #[cfg(feature = "server")]
    salt: Option<[u8; SALT]>,
    pending: Option<V4Header>,
}

struct V4Header {
    padding: usize,
    payload: usize,
}

impl V4Header {
    fn body_len(&self) -> usize {
        self.padding + self.payload + TAG
    }
}

impl Opener {
    pub(crate) fn new(scheme: Scheme, psk: &[u8]) -> Self {
        Opener {
            scheme,
            psk: psk.to_vec(),
            state: None,
            #[cfg(feature = "server")]
            salt: None,
            pending: None,
        }
    }

    fn header_len(&self) -> usize {
        if self.scheme == Scheme::V4 {
            V4_HEADER + TAG
        } else {
            2 + TAG
        }
    }

    fn buffered(&self, input: &BytesMut) -> Option<usize> {
        self.pending
            .as_ref()
            .filter(|head| input.len() >= head.body_len())
            .map(|head| head.payload)
    }

    fn v4_header(
        aead: &mut Aead,
        header_len: usize,
        pending: &mut Option<V4Header>,
        input: &mut BytesMut,
    ) -> io::Result<Option<usize>> {
        if pending.is_none() {
            if input.len() < header_len {
                return Ok(None);
            }
            let mut head = input.split_to(header_len);
            let opened = aead.open(&mut head, &[])?;
            if opened.len() != V4_HEADER || opened.first() != Some(&4) {
                return Err(invalid_data("snell v4 invalid frame header"));
            }
            let be = |at: usize| {
                usize::from(u16::from_be_bytes([
                    opened.get(at).copied().unwrap_or(0),
                    opened.get(at + 1).copied().unwrap_or(0),
                ]))
            };
            let (padding, payload) = (be(3), be(5));
            if payload == 0 {
                if padding != 0 {
                    return Err(invalid_data("snell v4 zero chunk with padding"));
                }
                return Ok(Some(0));
            }
            if payload > MAX_CHUNK || padding > MAX_CHUNK {
                return Err(invalid_data("snell v4 frame too large"));
            }
            *pending = Some(V4Header { padding, payload });
        }
        Ok(pending.as_ref().map(|head| head.payload))
    }
}

impl Decode for Opener {
    fn frame(&mut self, input: &mut BytesMut) -> io::Result<Option<usize>> {
        if self.state.is_none() {
            if input.len() < SALT {
                return Ok(None);
            }
            let salt = input.split_to(SALT);
            #[cfg(feature = "server")]
            {
                self.salt = salt.first_chunk::<SALT>().copied();
            }
            self.state = Some(Aead::new(self.scheme.algorithm(), &self.psk, &salt)?);
        }
        let header_len = self.header_len();
        let Some(aead) = self.state.as_mut() else {
            return Ok(None);
        };
        if self.scheme == Scheme::V4 {
            return match Self::v4_header(aead, header_len, &mut self.pending, input)? {
                Some(0) => Ok(Some(0)),
                _ => Ok(self.buffered(input)),
            };
        }
        if self.pending.is_none() {
            if input.len() < header_len {
                return Ok(None);
            }
            let mut head = input.split_to(header_len);
            let opened = aead.open(&mut head, &[])?;
            let len = (usize::from(*opened.first().unwrap_or(&0)) << 8
                | usize::from(*opened.get(1).unwrap_or(&0)))
                & MAX_CHUNK;
            if len == 0 {
                return Ok(Some(0));
            }
            self.pending = Some(V4Header {
                padding: 0,
                payload: len,
            });
        }
        Ok(self.buffered(input))
    }

    fn open_body(&mut self, input: &mut BytesMut, plain: &mut [u8]) -> io::Result<()> {
        let (Some(aead), Some(head)) = (self.state.as_mut(), self.pending.take()) else {
            return Err(invalid_data("snell frame body before its header"));
        };
        let mut frame = input.split_to(head.body_len());
        let (pad, sealed) = frame.split_at_mut(head.padding);
        swap_padding(pad, sealed);
        aead.open_to(sealed, plain, &[])
    }

    fn at_chunk_boundary(&self) -> bool {
        self.pending.is_none()
    }

    #[cfg(feature = "server")]
    fn salt(&self) -> Option<[u8; SALT]> {
        self.salt
    }

    #[cfg(feature = "server")]
    fn wanted(&self, buffered: usize) -> usize {
        let need = if self.state.is_none() {
            SALT
        } else if let Some(head) = &self.pending {
            head.body_len()
        } else {
            self.header_len()
        };
        need.saturating_sub(buffered).max(1)
    }
}
