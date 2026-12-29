//! Record ciphers for transferred traffic keys (rustls, BoringSSL, REALITY), behind
//! rustls's own `MessageEncrypter` and one opener so the record layer stays one code path.
//! Nonces, additional data and TLS 1.3 unpadding use rustls's public helpers.

use std::io;

use aws_lc_rs::aead;
use rustls::crypto::cipher::{
    InboundOpaqueMessage, InboundPlainMessage, Iv, MessageEncrypter, Nonce, OutboundChunks,
    OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, make_tls12_aad,
};
use rustls::{ContentType, ProtocolVersion};

use crate::record::{KeySchedule, Keys};
use crate::tls13::schedule::{Suite, expand_label, prk_from_secret};

const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const GCM_EXPLICIT_NONCE_LEN: usize = 8;
/// The record limits rustls's provider gives these AEADs.
const AES_GCM_LIMIT: u64 = 1 << 24;
const CHACHA_LIMIT: u64 = u64::MAX;

/// Go's `crypto/tls` `hasAESGCMHardwareSupport` (`cipher_suites.go:367-374` in `jls-tls`
/// `67adc0e2f796`) on x86 and arm64: AES and carry-less multiply instructions. Go also reports
/// s390x and ppc64 hardware; Concord ships no build for those, so it answers false there.
pub fn aes_gcm_hardware() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::is_x86_feature_detected!("aes")
            && std::is_x86_feature_detected!("pclmulqdq")
            && std::is_x86_feature_detected!("sse4.1")
            && std::is_x86_feature_detected!("ssse3")
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn key(algorithm: &'static aead::Algorithm, bytes: &[u8]) -> io::Result<aead::LessSafeKey> {
    let key = aead::UnboundKey::new(algorithm, bytes).map_err(|_| invalid("tls: bad key"))?;
    Ok(aead::LessSafeKey::new(key))
}

fn nonce(iv: &Iv, seq: u64) -> aead::Nonce {
    aead::Nonce::assume_unique_for_key(Nonce::new(iv, seq).0)
}

/// Appends `chunks`, then `inner`, sealed, to `record`. A payload in several chunks is
/// gathered first, as the AEAD takes one input.
fn seal_record(
    key: &aead::LessSafeKey,
    nonce: aead::Nonce,
    aad: aead::Aad<impl AsRef<[u8]>>,
    chunks: &OutboundChunks<'_>,
    inner: &[u8],
    record: &mut PrefixedPayload,
) -> Result<(), rustls::Error> {
    if let Some(plain) = chunks.contiguous() {
        return key
            .seal_out_of_place_append(nonce, aad, plain, inner, record.as_mut_vec())
            .map_err(|_| rustls::Error::EncryptError);
    }
    let start = record.as_ref().len();
    record.extend_from_chunks(chunks);
    record.extend_from_slice(inner);
    let sealed = record.as_mut().get_mut(start..).unwrap_or_default();
    let tag = key
        .seal_in_place_separate_tag(nonce, aad, sealed)
        .map_err(|_| rustls::Error::EncryptError)?;
    record.extend_from_slice(tag.as_ref());
    Ok(())
}

fn record_len(len: usize) -> Result<[u8; 2], rustls::Error> {
    u16::try_from(len)
        .map(u16::to_be_bytes)
        .map_err(|_| rustls::Error::EncryptError)
}

/// RFC 8446 5.2.
struct Tls13Cipher {
    key: aead::LessSafeKey,
    iv: Iv,
}

/// AWS-LC's TLS sealing context infers the IV from a first record at sequence zero.
/// A midstream handoff must instead keep the exported IV and the writer's nonzero sequence.
pub(crate) fn tls13_sealer(
    algorithm: &'static aead::Algorithm,
    key_bytes: &[u8],
    iv: Iv,
) -> io::Result<Box<dyn MessageEncrypter>> {
    Ok(Box::new(Tls13Cipher {
        key: key(algorithm, key_bytes)?,
        iv,
    }))
}

fn tls13_key_iv(suite: Suite, secret: &[u8]) -> (Vec<u8>, Iv) {
    let prk = prk_from_secret(suite.hash(), secret);
    let key_bytes = expand_label(&prk, "key", &[], suite.key_len());
    let iv = expand_label(&prk, "iv", &[], NONCE_LEN);
    (key_bytes, Iv::copy(&iv))
}

impl Tls13Cipher {
    fn new(suite: Suite, secret: &[u8]) -> io::Result<Self> {
        let (key_bytes, iv) = tls13_key_iv(suite, secret);
        Ok(Tls13Cipher {
            key: key(suite.algorithm(), &key_bytes)?,
            iv,
        })
    }
}

impl MessageEncrypter for Tls13Cipher {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let total = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        let [hi, lo] = record_len(total)?;
        let aad = aead::Aad::from([u8::from(ContentType::ApplicationData), 3, 3, hi, lo]);
        seal_record(
            &self.key,
            nonce(&self.iv, seq),
            aad,
            &msg.payload,
            &[u8::from(msg.typ)],
            &mut payload,
        )?;
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

/// RFC 8446 7.2: each KeyUpdate moves a direction's secret one step.
struct Tls13Schedule {
    suite: Suite,
    tx: Vec<u8>,
    rx: Vec<u8>,
}

fn next_secret(suite: Suite, secret: &[u8]) -> Vec<u8> {
    let prk = prk_from_secret(suite.hash(), secret);
    expand_label(&prk, "traffic upd", &[], suite.hash().len())
}

impl KeySchedule for Tls13Schedule {
    fn next_tx(&mut self) -> io::Result<Box<dyn MessageEncrypter>> {
        self.tx = next_secret(self.suite, &self.tx);
        Ok(Box::new(Tls13Cipher::new(self.suite, &self.tx)?))
    }

    fn next_rx(&mut self) -> io::Result<RecordOpener> {
        self.rx = next_secret(self.suite, &self.rx);
        RecordOpener::tls13(self.suite, &self.rx)
    }
}

/// TLS 1.3 record keys from the application traffic secrets.
pub(crate) fn tls13_keys(
    suite: Suite,
    tx_secret: Vec<u8>,
    rx_secret: Vec<u8>,
    write_seq: u64,
    read_seq: u64,
) -> io::Result<Keys> {
    let limit = match suite {
        Suite::ChaCha20Poly1305 => CHACHA_LIMIT,
        Suite::Aes128Gcm | Suite::Aes256Gcm => AES_GCM_LIMIT,
    };
    Ok(Keys {
        tls13: true,
        limit,
        tx: (write_seq, Box::new(Tls13Cipher::new(suite, &tx_secret)?)),
        rx: (read_seq, RecordOpener::tls13(suite, &rx_secret)?),
        schedule: Box::new(Tls13Schedule {
            suite,
            tx: tx_secret,
            rx: rx_secret,
        }),
    })
}

/// rustls's TLS 1.2 AES-GCM sealer, on a key that does not insist on starting at sequence
/// zero: rustls builds it on aws-lc's TLS 1.3 key, which takes its nonce mask from the first
/// nonce it sees, and after the handshake the first application record is sequence 1. Same
/// nonce (fixed IV and explicit part, xor the sequence) and additional data as rustls.
pub(crate) struct Tls12GcmSeal {
    key: aead::LessSafeKey,
    iv: Iv,
}

impl Tls12GcmSeal {
    /// `iv` is the 4-byte fixed IV followed by the 8-byte explicit nonce base.
    pub(crate) fn new(
        algorithm: &'static aead::Algorithm,
        key_bytes: &[u8],
        iv: &[u8],
    ) -> io::Result<Self> {
        if iv.len() != NONCE_LEN {
            return Err(invalid("tls: bad AES-GCM iv"));
        }
        Ok(Tls12GcmSeal {
            key: key(algorithm, key_bytes)?,
            iv: Iv::copy(iv),
        })
    }
}

impl MessageEncrypter for Tls12GcmSeal {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let mut payload =
            PrefixedPayload::with_capacity(self.encrypted_payload_len(msg.payload.len()));
        let nonce = nonce(&self.iv, seq);
        let aad = aead::Aad::from(make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len()));
        payload.extend_from_slice(nonce.as_ref().get(4..).unwrap_or_default());
        seal_record(&self.key, nonce, aad, &msg.payload, &[], &mut payload)?;
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_EXPLICIT_NONCE_LEN + TAG_LEN
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    Tls13,
    Tls12Gcm,
    Tls12ChaCha,
}

pub(crate) struct RecordOpener {
    key: aead::LessSafeKey,
    iv: Iv,
    scheme: Scheme,
}

impl RecordOpener {
    /// For [`Scheme::Tls12Gcm`] only the first 4 bytes of `iv`, the fixed part, are used.
    pub(crate) fn new(
        scheme: Scheme,
        algorithm: &'static aead::Algorithm,
        key_bytes: &[u8],
        iv: Iv,
    ) -> io::Result<Self> {
        Ok(RecordOpener {
            key: key(algorithm, key_bytes)?,
            iv,
            scheme,
        })
    }

    fn tls13(suite: Suite, secret: &[u8]) -> io::Result<Self> {
        let (key_bytes, iv) = tls13_key_iv(suite, secret);
        Self::new(Scheme::Tls13, suite.algorithm(), &key_bytes, iv)
    }

    fn explicit_nonce_len(&self) -> usize {
        if self.scheme == Scheme::Tls12Gcm {
            GCM_EXPLICIT_NONCE_LEN
        } else {
            0
        }
    }

    /// What a record's body of `len` bytes opens to, TLS 1.3's type byte and padding included.
    pub(crate) fn opened_len(&self, len: usize) -> Result<usize, rustls::Error> {
        len.checked_sub(self.explicit_nonce_len() + TAG_LEN)
            .ok_or(rustls::Error::DecryptError)
    }

    /// Opens `body` into `out`, which is `opened_len` long, or in place without one.
    pub(crate) fn open<'a>(
        &self,
        typ: ContentType,
        version: ProtocolVersion,
        body: &'a mut [u8],
        seq: u64,
        out: Option<&'a mut [u8]>,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        let len = self.opened_len(body.len())?;
        let aad = match self.scheme {
            Scheme::Tls13 => {
                let [hi, lo] = record_len(body.len()).map_err(|_| rustls::Error::DecryptError)?;
                let [major, minor] = u16::from(version).to_be_bytes();
                Aad::Tls13([u8::from(typ), major, minor, hi, lo])
            }
            _ => Aad::Tls12(make_tls12_aad(seq, typ, version, len)),
        };
        let (explicit, sealed) = body.split_at_mut(self.explicit_nonce_len());
        let nonce = if explicit.is_empty() {
            nonce(&self.iv, seq)
        } else {
            let mut nonce = Nonce::new(&self.iv, 0).0;
            nonce
                .get_mut(NONCE_LEN - GCM_EXPLICIT_NONCE_LEN..)
                .unwrap_or_default()
                .copy_from_slice(explicit);
            aead::Nonce::assume_unique_for_key(nonce)
        };
        let aad = aead::Aad::from(aad);
        let (sealed, tag) = sealed.split_at_mut(len);
        let plain = match out {
            Some(out) => {
                let opened = self.key.open_separate_gather(nonce, aad, sealed, tag, out);
                if opened.is_err() {
                    // aws-lc-rs leaves the output of a failed open unspecified.
                    out.fill(0);
                }
                opened.map(|()| out)
            }
            None => self.key.open_in_place_separate_tag(nonce, aad, tag, sealed),
        }
        .map_err(|_| rustls::Error::DecryptError)?;
        let message = InboundOpaqueMessage::new(typ, version, plain);
        if self.scheme == Scheme::Tls13 {
            message.into_tls13_unpadded_message()
        } else {
            Ok(message.into_plain_message())
        }
    }
}

enum Aad {
    Tls13([u8; 5]),
    Tls12([u8; 13]),
}

impl AsRef<[u8]> for Aad {
    fn as_ref(&self) -> &[u8] {
        match self {
            Aad::Tls13(aad) => aad,
            Aad::Tls12(aad) => aad,
        }
    }
}

/// TLS 1.2 ChaCha20-Poly1305 (RFC 7905): the nonce is the IV xor the sequence.
struct Tls12ChaCha {
    key: aead::LessSafeKey,
    iv: Iv,
}

impl MessageEncrypter for Tls12ChaCha {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let mut payload = PrefixedPayload::with_capacity(msg.payload.len() + TAG_LEN);
        let aad = aead::Aad::from(make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len()));
        let nonce = nonce(&self.iv, seq);
        seal_record(&self.key, nonce, aad, &msg.payload, &[], &mut payload)?;
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN
    }
}

struct NoKeyUpdate;

impl KeySchedule for NoKeyUpdate {
    fn next_tx(&mut self) -> io::Result<Box<dyn MessageEncrypter>> {
        Err(invalid("tls: TLS 1.2 has no KeyUpdate"))
    }

    fn next_rx(&mut self) -> io::Result<RecordOpener> {
        Err(invalid("tls: TLS 1.2 has no KeyUpdate"))
    }
}

#[derive(Clone, Copy)]
enum Tls12Aead {
    Gcm(&'static aead::Algorithm),
    ChaCha,
}

/// The AEAD suites BoringSSL can offer in TLS 1.2; anything else (CBC) has no record layer
/// here.
fn tls12_aead(suite: u16) -> Option<Tls12Aead> {
    match suite {
        0xc02b | 0xc02f | 0x009c => Some(Tls12Aead::Gcm(&aead::AES_128_GCM)),
        0xc02c | 0xc030 | 0x009d => Some(Tls12Aead::Gcm(&aead::AES_256_GCM)),
        0xcca9 | 0xcca8 => Some(Tls12Aead::ChaCha),
        _ => None,
    }
}

pub(crate) fn tls12_is_aead(suite: u16) -> bool {
    tls12_aead(suite).is_some()
}

/// TLS 1.2 record keys from the key block. With no MAC keys, RFC 5246 6.3 lays it out as
/// client key, server key, client IV, server IV.
pub(crate) fn tls12_keys(
    suite: u16,
    key_block: &[u8],
    write_seq: u64,
    read_seq: u64,
    is_server: bool,
) -> io::Result<Keys> {
    let aead = tls12_aead(suite).ok_or_else(|| invalid("tls: not an AEAD suite"))?;
    let (key_len, iv_len) = match aead {
        Tls12Aead::Gcm(algorithm) => (algorithm.key_len(), 4),
        Tls12Aead::ChaCha => (32, NONCE_LEN),
    };
    if key_block.len() != 2 * (key_len + iv_len) {
        return Err(invalid("tls: key block does not match the suite"));
    }
    let (client_key, rest) = key_block.split_at(key_len);
    let (server_key, rest) = rest.split_at(key_len);
    let (client_iv, server_iv) = rest.split_at(iv_len);
    let (tx_key, rx_key, tx_iv, rx_iv) = if is_server {
        (server_key, client_key, server_iv, client_iv)
    } else {
        (client_key, server_key, client_iv, server_iv)
    };
    let (tx, rx, limit): (Box<dyn MessageEncrypter>, RecordOpener, u64) = match aead {
        Tls12Aead::Gcm(algorithm) => {
            let wide = |fixed: &[u8]| {
                let mut iv = [0u8; NONCE_LEN];
                iv.get_mut(..4).unwrap_or_default().copy_from_slice(fixed);
                iv
            };
            let rx_iv = Iv::new(wide(rx_iv));
            (
                Box::new(Tls12GcmSeal::new(algorithm, tx_key, &wide(tx_iv))?),
                RecordOpener::new(Scheme::Tls12Gcm, algorithm, rx_key, rx_iv)?,
                AES_GCM_LIMIT,
            )
        }
        Tls12Aead::ChaCha => (
            Box::new(Tls12ChaCha {
                key: key(&aead::CHACHA20_POLY1305, tx_key)?,
                iv: Iv::copy(tx_iv),
            }),
            RecordOpener::new(
                Scheme::Tls12ChaCha,
                &aead::CHACHA20_POLY1305,
                rx_key,
                Iv::copy(rx_iv),
            )?,
            CHACHA_LIMIT,
        ),
    };
    Ok(Keys {
        tls13: false,
        limit,
        tx: (write_seq, tx),
        rx: (read_seq, rx),
        schedule: Box::new(NoKeyUpdate),
    })
}
