use std::io;

use super::chacha::ChaCha64;
use bytes::BytesMut;
use concord_common::BoxStream;
use shadowsocks::crypto::CipherKind;
use shadowsocks::crypto::v1::{Cipher, openssl_bytes_to_key};

use super::stream::{Decode, Encode, codec};
use crate::ctx::BuildError;

const KDF_LEN_DUMMY: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamKind {
    Crate(CipherKind),
    Chacha20,
    Xchacha20,
}

impl StreamKind {
    pub(crate) fn chacha(upper: &str) -> Option<StreamKind> {
        match upper {
            "CHACHA20" => Some(StreamKind::Chacha20),
            "XCHACHA20" => Some(StreamKind::Xchacha20),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            StreamKind::Crate(kind) => kind.key_len(),
            StreamKind::Chacha20 | StreamKind::Xchacha20 => 32,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            StreamKind::Crate(kind) => kind.iv_len(),
            StreamKind::Chacha20 => 8,
            StreamKind::Xchacha20 => 24,
        }
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "one per connection; boxing the existing cipher would add an allocation to existing protocols"
)]
pub(super) enum KeyStream {
    Crate(Cipher),
    Chacha(ChaCha64),
}

impl KeyStream {
    fn new(kind: StreamKind, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        Ok(match kind {
            StreamKind::Crate(kind) => KeyStream::Crate(Cipher::new(kind, key, iv)),
            StreamKind::Chacha20 | StreamKind::Xchacha20 => {
                KeyStream::Chacha(ChaCha64::new(key, iv)?)
            }
        })
    }

    fn apply(&mut self, data: &mut [u8], encrypt: bool) -> io::Result<()> {
        let ok = match self {
            KeyStream::Crate(cipher) if encrypt => {
                cipher.encrypt_packet(data);
                true
            }
            KeyStream::Crate(cipher) => cipher.decrypt_packet(data),
            KeyStream::Chacha(cipher) => return cipher.apply(data),
        };
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidData, "bad stream"))
        }
    }
}

#[derive(Clone)]
pub(crate) struct SsrCipher {
    kind: Option<StreamKind>,
    pub(super) key: Vec<u8>,
}

/// EVP_BytesToKey over MD5, which is what Go's `core.Kdf` is.
pub(super) fn kdf(password: &[u8], len: usize) -> Vec<u8> {
    let mut key = vec![0u8; len];
    openssl_bytes_to_key(password, &mut key);
    key
}

impl SsrCipher {
    pub(crate) fn chacha(name: &str, password: &str) -> Option<Self> {
        let kind = StreamKind::chacha(&name.to_ascii_uppercase())?;
        Some(SsrCipher {
            kind: Some(kind),
            key: kdf(password.as_bytes(), kind.key_len()),
        })
    }

    pub(super) fn pick(name: &str, password: &str) -> Result<Self, BuildError> {
        if let Some(cipher) = SsrCipher::chacha(name, password) {
            return Ok(cipher);
        }
        let upper = name.to_ascii_uppercase();
        let kind = match upper.as_str() {
            "NONE" | "DUMMY" => {
                return Ok(SsrCipher {
                    kind: None,
                    key: kdf(password.as_bytes(), KDF_LEN_DUMMY),
                });
            }
            "RC4-MD5" => CipherKind::SS_RC4_MD5,
            "AES-128-CTR" => CipherKind::AES_128_CTR,
            "AES-192-CTR" => CipherKind::AES_192_CTR,
            "AES-256-CTR" => CipherKind::AES_256_CTR,
            "AES-128-CFB" => CipherKind::AES_128_CFB128,
            "AES-192-CFB" => CipherKind::AES_192_CFB128,
            "AES-256-CFB" => CipherKind::AES_256_CFB128,
            "CHACHA20-IETF" => CipherKind::CHACHA20,
            other if is_aead(other) => {
                return Err(BuildError::invalid(format!(
                    "{name} is not none or a supported stream cipher in ssr"
                )));
            }
            _ => {
                return Err(BuildError::invalid(format!(
                    "ssr cipher: {name} initialize error: cipher not supported"
                )));
            }
        };
        let kind = StreamKind::Crate(kind);
        Ok(SsrCipher {
            kind: Some(kind),
            key: kdf(password.as_bytes(), kind.key_len()),
        })
    }

    pub(super) fn iv_len(&self) -> usize {
        self.kind.map_or(0, StreamKind::iv_len)
    }

    /// `io` under the cipher, and the IV it is written with.
    pub(super) fn wrap(&self, io: BoxStream) -> io::Result<(BoxStream, Vec<u8>)> {
        let Some((encrypting, decrypting)) = self.codecs()? else {
            return Ok((io, Vec::new()));
        };
        let iv = encrypting.iv.clone();
        Ok((Box::new(codec(io, encrypting, decrypting)), iv))
    }

    pub(super) fn codecs(&self) -> io::Result<Option<(Encrypting, Decrypting)>> {
        let Some(kind) = self.kind else {
            return Ok(None);
        };
        let mut iv = vec![0u8; kind.iv_len()];
        rand::fill(&mut iv[..]);
        let encrypting = Encrypting {
            keys: KeyStream::new(kind, &self.key, &iv)?,
            iv,
        };
        let decrypting = Decrypting::BeforeIv {
            kind,
            key: self.key.clone(),
        };
        Ok(Some((encrypting, decrypting)))
    }

    /// A UDP packet is a fresh IV followed by the stream-encrypted payload.
    pub(crate) fn seal_packet(&self, packet: &mut concord_common::PacketBuf) -> io::Result<()> {
        let Some(kind) = self.kind else {
            return Ok(());
        };
        let mut iv = vec![0u8; kind.iv_len()];
        rand::fill(&mut iv[..]);
        KeyStream::new(kind, &self.key, &iv)?.apply(packet.as_mut_slice(), true)?;
        packet.prepend(iv.len()).copy_from_slice(&iv);
        Ok(())
    }

    pub(crate) fn open_packet(&self, packet: &mut concord_common::PacketBuf) -> io::Result<()> {
        let Some(kind) = self.kind else {
            return Ok(());
        };
        let iv_len = kind.iv_len();
        let iv = packet
            .as_slice()
            .get(..iv_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short packet"))?
            .to_vec();
        packet.consume(iv_len);
        KeyStream::new(kind, &self.key, &iv)?
            .apply(packet.as_mut_slice(), false)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad packet"))
    }

    pub(crate) fn headroom(&self) -> usize {
        self.iv_len()
    }
}

fn is_aead(upper: &str) -> bool {
    upper.contains("GCM")
        || upper.contains("POLY1305")
        || upper.contains("CCM")
        || upper.starts_with("AEAD_")
}

pub(super) struct Encrypting {
    /// Goes in front of the first write.
    iv: Vec<u8>,
    keys: KeyStream,
}

#[allow(
    clippy::large_enum_variant,
    reason = "one per connection, and it is the larger variant from its first bytes on"
)]
pub(super) enum Decrypting {
    BeforeIv { kind: StreamKind, key: Vec<u8> },
    Keyed(KeyStream),
}

impl Encode for Encrypting {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        out.append(&mut self.iv);
        let start = out.len();
        out.extend_from_slice(data);
        self.keys
            .apply(out.get_mut(start..).unwrap_or_default(), true)
    }
}

impl Decode for Decrypting {
    fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()> {
        if let Decrypting::BeforeIv { kind, key } = self {
            let iv_len = kind.iv_len();
            if input.len() < iv_len {
                return Ok(());
            }
            *self = Decrypting::Keyed(KeyStream::new(*kind, key, &input.split_to(iv_len))?);
        }
        let mut chunk = input.split();
        if let Decrypting::Keyed(keys) = self {
            keys.apply(&mut chunk, false)?;
        }
        decoded.unsplit(chunk);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
