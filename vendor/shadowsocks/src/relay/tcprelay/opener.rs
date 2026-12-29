//! Concord: opens the ciphers AWS-LC has with a key of our own, because `shadowsocks-crypto`
//! decrypts only in place and a chunk then has to be copied to the reader.

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

use crate::crypto::CipherKind;
#[cfg(feature = "aead-cipher")]
use crate::crypto::v1::Cipher;
#[cfg(feature = "aead-cipher-2022")]
use crate::crypto::v2::tcp::TcpCipher;

pub(super) trait InPlace {
    fn decrypt_packet(&mut self, pkt: &mut [u8]) -> bool;
}

#[cfg(feature = "aead-cipher")]
impl InPlace for Cipher {
    fn decrypt_packet(&mut self, pkt: &mut [u8]) -> bool {
        Cipher::decrypt_packet(self, pkt)
    }
}

#[cfg(feature = "aead-cipher-2022")]
impl InPlace for TcpCipher {
    fn decrypt_packet(&mut self, pkt: &mut [u8]) -> bool {
        TcpCipher::decrypt_packet(self, pkt)
    }
}

pub(super) enum Opener<C> {
    Direct(Direct),
    InPlace(C),
}

/// Length and data chunks count up one nonce, so one key opens both.
pub(super) struct Direct {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Direct {
    fn new(algorithm: &'static Algorithm, subkey: &[u8]) -> Self {
        let key = UnboundKey::new(algorithm, subkey).expect("subkey length");
        Self {
            key: LessSafeKey::new(key),
            nonce: [0; 12],
        }
    }

    fn step(&mut self) -> Nonce {
        let nonce = Nonce::assume_unique_for_key(self.nonce);
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        nonce
    }

    /// Opens `sealed` into `plain`, which is shorter by the tag.
    pub(super) fn open_into(&mut self, sealed: &[u8], plain: &mut [u8]) -> bool {
        let nonce = self.step();
        let (body, tag) = sealed.split_at(plain.len());
        self.key
            .open_separate_gather(nonce, Aad::empty(), body, tag, plain)
            .is_ok()
    }
}

#[cfg(feature = "aead-cipher")]
impl Opener<Cipher> {
    pub(super) fn new(method: CipherKind, key: &[u8], salt: &[u8]) -> Self {
        use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, Salt};

        let algorithm = match method {
            CipherKind::AES_128_GCM => &AES_128_GCM,
            CipherKind::AES_256_GCM => &AES_256_GCM,
            CipherKind::CHACHA20_POLY1305 => &CHACHA20_POLY1305,
            _ => return Self::InPlace(Cipher::new(method, key, salt)),
        };
        let mut subkey = [0; 32];
        let subkey = &mut subkey[..algorithm.key_len()];
        Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt)
            .extract(key)
            .expand(&[b"ss-subkey"], algorithm)
            .and_then(|okm| okm.fill(subkey))
            .expect("HKDF-SHA1");
        Self::Direct(Direct::new(algorithm, subkey))
    }
}

#[cfg(feature = "aead-cipher-2022")]
impl Opener<TcpCipher> {
    pub(super) fn new(method: CipherKind, key: &[u8], salt: &[u8]) -> Self {
        let algorithm = match method {
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM => &AES_128_GCM,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM => &AES_256_GCM,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
            _ => return Self::InPlace(TcpCipher::new(method, key, salt)),
        };
        let subkey = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey")
            .update(key)
            .update(salt)
            .finalize();
        Self::Direct(Direct::new(algorithm, &subkey.as_bytes()[..algorithm.key_len()]))
    }
}

impl<C: InPlace> Opener<C> {
    pub(super) fn direct(&mut self) -> Option<&mut Direct> {
        match self {
            Self::Direct(direct) => Some(direct),
            Self::InPlace(_) => None,
        }
    }

    pub(super) fn decrypt_packet(&mut self, pkt: &mut [u8]) -> bool {
        match self {
            Self::Direct(direct) => {
                let nonce = direct.step();
                direct.key.open_in_place(nonce, Aad::empty(), pkt).is_ok()
            }
            Self::InPlace(cipher) => cipher.decrypt_packet(pkt),
        }
    }
}
