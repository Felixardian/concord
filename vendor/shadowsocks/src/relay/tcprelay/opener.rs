//! Concord: runs the ciphers AWS-LC has with a key of our own, because `shadowsocks-crypto` works
//! only in place and a chunk then has to be copied to the reader, or from the writer.

use aws_lc_rs::aead::{
    AES_128_GCM, AES_128_GCM_SIV, AES_256_GCM, AES_256_GCM_SIV, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

use crate::crypto::CipherKind;
#[cfg(feature = "aead-cipher")]
use crate::crypto::v1::Cipher;
#[cfg(feature = "aead-cipher-2022")]
use crate::crypto::v2::tcp::TcpCipher;

pub(super) trait InPlace {
    fn decrypt_packet(&mut self, pkt: &mut [u8]) -> bool;
    fn encrypt_packet(&mut self, pkt: &mut [u8]);
    fn tag_len(&self) -> usize;
}

#[cfg(feature = "aead-cipher")]
impl InPlace for Cipher {
    fn decrypt_packet(&mut self, pkt: &mut [u8]) -> bool {
        Cipher::decrypt_packet(self, pkt)
    }

    fn encrypt_packet(&mut self, pkt: &mut [u8]) {
        Cipher::encrypt_packet(self, pkt)
    }

    fn tag_len(&self) -> usize {
        Cipher::tag_len(self)
    }
}

#[cfg(feature = "aead-cipher-2022")]
impl InPlace for TcpCipher {
    fn decrypt_packet(&mut self, pkt: &mut [u8]) -> bool {
        TcpCipher::decrypt_packet(self, pkt)
    }

    fn encrypt_packet(&mut self, pkt: &mut [u8]) {
        TcpCipher::encrypt_packet(self, pkt)
    }

    fn tag_len(&self) -> usize {
        TcpCipher::tag_len(self)
    }
}

pub(super) enum ChunkCipher<C> {
    Direct(Direct),
    InPlace(C),
}

/// Length and data chunks count up one nonce, so one key opens both.
pub(super) struct Direct {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Direct {
    fn new(key: LessSafeKey) -> Self {
        Self { key, nonce: [0; 12] }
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

fn bound(algorithm: &'static Algorithm, subkey: &[u8]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(algorithm, subkey).expect("subkey length"))
}

/// The key a classic AEAD seals with after `salt`, for the ciphers AWS-LC has.
#[cfg(feature = "aead-cipher")]
pub fn aead_key(method: CipherKind, key: &[u8], salt: &[u8]) -> Option<LessSafeKey> {
    use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, Salt};

    let algorithm = match method {
        CipherKind::AES_128_GCM => &AES_128_GCM,
        CipherKind::AES_256_GCM => &AES_256_GCM,
        CipherKind::AES_128_GCM_SIV => &AES_128_GCM_SIV,
        CipherKind::AES_256_GCM_SIV => &AES_256_GCM_SIV,
        CipherKind::CHACHA20_POLY1305 => &CHACHA20_POLY1305,
        _ => return None,
    };
    let mut subkey = [0; 32];
    let subkey = &mut subkey[..algorithm.key_len()];
    Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt)
        .extract(key)
        .expand(&[b"ss-subkey"], algorithm)
        .and_then(|okm| okm.fill(subkey))
        .expect("HKDF-SHA1");
    Some(bound(algorithm, subkey))
}

/// The AEAD-2022 session key: `salt` is a stream's salt or a datagram's session id.
#[cfg(feature = "aead-cipher-2022")]
pub fn aead_2022_key(method: CipherKind, key: &[u8], salt: &[u8]) -> Option<LessSafeKey> {
    let algorithm = match method {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM => &AES_128_GCM,
        CipherKind::AEAD2022_BLAKE3_AES_256_GCM => &AES_256_GCM,
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
        _ => return None,
    };
    let subkey = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey")
        .update(key)
        .update(salt)
        .finalize();
    Some(bound(algorithm, &subkey.as_bytes()[..algorithm.key_len()]))
}

#[cfg(feature = "aead-cipher")]
impl ChunkCipher<Cipher> {
    pub(super) fn new(method: CipherKind, key: &[u8], salt: &[u8]) -> Self {
        match aead_key(method, key, salt) {
            Some(key) => Self::Direct(Direct::new(key)),
            None => Self::InPlace(Cipher::new(method, key, salt)),
        }
    }
}

#[cfg(feature = "aead-cipher-2022")]
impl ChunkCipher<TcpCipher> {
    pub(super) fn new(method: CipherKind, key: &[u8], salt: &[u8]) -> Self {
        match aead_2022_key(method, key, salt) {
            Some(key) => Self::Direct(Direct::new(key)),
            None => Self::InPlace(TcpCipher::new(method, key, salt)),
        }
    }
}

impl<C: InPlace> ChunkCipher<C> {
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

    pub(super) fn tag_len(&self) -> usize {
        match self {
            Self::Direct(direct) => direct.key.algorithm().tag_len(),
            Self::InPlace(cipher) => cipher.tag_len(),
        }
    }

    /// Seals `pkt`, whose end is room for the tag.
    pub(super) fn encrypt_packet(&mut self, pkt: &mut [u8]) {
        match self {
            Self::Direct(direct) => {
                let nonce = direct.step();
                let (plain, tag) = pkt.split_at_mut(pkt.len() - direct.key.algorithm().tag_len());
                direct
                    .key
                    .seal_in_place_scatter(nonce, Aad::empty(), plain, &[], tag)
                    .expect("seal a chunk");
            }
            Self::InPlace(cipher) => cipher.encrypt_packet(pkt),
        }
    }

    /// Seals what `out` holds from `start` on and appends the tag.
    pub(super) fn seal_from(&mut self, start: usize, out: &mut Vec<u8>) {
        out.resize(out.len() + self.tag_len(), 0);
        self.encrypt_packet(&mut out[start..]);
    }

    /// Appends `plain` to `out` sealed, reading it where it is if AWS-LC has the cipher.
    pub(super) fn seal_onto(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Direct(direct) => {
                let nonce = direct.step();
                direct
                    .key
                    .seal_out_of_place_append(nonce, Aad::empty(), plain, &[], out)
                    .expect("seal a chunk");
            }
            Self::InPlace(_) => {
                let start = out.len();
                out.extend_from_slice(plain);
                self.seal_from(start, out);
            }
        }
    }
}
