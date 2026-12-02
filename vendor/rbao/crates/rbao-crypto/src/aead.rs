//! Authenticated encryption.
//!
//! Wire format: `version(1) | nonce | ciphertext+tag`.
//!  * v1 = XChaCha20-Poly1305 (192-bit random nonce: no practical collision
//!    bound, so there is no per-key operation budget to track, unlike
//!    96-bit-nonce AES-GCM which must be rotated before ~2^32 messages).
//!  * v2 = AES-256-GCM (96-bit random nonce), provided for transit
//!    compatibility and FIPS-leaning deployments.
use crate::{fill_random, CryptoError, Key32, Result};
use aes_gcm::{aead::Aead, aead::KeyInit, aead::Payload, Aes256Gcm};
use chacha20poly1305::XChaCha20Poly1305;

const V_XCHACHA: u8 = 1;
const V_AESGCM: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    XChaCha20Poly1305,
    Aes256Gcm,
}

pub fn seal(key: &Key32, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    seal_with(Cipher::XChaCha20Poly1305, key, aad, plaintext)
}

pub fn open(key: &Key32, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    let (&ver, rest) = blob.split_first().ok_or(CryptoError::Malformed)?;
    match ver {
        V_XCHACHA => {
            if rest.len() < 24 + 16 {
                return Err(CryptoError::Malformed);
            }
            let (nonce, ct) = rest.split_at(24);
            XChaCha20Poly1305::new(key.as_bytes().into())
                .decrypt(nonce.into(), Payload { msg: ct, aad })
                .map_err(|_| CryptoError::Decrypt)
        }
        V_AESGCM => {
            if rest.len() < 12 + 16 {
                return Err(CryptoError::Malformed);
            }
            let (nonce, ct) = rest.split_at(12);
            Aes256Gcm::new(key.as_bytes().into())
                .decrypt(nonce.into(), Payload { msg: ct, aad })
                .map_err(|_| CryptoError::Decrypt)
        }
        _ => Err(CryptoError::Malformed),
    }
}

pub fn seal_with(cipher: Cipher, key: &Key32, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    match cipher {
        Cipher::XChaCha20Poly1305 => {
            let mut nonce = [0u8; 24];
            fill_random(&mut nonce)?;
            let ct = XChaCha20Poly1305::new(key.as_bytes().into())
                .encrypt((&nonce).into(), Payload { msg: plaintext, aad })
                .map_err(|_| CryptoError::Decrypt)?;
            let mut out = Vec::with_capacity(1 + 24 + ct.len());
            out.push(V_XCHACHA);
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        Cipher::Aes256Gcm => {
            let mut nonce = [0u8; 12];
            fill_random(&mut nonce)?;
            let ct = Aes256Gcm::new(key.as_bytes().into())
                .encrypt((&nonce).into(), Payload { msg: plaintext, aad })
                .map_err(|_| CryptoError::Decrypt)?;
            let mut out = Vec::with_capacity(1 + 12 + ct.len());
            out.push(V_AESGCM);
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_both_ciphers() {
        let k = Key32::generate().unwrap();
        for c in [Cipher::XChaCha20Poly1305, Cipher::Aes256Gcm] {
            let ct = seal_with(c, &k, b"path/a", b"hello").unwrap();
            assert_eq!(open(&k, b"path/a", &ct).unwrap(), b"hello");
        }
    }

    #[test]
    fn aad_binding_and_tamper_detection() {
        let k = Key32::generate().unwrap();
        let mut ct = seal(&k, b"path/a", b"hello").unwrap();
        assert!(open(&k, b"path/b", &ct).is_err(), "ciphertext must not move between paths");
        let last = ct.len() - 1;
        ct[last] ^= 1;
        assert!(open(&k, b"path/a", &ct).is_err());
        assert!(open(&k, b"path/a", &[]).is_err());
        assert!(open(&k, b"path/a", &[9, 1, 2]).is_err());
    }

    #[test]
    fn nonces_are_unique() {
        let k = Key32::generate().unwrap();
        let a = seal(&k, b"", b"x").unwrap();
        let b = seal(&k, b"", b"x").unwrap();
        assert_ne!(a, b);
    }
}
