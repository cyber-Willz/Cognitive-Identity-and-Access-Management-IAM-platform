//! Cryptographic primitives for rbao.
//!
//! Everything secret-bearing here is zeroized on drop. No primitive is
//! hand-rolled except Shamir secret sharing over GF(256) (see [`shamir`]),
//! which is small, table-free and covered by property-style tests.
#![forbid(unsafe_code)]

pub mod aead;
pub mod kdf;
pub mod password;
pub mod shamir;

use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid key length")]
    KeyLength,
    #[error("malformed ciphertext")]
    Malformed,
    #[error("random number generator failure")]
    Rng,
    #[error("shamir: {0}")]
    Shamir(&'static str),
    #[error("password hashing failure")]
    Password,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// A 256-bit symmetric key, wiped from memory on drop and never `Debug`-printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32([u8; 32]);

impl Key32 {
    pub fn generate() -> Result<Self> {
        let mut k = [0u8; 32];
        fill_random(&mut k)?;
        Ok(Key32(k))
    }
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        let arr: [u8; 32] = b.try_into().map_err(|_| CryptoError::KeyLength)?;
        Ok(Key32(arr))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| CryptoError::Rng)
}

pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    fill_random(&mut v)?;
    Ok(v)
}

/// Constant-time equality for secrets (tokens, MACs, hashes).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}
