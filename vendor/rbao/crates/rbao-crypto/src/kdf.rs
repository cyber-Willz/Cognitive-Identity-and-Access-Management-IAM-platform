use crate::{CryptoError, Key32, Result};
use hkdf::Hkdf;
use sha2::Sha256;

/// HKDF-SHA256 derivation of a 32-byte subkey.
pub fn derive(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Key32> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).map_err(|_| CryptoError::KeyLength)?;
    let k = Key32::from_slice(&out);
    zeroize::Zeroize::zeroize(&mut out);
    k
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deterministic_and_domain_separated() {
        let a = derive(b"ikm", b"salt", b"ctx1").unwrap();
        let b = derive(b"ikm", b"salt", b"ctx1").unwrap();
        let c = derive(b"ikm", b"salt", b"ctx2").unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
    }
}
