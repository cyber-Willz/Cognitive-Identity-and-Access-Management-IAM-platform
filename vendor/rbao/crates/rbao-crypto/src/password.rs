//! Argon2id password hashing (PHC string format).
use crate::{CryptoError, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

fn argon() -> Argon2<'static> {
    // 19 MiB, t=2, p=1: OWASP-recommended minimum profile for Argon2id.
    let params = Params::new(19 * 1024, 2, 1, None).expect("static params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash(password: &[u8]) -> Result<String> {
    let salt_bytes = crate::random_bytes(16)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| CryptoError::Password)?;
    argon()
        .hash_password(password, &salt)
        .map(|h| h.to_string())
        .map_err(|_| CryptoError::Password)
}

pub fn verify(password: &[u8], phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => argon().verify_password(password, &parsed).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hash_verify() {
        let h = super::hash(b"correct horse").unwrap();
        assert!(super::verify(b"correct horse", &h));
        assert!(!super::verify(b"wrong", &h));
        assert!(!super::verify(b"x", "not-a-phc-string"));
    }
}
