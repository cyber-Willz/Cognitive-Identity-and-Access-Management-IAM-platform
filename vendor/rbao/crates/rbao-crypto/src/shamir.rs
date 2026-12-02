//! Shamir secret sharing over GF(2^8) (AES polynomial 0x11b).
//!
//! Each byte of the secret is shared independently with a fresh random
//! polynomial of degree `threshold-1`. A share is `y_0..y_{n-1} | x` where `x`
//! is a distinct non-zero byte. All field arithmetic is branch-free on secret
//! data (multiplication is a fixed 8-iteration loop; inversion is `a^254`).
use crate::{fill_random, CryptoError, Result};
use zeroize::Zeroize;

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let hi = a >> 7;
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(hi));
        b >>= 1;
    }
    p
}

#[inline]
fn ginv(a: u8) -> u8 {
    // a^254 == a^-1 in GF(256); inv(0) = 0 (never used: x values are non-zero and distinct).
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    for _ in 0..8 {
        r = if e & 1 == 1 { gmul(r, base) } else { r };
        base = gmul(base, base);
        e >>= 1;
    }
    r
}

pub fn split(secret: &[u8], parts: usize, threshold: usize) -> Result<Vec<Vec<u8>>> {
    if secret.is_empty() {
        return Err(CryptoError::Shamir("secret must not be empty"));
    }
    if threshold < 2 || threshold > parts {
        return Err(CryptoError::Shamir("need 2 <= threshold <= parts"));
    }
    if parts > 255 {
        return Err(CryptoError::Shamir("at most 255 parts"));
    }
    // Distinct non-zero x coordinates in random order (Fisher-Yates).
    let mut xs: Vec<u8> = (1..=255u8).collect();
    for i in (1..xs.len()).rev() {
        let mut r = [0u8; 4];
        fill_random(&mut r)?;
        let j = (u32::from_le_bytes(r) as usize) % (i + 1);
        xs.swap(i, j);
    }
    let xs = &xs[..parts];
    let mut shares: Vec<Vec<u8>> = (0..parts).map(|_| Vec::with_capacity(secret.len() + 1)).collect();
    let mut coeffs = vec![0u8; threshold];
    for &s in secret {
        coeffs[0] = s;
        fill_random(&mut coeffs[1..])?;
        for (share, &x) in shares.iter_mut().zip(xs) {
            // Horner evaluation.
            let mut y = 0u8;
            for &c in coeffs.iter().rev() {
                y = gmul(y, x) ^ c;
            }
            share.push(y);
        }
    }
    coeffs.zeroize();
    for (share, &x) in shares.iter_mut().zip(xs) {
        share.push(x);
    }
    Ok(shares)
}

pub fn combine(shares: &[Vec<u8>]) -> Result<Vec<u8>> {
    if shares.len() < 2 {
        return Err(CryptoError::Shamir("need at least two shares"));
    }
    let len = shares[0].len();
    if len < 2 || shares.iter().any(|s| s.len() != len) {
        return Err(CryptoError::Shamir("shares have inconsistent length"));
    }
    let xs: Vec<u8> = shares.iter().map(|s| s[len - 1]).collect();
    for (i, &x) in xs.iter().enumerate() {
        if x == 0 || xs[..i].contains(&x) {
            return Err(CryptoError::Shamir("duplicate or invalid share"));
        }
    }
    // Lagrange basis at x=0: l_i = prod_{j!=i} x_j / (x_i ^ x_j)
    let mut basis = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i != j {
                num = gmul(num, xj);
                den = gmul(den, xi ^ xj);
            }
        }
        basis.push(gmul(num, ginv(den)));
    }
    let mut out = vec![0u8; len - 1];
    for (b, share) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (i, s) in shares.iter().enumerate() {
            acc ^= gmul(s[b], basis[i]);
        }
        *share = acc;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_inverse() {
        for a in 1..=255u8 {
            assert_eq!(gmul(a, ginv(a)), 1);
        }
        assert_eq!(gmul(0x57, 0x83), 0xc1); // FIPS-197 example
    }

    #[test]
    fn any_threshold_subset_recovers() {
        let secret: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
        let shares = split(&secret, 5, 3).unwrap();
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let sub = vec![shares[a].clone(), shares[b].clone(), shares[c].clone()];
                    assert_eq!(combine(&sub).unwrap(), secret);
                }
            }
        }
        assert_eq!(combine(&shares).unwrap(), secret); // more than threshold also works
    }

    #[test]
    fn below_threshold_does_not_recover() {
        let secret = vec![0xAB; 32];
        let shares = split(&secret, 5, 3).unwrap();
        let wrong = combine(&shares[..2]).unwrap();
        assert_ne!(wrong, secret);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(split(&[1], 3, 1).is_err());
        assert!(split(&[1], 2, 3).is_err());
        assert!(split(&[], 3, 2).is_err());
        let s = split(&[1, 2, 3], 3, 2).unwrap();
        assert!(combine(&[s[0].clone(), s[0].clone()]).is_err());
        assert!(combine(&[s[0].clone()]).is_err());
    }
}
