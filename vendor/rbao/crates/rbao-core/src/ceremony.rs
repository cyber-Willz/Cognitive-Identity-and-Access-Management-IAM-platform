//! Multi-party ceremonies driven by unseal-key shares: `rekey` (replace the
//! shares) and `generate-root` (mint an emergency root token). A ceremony
//! collects shares from several operators until the threshold is reached.
use crate::vault::SealRecord;

#[derive(Clone)]
pub enum Kind {
    /// Replace the unseal shares by a new (shares, threshold) split.
    Rekey { shares: u8, threshold: u8 },
    /// Mint a short-lived root token, returned XOR-encoded with a one-time pad.
    GenerateRoot { otp: Vec<u8>, ttl: i64 },
}

pub struct Ceremony {
    pub nonce: String,
    pub kind: Kind,
    /// Distinct shares submitted so far (zeroized when the ceremony is dropped).
    pub shares: Vec<Vec<u8>>,
    pub started: i64,
}

impl Drop for Ceremony {
    fn drop(&mut self) {
        for s in self.shares.iter_mut() {
            zeroize::Zeroize::zeroize(s);
        }
    }
}

/// Undo a ceremony's side effects if its response cannot be audited (and is
/// therefore withheld from the caller).
pub enum Rollback {
    RestoreSeal(SealRecord),
    RevokeToken(String),
}
