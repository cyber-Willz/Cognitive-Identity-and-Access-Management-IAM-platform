//! Memory-bounded state helpers shared by every detector.
//!
//! Every detector keeps per-source / per-pair state in a concurrent map. An
//! attacker who invents source addresses (trivial for spoofed SYN/UDP) can
//! otherwise grow those maps without limit (measured: ~1.4 KB per forged
//! source in the original code). `make_room` enforces a hard cap with an
//! eviction order that protects the entries an attacker would most like to
//! destroy -- the ones that have *accumulated evidence* -- so forging a flood
//! of fresh sources cannot be used to make the sensor forget a slow scanner.

use dashmap::DashMap;
use std::hash::Hash;

/// Default per-detector entry cap. Sized so the four detectors together stay
/// within a few tens of MB under a forged-source flood.
pub const DEFAULT_CAP: usize = 50_000;

/// Ensure `map` has room for one more entry (`len < cap`).
///
/// Eviction order, stopping as soon as there is room:
///   1. entries `stale` (their window has fully expired),
///   2. entries `weak` (a single observation: cheap for an attacker to forge,
///      worthless to keep),
///   3. last resort: drop ~10 % of the table arbitrarily (amortised O(1)).
pub fn make_room<K, V>(map: &DashMap<K, V>, cap: usize, stale: impl Fn(&V) -> bool, weak: impl Fn(&V) -> bool)
where
    K: Eq + Hash,
{
    if map.len() < cap {
        return;
    }
    map.retain(|_, v| !stale(v));
    if map.len() < cap {
        return;
    }
    map.retain(|_, v| !weak(v));
    if map.len() < cap {
        return;
    }
    let mut to_drop = cap / 10 + 1;
    map.retain(|_, _| {
        if to_drop > 0 {
            to_drop -= 1;
            false
        } else {
            true
        }
    });
}

/// Cheap, stable 64-bit hash (FNV-1a) used to keep "distinct X" sets as small
/// `u64`s instead of owning the full value.
pub fn fnv64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
