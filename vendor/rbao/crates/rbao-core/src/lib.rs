//! rbao-core: a secrets-management engine in safe Rust.
#![forbid(unsafe_code)]

pub mod approle;
pub mod audit;
pub mod barrier;
pub mod ceremony;
pub mod engines;
pub mod error;
pub mod metrics;
pub mod policy;
pub mod ratelimit;
pub mod storage;
pub mod token;
pub mod types;
pub mod userpass;
pub mod wrapping;
pub mod util;
pub mod vault;
mod vault_ext;

pub use error::{Error, Result};
pub use vault::{Config, InitResult, SealMode, Vault};
