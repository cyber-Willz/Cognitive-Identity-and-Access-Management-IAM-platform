//! Username/password auth with Argon2id, constant-ish-time unknown-user
//! handling and brute-force lockout.
use crate::barrier::{Barrier, View};
use crate::error::{bad, Error, Result};
use parking_lot::Mutex;
use rbao_crypto::password;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_FAILS: u32 = 5;
const LOCK_FOR: Duration = Duration::from_secs(15 * 60);

#[derive(Serialize, Deserialize)]
pub struct User {
    pub hash: String,
    pub policies: Vec<String>,
    pub ttl: i64,
}

pub struct Userpass {
    view: View,
    dummy_hash: String,
    fails: Mutex<HashMap<String, (u32, Instant)>>,
}

pub fn valid_username(n: &str) -> Result<String> {
    let n = n.to_ascii_lowercase();
    if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b)) {
        return bad("username must be 1-64 chars of [a-z0-9_.@-]");
    }
    Ok(n)
}

impl Userpass {
    pub fn new(barrier: Arc<Barrier>) -> Result<Self> {
        Ok(Self {
            view: View::new(barrier, "sys/userpass"),
            dummy_hash: password::hash(&rbao_crypto::random_bytes(16)?)?,
            fails: Mutex::new(HashMap::new()),
        })
    }

    pub fn put(&self, name: &str, password_plain: Option<&str>, policies: Vec<String>, ttl: i64) -> Result<()> {
        let name = valid_username(name)?;
        let existing: Option<User> = self.view.get_json(&format!("users/{name}"))?;
        let hash = match (password_plain, existing) {
            (Some(p), _) => {
                if p.len() < 8 || p.len() > 1024 {
                    return bad("password must be 8..1024 characters");
                }
                password::hash(p.as_bytes())?
            }
            (None, Some(u)) => u.hash,
            (None, None) => return bad("'password' is required for new users"),
        };
        self.view.put_json(&format!("users/{name}"), &User { hash, policies, ttl })
    }

    pub fn get(&self, name: &str) -> Result<Option<User>> {
        self.view.get_json(&format!("users/{}", valid_username(name)?))
    }
    pub fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.get(name)?.is_some())
    }
    pub fn delete(&self, name: &str) -> Result<()> {
        self.view.delete(&format!("users/{}", valid_username(name)?))
    }
    pub fn list(&self) -> Result<Vec<String>> {
        self.view.list("users/")
    }

    /// Verify credentials. Same error for unknown user and bad password.
    pub fn login(&self, name: &str, pass: &str) -> Result<User> {
        let name = valid_username(name).map_err(|_| Error::PermissionDenied)?;
        {
            let f = self.fails.lock();
            if let Some((n, at)) = f.get(&name) {
                if *n >= MAX_FAILS && at.elapsed() < LOCK_FOR {
                    return Err(Error::TooManyRequests("too many failed logins; try again later".into()));
                }
            }
        }
        let user = self.view.get_json::<User>(&format!("users/{name}"))?;
        let hash = user.as_ref().map(|u| u.hash.as_str()).unwrap_or(&self.dummy_hash);
        let ok = password::verify(pass.as_bytes(), hash) && user.is_some();
        let mut f = self.fails.lock();
        if ok {
            f.remove(&name);
            Ok(user.expect("checked"))
        } else {
            let e = f.entry(name).or_insert((0, Instant::now()));
            if e.1.elapsed() >= LOCK_FOR {
                *e = (0, Instant::now());
            }
            e.0 += 1;
            e.1 = Instant::now();
            Err(Error::PermissionDenied)
        }
    }
}
