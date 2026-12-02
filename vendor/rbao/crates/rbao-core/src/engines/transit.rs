//! Encryption-as-a-service. Keys never leave the engine (no export).
//!
//! Key types: `aes256-gcm96`, `xchacha20-poly1305`, `ed25519`.
//! Ciphertext/signature envelope: `rbao:v<key-version>:<base64>`.
//! `derived` keys require a `context`, from which a per-context subkey is
//! derived with HKDF-SHA256 (same master key, domain-separated by context).
use super::{bool_field, int_field, str_field, Engine};
use crate::barrier::View;
use crate::error::{bad, Error, Result};
use crate::types::{Operation, Response};
use crate::util::now;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use parking_lot::Mutex;
use rbao_crypto::{aead, aead::Cipher, hmac_sha256, kdf, random_bytes, Key32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Default)]
pub struct Transit {
    lock: Mutex<()>,
}

#[derive(Serialize, Deserialize, Clone)]
struct KeyVersion {
    /// hex of 32 secret bytes (seed for ed25519)
    key: String,
    created: i64,
}

#[derive(Serialize, Deserialize, Clone)]
struct NamedKey {
    name: String,
    kind: String,
    derived: bool,
    latest: u32,
    min_decryption_version: u32,
    min_encryption_version: u32,
    deletion_allowed: bool,
    versions: BTreeMap<u32, KeyVersion>,
}

fn valid_name(n: &str) -> Result<&str> {
    if n.is_empty() || n.len() > 128 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return bad("key name must be 1-128 chars of [A-Za-z0-9_-]");
    }
    Ok(n)
}

fn load(view: &View, name: &str) -> Result<NamedKey> {
    view.get_json(&format!("keys/{name}"))?.ok_or_else(|| Error::NotFound(format!("encryption key '{name}' not found")))
}

fn secret(k: &NamedKey, ver: u32) -> Result<Key32> {
    let v = k.versions.get(&ver).ok_or_else(|| Error::BadRequest("key version not available".into()))?;
    let raw = Zeroizing::new(hex::decode(&v.key).map_err(|_| Error::Internal("corrupt key".into()))?);
    Ok(Key32::from_slice(&raw)?)
}

fn b64_field(d: &Map<String, Value>, k: &str) -> Result<Option<Vec<u8>>> {
    match str_field(d, k)? {
        None => Ok(None),
        Some(s) => B64.decode(s).map(Some).map_err(|_| Error::BadRequest(format!("'{k}' must be base64"))),
    }
}

fn working_key(k: &NamedKey, ver: u32, d: &Map<String, Value>) -> Result<Key32> {
    let master = secret(k, ver)?;
    if k.derived {
        let ctx = b64_field(d, "context")?.ok_or_else(|| Error::BadRequest("this key is derived: 'context' is required".into()))?;
        if ctx.is_empty() {
            return bad("'context' must not be empty");
        }
        Ok(kdf::derive(master.as_bytes(), b"rbao-transit-derive", &ctx)?)
    } else {
        Ok(master)
    }
}

fn aad(d: &Map<String, Value>) -> Result<Vec<u8>> {
    let mut a = b"rbao-transit|".to_vec();
    if let Some(x) = b64_field(d, "associated_data")? {
        a.extend(x);
    }
    Ok(a)
}

fn cipher_of(k: &NamedKey) -> Result<Cipher> {
    match k.kind.as_str() {
        "aes256-gcm96" => Ok(Cipher::Aes256Gcm),
        "xchacha20-poly1305" => Ok(Cipher::XChaCha20Poly1305),
        _ => bad("key type does not support encryption"),
    }
}

fn envelope(ver: u32, blob: &[u8]) -> String {
    format!("rbao:v{ver}:{}", B64.encode(blob))
}

fn parse_envelope(s: &str) -> Result<(u32, Vec<u8>)> {
    let mut it = s.splitn(3, ':');
    let (Some("rbao"), Some(v), Some(b)) = (it.next(), it.next(), it.next()) else { return bad("invalid ciphertext format") };
    let ver: u32 = v.strip_prefix('v').and_then(|x| x.parse().ok()).ok_or_else(|| Error::BadRequest("invalid ciphertext version".into()))?;
    Ok((ver, B64.decode(b).map_err(|_| Error::BadRequest("invalid ciphertext encoding".into()))?))
}

fn encrypt(k: &NamedKey, d: &Map<String, Value>, pt: &[u8]) -> Result<String> {
    let ver = if k.min_encryption_version == 0 { k.latest } else { k.latest.max(k.min_encryption_version) };
    let wk = working_key(k, ver, d)?;
    Ok(envelope(ver, &aead::seal_with(cipher_of(k)?, &wk, &aad(d)?, pt)?))
}

fn decrypt(k: &NamedKey, d: &Map<String, Value>, ct: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (ver, blob) = parse_envelope(ct)?;
    if ver < k.min_decryption_version || ver > k.latest {
        return bad("ciphertext key version is below min_decryption_version or unknown");
    }
    let wk = working_key(k, ver, d)?;
    // Generic error: do not distinguish wrong context/AAD/tamper.
    aead::open(&wk, &aad(d)?, &blob).map(Zeroizing::new).map_err(|_| Error::BadRequest("decryption failed".into()))
}

impl Engine for Transit {
    fn kind(&self) -> &'static str {
        "transit"
    }

    fn exists(&self, view: &View, path: &str) -> Result<Option<bool>> {
        if let Some(n) = path.strip_prefix("keys/") {
            if !n.contains('/') {
                return Ok(Some(view.get(&format!("keys/{}", valid_name(n)?))?.is_some()));
            }
        }
        Ok(None)
    }

    fn handle(&self, view: &View, op: Operation, path: &str, d: &Map<String, Value>) -> Result<Response> {
        use Operation::*;
        let is_write = matches!(op, Write | Create | Update);
        let parts: Vec<&str> = path.split('/').collect();
        match (parts.as_slice(), op) {
            (["keys"], List) => Ok(Response::data(json!({"keys": view.list("keys/")?}))),
            (["keys", name], _) if is_write => {
                let name = valid_name(name)?;
                let kind = str_field(d, "type")?.unwrap_or("aes256-gcm96");
                if !matches!(kind, "aes256-gcm96" | "xchacha20-poly1305" | "ed25519") {
                    return bad("unsupported key type");
                }
                let derived = bool_field(d, "derived")?.unwrap_or(false);
                if derived && kind == "ed25519" {
                    return bad("ed25519 keys cannot be derived");
                }
                let _g = self.lock.lock();
                if view.get(&format!("keys/{name}"))?.is_some() {
                    return Ok(Response::empty()); // idempotent, never overwrite key material
                }
                let mut versions = BTreeMap::new();
                versions.insert(1, KeyVersion { key: hex::encode(random_bytes(32)?), created: now() });
                let k = NamedKey { name: name.into(), kind: kind.into(), derived, latest: 1, min_decryption_version: 1, min_encryption_version: 0, deletion_allowed: false, versions };
                view.put_json(&format!("keys/{name}"), &k)?;
                Ok(Response::empty())
            }
            (["keys", name], Read) => {
                let k = load(view, valid_name(name)?)?;
                let keys: Map<String, Value> = k
                    .versions
                    .iter()
                    .map(|(n, v)| {
                        let val = if k.kind == "ed25519" {
                            let raw = hex::decode(&v.key).unwrap_or_default();
                            let arr: [u8; 32] = raw.try_into().unwrap_or([0; 32]);
                            json!({"public_key": B64.encode(SigningKey::from_bytes(&arr).verifying_key().to_bytes()), "creation_time": v.created})
                        } else {
                            json!({"creation_time": v.created})
                        };
                        (n.to_string(), val)
                    })
                    .collect();
                Ok(Response::data(json!({
                    "name": k.name, "type": k.kind, "derived": k.derived, "latest_version": k.latest,
                    "min_decryption_version": k.min_decryption_version, "min_encryption_version": k.min_encryption_version,
                    "deletion_allowed": k.deletion_allowed, "exportable": false, "keys": keys,
                })))
            }
            (["keys", name], Delete) => {
                let name = valid_name(name)?;
                let _g = self.lock.lock();
                let k = load(view, name)?;
                if !k.deletion_allowed {
                    return bad("deletion is not allowed for this key; set deletion_allowed=true via keys/<name>/config first");
                }
                view.delete(&format!("keys/{name}"))?;
                Ok(Response::empty())
            }
            (["keys", name, "config"], _) if is_write => {
                let name = valid_name(name)?;
                let _g = self.lock.lock();
                let mut k = load(view, name)?;
                if let Some(v) = int_field(d, "min_decryption_version")? {
                    if v < 1 || v as u32 > k.latest {
                        return bad("min_decryption_version out of range");
                    }
                    if (v as u32) < k.min_decryption_version {
                        return bad("min_decryption_version may only be increased");
                    }
                    k.min_decryption_version = v as u32;
                    // Retire key material that can no longer be used.
                    for ver in 1..k.min_decryption_version {
                        k.versions.remove(&ver);
                    }
                }
                if let Some(v) = int_field(d, "min_encryption_version")? {
                    if v < 0 || v as u32 > k.latest {
                        return bad("min_encryption_version out of range");
                    }
                    k.min_encryption_version = v as u32;
                }
                if let Some(b) = bool_field(d, "deletion_allowed")? {
                    k.deletion_allowed = b;
                }
                view.put_json(&format!("keys/{name}"), &k)?;
                Ok(Response::empty())
            }
            (["keys", name, "rotate"], _) if is_write => {
                let name = valid_name(name)?;
                let _g = self.lock.lock();
                let mut k = load(view, name)?;
                k.latest += 1;
                k.versions.insert(k.latest, KeyVersion { key: hex::encode(random_bytes(32)?), created: now() });
                view.put_json(&format!("keys/{name}"), &k)?;
                Ok(Response::data(json!({"latest_version": k.latest})))
            }
            (["encrypt", name], _) if is_write => {
                let k = load(view, valid_name(name)?)?;
                let pt = b64_field(d, "plaintext")?.ok_or_else(|| Error::BadRequest("'plaintext' (base64) is required".into()))?;
                let pt = Zeroizing::new(pt);
                if pt.len() > 1 << 20 {
                    return bad("plaintext too large (max 1MiB)");
                }
                let ct = encrypt(&k, d, &pt)?;
                Ok(Response::data(json!({"ciphertext": ct, "key_version": parse_envelope(&ct)?.0})))
            }
            (["decrypt", name], _) if is_write => {
                let k = load(view, valid_name(name)?)?;
                let ct = str_field(d, "ciphertext")?.ok_or_else(|| Error::BadRequest("'ciphertext' is required".into()))?;
                let pt = decrypt(&k, d, ct)?;
                Ok(Response::data(json!({"plaintext": B64.encode(&*pt)})))
            }
            (["rewrap", name], _) if is_write => {
                let k = load(view, valid_name(name)?)?;
                let ct = str_field(d, "ciphertext")?.ok_or_else(|| Error::BadRequest("'ciphertext' is required".into()))?;
                let pt = decrypt(&k, d, ct)?;
                let new = encrypt(&k, d, &pt)?;
                Ok(Response::data(json!({"ciphertext": new, "key_version": parse_envelope(&new)?.0})))
            }
            (["datakey", mode @ ("plaintext" | "wrapped"), name], _) if is_write => {
                let k = load(view, valid_name(name)?)?;
                let bits = int_field(d, "bits")?.unwrap_or(256);
                if !matches!(bits, 128 | 256 | 512) {
                    return bad("bits must be 128, 256 or 512");
                }
                let dk = Zeroizing::new(random_bytes((bits / 8) as usize)?);
                let ct = encrypt(&k, d, &dk)?;
                let mut out = json!({"ciphertext": ct, "key_version": parse_envelope(&ct)?.0});
                if *mode == "plaintext" {
                    out["plaintext"] = json!(B64.encode(&*dk));
                }
                Ok(Response::data(out))
            }
            (["hmac", name], _) if is_write => {
                let k = load(view, valid_name(name)?)?;
                if k.kind == "ed25519" {
                    return bad("hmac requires a symmetric key");
                }
                let input = b64_field(d, "input")?.ok_or_else(|| Error::BadRequest("'input' (base64) is required".into()))?;
                let ver = k.latest;
                let hk = kdf::derive(secret(&k, ver)?.as_bytes(), b"rbao-transit-hmac", b"hmac")?;
                Ok(Response::data(json!({"hmac": envelope(ver, &hmac_sha256(hk.as_bytes(), &input))})))
            }
            (["sign", name], _) if is_write => {
                let k = load(view, valid_name(name)?)?;
                if k.kind != "ed25519" {
                    return bad("signing requires an ed25519 key");
                }
                let input = b64_field(d, "input")?.ok_or_else(|| Error::BadRequest("'input' (base64) is required".into()))?;
                let sk = SigningKey::from_bytes(secret(&k, k.latest)?.as_bytes());
                Ok(Response::data(json!({"signature": envelope(k.latest, &sk.sign(&input).to_bytes())})))
            }
            (["verify", name], _) if is_write => {
                let k = load(view, valid_name(name)?)?;
                let input = b64_field(d, "input")?.ok_or_else(|| Error::BadRequest("'input' (base64) is required".into()))?;
                if let Some(sig) = str_field(d, "signature")? {
                    if k.kind != "ed25519" {
                        return bad("signature verification requires an ed25519 key");
                    }
                    let (ver, blob) = parse_envelope(sig)?;
                    let sigb: [u8; 64] = blob.try_into().map_err(|_| Error::BadRequest("invalid signature".into()))?;
                    let sk = SigningKey::from_bytes(secret(&k, ver)?.as_bytes());
                    let vk: VerifyingKey = sk.verifying_key();
                    let valid = vk.verify(&input, &Signature::from_bytes(&sigb)).is_ok();
                    Ok(Response::data(json!({"valid": valid})))
                } else if let Some(h) = str_field(d, "hmac")? {
                    let (ver, blob) = parse_envelope(h)?;
                    let hk = kdf::derive(secret(&k, ver)?.as_bytes(), b"rbao-transit-hmac", b"hmac")?;
                    let valid = rbao_crypto::ct_eq(&hmac_sha256(hk.as_bytes(), &input), &blob);
                    Ok(Response::data(json!({"valid": valid})))
                } else {
                    bad("provide 'signature' or 'hmac'")
                }
            }
            (["random", n], _) if is_write => {
                let n: usize = n.parse().map_err(|_| Error::BadRequest("byte count must be an integer".into()))?;
                if n == 0 || n > 1024 {
                    return bad("byte count must be 1..=1024");
                }
                Ok(Response::data(json!({"random_bytes": B64.encode(random_bytes(n)?)})))
            }
            _ => Err(Error::NotFound("unsupported path".into())),
        }
    }
}
