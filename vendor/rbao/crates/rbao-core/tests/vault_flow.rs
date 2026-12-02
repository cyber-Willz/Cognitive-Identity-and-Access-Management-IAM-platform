use rbao_core::audit::MemSink;
use rbao_core::storage::InMemBackend;
use rbao_core::types::{Operation as Op, Request};
use rbao_core::{Config, Error, Vault};
use serde_json::{json, Value};
use std::sync::Arc;

fn setup(shares: u8, thr: u8) -> (Arc<Vault>, String, Vec<String>) {
    let v = Vault::new(Arc::new(InMemBackend::new()), Config::default());
    let init = v.init(shares, thr).unwrap();
    assert!(v.is_sealed(), "init leaves the vault sealed");
    for s in init.shares.iter().take(thr as usize) {
        v.unseal_share(s).unwrap();
    }
    assert!(!v.is_sealed());
    (v, init.root_token, init.shares)
}

fn call(v: &Vault, tok: &str, op: Op, path: &str, body: Value) -> Result<Value, Error> {
    v.handle(Request::new(op, path).with_token(tok).with_data(body)).map(|r| r.data.unwrap_or(Value::Null))
}

#[test]
fn shamir_lifecycle() {
    let (v, root, shares) = setup(5, 3);
    call(&v, &root, Op::Write, "secret/data/a", json!({"data": {"k": "v"}})).unwrap();
    v.seal();
    assert!(matches!(call(&v, &root, Op::Read, "secret/data/a", json!({})), Err(Error::Sealed)));
    // Two shares are not enough; duplicates do not count.
    assert_eq!(v.unseal_share(&shares[0]).unwrap().progress, 1);
    assert_eq!(v.unseal_share(&shares[0]).unwrap().progress, 1);
    assert_eq!(v.unseal_share(&shares[3]).unwrap().progress, 2);
    assert!(v.is_sealed());
    v.unseal_share(&shares[4]).unwrap();
    assert!(!v.is_sealed());
    let r = call(&v, &root, Op::Read, "secret/data/a", json!({})).unwrap();
    assert_eq!(r["data"]["k"], "v");
    assert!(matches!(v.init(5, 3), Err(Error::AlreadyInitialized)));
}

#[test]
fn wrong_shares_fail_and_reset() {
    let (v, _root, _) = setup(3, 2);
    v.seal();
    let (_, _, other) = setup(3, 2);
    v.unseal_share(&other[0]).unwrap();
    assert!(matches!(v.unseal_share(&other[1]), Err(Error::InvalidKey)));
    assert!(v.is_sealed());
    assert_eq!(v.seal_status().unwrap().progress, 0);
}

#[test]
fn unauthenticated_and_bad_tokens_denied() {
    let (v, _root, _) = setup(1, 1);
    assert!(matches!(v.handle(Request::new(Op::Read, "secret/data/a")), Err(Error::Unauthenticated)));
    assert!(matches!(call(&v, "rbao.bogus", Op::Read, "secret/data/a", json!({})), Err(Error::Unauthenticated)));
}

#[test]
fn path_traversal_and_malformed_paths_rejected() {
    let (v, root, _) = setup(1, 1);
    for p in ["secret/../sys/seal", "secret//data/x", "secret/./data/x", "", "/"] {
        assert!(call(&v, &root, Op::Read, p, json!({})).is_err(), "{p:?}");
    }
}

#[test]
fn policies_scope_access_and_prevent_escalation() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "sys/policies/acl/app", json!({"policy": r#"path "secret/data/app/*" { capabilities = ["create","read","update"] }"#})).unwrap();
    assert!(call(&v, &root, Op::Write, "sys/policies/acl/bad", json!({"policy": "path {"})).is_err());
    let t = v.handle(Request::new(Op::Write, "auth/token/create").with_token(&root).with_data(json!({"policies": ["app"], "ttl": "1h"}))).unwrap();
    let app = t.auth.unwrap().client_token;

    call(&v, &app, Op::Write, "secret/data/app/db", json!({"data": {"pw": "x"}})).unwrap();
    assert_eq!(call(&v, &app, Op::Read, "secret/data/app/db", json!({})).unwrap()["data"]["pw"], "x");
    assert!(matches!(call(&v, &app, Op::Read, "secret/data/other", json!({})), Err(Error::PermissionDenied)));
    assert!(matches!(call(&v, &app, Op::Delete, "secret/data/app/db", json!({})), Err(Error::PermissionDenied)));
    assert!(matches!(call(&v, &app, Op::Write, "sys/seal", json!({})), Err(Error::PermissionDenied)));
    assert!(matches!(call(&v, &app, Op::Write, "sys/policies/acl/app", json!({"policy": "path \"*\" { capabilities=[\"read\"] }"})), Err(Error::PermissionDenied)));

    // Escalation: child may not request policies the parent lacks.
    assert!(matches!(call(&v, &app, Op::Write, "auth/token/create", json!({"policies": ["root"]})), Err(Error::PermissionDenied)));
    // default policy self-service works.
    assert!(call(&v, &app, Op::Read, "auth/token/lookup-self", json!({})).is_ok());
    let caps = call(&v, &app, Op::Write, "sys/capabilities-self", json!({"path": "secret/data/app/x"})).unwrap();
    assert_eq!(caps["capabilities"], json!(["create", "read", "update"]));
}

#[test]
fn create_vs_update_capabilities_are_distinguished() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "sys/policies/acl/creator", json!({"policy": r#"path "secret/data/*" { capabilities = ["create"] }"#})).unwrap();
    let t = v.handle(Request::new(Op::Write, "auth/token/create").with_token(&root).with_data(json!({"policies": ["creator"]}))).unwrap().auth.unwrap().client_token;
    call(&v, &t, Op::Write, "secret/data/new", json!({"data": {"a": 1}})).unwrap();
    assert!(matches!(call(&v, &t, Op::Write, "secret/data/new", json!({"data": {"a": 2}})), Err(Error::PermissionDenied)), "second write is an update");
}

#[test]
fn kv_versions_cas_delete_destroy() {
    let (v, root, _) = setup(1, 1);
    let w = |d: Value| call(&v, &root, Op::Write, "secret/data/k", d);
    assert_eq!(w(json!({"data": {"a": 1}})).unwrap()["version"], 1);
    assert_eq!(w(json!({"data": {"a": 2}})).unwrap()["version"], 2);
    assert!(w(json!({"data": {"a": 3}, "options": {"cas": 1}})).is_err());
    assert_eq!(w(json!({"data": {"a": 3}, "options": {"cas": 2}})).unwrap()["version"], 3);
    assert_eq!(call(&v, &root, Op::Read, "secret/data/k", json!({"version": 1})).unwrap()["data"]["a"], 1);
    call(&v, &root, Op::Delete, "secret/data/k", json!({})).unwrap();
    assert!(matches!(call(&v, &root, Op::Read, "secret/data/k", json!({})), Err(Error::NotFound(_))));
    call(&v, &root, Op::Write, "secret/undelete/k", json!({"versions": [3]})).unwrap();
    assert_eq!(call(&v, &root, Op::Read, "secret/data/k", json!({})).unwrap()["data"]["a"], 3);
    call(&v, &root, Op::Write, "secret/destroy/k", json!({"versions": [1]})).unwrap();
    assert!(call(&v, &root, Op::Read, "secret/data/k", json!({"version": 1})).is_err());
    let md = call(&v, &root, Op::Read, "secret/metadata/k", json!({})).unwrap();
    assert_eq!(md["current_version"], 3);
    assert_eq!(md["versions"]["1"]["destroyed"], true);
    // listing, including a key that is both a leaf and a folder
    w(json!({"data": {"x": 1}})).unwrap();
    call(&v, &root, Op::Write, "secret/data/k/child", json!({"data": {"x": 1}})).unwrap();
    let l = call(&v, &root, Op::List, "secret/metadata/", json!({})).unwrap();
    assert_eq!(l["keys"], json!(["k", "k/"]));
    call(&v, &root, Op::Delete, "secret/metadata/k", json!({})).unwrap();
    assert!(call(&v, &root, Op::Read, "secret/metadata/k", json!({})).is_err());
}

#[test]
fn kv_max_versions_prunes() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "secret/metadata/p", json!({"max_versions": 2})).unwrap();
    for i in 0..4 {
        call(&v, &root, Op::Write, "secret/data/p", json!({"data": {"i": i}})).unwrap();
    }
    assert!(call(&v, &root, Op::Read, "secret/data/p", json!({"version": 1})).is_err());
    assert!(call(&v, &root, Op::Read, "secret/data/p", json!({"version": 2})).is_err());
    assert_eq!(call(&v, &root, Op::Read, "secret/data/p", json!({"version": 3})).unwrap()["data"]["i"], 2);
}

#[test]
fn transit_roundtrip_rotate_rewrap_derive_sign() {
    use base64::{engine::general_purpose::STANDARD as B, Engine as _};
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "sys/mounts/transit", json!({"type": "transit"})).unwrap();
    call(&v, &root, Op::Write, "transit/keys/k1", json!({})).unwrap();
    let pt = B.encode("hello world");
    let ct = call(&v, &root, Op::Write, "transit/encrypt/k1", json!({"plaintext": pt})).unwrap()["ciphertext"].as_str().unwrap().to_string();
    assert!(ct.starts_with("rbao:v1:"));
    let back = call(&v, &root, Op::Write, "transit/decrypt/k1", json!({"ciphertext": ct})).unwrap();
    assert_eq!(B.decode(back["plaintext"].as_str().unwrap()).unwrap(), b"hello world");
    // rotate -> rewrap moves to v2, old ciphertext still decrypts until min version raised
    call(&v, &root, Op::Write, "transit/keys/k1/rotate", json!({})).unwrap();
    let rw = call(&v, &root, Op::Write, "transit/rewrap/k1", json!({"ciphertext": ct})).unwrap()["ciphertext"].as_str().unwrap().to_string();
    assert!(rw.starts_with("rbao:v2:"));
    call(&v, &root, Op::Write, "transit/keys/k1/config", json!({"min_decryption_version": 2})).unwrap();
    assert!(call(&v, &root, Op::Write, "transit/decrypt/k1", json!({"ciphertext": ct})).is_err());
    assert!(call(&v, &root, Op::Write, "transit/decrypt/k1", json!({"ciphertext": rw})).is_ok());
    // tamper
    let mut bad = rw.clone();
    bad.pop();
    bad.push('A');
    assert!(call(&v, &root, Op::Write, "transit/decrypt/k1", json!({"ciphertext": bad})).is_err());
    // AAD binding
    let c2 = call(&v, &root, Op::Write, "transit/encrypt/k1", json!({"plaintext": pt, "associated_data": B.encode("ctx")})).unwrap()["ciphertext"].as_str().unwrap().to_string();
    assert!(call(&v, &root, Op::Write, "transit/decrypt/k1", json!({"ciphertext": c2})).is_err());
    assert!(call(&v, &root, Op::Write, "transit/decrypt/k1", json!({"ciphertext": c2, "associated_data": B.encode("ctx")})).is_ok());
    // derived keys need and bind context
    call(&v, &root, Op::Write, "transit/keys/d", json!({"type": "xchacha20-poly1305", "derived": true})).unwrap();
    assert!(call(&v, &root, Op::Write, "transit/encrypt/d", json!({"plaintext": pt})).is_err());
    let dc = call(&v, &root, Op::Write, "transit/encrypt/d", json!({"plaintext": pt, "context": B.encode("tenant-a")})).unwrap()["ciphertext"].as_str().unwrap().to_string();
    assert!(call(&v, &root, Op::Write, "transit/decrypt/d", json!({"ciphertext": dc, "context": B.encode("tenant-b")})).is_err());
    assert!(call(&v, &root, Op::Write, "transit/decrypt/d", json!({"ciphertext": dc, "context": B.encode("tenant-a")})).is_ok());
    // signing
    call(&v, &root, Op::Write, "transit/keys/s", json!({"type": "ed25519"})).unwrap();
    let sig = call(&v, &root, Op::Write, "transit/sign/s", json!({"input": B.encode("msg")})).unwrap()["signature"].as_str().unwrap().to_string();
    assert_eq!(call(&v, &root, Op::Write, "transit/verify/s", json!({"input": B.encode("msg"), "signature": sig})).unwrap()["valid"], true);
    assert_eq!(call(&v, &root, Op::Write, "transit/verify/s", json!({"input": B.encode("other"), "signature": sig})).unwrap()["valid"], false);
    // hmac + datakey + key read exposes no secret
    let h = call(&v, &root, Op::Write, "transit/hmac/k1", json!({"input": B.encode("m")})).unwrap()["hmac"].as_str().unwrap().to_string();
    assert_eq!(call(&v, &root, Op::Write, "transit/verify/k1", json!({"input": B.encode("m"), "hmac": h})).unwrap()["valid"], true);
    let dk = call(&v, &root, Op::Write, "transit/datakey/plaintext/k1", json!({})).unwrap();
    assert_eq!(B.decode(dk["plaintext"].as_str().unwrap()).unwrap().len(), 32);
    let info = call(&v, &root, Op::Read, "transit/keys/k1", json!({})).unwrap().to_string();
    assert!(!info.contains("\"key\""));
    // deletion guard
    assert!(call(&v, &root, Op::Delete, "transit/keys/k1", json!({})).is_err());
    call(&v, &root, Op::Write, "transit/keys/k1/config", json!({"deletion_allowed": true})).unwrap();
    call(&v, &root, Op::Delete, "transit/keys/k1", json!({})).unwrap();
}

#[test]
fn mounts_lifecycle_and_reserved() {
    let (v, root, _) = setup(1, 1);
    assert!(call(&v, &root, Op::Write, "sys/mounts/sys", json!({"type": "kv"})).is_err());
    assert!(call(&v, &root, Op::Write, "sys/mounts/secret/sub", json!({"type": "kv"})).is_err(), "overlap");
    call(&v, &root, Op::Write, "sys/mounts/team-a", json!({"type": "kv"})).unwrap();
    call(&v, &root, Op::Write, "team-a/data/x", json!({"data": {"a": 1}})).unwrap();
    call(&v, &root, Op::Delete, "sys/mounts/team-a", json!({})).unwrap();
    assert!(call(&v, &root, Op::Read, "team-a/data/x", json!({})).is_err());
    // remount: previous data must not reappear
    call(&v, &root, Op::Write, "sys/mounts/team-a", json!({"type": "kv"})).unwrap();
    assert!(call(&v, &root, Op::Read, "team-a/data/x", json!({})).is_err());
}

#[test]
fn userpass_login_lockout_and_enumeration_resistance() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "sys/policies/acl/reader", json!({"policy": r#"path "secret/data/*" { capabilities = ["read"] }"#})).unwrap();
    call(&v, &root, Op::Write, "auth/userpass/users/Alice", json!({"password": "correct horse battery", "policies": ["reader"]})).unwrap();
    assert!(call(&v, &root, Op::Write, "auth/userpass/users/bob", json!({"password": "short"})).is_err());
    let login = |name: &str, pw: &str| v.handle(Request::new(Op::Write, &format!("auth/userpass/login/{name}")).with_data(json!({"password": pw})));
    let tok = login("alice", "correct horse battery").unwrap().auth.unwrap();
    assert_eq!(tok.policies, vec!["default", "reader"]);
    let e1 = login("alice", "nope").unwrap_err().to_string();
    let e2 = login("ghost", "nope").unwrap_err().to_string();
    assert_eq!(e1, e2, "unknown user and wrong password are indistinguishable");
    for _ in 0..6 {
        let _ = login("alice", "nope");
    }
    assert!(matches!(login("alice", "correct horse battery"), Err(Error::TooManyRequests(_))), "locked out");
    // User listing/reading never exposes the hash.
    let u = call(&v, &root, Op::Read, "auth/userpass/users/alice", json!({})).unwrap().to_string();
    assert!(!u.contains("argon2"));
}

#[test]
fn token_lifecycle_endpoints() {
    let (v, root, _) = setup(1, 1);
    let r = v.handle(Request::new(Op::Write, "auth/token/create").with_token(&root).with_data(json!({"policies": ["default"], "ttl": "10m", "num_uses": 0}))).unwrap();
    let a = r.auth.unwrap();
    let t = a.client_token.clone();
    assert!(a.lease_duration <= 600 && a.lease_duration > 590);
    let info = call(&v, &root, Op::Write, "auth/token/lookup-accessor", json!({"accessor": a.accessor})).unwrap();
    assert_eq!(info["display_name"], "token");
    assert!(call(&v, &t, Op::Write, "auth/token/renew-self", json!({"increment": "1h"})).is_ok());
    call(&v, &root, Op::Write, "auth/token/revoke-accessor", json!({"accessor": a.accessor})).unwrap();
    assert!(matches!(call(&v, &t, Op::Read, "auth/token/lookup-self", json!({})), Err(Error::Unauthenticated)));
    // non-root cannot mint non-expiring tokens
    call(&v, &root, Op::Write, "sys/policies/acl/minter", json!({"policy": r#"path "auth/token/create" { capabilities = ["update"] }"#})).unwrap();
    let r = v.handle(Request::new(Op::Write, "auth/token/create").with_token(&root).with_data(json!({"policies": ["minter"]}))).unwrap().auth.unwrap().client_token;
    let c = v.handle(Request::new(Op::Write, "auth/token/create").with_token(&r).with_data(json!({"ttl": 0}))).unwrap().auth.unwrap();
    assert!(c.lease_duration > 0);
}

#[test]
fn audit_is_hashed_ordered_and_fail_closed() {
    let (v, root, _) = setup(1, 1);
    let sink = Arc::new(MemSink::default());
    v.audit().add_sink(sink.clone());
    call(&v, &root, Op::Write, "secret/data/s", json!({"data": {"password": "hunter2-super-secret"}})).unwrap();
    call(&v, &root, Op::Read, "secret/data/s", json!({})).unwrap();
    let log = serde_json::to_string(&*sink.lines.lock()).unwrap();
    assert!(!log.contains("hunter2"), "secret values never reach the audit log");
    assert!(!log.contains(&root), "client tokens never reach the audit log");
    assert!(log.contains("hmac-sha256:"));
    let lines = sink.lines.lock().clone();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["type"], "request");
    assert_eq!(lines[1]["type"], "response");

    // Break every device: requests are refused and nothing executes.
    sink.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(call(&v, &root, Op::Write, "secret/data/blocked", json!({"data": {"a": 1}})), Err(Error::AuditFailed)));
    sink.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(call(&v, &root, Op::Read, "secret/data/blocked", json!({})), Err(Error::NotFound(_))), "write never happened");
}

#[test]
fn audit_failure_on_login_revokes_minted_token() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "auth/userpass/users/u", json!({"password": "password-123", "policies": []})).unwrap();
    // Sink that works for the request entry but fails for the response entry.
    struct FailSecond(std::sync::atomic::AtomicUsize);
    impl rbao_core::audit::AuditSink for FailSecond {
        fn name(&self) -> String {
            "failsecond".into()
        }
        fn write(&self, _e: serde_json::Map<String, Value>) -> rbao_core::Result<()> {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                Err(Error::Storage("boom".into()))
            } else {
                Ok(())
            }
        }
    }
    v.audit().add_sink(Arc::new(FailSecond(Default::default())));
    let r = v.handle(Request::new(Op::Write, "auth/userpass/login/u").with_data(json!({"password": "password-123"})));
    assert!(matches!(r, Err(Error::AuditFailed)));
    let toks = call(&v, &root, Op::List, "auth/token/accessors", json!({})).unwrap();
    // only the root token remains
    assert_eq!(toks["keys"].as_array().unwrap().len(), 1);
}

#[test]
fn rotation_and_rewrap_via_api_keep_data_readable() {
    let (v, root, shares) = setup(3, 2);
    call(&v, &root, Op::Write, "secret/data/r", json!({"data": {"a": 1}})).unwrap();
    assert_eq!(call(&v, &root, Op::Write, "sys/rotate", json!({})).unwrap()["term"], 2);
    assert!(call(&v, &root, Op::Write, "sys/rewrap", json!({})).unwrap()["rewrapped"].as_u64().unwrap() > 0);
    v.seal();
    v.unseal_share(&shares[0]).unwrap();
    v.unseal_share(&shares[1]).unwrap();
    assert_eq!(call(&v, &root, Op::Read, "secret/data/r", json!({})).unwrap()["data"]["a"], 1);
}

#[test]
fn static_seal_auto_unseals() {
    let key = rbao_crypto::Key32::generate().unwrap();
    let be = Arc::new(InMemBackend::new());
    let cfg = Config { seal: rbao_core::SealMode::Static(key), ..Default::default() };
    let v = Vault::new(be.clone(), cfg.clone());
    let init = v.init(0, 0).unwrap();
    assert!(init.shares.is_empty());
    assert!(v.is_sealed());
    v.auto_unseal().unwrap();
    assert!(call(&v, &init.root_token, Op::Read, "sys/key-status", json!({})).is_ok());
    // A different static key cannot open the same storage.
    let other = Vault::new(be, Config { seal: rbao_core::SealMode::Static(rbao_crypto::Key32::generate().unwrap()), ..Default::default() });
    assert!(other.auto_unseal().is_err());
}

#[test]
fn file_backend_persists_across_restart() {
    let dir = std::env::temp_dir().join(format!("rbao-e2e-{}", hex::encode(rbao_crypto::random_bytes(6).unwrap())));
    let (root, share);
    {
        let v = Vault::new(Arc::new(rbao_core::storage::FileBackend::open(&dir).unwrap()), Config::default());
        let i = v.init(1, 1).unwrap();
        root = i.root_token;
        share = i.shares[0].clone();
        v.unseal_share(&share).unwrap();
        call(&v, &root, Op::Write, "secret/data/persist", json!({"data": {"v": "kept"}})).unwrap();
    }
    let v = Vault::new(Arc::new(rbao_core::storage::FileBackend::open(&dir).unwrap()), Config::default());
    assert!(v.initialized().unwrap() && v.is_sealed());
    v.unseal_share(&share).unwrap();
    assert_eq!(call(&v, &root, Op::Read, "secret/data/persist", json!({})).unwrap()["data"]["v"], "kept");
    // On-disk bytes contain no plaintext.
    fn scan(p: &std::path::Path, needle: &[u8]) -> bool {
        std::fs::read_dir(p).unwrap().any(|e| {
            let p = e.unwrap().path();
            if p.is_dir() { scan(&p, needle) } else { std::fs::read(&p).unwrap().windows(needle.len()).any(|w| w == needle) }
        })
    }
    assert!(!scan(&dir, b"kept"));
    assert!(!scan(&dir, root.as_bytes()));
    let _ = std::fs::remove_dir_all(dir);
}
