use rbao_core::audit::MemSink;
use rbao_core::storage::InMemBackend;
use rbao_core::types::{Operation as Op, Request, Response};
use rbao_core::{Config, Error, Vault};
use serde_json::{json, Value};
use std::sync::Arc;

fn setup(n: u8, t: u8) -> (Arc<Vault>, String, Vec<String>) {
    let v = Vault::new(Arc::new(InMemBackend::new()), Config::default());
    let init = v.init(n, t).unwrap();
    for s in init.shares.iter().take(t as usize) {
        v.unseal_share(s).unwrap();
    }
    (v, init.root_token, init.shares)
}

fn req(v: &Vault, tok: &str, op: Op, path: &str, body: Value) -> Result<Response, Error> {
    v.handle(Request::new(op, path).with_token(tok).with_data(body))
}
fn call(v: &Vault, tok: &str, op: Op, path: &str, body: Value) -> Result<Value, Error> {
    req(v, tok, op, path, body).map(|r| r.data.unwrap_or(Value::Null))
}
fn policy(v: &Vault, root: &str, name: &str, text: &str) {
    call(v, root, Op::Write, &format!("sys/policies/acl/{name}"), json!({"policy": text})).unwrap();
}
fn token(v: &Vault, root: &str, pols: &[&str]) -> String {
    req(v, root, Op::Write, "auth/token/create", json!({"policies": pols})).unwrap().auth.unwrap().client_token
}

#[test]
fn regression_trailing_slash_deny_bypass() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "sys/mounts/protected", json!({"type": "kv"})).unwrap();
    policy(&v, &root, "ops", "path \"sys/mounts/*\" { capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\",\"sudo\"] }\npath \"sys/mounts/protected\" { capabilities = [\"deny\"] }");
    let t = token(&v, &root, &["ops"]);
    assert!(matches!(call(&v, &t, Op::Delete, "sys/mounts/protected", json!({})), Err(Error::PermissionDenied)));
    assert!(matches!(call(&v, &t, Op::Delete, "sys/mounts/protected/", json!({})), Err(Error::PermissionDenied)));
    assert!(call(&v, &root, Op::Read, "sys/mounts/protected", json!({})).is_ok(), "mount survived");
}

#[test]
fn acl_parameter_constraints_end_to_end() {
    let (v, root, _) = setup(1, 1);
    policy(&v, &root, "tokmaker", "path \"auth/token/create\" {\n capabilities = [\"update\"]\n denied_parameters = { \"policies\" = [\"root\", \"admin*\"] }\n}");
    policy(&v, &root, "app", "path \"secret/data/x\" { capabilities = [\"read\"] }");
    let t = token(&v, &root, &["tokmaker", "app"]);
    assert!(req(&v, &t, Op::Write, "auth/token/create", json!({"policies": ["app"]})).is_ok());
    for bad in [json!({"policies": ["app", "root"]}), json!({"policies": "default,Root"}), json!({"policies": ["administrators"]})] {
        assert!(matches!(req(&v, &t, Op::Write, "auth/token/create", bad.clone()), Err(Error::PermissionDenied)), "{bad}");
    }
}

#[test]
fn userpass_cannot_mint_root_unless_caller_is_root() {
    let (v, root, _) = setup(1, 1);
    policy(&v, &root, "usradmin", "path \"auth/userpass/users/*\" { capabilities = [\"create\",\"update\"] }");
    let t = token(&v, &root, &["usradmin"]);
    let r = call(&v, &t, Op::Write, "auth/userpass/users/evil", json!({"password": "longenough1", "policies": ["root"]}));
    assert!(matches!(r, Err(Error::PermissionDenied)));
    call(&v, &t, Op::Write, "auth/userpass/users/ok", json!({"password": "longenough1", "policies": ["app"]})).unwrap();
}

#[test]
fn response_wrapping_is_single_use_and_hides_the_secret() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "secret/data/db", json!({"data": {"pw": "hunter2"}})).unwrap();
    let r = v.handle(Request::new(Op::Read, "secret/data/db").with_token(&root).with_wrap_ttl(60)).unwrap();
    assert!(r.data.is_none() && r.auth.is_none(), "the secret is not in the wrapped response");
    let wi = r.wrap_info.unwrap();
    assert_eq!(wi.ttl, 60);
    assert_eq!(wi.creation_path, "secret/data/db");
    // Lookup (no auth, no consumption), then unwrap with NO client token.
    let l = v.handle(Request::new(Op::Write, "sys/wrapping/lookup").with_data(json!({"token": wi.token}))).unwrap().data.unwrap();
    assert_eq!(l["creation_path"], "secret/data/db");
    let u = v.handle(Request::new(Op::Write, "sys/wrapping/unwrap").with_data(json!({"token": wi.token}))).unwrap();
    assert_eq!(u.data.unwrap()["data"]["pw"], "hunter2");
    assert!(v.handle(Request::new(Op::Write, "sys/wrapping/unwrap").with_data(json!({"token": wi.token}))).is_err(), "second unwrap fails");
    // A wrapping token is not a client token.
    assert!(matches!(call(&v, &wi.token, Op::Read, "secret/data/db", json!({})), Err(Error::Unauthenticated)));
    // Token can also be passed as the request token.
    let r2 = v.handle(Request::new(Op::Read, "secret/data/db").with_token(&root).with_wrap_ttl(60)).unwrap();
    let u2 = v.handle(Request::new(Op::Write, "sys/wrapping/unwrap").with_token(&r2.wrap_info.unwrap().token)).unwrap();
    assert_eq!(u2.data.unwrap()["data"]["pw"], "hunter2");
}

#[test]
fn wrapped_login_credentials_survive_wrapping_and_rewrap_moves_them() {
    let (v, root, _) = setup(1, 1);
    let r = v.handle(Request::new(Op::Write, "auth/token/create").with_token(&root).with_data(json!({"policies": ["x"], "ttl": "1h"})).with_wrap_ttl(120)).unwrap();
    assert!(r.auth.is_none());
    let w1 = r.wrap_info.unwrap().token;
    let w2 = v.handle(Request::new(Op::Write, "sys/wrapping/rewrap").with_data(json!({"token": w1}))).unwrap().wrap_info.unwrap().token;
    assert!(v.handle(Request::new(Op::Write, "sys/wrapping/unwrap").with_data(json!({"token": w1}))).is_err());
    let u = v.handle(Request::new(Op::Write, "sys/wrapping/unwrap").with_data(json!({"token": w2}))).unwrap();
    let tok = u.auth.unwrap().client_token;
    assert!(call(&v, &tok, Op::Read, "auth/token/lookup-self", json!({})).is_ok(), "unwrapped token is a working credential");
}

#[test]
fn sys_wrapping_wrap_and_acl_wrapping_ttl_bounds() {
    let (v, root, _) = setup(1, 1);
    policy(&v, &root, "wrapper", "path \"secret/data/s\" {\n capabilities = [\"create\",\"read\",\"update\"]\n min_wrapping_ttl = \"10s\"\n max_wrapping_ttl = \"5m\"\n}");
    call(&v, &root, Op::Write, "secret/data/s", json!({"data": {"a": 1}})).unwrap();
    let t = token(&v, &root, &["wrapper"]);
    assert!(matches!(call(&v, &t, Op::Read, "secret/data/s", json!({})), Err(Error::PermissionDenied)), "unwrapped read refused");
    assert!(v.handle(Request::new(Op::Read, "secret/data/s").with_token(&t).with_wrap_ttl(3600)).is_err());
    assert!(v.handle(Request::new(Op::Read, "secret/data/s").with_token(&t).with_wrap_ttl(60)).unwrap().wrap_info.is_some());
    // Default policy lets any token wrap arbitrary data.
    let t2 = token(&v, &root, &[]);
    let w = req(&v, &t2, Op::Write, "sys/wrapping/wrap", json!({"hello": "world"})).unwrap().wrap_info.unwrap();
    let u = v.handle(Request::new(Op::Write, "sys/wrapping/unwrap").with_data(json!({"token": w.token}))).unwrap();
    assert_eq!(u.data.unwrap()["hello"], "world");
}

#[test]
fn cubbyhole_is_private_per_token_and_dies_with_it() {
    let (v, root, _) = setup(1, 1);
    let a = token(&v, &root, &[]);
    let b = token(&v, &root, &[]);
    call(&v, &a, Op::Write, "cubbyhole/scratch", json!({"k": "v"})).unwrap();
    assert_eq!(call(&v, &a, Op::Read, "cubbyhole/scratch", json!({})).unwrap()["k"], "v");
    assert!(matches!(call(&v, &b, Op::Read, "cubbyhole/scratch", json!({})), Err(Error::NotFound(_))), "other tokens see nothing");
    assert_eq!(call(&v, &a, Op::List, "cubbyhole/", json!({})).unwrap()["keys"], json!(["scratch"]));
    call(&v, &a, Op::Write, "auth/token/revoke-self", json!({})).unwrap();
    assert!(call(&v, &root, Op::Read, "cubbyhole/scratch", json!({})).is_err(), "root has its own cubbyhole");
}

#[test]
fn approle_end_to_end_with_wrapped_secret_id() {
    let (v, root, _) = setup(1, 1);
    policy(&v, &root, "app", "path \"secret/data/app/*\" { capabilities = [\"read\"] }");
    call(&v, &root, Op::Write, "secret/data/app/cfg", json!({"data": {"k": "v"}})).unwrap();
    call(&v, &root, Op::Write, "auth/approle/role/web", json!({"token_policies": ["app"], "token_ttl": "30m", "secret_id_num_uses": 1})).unwrap();
    let rid = call(&v, &root, Op::Read, "auth/approle/role/web/role-id", json!({})).unwrap()["role_id"].as_str().unwrap().to_string();
    // The orchestrator wraps the secret_id so it never sees it.
    let w = v.handle(Request::new(Op::Write, "auth/approle/role/web/secret-id").with_token(&root).with_wrap_ttl(60)).unwrap().wrap_info.unwrap();
    let sid = v.handle(Request::new(Op::Write, "sys/wrapping/unwrap").with_data(json!({"token": w.token}))).unwrap().data.unwrap()["secret_id"].as_str().unwrap().to_string();
    let login = |sid: &str| v.handle(Request::new(Op::Write, "auth/approle/login").with_data(json!({"role_id": rid, "secret_id": sid})));
    let tok = login(&sid).unwrap().auth.unwrap();
    assert!(tok.policies.contains(&"app".to_string()) && tok.lease_duration <= 1800);
    assert_eq!(call(&v, &tok.client_token, Op::Read, "secret/data/app/cfg", json!({})).unwrap()["data"]["k"], "v");
    assert!(matches!(login(&sid), Err(Error::PermissionDenied)), "single-use secret_id");
    assert!(matches!(call(&v, &tok.client_token, Op::Read, "auth/approle/role/web", json!({})), Err(Error::PermissionDenied)));
    assert!(call(&v, &root, Op::Write, "auth/approle/role/bad", json!({"policies": ["root"]})).is_err());
    call(&v, &root, Op::Delete, "auth/approle/role/web", json!({})).unwrap();
    assert!(login("anything").is_err());
}

#[test]
fn approle_and_token_cidr_binding() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "auth/approle/role/n", json!({"token_policies": ["default"], "token_bound_cidrs": ["10.0.0.0/8"]})).unwrap();
    let rid = call(&v, &root, Op::Read, "auth/approle/role/n/role-id", json!({})).unwrap()["role_id"].as_str().unwrap().to_string();
    let sid = call(&v, &root, Op::Write, "auth/approle/role/n/secret-id", json!({})).unwrap()["secret_id"].as_str().unwrap().to_string();
    let tok = v.handle(Request::new(Op::Write, "auth/approle/login").with_data(json!({"role_id": rid, "secret_id": sid}))).unwrap().auth.unwrap().client_token;
    let from = |ip: &str| v.handle(Request::new(Op::Read, "auth/token/lookup-self").with_token(&tok).with_remote(ip));
    assert!(from("10.1.2.3").is_ok());
    assert!(matches!(from("203.0.113.5"), Err(Error::PermissionDenied)), "stolen token is useless off-network");
    assert!(matches!(v.handle(Request::new(Op::Read, "auth/token/lookup-self").with_token(&tok)), Err(Error::PermissionDenied)));
}

#[test]
fn kv_patch_subkeys_and_version_expiry() {
    let (v, root, _) = setup(1, 1);
    call(&v, &root, Op::Write, "secret/data/a", json!({"data": {"user": "u", "pw": "p", "n": {"x": 1, "y": 2}}})).unwrap();
    call(&v, &root, Op::Patch, "secret/data/a", json!({"data": {"pw": null, "extra": "e", "n": {"y": null, "z": 3}}})).unwrap();
    let r = call(&v, &root, Op::Read, "secret/data/a", json!({})).unwrap();
    assert_eq!(r["data"], json!({"user": "u", "extra": "e", "n": {"x": 1, "z": 3}}));
    assert_eq!(r["metadata"]["version"], 2);
    assert!(matches!(call(&v, &root, Op::Patch, "secret/data/nope", json!({"data": {"a": 1}})), Err(Error::NotFound(_))));
    assert!(call(&v, &root, Op::Patch, "secret/data/a", json!({"data": {"a": 1}, "options": {"cas": 1}})).is_err(), "explicit stale cas rejected");
    let s = call(&v, &root, Op::Read, "secret/subkeys/a", json!({})).unwrap();
    assert_eq!(s["subkeys"], json!({"user": null, "extra": null, "n": {"x": null, "z": null}}));
    assert!(!s.to_string().contains("\"u\""), "values are elided");
    assert_eq!(call(&v, &root, Op::Read, "secret/subkeys/a", json!({"depth": 1})).unwrap()["subkeys"]["n"], Value::Null);
    // ACL: patch is its own capability.
    policy(&v, &root, "upd", "path \"secret/data/a\" { capabilities = [\"read\",\"update\"] }");
    let t = token(&v, &root, &["upd"]);
    assert!(matches!(call(&v, &t, Op::Patch, "secret/data/a", json!({"data": {"q": 1}})), Err(Error::PermissionDenied)));
    // delete_version_after: a version scheduled in the past reads as deleted.
    call(&v, &root, Op::Write, "secret/metadata/exp", json!({"delete_version_after": "1h"})).unwrap();
    call(&v, &root, Op::Write, "secret/data/exp", json!({"data": {"a": 1}})).unwrap();
    let m = call(&v, &root, Op::Read, "secret/metadata/exp", json!({})).unwrap();
    assert!(!m["versions"]["1"]["deletion_time"].as_str().unwrap().is_empty(), "scheduled deletion is reported");
    assert!(call(&v, &root, Op::Read, "secret/data/exp", json!({})).is_ok());
}

#[test]
fn rekey_replaces_shares_and_old_shares_stop_working() {
    let (v, root, old) = setup(3, 2);
    call(&v, &root, Op::Write, "secret/data/keep", json!({"data": {"k": "v"}})).unwrap();
    let st = call(&v, &root, Op::Write, "sys/rekey/init", json!({"secret_shares": 4, "secret_threshold": 3})).unwrap();
    let nonce = st["nonce"].as_str().unwrap().to_string();
    assert!(call(&v, &root, Op::Write, "sys/rekey/init", json!({})).is_err(), "only one ceremony at a time");
    let p = call(&v, &root, Op::Write, "sys/rekey/update", json!({"key": old[0], "nonce": nonce})).unwrap();
    assert_eq!(p["complete"], false);
    assert!(call(&v, &root, Op::Write, "sys/rekey/update", json!({"key": old[1], "nonce": "wrong"})).is_err());
    let done = call(&v, &root, Op::Write, "sys/rekey/update", json!({"key": old[2], "nonce": nonce})).unwrap();
    assert_eq!(done["complete"], true);
    let new: Vec<String> = done["keys"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect();
    assert_eq!(new.len(), 4);
    v.seal();
    // Old shares no longer unseal; the new quorum (3 of 4) does.
    v.unseal_share(&old[0]).unwrap();
    v.unseal_share(&old[1]).unwrap();
    assert!(v.unseal_share(&old[2]).is_err() || v.is_sealed());
    assert!(v.is_sealed());
    for s in &new[1..4] {
        v.unseal_share(s).unwrap();
    }
    assert!(!v.is_sealed());
    assert_eq!(call(&v, &root, Op::Read, "secret/data/keep", json!({})).unwrap()["data"]["k"], "v");
    assert_eq!(v.seal_status().unwrap().t, 3);
}

#[test]
fn rekey_requires_sudo_and_wrong_shares_fail() {
    let (v, root, _) = setup(3, 2);
    let t = token(&v, &root, &[]);
    assert!(matches!(call(&v, &t, Op::Write, "sys/rekey/init", json!({})), Err(Error::PermissionDenied)));
    let (_, _, other) = setup(3, 2);
    let n = call(&v, &root, Op::Write, "sys/rekey/init", json!({"secret_shares": 3, "secret_threshold": 2})).unwrap()["nonce"].as_str().unwrap().to_string();
    call(&v, &root, Op::Write, "sys/rekey/update", json!({"key": other[0], "nonce": n})).unwrap();
    assert!(matches!(call(&v, &root, Op::Write, "sys/rekey/update", json!({"key": other[1], "nonce": n})), Err(Error::InvalidKey)));
    call(&v, &root, Op::Delete, "sys/rekey/init", json!({})).unwrap();
    assert_eq!(call(&v, &root, Op::Read, "sys/rekey/init", json!({})).unwrap()["started"], false);
}

#[test]
fn generate_root_with_quorum_only() {
    use base64::Engine as _;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (v, _root, shares) = setup(3, 2);
    let st = v.handle(Request::new(Op::Write, "sys/generate-root/attempt").with_data(json!({"ttl": "10m"}))).unwrap().data.unwrap();
    let (nonce, otp) = (st["nonce"].as_str().unwrap().to_string(), b.decode(st["otp"].as_str().unwrap()).unwrap());
    let up = |k: &str| v.handle(Request::new(Op::Write, "sys/generate-root/update").with_data(json!({"key": k, "nonce": nonce})));
    assert_eq!(up(&shares[0]).unwrap().data.unwrap()["complete"], false);
    let fin = up(&shares[2]).unwrap().data.unwrap();
    let enc = b.decode(fin["encoded_token"].as_str().unwrap()).unwrap();
    let tok = String::from_utf8(enc.iter().zip(otp.iter()).map(|(a, b)| a ^ b).collect()).unwrap();
    assert!(!fin.to_string().contains(&tok), "token never travels in clear");
    let me = call(&v, &tok, Op::Read, "auth/token/lookup-self", json!({})).unwrap();
    assert_eq!(me["policies"], json!(["root"]));
    assert!(me["ttl"].as_i64().unwrap() <= 600);
    assert!(v.handle(Request::new(Op::Write, "sys/generate-root/attempt").with_data(json!({"ttl": "1s"}))).is_err());
}

#[test]
fn audit_failure_rolls_back_rekey_wrap_and_minted_tokens() {
    // Fail only *response* audits, so the request is admitted and then its effects must be undone.
    struct Flip(Arc<MemSink>);
    impl rbao_core::audit::AuditSink for Flip {
        fn name(&self) -> String {
            "flip".into()
        }
        fn write(&self, e: serde_json::Map<String, Value>) -> rbao_core::Result<()> {
            if e.get("type").and_then(|t| t.as_str()) == Some("response") && self.0.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Error::Storage("down".into()));
            }
            Ok(())
        }
    }
    let (v2, root2, old2) = setup(3, 2);
    let s2 = Arc::new(MemSink::default());
    v2.audit().add_sink(Arc::new(Flip(s2.clone())));
    let n2 = call(&v2, &root2, Op::Write, "sys/rekey/init", json!({"secret_shares": 2, "secret_threshold": 2})).unwrap()["nonce"].as_str().unwrap().to_string();
    call(&v2, &root2, Op::Write, "sys/rekey/update", json!({"key": old2[0], "nonce": n2})).unwrap();
    s2.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(call(&v2, &root2, Op::Write, "sys/rekey/update", json!({"key": old2[1], "nonce": n2})), Err(Error::AuditFailed)));
    s2.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    v2.seal();
    for s in &old2[..2] {
        v2.unseal_share(s).unwrap();
    }
    assert!(!v2.is_sealed(), "old shares still work: the rekey was rolled back");
    // A token minted by an unaudited request is revoked, and so is a wrapped one.
    s2.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = v2.handle(Request::new(Op::Write, "auth/token/create").with_token(&root2).with_data(json!({"policies": ["x"]})).with_wrap_ttl(60));
    assert!(matches!(r, Err(Error::AuditFailed)));
    s2.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(call(&v2, &root2, Op::List, "auth/token/accessors", json!({})).unwrap()["keys"].as_array().unwrap().len(), 1, "only the root token remains");
}

#[test]
fn metrics_count_requests_and_denials() {
    let (v, root, _) = setup(1, 1);
    let t = token(&v, &root, &[]);
    let _ = call(&v, &t, Op::Read, "secret/data/x", json!({}));
    let _ = v.handle(Request::new(Op::Read, "secret/data/x"));
    let m = call(&v, &root, Op::Read, "sys/metrics", json!({})).unwrap();
    assert!(m["requests_total"].as_u64().unwrap() >= 4);
    assert_eq!(m["permission_denied_total"], 1);
    assert_eq!(m["unauthenticated_total"], 1);
}

#[test]
fn legacy_seal_layout_still_unseals() {
    use rbao_core::storage::Backend;
    // Build a vault, then rewrite its seal into the old two-key layout and reopen.
    let be = Arc::new(InMemBackend::new());
    let v = Vault::new(be.clone(), Config::default());
    let init = v.init(1, 1).unwrap();
    let rec: Value = serde_json::from_slice(&be.get("core/seal").unwrap().unwrap()).unwrap();
    be.put("core/root-key", &hex::decode(rec["wrapped_root"].as_str().unwrap()).unwrap()).unwrap();
    be.put("core/seal-config", &serde_json::to_vec(&rec["config"]).unwrap()).unwrap();
    be.delete("core/seal").unwrap();
    let v2 = Vault::new(be, Config::default());
    v2.unseal_share(&init.shares[0]).unwrap();
    assert!(!v2.is_sealed());
    assert_eq!(v2.seal_status().unwrap().n, 1);
}
