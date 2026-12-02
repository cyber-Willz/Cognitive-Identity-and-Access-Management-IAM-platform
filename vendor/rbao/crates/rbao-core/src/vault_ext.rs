//! Vault endpoints added on top of the core pipeline: response wrapping,
//! cubbyhole, AppRole, and the share-driven rekey / generate-root ceremonies.
use crate::approle::{token_ttl_params, valid_role_name};
use crate::ceremony::{Ceremony, Kind, Rollback};
use crate::engines::str_field;
use crate::error::{bad, Error, Result};
use crate::metrics::Metrics;
use crate::token::{CreateParams, TokenEntry};
use crate::types::{AuthResponse, Operation, Request, Response};
use crate::util::{now, rfc3339};
use crate::vault::{SealRecord, Unsealed, Vault};
use crate::wrapping::WRAP_PREFIX;
use base64::Engine as _;
use rbao_crypto::{aead, ct_eq, random_bytes, shamir, Key32};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const ROOT_KEY_AAD: &str = "core/root-key";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn is_write(op: Operation) -> bool {
    matches!(op, Operation::Write | Operation::Create | Operation::Update)
}

fn need<'a>(req: &'a Request, k: &str) -> Result<&'a str> {
    str_field(&req.data, k)?.ok_or_else(|| Error::BadRequest(format!("'{k}' is required")))
}

fn nf() -> Error {
    Error::NotFound("unsupported path".into())
}

impl Vault {
    // ------------------------------------------------------------- wrapping

    pub(crate) fn maybe_wrap(&self, st: &Unsealed, req: &Request, r: Response) -> Result<Response> {
        let Some(ttl) = req.wrap_ttl else { return Ok(r) };
        let skip = matches!(req.path.as_str(), "sys/wrapping/unwrap" | "sys/wrapping/lookup");
        if skip || r.wrap_info.is_some() || (r.data.is_none() && r.auth.is_none()) {
            return Ok(r);
        }
        if ttl <= 0 {
            return bad("wrap TTL must be positive");
        }
        let ttl = ttl.min(self.cfg.max_ttl.max(1));
        let payload = json!({"data": r.data, "auth": r.auth, "lease_duration": r.lease_duration, "renewable": r.renewable, "warnings": r.warnings});
        let (_, info) = st.wraps.wrap(payload, ttl, &req.path)?;
        Metrics::inc(&self.metrics.wrapped_responses);
        Ok(Response { wrap_info: Some(info), ..Default::default() })
    }

    fn wrapping_token(req: &Request) -> Result<String> {
        if let Some(t) = str_field(&req.data, "token")? {
            return Ok(t.to_string());
        }
        req.token.clone().filter(|t| t.starts_with(WRAP_PREFIX)).ok_or_else(|| Error::BadRequest("'token' is required".into()))
    }

    pub(crate) fn wrapping_endpoints(&self, st: &Unsealed, rest: &str, req: &Request) -> Result<Response> {
        if !is_write(req.op) && !(req.op == Operation::Read && rest == "lookup") {
            return Err(nf());
        }
        match rest {
            "unwrap" => {
                let p = st.wraps.unwrap(&Self::wrapping_token(req)?)?;
                let auth: Option<AuthResponse> = match p.get("auth") {
                    Some(Value::Null) | None => None,
                    Some(a) => Some(serde_json::from_value(a.clone())?),
                };
                Ok(Response {
                    data: p.get("data").filter(|d| !d.is_null()).cloned(),
                    auth,
                    lease_duration: p["lease_duration"].as_i64().unwrap_or(0),
                    renewable: p["renewable"].as_bool().unwrap_or(false),
                    warnings: p["warnings"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
                    ..Default::default()
                })
            }
            "lookup" => {
                let l = st.wraps.lookup(&Self::wrapping_token(req)?)?;
                Ok(Response::data(json!({"creation_time": rfc3339(l.creation_time), "creation_ttl": l.creation_ttl, "creation_path": l.creation_path})))
            }
            "rewrap" => {
                let tok = Self::wrapping_token(req)?;
                let l = st.wraps.lookup(&tok)?;
                let payload = st.wraps.unwrap(&tok)?;
                let (_, info) = st.wraps.wrap(payload, req.wrap_ttl.filter(|t| *t > 0).unwrap_or(l.creation_ttl), &l.creation_path)?;
                Ok(Response { wrap_info: Some(info), ..Default::default() })
            }
            "wrap" => {
                if req.data.is_empty() {
                    return bad("nothing to wrap");
                }
                Ok(Response::data(Value::Object(req.data.clone())))
            }
            _ => Err(nf()),
        }
    }

    // ------------------------------------------------------------ cubbyhole

    pub(crate) fn cubbyhole_endpoints(&self, st: &Unsealed, me: &TokenEntry, key: &str, req: &Request) -> Result<Response> {
        let view = st.tokens.cubbyhole(&me.id_hash);
        let key_ok = !key.is_empty() && !key.ends_with('/');
        match req.op {
            Operation::List => {
                let prefix = if key.is_empty() || key.ends_with('/') { key.to_string() } else { format!("{key}/") };
                Ok(Response::data(json!({"keys": view.list(&prefix)?})))
            }
            Operation::Read if key_ok => {
                let v: Value = view.get_json(key)?.ok_or_else(|| Error::NotFound("no value at this path".into()))?;
                Ok(Response::data(v))
            }
            Operation::Delete if key_ok => {
                view.delete(key)?;
                Ok(Response::empty())
            }
            op if is_write(op) && key_ok => {
                let blob = serde_json::to_vec(&req.data)?;
                if blob.len() > 512 * 1024 {
                    return bad("value exceeds maximum size of 512KiB");
                }
                view.put(key, &blob)?;
                Ok(Response::empty())
            }
            _ => Err(nf()),
        }
    }

    // -------------------------------------------------------------- approle

    pub(crate) fn approle_endpoints(&self, st: &Unsealed, _caller: Option<&TokenEntry>, rest: &str, req: &Request) -> Result<Response> {
        let d = &req.data;
        let w = is_write(req.op);
        if rest == "login" {
            if !w {
                return Err(nf());
            }
            let role = st
                .approle
                .login(need(req, "role_id")?, str_field(d, "secret_id")?, req.remote_addr.as_deref())
                .inspect_err(|_| Metrics::inc(&self.metrics.login_failures))?;
            let (ttl, max) = token_ttl_params(&role);
            let mut pols = role.token_policies.clone();
            pols.push("default".into());
            pols.sort();
            pols.dedup();
            let (tok, e) = st.tokens.create(
                CreateParams {
                    policies: pols,
                    display_name: format!("approle-{}", role.name),
                    meta: BTreeMap::from([("role_name".to_string(), role.name.clone())]),
                    ttl,
                    explicit_max_ttl: max,
                    renewable: true,
                    num_uses: role.token_num_uses,
                    orphan: true,
                    path: "auth/approle/login".into(),
                    bound_cidrs: role.token_bound_cidrs.clone(),
                    allow_eternal: false,
                },
                None,
            )?;
            return Ok(self.token_response(tok, &e));
        }
        if matches!(rest, "role" | "role/") && req.op == Operation::List {
            return Ok(Response::data(json!({"keys": st.approle.list_roles()?})));
        }
        let Some(r) = rest.strip_prefix("role/") else { return Err(nf()) };
        let (name, sub) = r.split_once('/').unwrap_or((r, ""));
        valid_role_name(name)?;
        match (sub.trim_end_matches('/'), req.op) {
            ("", op) if is_write(op) => {
                st.approle.put_role(name, d)?;
                Ok(Response::empty())
            }
            ("", Operation::Read) => Ok(Response::data(st.approle.get_role(name)?)),
            ("", Operation::Delete) => {
                st.approle.delete_role(name)?;
                Ok(Response::empty())
            }
            ("role-id", Operation::Read) => Ok(Response::data(json!({"role_id": st.approle.role_id(name)?}))),
            ("role-id", op) if is_write(op) => {
                st.approle.set_role_id(name, need(req, "role_id")?)?;
                Ok(Response::empty())
            }
            ("secret-id", op) if is_write(op) => {
                let (secret, accessor, ttl) = st.approle.new_secret_id(name, d)?;
                Ok(Response::data(json!({"secret_id": secret, "secret_id_accessor": accessor, "secret_id_ttl": ttl})))
            }
            ("secret-id", Operation::List) => Ok(Response::data(json!({"keys": st.approle.list_accessors(name)?}))),
            ("secret-id/lookup", op) if is_write(op) => Ok(Response::data(st.approle.lookup_secret_id(name, need(req, "secret_id")?)?)),
            ("secret-id/destroy", op) if is_write(op) => {
                st.approle.destroy_secret_id(name, need(req, "secret_id")?)?;
                Ok(Response::empty())
            }
            ("secret-id-accessor/lookup", op) if is_write(op) => Ok(Response::data(st.approle.lookup_accessor(name, need(req, "secret_id_accessor")?)?)),
            ("secret-id-accessor/destroy", op) if is_write(op) => {
                st.approle.destroy_accessor(name, need(req, "secret_id_accessor")?)?;
                Ok(Response::empty())
            }
            _ => Err(nf()),
        }
    }

    // ----------------------------------------------------------- ceremonies

    pub(crate) fn ceremony_endpoints(&self, st: &Unsealed, rest: &str, req: &Request) -> Result<Response> {
        let (family, action) = rest.split_once('/').unwrap_or((rest, ""));
        let start_path = if family == "rekey" { "init" } else { "attempt" };
        let w = is_write(req.op);
        if action == start_path {
            return match req.op {
                Operation::Read => self.ceremony_status(),
                Operation::Delete => {
                    *self.ceremony.lock() = None;
                    Ok(Response::empty())
                }
                _ if w => self.ceremony_start(family, req),
                _ => Err(nf()),
            };
        }
        if action == "update" && w {
            return self.ceremony_update(st, req);
        }
        Err(nf())
    }

    fn ceremony_status(&self) -> Result<Response> {
        let rec = self.read_seal()?.ok_or(Error::NotInitialized)?;
        let g = self.ceremony.lock();
        Ok(Response::data(match g.as_ref() {
            None => json!({"started": false, "progress": 0, "required": rec.config.threshold}),
            Some(c) => json!({"started": true, "nonce": c.nonce, "progress": c.shares.len(), "required": rec.config.threshold,
                              "type": match c.kind { Kind::Rekey { .. } => "rekey", Kind::GenerateRoot { .. } => "generate-root" }}),
        }))
    }

    fn ceremony_start(&self, family: &str, req: &Request) -> Result<Response> {
        let rec = self.read_seal()?.ok_or(Error::NotInitialized)?;
        if rec.config.mode != "shamir" {
            return bad("this operation requires a Shamir seal; with auto-unseal, manage the seal key out of band");
        }
        let kind = if family == "rekey" {
            let n = crate::engines::int_field(&req.data, "secret_shares")?.unwrap_or(5);
            let t = crate::engines::int_field(&req.data, "secret_threshold")?.unwrap_or(3);
            if !(1..=255).contains(&n) || t < 1 || t > n {
                return bad("require 1 <= secret_threshold <= secret_shares <= 255");
            }
            Kind::Rekey { shares: n as u8, threshold: t as u8 }
        } else {
            let ttl = match req.data.get("ttl") {
                Some(v) => crate::util::parse_duration(v)?,
                None => 3600,
            };
            if !(60..=86400).contains(&ttl) {
                return bad("ttl must be between 1m and 24h");
            }
            Kind::GenerateRoot { otp: random_bytes(64)?, ttl }
        };
        let mut g = self.ceremony.lock();
        if g.is_some() {
            return Err(Error::Conflict("another rekey / generate-root operation is already in progress; cancel it first".into()));
        }
        let nonce = crate::util::uuid();
        let mut out = json!({"started": true, "nonce": nonce, "progress": 0, "required": rec.config.threshold});
        if let Kind::GenerateRoot { otp, .. } = &kind {
            out["otp"] = json!(B64.encode(otp));
        }
        *g = Some(Ceremony { nonce, kind, shares: vec![], started: now() });
        Ok(Response::data(out))
    }

    fn ceremony_update(&self, st: &Unsealed, req: &Request) -> Result<Response> {
        let nonce = need(req, "nonce")?;
        let share = Zeroizing::new(hex::decode(need(req, "key")?.trim()).map_err(|_| Error::BadRequest("share must be hex".into()))?);
        if share.len() < 2 || share.len() > 128 {
            return bad("malformed share");
        }
        let rec = self.read_seal()?.ok_or(Error::NotInitialized)?;
        let threshold = rec.config.threshold as usize;
        let mut g = self.ceremony.lock();
        let c = g.as_mut().ok_or_else(|| Error::BadRequest("no rekey / generate-root operation in progress".into()))?;
        if !ct_eq(c.nonce.as_bytes(), nonce.as_bytes()) {
            return bad("nonce does not match the operation in progress");
        }
        if c.shares.first().is_some_and(|f| f.len() != share.len()) {
            c.shares.clear();
            return bad("share length mismatch; progress reset");
        }
        if !c.shares.iter().any(|s| s.last() == share.last()) {
            c.shares.push(share.to_vec());
        }
        if c.shares.len() < threshold {
            return Ok(Response::data(json!({"complete": false, "progress": c.shares.len(), "required": threshold})));
        }
        // Quorum reached: recover the unseal key and prove it opens the stored root key.
        let shares = std::mem::take(&mut c.shares);
        let uk_bytes = Zeroizing::new(if threshold == 1 { shares[0].clone() } else { shamir::combine(&shares).map_err(|_| Error::InvalidKey)? });
        let uk = Key32::from_slice(&uk_bytes).map_err(|_| Error::InvalidKey)?;
        let wrapped = hex::decode(&rec.wrapped_root).map_err(|_| Error::Internal("corrupt seal record".into()))?;
        let root = Zeroizing::new(aead::open(&uk, ROOT_KEY_AAD.as_bytes(), &wrapped).map_err(|_| Error::InvalidKey)?);

        match c.kind.clone() {
            Kind::Rekey { shares: n, threshold: t } => {
                let new_uk = Key32::generate()?;
                let new_shares: Vec<String> = if n == 1 && t == 1 {
                    vec![hex::encode(new_uk.as_bytes())]
                } else {
                    shamir::split(new_uk.as_bytes(), n as usize, t as usize)?.iter().map(hex::encode).collect()
                };
                let new_rec = SealRecord {
                    config: crate::vault::SealConfig { shares: n, threshold: t, mode: "shamir".into() },
                    wrapped_root: hex::encode(aead::seal(&new_uk, ROOT_KEY_AAD.as_bytes(), &root)?),
                };
                self.write_seal(&new_rec)?; // single atomic replace
                self.rollbacks.lock().insert(req.id.clone(), Rollback::RestoreSeal(rec));
                *g = None;
                Ok(Response::data(json!({"complete": true, "keys": new_shares, "secret_shares": n, "secret_threshold": t})))
            }
            Kind::GenerateRoot { otp, ttl } => {
                let (tok, _) = st.tokens.create(
                    CreateParams { policies: vec!["root".into()], display_name: "generated-root".into(), ttl: Some(ttl), path: "sys/generate-root/update".into(), ..Default::default() },
                    None,
                )?;
                let encoded: Vec<u8> = tok.bytes().zip(otp.iter()).map(|(a, b)| a ^ b).collect();
                self.rollbacks.lock().insert(req.id.clone(), Rollback::RevokeToken(tok));
                *g = None;
                Ok(Response::data(json!({"complete": true, "encoded_token": B64.encode(encoded), "ttl": ttl})))
            }
        }
    }
}
