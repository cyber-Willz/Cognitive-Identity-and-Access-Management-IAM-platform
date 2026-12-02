//! ACL policies (HCL or JSON, compatible with the OpenBao/Vault `path` stanza).
//!
//! Matching: a rule matches a request path if its pattern does. `+` matches
//! exactly one whole segment; a trailing `*` matches any suffix. Among all
//! matching rules (across every policy on the token) the *most specific* wins,
//! ordered by (no trailing glob, longer literal text, fewer `+`). Rules of
//! equal specificity are merged: capabilities union, `deny` wins.
//!
//! Beyond capabilities a rule may carry (Vault-compatible) constraints:
//! `allowed_parameters`, `denied_parameters`, `required_parameters`,
//! `min_wrapping_ttl` and `max_wrapping_ttl`. See [`Acl::check`].
//!
//! Slash-form agnostic denies: `deny` on `a/b` also fires for `a/b/` (and the
//! reverse) whenever it is at least as specific as the winning rule. Several
//! handlers normalise a trailing slash *after* authorization, so without this
//! an explicit deny could be bypassed with a trailing `/`.
use crate::error::{bad, Error, Result};
use crate::util::parse_duration;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const CREATE: u16 = 1;
pub const READ: u16 = 2;
pub const UPDATE: u16 = 4;
pub const DELETE: u16 = 8;
pub const LIST: u16 = 16;
pub const SUDO: u16 = 32;
pub const DENY: u16 = 64;
pub const PATCH: u16 = 128;

const NAMES: [(&str, u16); 8] = [
    ("create", CREATE),
    ("read", READ),
    ("update", UPDATE),
    ("delete", DELETE),
    ("list", LIST),
    ("sudo", SUDO),
    ("deny", DENY),
    ("patch", PATCH),
];

/// Request parameters whose values name policies. Their values are compared
/// case-insensitively, trimmed, and comma-separated strings are split, so
/// `denied_parameters = { "policies" = ["root"] }` cannot be dodged with
/// `"Root"`, `" root"` or `"default,root"`.
const POLICY_BEARING: [&str; 4] = ["policies", "token_policies", "allowed_policies", "disallowed_policies"];

type Score = (bool, usize, i64);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(String),
    Plus,
}

/// Parameter and wrapping constraints attached to a rule.
#[derive(Debug, Clone, Default, PartialEq)]
struct Constraints {
    /// `None` = no allow-list. An empty value list for a key means "any value".
    allowed: Option<BTreeMap<String, Vec<Value>>>,
    denied: BTreeMap<String, Vec<Value>>,
    required: BTreeSet<String>,
    min_wrap: i64,
    max_wrap: i64,
}

fn merge_lists(into: &mut BTreeMap<String, Vec<Value>>, from: &BTreeMap<String, Vec<Value>>) {
    for (k, v) in from {
        match into.get_mut(k) {
            None => {
                into.insert(k.clone(), v.clone());
            }
            Some(cur) => {
                if cur.is_empty() || v.is_empty() {
                    cur.clear(); // "any value" dominates
                } else {
                    for x in v {
                        if !cur.contains(x) {
                            cur.push(x.clone());
                        }
                    }
                }
            }
        }
    }
}

fn lesser_nonzero(a: i64, b: i64) -> i64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (a, b) => a.min(b),
    }
}

impl Constraints {
    fn merge(&mut self, o: &Constraints) {
        match (&mut self.allowed, &o.allowed) {
            (_, None) => {}
            (None, Some(b)) => self.allowed = Some(b.clone()),
            (Some(a), Some(b)) => merge_lists(a, b),
        }
        merge_lists(&mut self.denied, &o.denied);
        self.required.extend(o.required.iter().cloned());
        self.min_wrap = lesser_nonzero(self.min_wrap, o.min_wrap);
        self.max_wrap = lesser_nonzero(self.max_wrap, o.max_wrap);
    }

    fn is_empty(&self) -> bool {
        *self == Constraints::default()
    }
}

#[derive(Debug, Clone)]
struct Rule {
    segs: Vec<Seg>,
    glob: bool,
    caps: u16,
    cons: Constraints,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub name: String,
    rules: Vec<Rule>,
}

impl Rule {
    fn new(path: &str, caps: u16, cons: Constraints) -> Result<Rule> {
        let path = path.trim_start_matches('/');
        if path.is_empty() {
            return bad("policy path must not be empty");
        }
        let (body, glob) = match path.strip_suffix('*') {
            Some(b) => (b, true),
            None => (path, false),
        };
        if body.contains('*') {
            return bad(format!("policy path '{path}': '*' is only allowed as the final character"));
        }
        let segs = body.split('/').map(|s| if s == "+" { Seg::Plus } else { Seg::Lit(s.to_string()) }).collect();
        Ok(Rule { segs, glob, caps, cons })
    }

    fn matches(&self, path: &str) -> bool {
        let psegs: Vec<&str> = path.split('/').collect();
        let n = self.segs.len();
        if self.glob {
            // Last pattern segment is a (possibly empty) literal prefix of the corresponding path segment.
            if psegs.len() < n {
                return false;
            }
            for (i, s) in self.segs.iter().enumerate() {
                let last = i == n - 1;
                match s {
                    Seg::Plus => {
                        if psegs[i].is_empty() {
                            return false;
                        }
                    }
                    Seg::Lit(l) => {
                        if last {
                            if !psegs[i].starts_with(l.as_str()) {
                                return false;
                            }
                        } else if psegs[i] != l {
                            return false;
                        }
                    }
                }
            }
            true
        } else {
            if psegs.len() != n {
                return false;
            }
            self.segs.iter().zip(psegs).all(|(s, p)| match s {
                Seg::Plus => !p.is_empty(),
                Seg::Lit(l) => l == p,
            })
        }
    }

    fn score(&self) -> Score {
        let lit: usize = self.segs.iter().map(|s| if let Seg::Lit(l) = s { l.len() + 1 } else { 0 }).sum();
        let plus = self.segs.iter().filter(|s| **s == Seg::Plus).count() as i64;
        (!self.glob, lit, -plus)
    }
}

fn parse_param_map(path: &str, key: &str, v: &Value) -> Result<BTreeMap<String, Vec<Value>>> {
    let Value::Object(m) = v else { return bad(format!("path '{path}': '{key}' must be a map of parameter -> list of values")) };
    let mut out = BTreeMap::new();
    for (k, vals) in m {
        let list = match vals {
            Value::Array(a) => a.clone(),
            _ => return bad(format!("path '{path}': '{key}.{k}' must be a list")),
        };
        out.insert(k.to_ascii_lowercase(), list);
    }
    Ok(out)
}

impl Policy {
    pub fn parse(name: &str, text: &str) -> Result<Policy> {
        if text.len() > 64 * 1024 {
            return bad("policy too large (max 64KiB)");
        }
        // JSON policies (`{"path": {"a/b": {"capabilities": [...]}}}`) are accepted as well as HCL.
        let v: Value = if text.trim_start().starts_with('{') {
            serde_json::from_str(text).map_err(|e| Error::BadRequest(format!("policy syntax error: {e}")))?
        } else {
            hcl::from_str(text).map_err(|e| Error::BadRequest(format!("policy syntax error: {e}")))?
        };
        let Value::Object(top) = v else { return bad("policy must be an object") };
        let mut rules = Vec::new();
        for (k, val) in top {
            if k != "path" {
                return bad(format!("unsupported policy key '{k}'"));
            }
            let Value::Object(paths) = val else { return bad("'path' must be a labeled block") };
            for (p, body) in paths {
                let bodies = match body {
                    Value::Array(a) => a,
                    o => vec![o],
                };
                for b in bodies {
                    let Value::Object(m) = b else { return bad(format!("path '{p}' must be a block")) };
                    let mut caps = 0u16;
                    let mut cons = Constraints::default();
                    for (fk, fv) in &m {
                        match fk.as_str() {
                            "capabilities" => {
                                let Value::Array(items) = fv else { return bad("capabilities must be a list") };
                                for c in items {
                                    let c = c.as_str().ok_or_else(|| Error::BadRequest("capability must be a string".into()))?;
                                    let bit = NAMES.iter().find(|(n, _)| *n == c).map(|(_, b)| *b);
                                    caps |= bit.ok_or_else(|| Error::BadRequest(format!("unknown capability '{c}'")))?;
                                }
                            }
                            "allowed_parameters" => cons.allowed = Some(parse_param_map(&p, fk, fv)?),
                            "denied_parameters" => cons.denied = parse_param_map(&p, fk, fv)?,
                            "required_parameters" => {
                                let Value::Array(items) = fv else { return bad(format!("path '{p}': 'required_parameters' must be a list")) };
                                for i in items {
                                    let s = i.as_str().ok_or_else(|| Error::BadRequest("required_parameters entries must be strings".into()))?;
                                    cons.required.insert(s.to_ascii_lowercase());
                                }
                            }
                            "min_wrapping_ttl" => cons.min_wrap = parse_duration(fv)?,
                            "max_wrapping_ttl" => cons.max_wrap = parse_duration(fv)?,
                            other => return bad(format!("path '{p}': unsupported key '{other}'")),
                        }
                    }
                    if caps == 0 {
                        return bad(format!("path '{p}' has no capabilities"));
                    }
                    if cons.min_wrap > 0 && cons.max_wrap > 0 && cons.max_wrap < cons.min_wrap {
                        return bad(format!("path '{p}': max_wrapping_ttl is less than min_wrapping_ttl"));
                    }
                    if caps & DENY != 0 && !cons.is_empty() {
                        return bad(format!("path '{p}': constraints are meaningless on a deny rule"));
                    }
                    rules.push(Rule::new(&p, caps, cons)?);
                }
            }
        }
        Ok(Policy { name: name.to_string(), rules })
    }
}

pub const DEFAULT_POLICY: &str = r#"
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self"  { capabilities = ["update"] }
path "auth/token/revoke-self" { capabilities = ["update"] }
path "sys/capabilities-self"  { capabilities = ["update"] }
path "sys/wrapping/wrap"      { capabilities = ["update"] }
path "sys/wrapping/lookup"    { capabilities = ["update"] }
path "cubbyhole/*"            { capabilities = ["create", "read", "update", "delete", "list"] }
"#;

/// Paths that additionally require the `sudo` capability (exact paths, or
/// prefixes when they end in '/'). A trailing slash on the request is ignored.
const SUDO_PATHS: [&str; 8] =
    ["sys/seal", "sys/rotate", "sys/rewrap", "sys/mounts/", "sys/rekey", "sys/rekey/", "sys/audit/", "sys/quotas/"];

pub fn requires_sudo(path: &str) -> bool {
    let p = path.trim_end_matches('/');
    SUDO_PATHS.iter().any(|s| if s.ends_with('/') { p.starts_with(s) || path.starts_with(s) } else { p == *s })
}

/// The merged permissions of the winning (most specific) rule(s) for a path.
#[derive(Debug, Clone)]
struct Winner {
    score: Score,
    caps: u16,
    cons: Constraints,
}

#[derive(Debug, Clone, Default)]
pub struct Acl {
    root: bool,
    policies: Vec<std::sync::Arc<Policy>>,
}

fn is_policy_bearing(param: &str) -> bool {
    POLICY_BEARING.contains(&param)
}

fn scalar_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn pattern_matches(pattern: &Value, value: &Value, policy: bool) -> bool {
    match (scalar_str(pattern), scalar_str(value)) {
        (Some(p), Some(v)) => {
            let (p, v) = if policy { (p.trim().to_lowercase(), v.trim().to_lowercase()) } else { (p, v) };
            match p.strip_suffix('*') {
                Some(prefix) => v.starts_with(prefix),
                None => p == v,
            }
        }
        _ => pattern == value,
    }
}

fn in_list(list: &[Value], value: &Value, policy: bool) -> bool {
    list.iter().any(|p| pattern_matches(p, value, policy))
}

/// The individual elements of a list-ish value: array items, or the
/// comma-separated pieces of a string.
fn pieces(value: &Value) -> Vec<Value> {
    match value {
        Value::Array(a) => a.clone(),
        Value::String(s) => s.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).map(|x| Value::String(x.to_string())).collect(),
        _ => vec![],
    }
}

fn value_denied(list: &[Value], value: &Value, policy: bool) -> bool {
    list.is_empty() || in_list(list, value, policy) || pieces(value).iter().any(|e| in_list(list, e, policy))
}

fn value_allowed(list: &[Value], value: &Value, policy: bool) -> bool {
    if list.is_empty() || in_list(list, value, policy) {
        return true;
    }
    // Lists must have *every* element allowed; comma strings are only treated as
    // lists for policy-bearing parameters.
    let list_like = matches!(value, Value::Array(_)) || (policy && value.is_string());
    if !list_like {
        return false;
    }
    let ps = pieces(value);
    !ps.is_empty() && ps.iter().all(|e| in_list(list, e, policy))
}

impl Acl {
    pub fn new(root: bool, policies: Vec<std::sync::Arc<Policy>>) -> Acl {
        Acl { root, policies }
    }

    /// Most specific merged rule for exactly this path string.
    fn best(&self, path: &str) -> Option<Winner> {
        let mut best: Option<Winner> = None;
        for r in self.policies.iter().flat_map(|p| p.rules.iter()) {
            if !r.matches(path) {
                continue;
            }
            let s = r.score();
            match &mut best {
                Some(w) if w.score == s => {
                    w.caps |= r.caps;
                    w.cons.merge(&r.cons);
                }
                Some(w) if w.score > s => {}
                _ => best = Some(Winner { score: s, caps: r.caps, cons: r.cons.clone() }),
            }
        }
        best
    }

    /// Resolve the winner for `path`, additionally honouring an explicit deny
    /// that matches the opposite slash form at least as specifically.
    fn resolve(&self, path: &str) -> Option<Winner> {
        let primary = self.best(path);
        if primary.as_ref().is_some_and(|w| w.caps & DENY != 0) {
            return primary;
        }
        let alt = match path.strip_suffix('/') {
            Some(p) => p.to_string(),
            None => format!("{path}/"),
        };
        if let Some(a) = self.best(&alt) {
            if a.caps & DENY != 0 && primary.as_ref().is_none_or(|p| a.score >= p.score) {
                return Some(Winner { score: a.score, caps: DENY, cons: Constraints::default() });
            }
        }
        primary
    }

    fn cap_ok(&self, w: &Winner, path: &str, op: crate::types::Operation) -> bool {
        use crate::types::Operation as O;
        if w.caps & DENY != 0 || w.caps == 0 {
            return false;
        }
        if requires_sudo(path) && w.caps & SUDO == 0 {
            return false;
        }
        match op {
            O::Read => w.caps & READ != 0,
            O::List => w.caps & LIST != 0,
            O::Create => w.caps & CREATE != 0,
            O::Update => w.caps & UPDATE != 0,
            O::Delete => w.caps & DELETE != 0,
            O::Patch => w.caps & PATCH != 0,
            O::Write => w.caps & (CREATE | UPDATE) != 0,
        }
    }

    /// Capability-only check (ignores parameter and wrapping constraints).
    pub fn allows(&self, path: &str, op: crate::types::Operation) -> bool {
        if self.root {
            return true;
        }
        self.resolve(path).is_some_and(|w| self.cap_ok(&w, path, op))
    }

    /// Full authorization: capability, then wrapping-TTL bounds, then parameter
    /// constraints (for operations that carry data).
    ///
    /// * `required_parameters`: every listed parameter must be present.
    /// * `denied_parameters`: `"*"` denies any data at all; a parameter with an
    ///   empty list is denied with any value; otherwise denied values (with
    ///   trailing-`*` globs) are refused. Denied wins over allowed.
    /// * `allowed_parameters`: if present, only the listed parameters (or `"*"`)
    ///   may be sent, and only with the listed values (empty list = any value).
    pub fn check(&self, path: &str, op: crate::types::Operation, data: &Map<String, Value>, wrap_ttl: Option<i64>) -> bool {
        use crate::types::Operation as O;
        if self.root {
            return true;
        }
        let Some(w) = self.resolve(path) else { return false };
        if !self.cap_ok(&w, path, op) {
            return false;
        }
        let c = &w.cons;
        if c.max_wrap > 0 && !wrap_ttl.is_some_and(|t| t <= c.max_wrap) {
            return false;
        }
        if c.min_wrap > 0 && !wrap_ttl.is_some_and(|t| t >= c.min_wrap) {
            return false;
        }
        if c.min_wrap > 0 && c.max_wrap > 0 && c.max_wrap < c.min_wrap {
            return false;
        }
        if !matches!(op, O::Read | O::Create | O::Update | O::Patch | O::Write) {
            return true;
        }
        let data: BTreeMap<String, &Value> = data.iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect();
        if c.required.iter().any(|r| !data.contains_key(r)) {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        if !c.denied.is_empty() {
            if c.denied.contains_key("*") {
                return false;
            }
            for (k, v) in &data {
                if let Some(list) = c.denied.get(k) {
                    if value_denied(list, v, is_policy_bearing(k)) {
                        return false;
                    }
                }
            }
        }
        let Some(allowed) = c.allowed.as_ref().filter(|a| !a.is_empty()) else { return true };
        let any = allowed.contains_key("*");
        if any && allowed.len() == 1 {
            return true;
        }
        for (k, v) in &data {
            match allowed.get(k) {
                None if !any => return false,
                None => {}
                Some(list) if !value_allowed(list, v, is_policy_bearing(k)) => return false,
                Some(_) => {}
            }
        }
        true
    }

    pub fn capabilities(&self, path: &str) -> Vec<&'static str> {
        if self.root {
            return vec!["root"];
        }
        let Some(w) = self.resolve(path) else { return vec!["deny"] };
        if w.caps & DENY != 0 {
            return vec!["deny"];
        }
        let mut out: BTreeSet<&'static str> = NAMES.iter().filter(|(_, b)| w.caps & b != 0).map(|(n, _)| *n).collect();
        if requires_sudo(path) && w.caps & SUDO == 0 {
            out.clear();
        }
        if out.is_empty() {
            return vec!["deny"];
        }
        out.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Operation as O;
    use serde_json::json;
    use std::sync::Arc;

    fn acl(texts: &[&str]) -> Acl {
        Acl::new(false, texts.iter().enumerate().map(|(i, t)| Arc::new(Policy::parse(&format!("p{i}"), t).unwrap())).collect())
    }

    #[test]
    fn basic_and_glob() {
        let a = acl(&[r#"path "secret/data/app/*" { capabilities = ["read","list"] }"#]);
        assert!(a.allows("secret/data/app/db", O::Read));
        assert!(a.allows("secret/data/app/", O::List));
        assert!(!a.allows("secret/data/app/db", O::Update));
        assert!(!a.allows("secret/data/other", O::Read));
        assert!(!a.allows("secret/data/app", O::Read), "glob 'app/*' must not match 'app'");
    }

    #[test]
    fn exact_and_plus() {
        let a = acl(&[r#"
path "secret/+/x" { capabilities = ["read"] }
path "secret/a/x" { capabilities = ["update"] }
"#]);
        assert!(a.allows("secret/b/x", O::Read));
        assert!(!a.allows("secret/b/x/y", O::Read));
        assert!(a.allows("secret/a/x", O::Update));
        assert!(!a.allows("secret/a/x", O::Read), "exact rule is more specific than '+'");
    }

    #[test]
    fn specific_deny_beats_broad_allow_but_not_reverse() {
        let a = acl(&[r#"
path "secret/*" { capabilities = ["read","create","update","delete","list"] }
path "secret/private/*" { capabilities = ["deny"] }
"#]);
        assert!(a.allows("secret/pub", O::Read));
        assert!(!a.allows("secret/private/k", O::Read));
        let b = acl(&[r#"
path "secret/*" { capabilities = ["deny"] }
path "secret/ok/*" { capabilities = ["read"] }
"#]);
        assert!(b.allows("secret/ok/k", O::Read));
        assert!(!b.allows("secret/no", O::Read));
    }

    #[test]
    fn union_across_policies_and_equal_specificity_deny() {
        let a = acl(&[r#"path "a/b" { capabilities = ["read"] }"#, r#"path "a/b" { capabilities = ["update"] }"#]);
        assert!(a.allows("a/b", O::Read) && a.allows("a/b", O::Update) && !a.allows("a/b", O::Delete));
        let d = acl(&[r#"path "a/b" { capabilities = ["read"] }"#, r#"path "a/b" { capabilities = ["deny"] }"#]);
        assert!(!d.allows("a/b", O::Read));
    }

    #[test]
    fn sudo_protected_paths() {
        let a = acl(&[r#"path "sys/*" { capabilities = ["read","update","create","delete"] }"#]);
        assert!(!a.allows("sys/seal", O::Update));
        let b = acl(&[r#"path "sys/*" { capabilities = ["update","sudo"] }"#]);
        assert!(b.allows("sys/seal", O::Update));
        assert!(b.allows("sys/mounts/transit", O::Update));
    }

    #[test]
    fn root_allows_everything() {
        assert!(Acl::new(true, vec![]).allows("sys/seal", O::Update));
    }

    #[test]
    fn rejects_bad_policies() {
        for bad in [
            r#"path "a" { capabilities = ["bogus"] }"#,
            r#"path "a*b" { capabilities = ["read"] }"#,
            r#"path "a" { capabilities = ["read"], extra = 1 }"#,
            r#"path "a" { capabilities = [] }"#,
            r#"foo "a" { }"#,
            r#"path "a" { capabilities = [ "#,
        ] {
            assert!(Policy::parse("t", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn partial_segment_glob() {
        let a = acl(&[r#"path "secret/data/app*" { capabilities = ["read"] }"#]);
        assert!(a.allows("secret/data/app", O::Read));
        assert!(a.allows("secret/data/application/x", O::Read));
        assert!(!a.allows("secret/data/ap", O::Read));
    }

    #[test]
    fn default_policy_parses() {
        Policy::parse("default", DEFAULT_POLICY).unwrap();
    }

    fn data(v: serde_json::Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn trailing_slash_cannot_bypass_an_explicit_deny() {
        let a = acl(&[r#"
path "sys/mounts/*" { capabilities = ["create","read","update","delete","list","sudo"] }
path "sys/mounts/protected" { capabilities = ["deny"] }
"#]);
        assert!(!a.allows("sys/mounts/protected", O::Delete));
        assert!(!a.allows("sys/mounts/protected/", O::Delete), "slash form must be denied too");
        assert!(a.allows("sys/mounts/other/", O::Delete));
        assert!(a.allows("sys/mounts/other", O::Delete));
        // And the reverse: a deny written with a slash fires without one.
        let b = acl(&[r#"
path "secret/*" { capabilities = ["read","list"] }
path "secret/private/" { capabilities = ["deny"] }
"#]);
        assert!(!b.allows("secret/private", O::Read));
        assert!(!b.allows("secret/private/", O::List));
        assert!(b.allows("secret/private2", O::Read));
        assert_eq!(a.capabilities("sys/mounts/protected/"), vec!["deny"]);
    }

    #[test]
    fn slash_deny_does_not_override_a_more_specific_allow() {
        // `secret/*` deny must not swallow LIST of an explicitly allowed subtree.
        let a = acl(&[r#"
path "secret/*" { capabilities = ["deny"] }
path "secret/ok/*" { capabilities = ["read","list"] }
"#]);
        assert!(a.allows("secret/ok/", O::List));
        assert!(a.allows("secret/ok/x", O::Read));
        assert!(!a.allows("secret/no/", O::List));
    }

    #[test]
    fn patch_is_its_own_capability() {
        let a = acl(&[r#"path "kv/data/*" { capabilities = ["update"] }"#]);
        assert!(!a.allows("kv/data/x", O::Patch));
        let b = acl(&[r#"path "kv/data/*" { capabilities = ["patch"] }"#]);
        assert!(b.allows("kv/data/x", O::Patch) && !b.allows("kv/data/x", O::Update));
    }

    #[test]
    fn allowed_parameters() {
        let a = acl(&[r#"
path "app/cfg" {
  capabilities = ["update"]
  allowed_parameters = { "color" = ["red", "bl*"], "size" = [] }
}"#]);
        let no = Map::new();
        assert!(a.check("app/cfg", O::Update, &no, None), "no data -> allowed");
        assert!(a.check("app/cfg", O::Update, &data(json!({"color": "red"})), None));
        assert!(a.check("app/cfg", O::Update, &data(json!({"color": "blue", "size": 42})), None));
        assert!(!a.check("app/cfg", O::Update, &data(json!({"color": "green"})), None));
        assert!(!a.check("app/cfg", O::Update, &data(json!({"other": "x"})), None), "unlisted parameter");
        assert!(a.check("app/cfg", O::Update, &data(json!({"COLOR": "red"})), None), "parameter names are case-insensitive");
        let star = acl(&[r#"path "app/cfg" {
capabilities = ["update"]
allowed_parameters = { "*" = [] }
}"#]);
        assert!(star.check("app/cfg", O::Update, &data(json!({"anything": 1})), None));
        let mixed = acl(&[r#"path "app/cfg" {
capabilities = ["update"]
allowed_parameters = { "a" = ["1"], "*" = [] }
}"#]);
        assert!(mixed.check("app/cfg", O::Update, &data(json!({"zzz": 1, "a": "1"})), None));
        assert!(!mixed.check("app/cfg", O::Update, &data(json!({"a": "2"})), None));
    }

    #[test]
    fn denied_and_required_parameters() {
        let a = acl(&[r#"
path "app/cfg" {
  capabilities = ["update", "read"]
  denied_parameters = { "admin" = [], "mode" = ["debug", "trace*"] }
  required_parameters = ["owner"]
}"#]);
        assert!(!a.check("app/cfg", O::Update, &data(json!({"x": 1})), None), "owner is required");
        assert!(a.check("app/cfg", O::Update, &data(json!({"owner": "me"})), None));
        assert!(!a.check("app/cfg", O::Update, &data(json!({"owner": "me", "admin": false})), None), "empty list denies any value");
        assert!(!a.check("app/cfg", O::Update, &data(json!({"owner": "me", "mode": "debug"})), None));
        assert!(!a.check("app/cfg", O::Update, &data(json!({"owner": "me", "mode": "tracer"})), None));
        assert!(a.check("app/cfg", O::Update, &data(json!({"owner": "me", "mode": "prod"})), None));
        let all = acl(&[r#"path "app/x" {
capabilities = ["update"]
denied_parameters = { "*" = [] }
}"#]);
        assert!(all.check("app/x", O::Update, &Map::new(), None));
        assert!(!all.check("app/x", O::Update, &data(json!({"a": 1})), None));
        // Delete/List carry no parameters, so constraints do not apply.
        let d = acl(&[r#"path "app/x" {
capabilities = ["delete"]
required_parameters = ["z"]
}"#]);
        assert!(d.check("app/x", O::Delete, &Map::new(), None));
    }

    #[test]
    fn denied_values_inside_lists_and_comma_strings_and_policy_names() {
        let a = acl(&[r#"
path "auth/token/create" {
  capabilities = ["update"]
  denied_parameters = { "policies" = ["root", "admin*"], "tags" = ["bad"] }
}"#]);
        let t = |v: serde_json::Value| a.check("auth/token/create", O::Update, &data(v), None);
        assert!(t(json!({"policies": ["app"]})));
        assert!(!t(json!({"policies": ["app", "root"]})), "any element in a list");
        assert!(!t(json!({"policies": "default,root"})), "comma-separated string");
        assert!(!t(json!({"policies": "Root"})), "policy names are case-folded");
        assert!(!t(json!({"policies": [" ROOT "]})), "and trimmed");
        assert!(!t(json!({"policies": "administrators"})), "globs apply");
        assert!(!t(json!({"tags": "x, bad"})), "comma strings are split for denied checks on any parameter");
        assert!(t(json!({"tags": ["fine"]})));
    }

    #[test]
    fn allowed_policy_lists_require_every_element() {
        let a = acl(&[r#"
path "auth/token/create" {
capabilities = ["update"]
allowed_parameters = { "policies" = ["app", "reader"] }
}"#]);
        let t = |v: serde_json::Value| a.check("auth/token/create", O::Update, &data(v), None);
        assert!(t(json!({"policies": ["app"]})));
        assert!(t(json!({"policies": ["App", "reader"]})));
        assert!(t(json!({"policies": "app,reader"})));
        assert!(!t(json!({"policies": ["app", "root"]})));
        assert!(!t(json!({"policies": "app,root"})));
        assert!(!t(json!({"policies": []})), "an empty list is not blanket permission");
    }

    #[test]
    fn wrapping_ttl_bounds() {
        let a = acl(&[r#"path "kv/data/s" {
capabilities = ["read"]
min_wrapping_ttl = "10s"
max_wrapping_ttl = "5m"
}"#]);
        let no = Map::new();
        assert!(!a.check("kv/data/s", O::Read, &no, None), "wrapping is mandatory");
        assert!(!a.check("kv/data/s", O::Read, &no, Some(5)));
        assert!(a.check("kv/data/s", O::Read, &no, Some(60)));
        assert!(!a.check("kv/data/s", O::Read, &no, Some(301)));
        assert!(Policy::parse("x", r#"path "a" {
capabilities = ["read"]
min_wrapping_ttl = 100
max_wrapping_ttl = 10
}"#).is_err());
        assert!(Policy::parse("x", r#"path "a" {
capabilities = ["read"]
min_wrapping_ttl = "forever"
}"#).is_err());
    }

    #[test]
    fn equal_specificity_rules_merge_constraints_conservatively() {
        let a = acl(&[
            r#"path "m/x" {
capabilities = ["update"]
allowed_parameters = { "a" = ["1"] }
}"#,
            r#"path "m/x" {
capabilities = ["update"]
allowed_parameters = { "a" = ["2"] }
denied_parameters = { "b" = [] }
}"#,
        ]);
        assert!(a.check("m/x", O::Update, &data(json!({"a": "1"})), None));
        assert!(a.check("m/x", O::Update, &data(json!({"a": "2"})), None), "allowed lists union");
        assert!(!a.check("m/x", O::Update, &data(json!({"a": "3"})), None));
        assert!(!a.check("m/x", O::Update, &data(json!({"b": 1})), None), "denied from either rule applies");
        // A constrained rule plus an unconstrained peer of equal specificity stays constrained.
        let b = acl(&[
            r#"path "m/y" { capabilities = ["update"] }"#,
            "path \"m/y\" {\n capabilities = [\"read\"]\n denied_parameters = { \"z\" = [] }\n}",
        ]);
        assert!(!b.check("m/y", O::Update, &data(json!({"z": 1})), None));
    }

    #[test]
    fn constraints_in_json_policies_and_rejected_on_deny() {
        let p = r#"{"path": {"a/b": {"capabilities": ["update"], "allowed_parameters": {"k": ["v"]}, "required_parameters": ["k"]}}}"#;
        let a = Acl::new(false, vec![Arc::new(Policy::parse("j", p).unwrap())]);
        assert!(a.check("a/b", O::Update, &data(json!({"k": "v"})), None));
        assert!(!a.check("a/b", O::Update, &data(json!({"k": "w"})), None));
        assert!(Policy::parse("x", r#"path "a" {
capabilities = ["deny"]
required_parameters = ["z"]
}"#).is_err());
        assert!(Policy::parse("x", r#"path "a" {
capabilities = ["read"]
allowed_parameters = ["a"]
}"#).is_err());
        assert!(Policy::parse("x", r#"path "a" {
capabilities = ["read"]
allowed_parameters = { "a" = "b" }
}"#).is_err());
    }

    #[test]
    fn sudo_paths_ignore_trailing_slash() {
        assert!(requires_sudo("sys/seal") && requires_sudo("sys/seal/") && requires_sudo("sys/rekey/init") && requires_sudo("sys/audit/file"));
        assert!(!requires_sudo("sys/policies/acl/x"));
    }
}
