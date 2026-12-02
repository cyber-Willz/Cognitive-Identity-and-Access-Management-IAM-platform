//! Lock-free operational counters, exposed as JSON or Prometheus text.
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub permission_denied: AtomicU64,
    pub unauthenticated: AtomicU64,
    pub errors: AtomicU64,
    pub audit_failures: AtomicU64,
    pub wrapped_responses: AtomicU64,
    pub login_failures: AtomicU64,
}

impl Metrics {
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Value {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "requests_total": g(&self.requests),
            "permission_denied_total": g(&self.permission_denied),
            "unauthenticated_total": g(&self.unauthenticated),
            "errors_total": g(&self.errors),
            "audit_failures_total": g(&self.audit_failures),
            "wrapped_responses_total": g(&self.wrapped_responses),
            "login_failures_total": g(&self.login_failures),
        })
    }
}

/// Render a flat `{name: number}` snapshot in Prometheus exposition format.
pub fn render_prometheus(snapshot: &Value) -> String {
    let mut out = String::new();
    if let Value::Object(m) = snapshot {
        for (k, v) in m {
            if let Some(n) = v.as_u64() {
                out.push_str(&format!("# TYPE rbao_{k} counter\nrbao_{k} {n}\n"));
            } else if let Some(n) = v.as_i64() {
                out.push_str(&format!("# TYPE rbao_{k} gauge\nrbao_{k} {n}\n"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_renders() {
        let m = Metrics::default();
        Metrics::inc(&m.requests);
        Metrics::inc(&m.requests);
        let s = m.snapshot();
        assert_eq!(s["requests_total"], 2);
        let t = render_prometheus(&s);
        assert!(t.contains("rbao_requests_total 2") && t.contains("# TYPE rbao_audit_failures_total counter"));
    }
}
