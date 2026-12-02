use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn rfc3339(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

pub fn rfc3339_now_nanos() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn uuid() -> String {
    let b = rbao_crypto::random_bytes(16).expect("rng");
    let h = hex::encode(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Parse a duration given as integer seconds or a string such as `90`, `30s`,
/// `15m`, `12h`, `7d`, `2w`. Negative values are rejected.
pub fn parse_duration(v: &serde_json::Value) -> crate::Result<i64> {
    use crate::Error;
    let bad = || Error::BadRequest("invalid duration".into());
    match v {
        serde_json::Value::Number(n) => n.as_i64().filter(|x| *x >= 0).ok_or_else(bad),
        serde_json::Value::String(s) => {
            let s = s.trim();
            if let Ok(n) = s.parse::<i64>() {
                return if n >= 0 { Ok(n) } else { Err(bad()) };
            }
            if s.len() < 2 || !s.is_char_boundary(s.len() - 1) {
                return Err(bad());
            }
            let (num, unit) = s.split_at(s.len() - 1);
            let n: i64 = num.parse().map_err(|_| bad())?;
            let mult = match unit {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86400,
                "w" => 7 * 86400,
                _ => return Err(Error::BadRequest("invalid duration unit (use s, m, h, d, w)".into())),
            };
            n.checked_mul(mult).filter(|x| *x >= 0).ok_or_else(bad)
        }
        _ => Err(bad()),
    }
}

/// A parsed CIDR block (IPv4 or IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    addr: std::net::IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> crate::Result<Cidr> {
        use crate::Error;
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: std::net::IpAddr = a.parse().map_err(|_| Error::BadRequest(format!("invalid CIDR '{s}'")))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = match p {
            Some(p) => p.parse().map_err(|_| Error::BadRequest(format!("invalid CIDR '{s}'")))?,
            None => max,
        };
        if prefix > max {
            return Err(Error::BadRequest(format!("invalid CIDR '{s}'")));
        }
        Ok(Cidr { addr, prefix })
    }

    /// True if every address in `self` is also in `other`.
    pub fn is_subset_of(&self, other: &Cidr) -> bool {
        self.prefix >= other.prefix && other.contains(&self.addr)
    }

    pub fn contains(&self, ip: &std::net::IpAddr) -> bool {
        fn bits_match(a: &[u8], b: &[u8], prefix: u8) -> bool {
            let full = (prefix / 8) as usize;
            if a[..full] != b[..full] {
                return false;
            }
            let rem = prefix % 8;
            if rem == 0 {
                return true;
            }
            let mask = 0xFFu8 << (8 - rem);
            (a[full] & mask) == (b[full] & mask)
        }
        use std::net::IpAddr::{V4, V6};
        match (&self.addr, ip) {
            (V4(a), V4(b)) => bits_match(&a.octets(), &b.octets(), self.prefix),
            (V6(a), V6(b)) => bits_match(&a.octets(), &b.octets(), self.prefix),
            // IPv4-mapped IPv6 peers (::ffff:a.b.c.d) are matched against IPv4 blocks.
            (V4(a), V6(b)) => b.to_ipv4_mapped().is_some_and(|m| bits_match(&a.octets(), &m.octets(), self.prefix)),
            _ => false,
        }
    }
}

/// True if `remote` (an IP string) lies in any of `cidrs`. An empty list means "no binding".
pub fn ip_allowed(cidrs: &[String], remote: Option<&str>) -> bool {
    if cidrs.is_empty() {
        return true;
    }
    let Some(ip) = remote.and_then(|r| r.parse::<std::net::IpAddr>().ok()) else { return false };
    cidrs.iter().any(|c| Cidr::parse(c).is_ok_and(|c| c.contains(&ip)))
}

pub fn parse_cidr_list(list: &[String]) -> crate::Result<()> {
    for c in list {
        Cidr::parse(c)?;
    }
    Ok(())
}

/// Read a list of strings from a request field: a JSON array, or a comma-separated string.
pub fn str_list(d: &serde_json::Map<String, serde_json::Value>, k: &str) -> crate::Result<Option<Vec<String>>> {
    use crate::Error;
    use serde_json::Value;
    match d.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().map(|s| s.to_string()).ok_or_else(|| Error::BadRequest(format!("'{k}' must be a list of strings"))))
            .collect::<crate::Result<Vec<_>>>()
            .map(Some),
        Some(_) => Err(Error::BadRequest(format!("'{k}' must be a list of strings"))),
    }
}

/// Determine the real client address behind reverse proxies. `X-Forwarded-For`
/// is honoured only when the direct peer is itself a trusted proxy, and is
/// walked right-to-left skipping trusted hops, so a client cannot spoof its
/// address by sending its own header.
pub fn client_ip(peer: std::net::IpAddr, xff: Option<&str>, trusted: &[Cidr]) -> std::net::IpAddr {
    let is_trusted = |ip: &std::net::IpAddr| trusted.iter().any(|c| c.contains(ip));
    if !is_trusted(&peer) {
        return peer;
    }
    let Some(xff) = xff else { return peer };
    let mut current = peer;
    for hop in xff.split(',').rev() {
        match hop.trim().parse::<std::net::IpAddr>() {
            Ok(ip) => {
                current = ip;
                if !is_trusted(&ip) {
                    return ip;
                }
            }
            Err(_) => return current, // garbage in the chain: stop trusting further left
        }
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ip_resolution() {
        let trusted = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        // Untrusted peer: header ignored entirely (spoof attempt).
        assert_eq!(client_ip(ip("203.0.113.9"), Some("1.2.3.4"), &trusted), ip("203.0.113.9"));
        // Trusted proxy: rightmost untrusted hop wins; a spoofed left entry is ignored.
        assert_eq!(client_ip(ip("10.0.0.5"), Some("6.6.6.6, 198.51.100.7"), &trusted), ip("198.51.100.7"));
        assert_eq!(client_ip(ip("10.0.0.5"), Some("198.51.100.7, 10.0.0.9"), &trusted), ip("198.51.100.7"));
        assert_eq!(client_ip(ip("10.0.0.5"), None, &trusted), ip("10.0.0.5"));
        assert_eq!(client_ip(ip("10.0.0.5"), Some("garbage"), &trusted), ip("10.0.0.5"));
        assert_eq!(client_ip(ip("10.0.0.5"), Some("10.1.1.1, 10.2.2.2"), &trusted), ip("10.1.1.1"));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration(&serde_json::json!("90")).unwrap(), 90);
        assert_eq!(parse_duration(&serde_json::json!("2h")).unwrap(), 7200);
        assert_eq!(parse_duration(&serde_json::json!(5)).unwrap(), 5);
        for bad in [serde_json::json!("-1"), serde_json::json!("h"), serde_json::json!("5x"), serde_json::json!(-3), serde_json::json!(true), serde_json::json!("é")] {
            assert!(parse_duration(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cidr_matching() {
        let c = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(c.contains(&"10.1.200.9".parse().unwrap()));
        assert!(!c.contains(&"10.2.0.1".parse().unwrap()));
        assert!(Cidr::parse("10.1.2.3").unwrap().contains(&"10.1.2.3".parse().unwrap()));
        assert!(Cidr::parse("2001:db8::/32").unwrap().contains(&"2001:db8:1::1".parse().unwrap()));
        assert!(!Cidr::parse("2001:db8::/32").unwrap().contains(&"2001:db9::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/8").unwrap().contains(&"::ffff:10.9.9.9".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_err() && Cidr::parse("nope").is_err());
        assert!(ip_allowed(&[], None));
        assert!(!ip_allowed(&["10.0.0.0/8".into()], None));
        assert!(ip_allowed(&["10.0.0.0/8".into(), "192.168.0.0/16".into()], Some("192.168.5.5")));
        let odd = Cidr::parse("10.0.0.0/13").unwrap();
        assert!(odd.contains(&"10.7.255.255".parse().unwrap()) && !odd.contains(&"10.8.0.0".parse().unwrap()));
    }
}
