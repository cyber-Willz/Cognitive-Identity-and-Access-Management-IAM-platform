//! Parser-differential check: for each recorded nginx answer (JSON lines from
//! `tools/nginx_parser_corpus.py`) print whether the real server processed the request
//! and whether `inspect_request` recognised it. A row where nginx served the request
//! but the detector did not is an evasion path.
use nsm::detect::http_campaign::inspect_request;

fn main() {
    let (mut miss, mut ok, mut rejected_seen) = (0, 0, 0);
    println!("{:<40} {:<28} {:<14} {}", "case", "nginx", "detector", "verdict");
    for l in std::io::stdin().lines().map_while(Result::ok) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&l) else { continue };
        let name = v["name"].as_str().unwrap_or("?");
        let nginx = v["nginx"].as_str().unwrap_or("?");
        let hex = v["hex"].as_str().unwrap_or("");
        let raw: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
        // processed = nginx produced a normal answer (served or a method/auth style status), not a parse failure
        let processed = nginx.starts_with("0.9-body")
            || ["200", "404", "405", "403", "301", "302", "304"].iter().any(|c| nginx.contains(&format!(" {c} ")));
        let seen = inspect_request(&raw);
        let det = match &seen {
            Some(r) => format!("seen c={} s={}", r.classes, r.smuggling.unwrap_or("-")),
            None => "NOT SEEN".to_string(),
        };
        let verdict = match (processed, seen.is_some()) {
            (true, false) => { miss += 1; "EVASION: server processed it, detector blind" }
            (true, true) => { ok += 1; "ok" }
            (false, true) => { rejected_seen += 1; "ok (server rejects; detector still sees it)" }
            (false, false) => "ok (rejected by both)",
        };
        println!("{name:<40} {:<28} {det:<14} {verdict}", &nginx[..nginx.len().min(27)]);
    }
    println!("\nprocessed by nginx and seen by detector: {ok}; processed but MISSED: {miss}; rejected by nginx but still seen: {rejected_seen}");
}
