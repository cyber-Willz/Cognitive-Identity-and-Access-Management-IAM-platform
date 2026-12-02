//! Minimal IEEE 802.11 / radiotap parser for the wireless-intrusion lane.
//!
//! `nsm` was Ethernet/IP-only, so everything below the IP layer on a Wi-Fi
//! network (deauthentication, rogue access points, WEP injection) was
//! invisible to it. This module turns a monitor-mode capture (radiotap +
//! 802.11, Linux `AF_PACKET` on a monitor interface) into [`WifiFrame`]s for
//! [`crate::detect::wifi_attack`]. It is a bounds-checked, allocation-light
//! parser, not a full dissector: it extracts only what the detectors need.
//!
//! Also here: [`pseudo_ip`] (alerts and the correlation lane are keyed by
//! `IpAddr`, radios have MACs) and the [`fixtures`] frame builders used by the
//! unit tests and `attack_sim`. The builders only assemble byte buffers; there
//! is no radio or injection code anywhere in this crate.

use crate::detect::bounded::fnv64;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

pub type Mac = [u8; 6];
pub const BROADCAST: Mac = [0xff; 6];

pub fn mac_str(m: &Mac) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

/// `aa:bb:cc:dd:ee:ff` (or `-` separated) -> MAC.
pub fn parse_mac(s: &str) -> Option<Mac> {
    let mut out = [0u8; 6];
    let mut it = s.trim().split(|c| c == ':' || c == '-');
    for b in out.iter_mut() {
        *b = u8::from_str_radix(it.next()?, 16).ok()?;
    }
    if it.next().is_some() {
        return None;
    }
    Some(out)
}

/// Deterministic stand-in address for a radio entity (ULA `fd77:7769:6669::/48`
/// + the 48-bit MAC), so wireless alerts can be keyed in the IP-based
/// correlation lane. Never routable; never a ban target (alerts carry
/// `victim_only`).
pub fn pseudo_ip(m: &Mac) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(
        0xfd77, 0x7769, 0x6669, 0, 0, u16::from_be_bytes([m[0], m[1]]), u16::from_be_bytes([m[2], m[3]]), u16::from_be_bytes([m[4], m[5]]),
    ))
}

/// Ordered weakest -> strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Security {
    Open,
    Wep,
    Wpa,
    Wpa2,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Beacon { ssid: Vec<u8>, channel: Option<u8>, security: Security, interval: u16 },
    ProbeResp { ssid: Vec<u8>, channel: Option<u8>, security: Security },
    ProbeReq { ssid: Vec<u8> },
    Auth { algo: u16, seq: u16, status: u16 },
    AssocReq { ssid: Vec<u8>, capability: u16, listen_interval: u16 },
    Deauth { reason: u16 },
    Disassoc { reason: u16 },
    Data {
        protected: bool,
        /// Present for legacy WEP (no ExtIV bit): the 3-byte IV.
        wep_iv: Option<[u8; 3]>,
        null: bool,
        /// 1..=4 for an EAPOL-Key message of the 4-way handshake.
        eapol_msg: Option<u8>,
        body_hash: u64,
        body_len: usize,
    },
    Other,
}

#[derive(Debug, Clone)]
pub struct WifiFrame {
    pub ts: Duration,
    pub rssi: Option<i8>,
    pub kind: Kind,
    pub duration: u16,
    pub retry: bool,
    pub addr1: Mac,
    pub addr2: Mac,
    pub bssid: Mac,
    /// Transmitter / destination as the frame claims them.
    pub src: Mac,
    pub dst: Mac,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?]))
}

fn mac_at(b: &[u8], o: usize) -> Option<Mac> {
    b.get(o..o + 6)?.try_into().ok()
}

/// (ssid, channel, has_rsn, has_wpa_vendor) from a tagged-parameter blob.
fn parse_tags(mut t: &[u8]) -> (Vec<u8>, Option<u8>, bool, bool) {
    let (mut ssid, mut chan, mut rsn, mut wpa) = (Vec::new(), None, false, false);
    while t.len() >= 2 {
        let (id, len) = (t[0], t[1] as usize);
        let Some(v) = t.get(2..2 + len) else { break };
        match id {
            0 => ssid = v.to_vec(),
            3 if len == 1 => chan = Some(v[0]),
            48 => rsn = true,
            221 if v.len() >= 4 && v[..4] == [0x00, 0x50, 0xf2, 0x01] => wpa = true,
            _ => {}
        }
        t = &t[2 + len..];
    }
    (ssid, chan, rsn, wpa)
}

fn security(cap: u16, rsn: bool, wpa: bool) -> Security {
    if rsn {
        Security::Wpa2
    } else if wpa {
        Security::Wpa
    } else if cap & 0x0010 != 0 {
        Security::Wep
    } else {
        Security::Open
    }
}

/// Parses a radiotap-prefixed capture buffer.
pub fn parse_radiotap_frame(buf: &[u8], ts: Duration) -> Option<WifiFrame> {
    if buf.len() < 8 || buf[0] != 0 {
        return None;
    }
    let rt_len = rd16(buf, 2)? as usize;
    if rt_len < 8 || rt_len > buf.len() {
        return None;
    }
    // present words: follow the extension chain (bit 31)
    let mut off = 4;
    let first = u32::from_le_bytes(buf.get(4..8)?.try_into().ok()?);
    let mut word = first;
    while word & 0x8000_0000 != 0 {
        off += 4;
        word = u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?);
    }
    let mut p = off + 4;
    let (mut flags, mut rssi) = (0u8, None);
    // fields 0..=5 in order, each aligned to its size
    for bit in 0..=5u32 {
        if first & (1 << bit) == 0 {
            continue;
        }
        let (size, align) = match bit {
            0 => (8, 8),
            1 | 2 | 5 => (1, 1),
            3 => (4, 2),
            4 => (2, 2),
            _ => unreachable!(),
        };
        p = (p + align - 1) / align * align;
        let v = buf.get(p..p + size)?;
        match bit {
            1 => flags = v[0],
            5 => rssi = Some(v[0] as i8),
            _ => {}
        }
        p += size;
    }
    parse_80211(&buf[rt_len..], ts, rssi, flags & 0x10 != 0)
}

/// Parses a bare 802.11 frame (`has_fcs`: strip the trailing 4-byte FCS).
pub fn parse_80211(buf: &[u8], ts: Duration, rssi: Option<i8>, has_fcs: bool) -> Option<WifiFrame> {
    let buf = if has_fcs { buf.get(..buf.len().checked_sub(4)?)? } else { buf };
    let (fc0, fc1) = (*buf.first()?, *buf.get(1)?);
    if fc0 & 0x03 != 0 {
        return None; // unknown protocol version
    }
    let (ftype, sub) = ((fc0 >> 2) & 3, fc0 >> 4);
    let (to_ds, from_ds) = (fc1 & 1 != 0, fc1 & 2 != 0);
    let duration = rd16(buf, 2)?;
    let retry = fc1 & 0x08 != 0;
    let protected = fc1 & 0x40 != 0;
    let addr1 = mac_at(buf, 4)?;
    let addr2 = mac_at(buf, 10).unwrap_or([0; 6]);
    let addr3 = mac_at(buf, 16).unwrap_or([0; 6]);
    let mk = |kind, bssid, src, dst| WifiFrame { ts, rssi, kind, duration, retry, addr1, addr2, bssid, src, dst };

    match ftype {
        0 => {
            let body = buf.get(24..)?;
            let kind = match sub {
                8 | 5 => {
                    if body.len() < 12 {
                        return None;
                    }
                    let (cap, interval) = (rd16(body, 10)?, rd16(body, 8)?);
                    let (ssid, channel, rsn, wpa) = parse_tags(&body[12..]);
                    let security = security(cap, rsn, wpa);
                    if sub == 8 {
                        Kind::Beacon { ssid, channel, security, interval }
                    } else {
                        Kind::ProbeResp { ssid, channel, security }
                    }
                }
                4 => Kind::ProbeReq { ssid: parse_tags(body).0 },
                11 => Kind::Auth { algo: rd16(body, 0)?, seq: rd16(body, 2)?, status: rd16(body, 4).unwrap_or(0) },
                0 | 2 => {
                    let off = if sub == 2 { 10 } else { 4 }; // reassoc carries the current-AP address
                    Kind::AssocReq { ssid: parse_tags(body.get(off..)?).0, capability: rd16(body, 0)?, listen_interval: rd16(body, 2)? }
                }
                12 => Kind::Deauth { reason: rd16(body, 0)? },
                10 => Kind::Disassoc { reason: rd16(body, 0)? },
                _ => Kind::Other,
            };
            Some(mk(kind, addr3, addr2, addr1))
        }
        2 => {
            let (bssid, src, dst) = match (to_ds, from_ds) {
                (false, false) => (addr3, addr2, addr1),
                (true, false) => (addr1, addr2, addr3),
                (false, true) => (addr2, addr3, addr1),
                (true, true) => (addr1, mac_at(buf, 24)?, addr3),
            };
            let qos = sub & 8 != 0;
            let mut hdr = 24 + if to_ds && from_ds { 6 } else { 0 } + if qos { 2 } else { 0 };
            if qos && fc1 & 0x80 != 0 {
                hdr += 4; // HT control
            }
            let null = sub & 4 != 0;
            let body = buf.get(hdr..).unwrap_or(&[]);
            let (mut wep_iv, mut eapol_msg) = (None, None);
            if protected && body.len() >= 4 && body[3] & 0x20 == 0 {
                wep_iv = Some([body[0], body[1], body[2]]);
            }
            if !protected && body.len() >= 8 + 4 + 5 && body[..8] == [0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e] && body[9] == 3 {
                let ki = u16::from_be_bytes([body[13], body[14]]);
                let (install, ack, mic, secure) = (ki & 0x40 != 0, ki & 0x80 != 0, ki & 0x100 != 0, ki & 0x200 != 0);
                eapol_msg = match (ack, mic, install, secure) {
                    (true, false, _, _) => Some(1),
                    (false, true, _, false) => Some(2),
                    (true, true, true, _) => Some(3),
                    (false, true, _, true) => Some(4),
                    _ => None,
                };
            }
            Some(mk(Kind::Data { protected, wep_iv, null, eapol_msg, body_hash: fnv64(body), body_len: body.len() }, bssid, src, dst))
        }
        _ => None, // control frames carry too little for these detectors
    }
}

/// Byte-buffer builders for tests and `attack_sim`. They assemble frames that
/// are *fed to the detector*; nothing here touches a radio.
pub mod fixtures {
    use super::*;

    pub fn mgmt(subtype: u8, da: Mac, sa: Mac, bssid: Mac, duration: u16, body: &[u8]) -> Vec<u8> {
        let mut f = vec![subtype << 4, 0];
        f.extend_from_slice(&duration.to_le_bytes());
        f.extend_from_slice(&da);
        f.extend_from_slice(&sa);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(body);
        f
    }

    fn tags(ssid: &[u8], channel: u8, rsn: bool, wpa: bool) -> Vec<u8> {
        let mut t = vec![0, ssid.len() as u8];
        t.extend_from_slice(ssid);
        t.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8b, 0x96, 3, 1, channel]);
        if rsn {
            t.extend_from_slice(&[48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0]);
        }
        if wpa {
            t.extend_from_slice(&[221, 6, 0x00, 0x50, 0xf2, 1, 1, 0]);
        }
        t
    }

    /// Beacon (`subtype` 8) or probe response (5).
    pub fn beacon_like(subtype: u8, da: Mac, bssid: Mac, ssid: &[u8], channel: u8, sec: Security) -> Vec<u8> {
        let cap: u16 = 0x0401 | if sec == Security::Wep { 0x0010 } else { 0 } | if sec >= Security::Wpa { 0x0010 } else { 0 };
        let mut body = vec![0u8; 8];
        body.extend_from_slice(&100u16.to_le_bytes());
        body.extend_from_slice(&cap.to_le_bytes());
        body.extend_from_slice(&tags(ssid, channel, sec == Security::Wpa2, sec == Security::Wpa));
        mgmt(subtype, da, bssid, bssid, 0, &body)
    }

    pub fn probe_req(sa: Mac, ssid: &[u8]) -> Vec<u8> {
        mgmt(4, BROADCAST, sa, BROADCAST, 0, &tags(ssid, 6, false, false))
    }

    pub fn deauth(da: Mac, sa: Mac, bssid: Mac, duration: u16, reason: u16) -> Vec<u8> {
        mgmt(12, da, sa, bssid, duration, &reason.to_le_bytes())
    }

    pub fn auth_req(sa: Mac, bssid: Mac) -> Vec<u8> {
        mgmt(11, bssid, sa, bssid, 314, &[0, 0, 1, 0, 0, 0])
    }

    pub fn assoc_req(sa: Mac, bssid: Mac, ssid: &[u8], capability: u16, listen: u16) -> Vec<u8> {
        let mut b = capability.to_le_bytes().to_vec();
        b.extend_from_slice(&listen.to_le_bytes());
        b.extend_from_slice(&tags(ssid, 6, false, false));
        mgmt(0, bssid, sa, bssid, 314, &b)
    }

    /// To-DS data frame (client -> AP). `wep_iv`: legacy WEP IV; else plain.
    pub fn data_to_ap(sa: Mac, bssid: Mac, dst: Mac, wep_iv: Option<[u8; 3]>, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0x08, 0x01 | if wep_iv.is_some() { 0x40 } else { 0 }, 0, 0];
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&sa);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&[0, 0]);
        if let Some(iv) = wep_iv {
            f.extend_from_slice(&[iv[0], iv[1], iv[2], 0x00]); // key id 0, no ExtIV
        }
        f.extend_from_slice(body);
        f
    }

    /// From-DS EAPOL-Key frame (AP -> client) of message `msg` (1 or 3).
    pub fn eapol_from_ap(bssid: Mac, sta: Mac, msg: u8) -> Vec<u8> {
        let mut f = vec![0x08, 0x02, 0, 0];
        f.extend_from_slice(&sta);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e, 2, 3, 0, 95, 2]);
        let ki: u16 = if msg == 1 { 0x008a } else { 0x13ca };
        f.extend_from_slice(&ki.to_be_bytes());
        f.extend_from_slice(&[0u8; 8]);
        f
    }

    /// Wrap a bare 802.11 frame in a minimal radiotap header carrying flags
    /// (no FCS) and one antenna-signal byte.
    pub fn radiotap(frame: &[u8], rssi: i8) -> Vec<u8> {
        // present = flags(bit1) | antsignal(bit5); len 10: hdr 8 + flags 1 + signal 1
        let mut f = vec![0, 0, 10, 0, 0x22, 0, 0, 0, 0x00, rssi as u8];
        f.extend_from_slice(frame);
        f
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    const AP: Mac = [0x02, 0, 0, 0, 0, 1];
    const STA: Mac = [0x02, 0, 0, 0, 0, 2];
    fn t() -> Duration {
        Duration::from_secs(1)
    }

    #[test]
    fn parses_beacon_security_and_channel() {
        for (sec, want) in [(Security::Open, Security::Open), (Security::Wep, Security::Wep), (Security::Wpa, Security::Wpa), (Security::Wpa2, Security::Wpa2)] {
            let f = parse_80211(&beacon_like(8, BROADCAST, AP, b"corp", 11, sec), t(), None, false).unwrap();
            match f.kind {
                Kind::Beacon { ssid, channel, security, .. } => {
                    assert_eq!((ssid.as_slice(), channel, security), (&b"corp"[..], Some(11), want));
                }
                k => panic!("{k:?}"),
            }
            assert_eq!(f.bssid, AP);
        }
    }

    #[test]
    fn parses_radiotap_rssi_and_deauth() {
        let raw = radiotap(&deauth(STA, AP, AP, 314, 7), -42);
        let f = parse_radiotap_frame(&raw, t()).unwrap();
        assert_eq!(f.rssi, Some(-42));
        assert_eq!(f.kind, Kind::Deauth { reason: 7 });
        assert_eq!((f.src, f.dst, f.bssid, f.duration), (AP, STA, AP, 314));
    }

    #[test]
    fn data_frames_wep_and_eapol() {
        let w = parse_80211(&data_to_ap(STA, AP, BROADCAST, Some([1, 2, 3]), b"xxxxxxxx"), t(), None, false).unwrap();
        assert!(matches!(w.kind, Kind::Data { wep_iv: Some([1, 2, 3]), protected: true, .. }));
        assert_eq!((w.bssid, w.src, w.dst), (AP, STA, BROADCAST));
        let e1 = parse_80211(&eapol_from_ap(AP, STA, 1), t(), None, false).unwrap();
        let e3 = parse_80211(&eapol_from_ap(AP, STA, 3), t(), None, false).unwrap();
        assert!(matches!(e1.kind, Kind::Data { eapol_msg: Some(1), .. }));
        assert!(matches!(e3.kind, Kind::Data { eapol_msg: Some(3), .. }));
    }

    #[test]
    fn auth_and_assoc() {
        let a = parse_80211(&auth_req(STA, AP), t(), None, false).unwrap();
        assert_eq!(a.kind, Kind::Auth { algo: 0, seq: 1, status: 0 });
        let r = parse_80211(&assoc_req(STA, AP, b"corp", 0x0431, 100), t(), None, false).unwrap();
        assert_eq!(r.kind, Kind::AssocReq { ssid: b"corp".to_vec(), capability: 0x0431, listen_interval: 100 });
    }

    #[test]
    fn mac_parsing() {
        assert_eq!(parse_mac("02:00:00:00:00:0A"), Some([2, 0, 0, 0, 0, 10]));
        assert_eq!(parse_mac("02-00-00-00-00-0a"), Some([2, 0, 0, 0, 0, 10]));
        assert!(parse_mac("02:00:00:00:00").is_none() && parse_mac("zz:00:00:00:00:00").is_none() && parse_mac("1:2:3:4:5:6:7").is_none());
    }

    #[test]
    fn garbage_never_panics() {
        for n in 0..200usize {
            let junk: Vec<u8> = (0..n).map(|i| (i * 37 + n) as u8).collect();
            let _ = parse_radiotap_frame(&junk, t());
            let _ = parse_80211(&junk, t(), None, true);
            let _ = parse_80211(&junk, t(), None, false);
        }
        assert!(parse_80211(&[0x0c, 0], t(), None, false).is_none());
    }
}
