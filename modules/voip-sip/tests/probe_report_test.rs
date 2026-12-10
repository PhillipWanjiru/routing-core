//! What the probe prints. Everything it prints is meant to be pasted somewhere, so the property
//! under test is that none of it names a machine: not an address, not a hostname, not a path with a
//! username in it, not a credential. An earlier version printed the selected path of a completed
//! session with `{:?}` and named both addresses; the first real run found it.

use nat_traversal::ice::sdp::Skip;
use nat_traversal::ice::{CandidateType, IceRole, IceStats};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use voip_sip::nat::probe::http::ProbeEvent;
use voip_sip::nat::probe::is_anonymous_ip;
use voip_sip::nat::probe::report::{describe_status, redact_addresses, report, StatusThrottle};
use voip_sip::nat::session::{SelectedPath, SessionStatus, Snapshot};

fn path() -> SelectedPath {
    SelectedPath {
        local: "192.168.0.109:33626".parse().unwrap(),
        remote: "142.250.1.1:57646".parse().unwrap(),
        local_type: CandidateType::Host,
        remote_type: CandidateType::ServerReflexive,
    }
}
fn stats() -> IceStats {
    IceStats { datagrams: 38, not_stun: 20, requests: 17, answered: 17, responses: 1, ..Default::default() }
}
fn snap(status: SessionStatus, stats: IceStats) -> Snapshot {
    Snapshot { status, stats }
}

/// A real-looking SDP: real addresses, credentials and a fingerprint, as the browser sent them.
const REAL_ANSWER: &str = "v=0\r\no=- 1 1 IN IP4 192.168.0.109\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=audio 33626 UDP/TLS/RTP/SAVPF 0 8\r\n\
c=IN IP4 192.168.0.109\r\na=mid:0\r\na=ice-ufrag:Zq9fRealUfrag\r\na=ice-pwd:RealPasswordRealPassw0rd\r\n\
a=fingerprint:sha-256 12:34:56:78:9A:BC:DE:F0:12:34:56:78:9A:BC:DE:F0:12:34:56:78:9A:BC:DE:F0:12:34:56:78:9A:BC:DE:F0\r\n\
a=candidate:41c57a9a8ca56f11 1 UDP 2130706431 192.168.0.109 33626 typ host\r\na=candidate:2 1 UDP 1677729535 2606:4700:4700::1111 33626 typ srflx raddr 192.168.0.109 rport 33626\r\n";

/// Every kind of event, with something identifying in every field it has.
fn events() -> Vec<ProbeEvent> {
    vec![
        ProbeEvent::Offer {
            browser: "chrome".into(), candidates: 2, lite: false, trickle: true,
            skipped: vec![
                Skip::Transport("tcp".into()),
                Skip::Hostname("9f3a1c2e-1111-4222-8333-444455556666.local".into()),
                Skip::CandidateType("weird".into()),
                Skip::Component(256),
            ],
            saved: Some(PathBuf::from("/home/alice/secret-project/browser-fixtures/chrome-1.sdp")),
        },
        ProbeEvent::Answer { browser: "chrome".into(), sdp: REAL_ANSWER.into(), role: IceRole::Controlled, offered: 2 },
        ProbeEvent::Status { browser: "chrome".into(), snapshot: snap(SessionStatus::Checking, IceStats::default()) },
        ProbeEvent::Status { browser: "chrome".into(), snapshot: snap(SessionStatus::Completed(path()), stats()) },
        ProbeEvent::Status { browser: "chrome".into(), snapshot: snap(SessionStatus::Failed, stats()) },
        ProbeEvent::Closed { browser: "chrome".into(), last: snap(SessionStatus::Completed(path()), stats()) },
        ProbeEvent::Closed { browser: "chrome".into(), last: snap(SessionStatus::Failed, IceStats { datagrams: 3, requests: 3, unauthorized: 3, ..Default::default() }) },
        ProbeEvent::Refused {
            status: 400,
            reason: "cannot parse the SDP: Malformed(\"c=IN IP4 192.168.0.109\") near [2606:4700:4700::1111]:443 and fe80::1ff:fe23:4567%wlan0".into(),
        },
    ]
}

#[test]
fn nothing_the_probe_prints_names_a_machine() {
    let mut all = Vec::new();
    for e in events() {
        all.extend(report(&e));
    }
    let text = all.join("\n");
    for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '[' | ']' | '%'))) {
        let bare = token.split('%').next().unwrap_or(token);
        let ip = bare.parse::<IpAddr>().ok().or_else(|| bare.parse::<SocketAddr>().ok().map(|a| a.ip()));
        if let Some(ip) = ip {
            assert!(is_anonymous_ip(ip), "an address was printed: {ip}\n{text}");
        }
    }
    for secret in [
        "192.168.0.109", "142.250.1.1", "2606:4700", "fe80::", "wlan0", "9f3a1c2e", "alice", "/home", "secret-project",
        "Zq9fRealUfrag", "RealPasswordRealPassw0rd", "12:34:56:78",
    ] {
        assert!(!text.contains(secret), "{secret:?} was printed:\n{text}");
    }    // A foundation that is a hash of an address names the address as surely as the address does: this
    // project's own is `wire_foundation("Host-<address>")`, and the printed answer once carried it.
    for last in 0..=255u32 {
        let hash = nat_traversal::ice::sdp::wire_foundation(&format!("Host-192.168.0.{last}"));
        assert!(!text.contains(&hash), "the hash of 192.168.0.{last} was printed:\n{text}");
    }
    // The word ".local" may appear in an explanation; a NAME ending in it must not.
    assert!(!text.split_whitespace().any(|w| w.ends_with(".local") && w.len() > ".local".len()), "an mDNS name was printed:\n{text}");
}

#[test]
fn what_is_printed_is_still_enough_to_read_the_result() {
    let out: Vec<String> = events().iter().map(|e| report(e).join("\n")).collect();
    assert!(out[0].contains("2 usable candidate(s), 4 skipped") && out[0].contains("only UDP") && out[0].contains("mDNS"), "{}", out[0]);
    assert!(out[0].contains("sanitized fixture saved as chrome-1.sdp"), "the file name, not the directory: {}", out[0]);
    assert!(out[1].contains("Controlled") && out[1].lines().skip(1).all(|l| l.starts_with("      | ")), "{}", out[1]);
    assert!(out[1].contains("a=ice-ufrag:") && out[1].contains("a=candidate:"), "the answer's structure is intact: {}", out[1]);
    assert!(out[3].contains("Completed (Host candidate on port 33626 <-> ServerReflexive candidate on port 57646)"), "{}", out[3]);
    assert!(out[3].contains("requests 17 (answered 17") && out[3].contains("not-STUN 20"), "{}", out[3]);
    assert!(out[5].contains("session ended (completed)") && out[5].contains("ICE COMPLETED") && out[5].contains("starting DTLS"), "{}", out[5]);
    assert!(out[6].contains("did not complete") && out[6].contains("FAILED AUTHENTICATION"), "{}", out[6]);
    assert!(out[7].starts_with("refused a request (400)") && out[7].contains("<address>"), "{}", out[7]);
}

#[test]
fn a_status_line_is_readable_for_each_state() {
    assert!(describe_status(&snap(SessionStatus::Checking, IceStats::default())).starts_with("Checking   [datagrams 0:"));
    assert!(describe_status(&snap(SessionStatus::Failed, stats())).starts_with("Failed   [datagrams 38: not-STUN 20, requests 17 (answered 17, 401 0, 400 0, 487 0, dropped 0), responses 1, other 0]"));
}

// ─── Redaction ─────────────────────────────────────────────────────

#[test]
fn every_form_of_address_is_redacted() {
    assert_eq!(redact_addresses("from 192.168.0.109:5000 to [2606:4700:4700::1111]:443"), "from <address> to <address>");
    assert_eq!(redact_addresses("fe80::1ff:fe23:4567%wlan0 and 2606:4700:4700::1111, 8.8.8.8"), "<address> and <address>, <address>");
    assert!(redact_addresses("reached 8.8.8.8.").starts_with("reached <address>"), "a sentence's full stop does not hide an address");
    assert_eq!(redact_addresses("10.0.0.1"), "<address>", "a bare address, with nothing after it");
}

#[test]
fn anonymous_addresses_and_ordinary_text_are_left_alone() {
    let kept = "192.0.2.7 198.51.100.1 203.0.113.9 127.0.0.1 ::1 2001:db8::5 0.0.0.0 ::";
    assert_eq!(redact_addresses(kept), kept, "documentation, loopback and unspecified addresses name nobody");
    let plain = "requests 17 (answered 17) port 33626 version 1.2.3 dead beef cafe a:b";
    assert_eq!(redact_addresses(plain), plain);
}

#[test]
fn redacting_twice_changes_nothing() {
    let once = redact_addresses("a 192.168.0.109:5 b [2606:4700::1]:9 c 127.0.0.1");
    assert_eq!(redact_addresses(&once), once);
}

// ─── The throttle ──────────────────────────────────────────────────

fn done(n: u64) -> Snapshot {
    snap(SessionStatus::Completed(path()), IceStats { datagrams: n, ..Default::default() })
}

#[test]
fn a_completed_session_is_reported_once_and_then_at_most_every_period() {
    let (t0, mut th) = (Instant::now(), StatusThrottle::new(Duration::from_secs(10)));
    let s = Duration::from_secs;
    assert!(th.admit(&done(1), t0), "the first update is always printed");
    assert!(!th.admit(&done(2), t0 + s(1)), "a counter ticking over is not news");
    assert!(!th.admit(&done(3), t0 + s(9)));
    assert!(th.admit(&done(4), t0 + s(10)), "but a line every period, exactly at the boundary");
    assert!(!th.admit(&done(5), t0 + s(19)), "the period is measured from the last line printed, not the first");
    assert!(th.admit(&done(6), t0 + s(20)));
}

#[test]
fn a_change_of_kind_is_always_printed_at_once() {
    let (t0, mut th) = (Instant::now(), StatusThrottle::new(Duration::from_secs(10)));
    let checking = snap(SessionStatus::Checking, IceStats::default());
    let failed = snap(SessionStatus::Failed, IceStats::default());
    assert!(th.admit(&checking, t0));
    assert!(th.admit(&failed, t0 + Duration::from_millis(1)), "checking to failed is news, however soon");
    assert!(!th.admit(&failed, t0 + Duration::from_millis(2)));
    assert!(th.admit(&done(1), t0 + Duration::from_millis(3)), "and so is failed to completed");
    assert!(th.admit(&checking, t0 + Duration::from_millis(4)), "and completed to checking");
}
