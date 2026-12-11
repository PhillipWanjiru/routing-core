//! Real browser offers, captured by the probe, and the guard that keeps them anonymous.
//!
//! The recalled offers elsewhere in this test suite are written from memory. These are captured, so
//! they are the evidence that the parser reads what browsers actually send. The repository is
//! public, so before anything else the files are checked for anything that identifies a machine.

use nat_traversal::ice::sdp::{decode_candidate, IceDescription, Skip};
use nat_traversal::ice::CandidateType;
use std::net::IpAddr;
use std::path::Path;
use voip_sip::nat::probe::{sanitize_sdp, webrtc_answer};
use voip_sip::sip::sdp::parse_sdp;

fn fixtures() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/browser");
    let mut out: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "sdp"))
        .map(|p| (p.file_name().unwrap().to_string_lossy().to_string(), std::fs::read_to_string(&p).unwrap()))
        .collect();
    out.sort();
    out
}

/// An address that identifies nothing: documentation ranges (RFC 5737, RFC 3849), loopback, unspecified.
fn is_anonymous(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            matches!((o[0], o[1], o[2]), (192, 0, 2) | (198, 51, 100) | (203, 0, 113))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            s[0] == 0x2001 && s[1] == 0x0db8
        }
    }
}

/// Everything in `sdp` that should not be in a committed fixture.
fn violations(sdp: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in sdp.lines() {
        for token in line.split(' ') {
            if let Ok(ip) = token.parse::<IpAddr>() {
                if !is_anonymous(ip) {
                    found.push(format!("a real-looking address: {ip}"));
                }
            }
            if token.ends_with(".local") && !token.starts_with("00000000-0000-4000-8000-") {
                found.push(format!("an mDNS name that was not replaced: {token}"));
            }
        }
        if let Some(rest) = line.strip_prefix("a=candidate:") {
            // A real foundation can encode the address it was derived from: this project's own is a hash
            // of the candidate's type and address, reversible by hashing a /16. Sanitized ones are 1, 2, 3.
            let foundation = rest.split(' ').next().unwrap_or("");
            if foundation.is_empty() || foundation.len() > 3 || !foundation.chars().all(|c| c.is_ascii_digit()) {
                found.push(format!("a candidate foundation that is not a sanitized number: {foundation}"));
            }
        }
        if let Some(u) = line.strip_prefix("a=ice-ufrag:") {
            if !u.chars().all(|c| c.is_ascii_lowercase()) {
                found.push(format!("an ice-ufrag that is not a sanitized pattern: {u}"));
            }
        }
        if let Some(p) = line.strip_prefix("a=ice-pwd:") {
            if !p.chars().all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()) {
                found.push("an ice-pwd that is not a sanitized pattern".to_string());
            }
        }
        if let Some(f) = line.strip_prefix("a=fingerprint:") {
            let bytes = f.split_once(' ').map_or("", |(_, b)| b);
            if !bytes.split(':').all(|b| ["DE", "AD", "BE", "EF"].contains(&b)) {
                found.push("a DTLS fingerprint that is not the sanitized pattern".to_string());
            }
        }
        if let Some(v) = line.strip_prefix("a=ssrc:") {
            if v.contains(" cname:") && !v.ends_with("cname:sanitized") {
                found.push("an ssrc cname that was not replaced".to_string());
            }
        }
        if let Some(v) = line.strip_prefix("a=msid-semantic:") {
            if v.split_whitespace().skip(1).any(|t| t != "*" && t != "sanitized") {
                found.push("an msid-semantic stream id that was not replaced".to_string());
            }
        }
    }
    found
}

const UNSANITIZED: &str = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=msid-semantic: WMS stream-AbC123\r\nm=audio 9 UDP/TLS/RTP/SAVPF 0\r\n\
c=IN IP4 203.0.113.77\r\na=candidate:3751285226 1 udp 1 9f3a1c2e-1111-4222-8333-444455556666.local 5 typ host\r\n\
a=candidate:41c57a9a8ca56f11 1 udp 1 192.168.1.23 5 typ host\r\na=candidate:3 1 udp 1 2606:4700::1111 5 typ host\r\na=ice-ufrag:Xy7z\r\n\
a=ice-pwd:asd88fgpdd777uzjYhagZg\r\na=fingerprint:sha-256 AB:CD:12:34\r\na=ssrc:1 cname:Zq9f/secretCname\r\n";

#[test]
fn the_guard_catches_every_kind_of_thing_an_unsanitized_capture_contains() {
    let found = violations(UNSANITIZED);
    for needle in ["192.168.1.23", "2606:4700::1111", "mDNS name", "ice-ufrag", "ice-pwd", "fingerprint", "cname", "msid-semantic", "foundation"] {
        assert!(found.iter().any(|f| f.contains(needle)), "the guard missed {needle}: {found:?}");
    }
    assert!(!found.iter().any(|f| f.contains("203.0.113.77") || f.contains("127.0.0.1")), "documentation and loopback addresses are fine: {found:?}");
}

#[test]
fn the_guard_passes_what_the_sanitizer_produces() {
    let clean = sanitize_sdp(UNSANITIZED);
    assert_eq!(violations(&clean), Vec::<String>::new(), "{clean}");
}

#[test]
fn the_fixture_directory_explains_itself() {
    let readme = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/browser/README.md");
    assert!(std::fs::read_to_string(readme).unwrap().contains("sanitized"));
}

#[test]
fn every_committed_capture_is_anonymous_and_is_read_by_the_parser() {
    let all = fixtures();
    println!("{} captured browser offer(s) committed", all.len());
    for (name, text) in &all {
        let bad = violations(text);
        assert!(bad.is_empty(), "{name} contains what identifies a machine: {bad:?}");
        let session = parse_sdp(text.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(!session.media.is_empty(), "{name}: no media sections");
        for i in 0..session.media.len() {
            let d = session.ice_description(i).unwrap_or_else(|e| panic!("{name}, media {i}: {e}"));
            if session.media[i].port != 0 {
                assert!(d.ufrag.is_some() && d.pwd.is_some(), "{name}, media {i}: a live stream must carry ICE credentials");
            }
        }
        // The probe must be able to answer it, or refuse only because there is nothing it can answer.
        let local = nat_traversal::ice::sdp::IceDescription { ufrag: Some("lcl1".into()), pwd: Some("localPasswordLocalPass01".into()), ..Default::default() };
        if let Err(e) = webrtc_answer(&session, &local) {
            assert_eq!(e, voip_sip::nat::probe::ProbeError::NoAcceptableAudio, "{name}: {e}");
        }
    }
}

#[test]
fn the_directory_the_probe_saves_captures_in_is_not_committed_by_accident() {
    // Captures are sanitized, but unreviewed: moving one into the fixtures directory is a decision.
    let ignore = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.gitignore");
    let text = std::fs::read_to_string(&ignore).unwrap_or_else(|e| panic!("{}: {e}", ignore.display()));
    assert!(text.lines().any(|l| l.trim() == "/browser-fixtures/"), ".gitignore must list /browser-fixtures/");
}

#[test]
fn the_guard_accepts_only_a_small_number_as_a_foundation() {
    let line = |f: &str| format!("a=candidate:{f} 1 udp 2130706431 192.0.2.1 5000 typ host\r\n");
    for ok in ["1", "2", "999"] {
        assert!(violations(&line(ok)).is_empty(), "{ok} is a sanitized foundation");
    }
    for bad in ["1000", "abc", "a1", "41c57a9a8ca56f11", "3751285226", ""] {
        assert!(violations(&line(bad)).iter().any(|v| v.contains("foundation")), "{bad:?} could encode an address and must be refused");
    }
}

// ─── The first real capture ────────────────────────────────────────
//
// `chrome-158-linux.sdp` is an offer Chrome 158 sent to the probe on Linux with the STUN checkbox ticked,
// sanitized. Unlike every other offer in this test suite it is not remembered, so what these tests
// assert is what a real browser sent. (Chrome 158 completed ICE with the answer built for it below;
// see docs/INTEROP.md.)

fn chrome_158() -> voip_sip::sip::sdp::SdpSession {
    let (_, text) = fixtures().into_iter().find(|(n, _)| n == "chrome-158-linux.sdp").expect("the first real capture is committed");
    parse_sdp(text.as_bytes()).unwrap()
}

#[test]
fn the_first_real_capture_has_the_shape_the_probe_relies_on() {
    let s = chrome_158();
    assert_eq!(s.media.len(), 1);
    let m = &s.media[0];
    assert_eq!((m.media_type.as_str(), m.protocol.as_str()), ("audio", "UDP/TLS/RTP/SAVPF"));
    assert_eq!(m.payload_types, vec![111, 63, 9, 0, 8, 13, 110, 126], "Chrome offers opus first and the G.711 pair after it");
    assert!(s.attributes.iter().any(|(n, v)| n == "group" && v.as_deref() == Some("BUNDLE 0")));
    let d = s.ice_description(0).unwrap();
    assert!(d.trickle && !d.lite, "full ICE, with trickle offered");
    assert_eq!(d.skipped, vec![Skip::Transport("tcp".into())], "Chrome also offers a TCP candidate, which is skipped");
    let kinds: Vec<_> = d.candidates.iter().map(|c| c.candidate_type).collect();
    assert_eq!(kinds, vec![CandidateType::Host, CandidateType::ServerReflexive], "a host and a server-reflexive UDP candidate");
    let (host, srflx) = (&d.candidates[0], &d.candidates[1]);
    assert_eq!(srflx.base_addr, host.transport_addr, "the reflexive candidate's base is the host's own address and port");
    assert_ne!(srflx.transport_addr, host.transport_addr, "and its own differs, because a NAT remapped the port");
    assert_eq!(m.port, srflx.transport_addr.port(), "Chrome's m= line names the reflexive candidate, not the host");
}

#[test]
fn the_answer_to_the_first_real_capture_has_the_shape_chrome_accepted() {
    let offer = chrome_158();
    let local = IceDescription {
        ufrag: Some("lcl1".into()),
        pwd: Some("localPasswordLocalPass01".into()),
        candidates: vec![decode_candidate("candidate:1 1 UDP 2130706431 192.0.2.7 37312 typ host").unwrap()],
        end_of_candidates: true,
        ..Default::default()
    };
    let answer = parse_sdp(webrtc_answer(&offer, &local).unwrap().as_bytes()).unwrap();
    assert_eq!(answer.media.len(), 1, "as many m= lines as the offer");
    let m = &answer.media[0];
    assert_eq!(m.payload_types, vec![0, 8], "the G.711 pair out of the eight Chrome offered");
    let attr = |name: &str| m.attributes.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_deref().unwrap_or(""));
    assert_eq!(attr("mid"), Some("0"));
    assert!(attr("rtcp-mux").is_some());
    assert_eq!(attr("setup"), Some("passive"), "an actpass offer is answered passive");
    assert_eq!(attr("fingerprint").unwrap().split(' ').nth(1).unwrap().split(':').count(), 32);
    assert!(answer.attributes.iter().any(|(n, v)| n == "group" && v.as_deref() == Some("BUNDLE 0")));
    assert_eq!(answer.ice_description(0).unwrap().ufrag.as_deref(), Some("lcl1"));
}

#[test]
fn captures_keep_the_line_endings_the_browser_sent() {
    // SDP is CRLF on the wire. The repository normalizes text files to LF, which would quietly turn a
    // captured offer into something no browser sent, so the fixtures are marked `-text` in .gitattributes.
    for (name, text) in fixtures() {
        assert_eq!(text.matches('\n').count(), text.matches("\r\n").count(), "{name} has a line that does not end in CRLF: did git normalize it?");
    }
    let attrs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.gitattributes");
    let text = std::fs::read_to_string(&attrs).unwrap_or_else(|e| panic!("{}: {e}", attrs.display()));
    assert!(text.lines().any(|l| l.contains("tests/fixtures/browser/") && l.trim_end().ends_with("-text")), ".gitattributes must mark the fixtures -text");
}
