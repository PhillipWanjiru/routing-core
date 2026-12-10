//! The browser probe: the sanitizer, the answer builder, and the local web server.
//!
//! The offers below are written from memory of what Chrome and Firefox send. They exercise the
//! rules, but they are not captures; the probe exists so that real ones can be captured.

use nat_traversal::ice::interfaces::HostPolicy;
use nat_traversal::ice::sdp::{decode_candidate, EncodeOptions, IceDescription};
use nat_traversal::ice::{Candidate, CandidateType, IceConfig, IceRole, Nomination};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use voip_sip::nat::ice::check_remote;
use voip_sip::nat::probe::http::{serve, ProbeConfig, ProbeEvent};
use nat_traversal::ice::{CandidateType as CT, IceStats};
use voip_sip::nat::probe::{diagnose, sanitize_sdp, webrtc_answer, ProbeError};
use voip_sip::nat::session::{Prepared, SelectedPath, SessionConfig, SessionStatus, Snapshot};
use voip_sip::sip::sdp::{parse_sdp, SdpSession};
use voip_sip::sip::sdp_builder::{build_description, Description, Format, MediaSection, Origin, Section};

const CHROME_OFFER: &str = "v=0\r\n\
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0\r\n\
a=extmap-allow-mixed\r\n\
a=msid-semantic: WMS stream-AbC123\r\n\
m=audio 54001 UDP/TLS/RTP/SAVPF 111 63 9 0 8 13 110 126\r\n\
c=IN IP4 203.0.113.77\r\n\
a=rtcp:9 IN IP4 0.0.0.0\r\n\
a=candidate:1 1 udp 2113937151 9f3a1c2e-1111-4222-8333-444455556666.local 54001 typ host generation 0 network-cost 999\r\n\
a=candidate:2 1 udp 2113939711 192.168.1.23 54002 typ host generation 0\r\n\
a=candidate:3 1 udp 1677729535 203.0.113.77 54001 typ srflx raddr 192.168.1.23 rport 54002 generation 0 ufrag Xy7z network-cost 999\r\n\
a=candidate:4 1 udp 2113932031 2001:db8:abcd::1234 54003 typ host generation 0\r\n\
a=candidate:5 1 udp 2113928191 fe80::1ff:fe23:4567 54004 typ host generation 0\r\n\
a=ice-ufrag:Xy7z\r\n\
a=ice-pwd:asd88fgpdd777uzjYhagZg\r\n\
a=ice-options:trickle\r\n\
a=fingerprint:sha-256 AB:CD:12:34:56:78:9A:BC:DE:F0:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:01:02:03:04:05:06:07\r\n\
a=setup:actpass\r\n\
a=mid:0\r\n\
a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n\
a=sendrecv\r\n\
a=msid:stream-AbC123 track-XyZ789\r\n\
a=rtcp-mux\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=ssrc:1234567890 cname:Zq9f/secretCname\r\n\
a=ssrc:1234567890 msid:stream-AbC123 track-XyZ789\r\n";

/// Everything in CHROME_OFFER that identifies the machine or the session.
const SECRETS: [&str; 11] = [
    "203.0.113.77", "192.168.1.23", "2001:db8:abcd::1234", "fe80::1ff:fe23:4567", "9f3a1c2e-1111-4222-8333-444455556666",
    "Xy7z", "asd88fgpdd777uzjYhagZg", "AB:CD:12:34", "Zq9f/secretCname", "stream-AbC123", "track-XyZ789",
];

/// Loopback included, IPv4 only, and quick timers: what a test machine needs.
fn session_cfg() -> SessionConfig {
    SessionConfig {
        // IPv4 only: these tests are about the probe, not address families, and a machine's families vary.
        policy: HostPolicy { include_loopback: true, ipv6: false, ..HostPolicy::default() },
        ice: IceConfig {
            ta: Duration::from_millis(20), min_rto: Duration::from_millis(100), max_transmissions: 7, final_wait_multiplier: 16,
            nomination: Nomination::Regular { delay: Duration::from_millis(100) },
        },
        max_duration: Duration::from_secs(60),
    }
}

fn parse(text: &str) -> SdpSession {
    parse_sdp(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}\n{text}"))
}

fn local() -> IceDescription {
    IceDescription {
        ufrag: Some("lcl1".into()),
        pwd: Some("localPasswordLocalPass01".into()),
        candidates: vec![
            decode_candidate("candidate:1 1 UDP 2130706431 127.0.0.1 50000 typ host").unwrap(),
            decode_candidate("candidate:2 1 UDP 2130706430 192.0.2.2 50001 typ host").unwrap(),
        ],
        end_of_candidates: true,
        ..Default::default()
    }
}

// ─── Sanitizing a capture ──────────────────────────────────────────

#[test]
fn nothing_that_identifies_the_machine_or_the_session_survives() {
    let out = sanitize_sdp(CHROME_OFFER);
    for secret in SECRETS {
        assert!(!out.contains(secret), "{secret:?} survived:\n{out}");
    }
}

#[test]
fn the_structure_is_exactly_what_it_was() {
    let out = sanitize_sdp(CHROME_OFFER);
    assert_eq!(out.lines().count(), CHROME_OFFER.lines().count());
    let name = |l: &str| l.split([':', ' ']).next().unwrap_or("").to_string();
    let (before, after): (Vec<String>, Vec<String>) = (CHROME_OFFER.lines().map(name).collect(), out.lines().map(name).collect());
    assert_eq!(before, after, "every line keeps its type, in order");

    let (a, b) = (parse(CHROME_OFFER).ice_description(0).unwrap(), parse(&out).ice_description(0).unwrap());
    assert_eq!((a.candidates.len(), a.skipped.len()), (b.candidates.len(), b.skipped.len()));
    let shape = |d: &IceDescription| d.candidates.iter().map(|c| (c.candidate_type, c.transport_addr.port(), c.priority(), c.component_id)).collect::<Vec<_>>();
    assert_eq!(shape(&a), shape(&b), "types, ports and priorities are what the parser's tests need");
    assert_eq!((a.ufrag.as_ref().map(String::len), a.pwd.as_ref().map(String::len)), (b.ufrag.as_ref().map(String::len), b.pwd.as_ref().map(String::len)));
    assert_ne!(a.pwd, b.pwd);
}

#[test]
fn an_address_keeps_its_stand_in_everywhere_and_distinct_addresses_stay_distinct() {
    let out = sanitize_sdp(CHROME_OFFER);
    let stand_in = |line_start: &str| out.lines().find(|l| l.starts_with(line_start)).unwrap().split(' ').nth(2).unwrap().to_string();
    assert_eq!(stand_in("c=IN IP4"), "192.0.2.1", "first address seen, in order");
    let srflx = out.lines().find(|l| l.contains("typ srflx")).unwrap();
    let toks: Vec<&str> = srflx.split(' ').collect();
    assert_eq!(toks[4], "192.0.2.1", "the same address on a candidate line");
    assert_eq!(toks[9], "192.0.2.2", "the related address is the other one, stable too");
    let host = out.lines().find(|l| l.starts_with("a=candidate:2")).unwrap();
    assert_eq!(host.split(' ').nth(4).unwrap(), "192.0.2.2");
    let v6: Vec<&str> = out.lines().filter(|l| l.contains("2001:db8::")).collect();
    assert_eq!(v6.len(), 2, "both IPv6 candidates map into the documentation range");
    assert!(v6[0].contains("2001:db8::1") && v6[1].contains("2001:db8::2"));
}

#[test]
fn loopback_and_unspecified_addresses_are_kept_because_they_identify_nothing() {
    let out = sanitize_sdp("o=- 1 2 IN IP4 127.0.0.1\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP6 ::\r\na=candidate:1 1 udp 1 ::1 5 typ host\r\n");
    assert!(out.contains("127.0.0.1") && out.contains("0.0.0.0") && out.contains(" ::1 "));
    assert!(out.lines().any(|l| l.ends_with(" ::")), "the unspecified IPv6 address is kept too: {out:?}");
}

#[test]
fn each_media_sections_ufrag_gets_its_own_stand_in_and_its_candidate_lines_follow_it() {
    let two = "v=0\r\nm=audio 9 RTP/AVP 0\r\na=ice-ufrag:AAAA\r\na=candidate:1 1 udp 1 10.0.0.1 5 typ host ufrag AAAA\r\nm=video 9 RTP/AVP 96\r\na=ice-ufrag:BBBB\r\na=candidate:2 1 udp 1 10.0.0.1 6 typ host ufrag BBBB\r\n";
    let out = sanitize_sdp(two);
    let ufrags: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("a=ice-ufrag:")).collect();
    assert_eq!(ufrags.len(), 2);
    assert_ne!(ufrags[0], ufrags[1], "two sections, two different stand-ins");
    let cand_ufrags: Vec<&str> = out.lines().filter(|l| l.starts_with("a=candidate")).map(|l| l.rsplit(' ').next().unwrap()).collect();
    assert_eq!(cand_ufrags, ufrags, "and each candidate line carries its own section's");
}

#[test]
fn the_msid_semantic_line_loses_its_stream_id_but_keeps_a_wildcard() {
    let out = sanitize_sdp("a=msid-semantic: WMS stream-AbC123\r\na=msid-semantic:WMS *\r\n");
    assert!(!out.contains("stream-AbC123"));
    assert_eq!(out.lines().nth(0).unwrap(), "a=msid-semantic: WMS sanitized");
    assert_eq!(out.lines().nth(1).unwrap(), "a=msid-semantic:WMS *", "a wildcard names nothing");
}

#[test]
fn ssrc_ids_are_kept_and_their_identifying_values_are_not() {
    let out = sanitize_sdp(CHROME_OFFER);
    assert!(out.contains("a=ssrc:1234567890 cname:sanitized") && out.contains("a=ssrc:1234567890 msid:sanitized"));
    assert!(out.contains("a=msid:sanitized sanitized"));
}

#[test]
fn foundations_become_small_numbers_in_order_of_first_appearance() {
    // A foundation is only ever compared for equality, so a number keeps everything a test can use.
    let sdp = "m=audio 9 RTP/AVP 0\r\na=candidate:3751285226 1 udp 1 10.0.0.1 5 typ host\r\na=candidate:41c57a9a8ca56f11 1 udp 1 10.0.0.2 6 typ host\r\n\
a=candidate:3751285226 2 udp 1 10.0.0.1 7 typ host\r\na=candidate:abc 1 udp 1 10.0.0.3 8 typ host\r\n";
    let out = sanitize_sdp(sdp);
    let foundations: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("a=candidate:")).map(|l| l.split(' ').next().unwrap()).collect();
    assert_eq!(foundations, ["1", "2", "1", "3"], "{out}");
}

#[test]
fn a_foundation_that_hashes_an_address_does_not_survive_and_cannot_be_recovered() {
    // This project's own foundation is a hash of "Host-<address>". Hashing every address in a /16 and
    // comparing recovers the address in a fraction of a second, and the sanitizer used to leave it alone.
    let real = nat_traversal::ice::sdp::wire_foundation("Host-192.168.0.109");
    let out = sanitize_sdp(&format!("m=audio 9 RTP/AVP 0\r\na=candidate:{real} 1 udp 1 192.168.0.109 5 typ host\r\n"));
    assert!(!out.contains(&real), "{out}");
    for last in 0..=255u32 {
        let guess = nat_traversal::ice::sdp::wire_foundation(&format!("Host-192.168.0.{last}"));
        assert!(!out.contains(&guess), "the output still carries the hash of 192.168.0.{last}: {out}");
    }
}

#[test]
fn line_endings_are_kept_whatever_they_are() {
    for (input, ending) in [("a=ice-ufrag:abcd\r\nm=audio 9 RTP/AVP 0\r\n", "\r\n"), ("a=ice-ufrag:abcd\nm=audio 9 RTP/AVP 0\n", "\n")] {
        let out = sanitize_sdp(input);
        assert!(out.ends_with(ending) && out.matches(ending).count() == 2, "{out:?}");
    }
    assert!(!sanitize_sdp("a=ice-ufrag:abcd").ends_with('\n'), "and a missing final newline stays missing");
}

#[test]
fn sanitizing_a_sanitized_sdp_changes_nothing() {
    let once = sanitize_sdp(CHROME_OFFER);
    assert_eq!(sanitize_sdp(&once), once);
}

#[test]
fn a_sanitized_offer_negotiates_exactly_as_the_original_does() {
    let (orig, clean) = (parse(CHROME_OFFER), parse(&sanitize_sdp(CHROME_OFFER)));
    assert_eq!(check_remote(&orig.ice_description(0).unwrap()), check_remote(&clean.ice_description(0).unwrap()));
    assert!(webrtc_answer(&clean, &local()).is_ok());
}

// ─── The answer ────────────────────────────────────────────────────

fn answer_to(offer: &str) -> (String, SdpSession) {
    let text = webrtc_answer(&parse(offer), &local()).unwrap_or_else(|e| panic!("{e}"));
    let parsed = parse(&text);
    (text, parsed)
}
fn attr<'a>(s: &'a SdpSession, i: usize, name: &str) -> Option<&'a str> {
    s.media[i].attributes.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_deref().unwrap_or(""))
}

#[test]
fn the_answer_accepts_audio_with_only_the_codecs_it_can_use_in_the_offerers_order() {
    let (_, a) = answer_to(CHROME_OFFER);
    assert_eq!(a.media.len(), 1);
    assert_eq!((a.media[0].media_type.as_str(), a.media[0].protocol.as_str()), ("audio", "UDP/TLS/RTP/SAVPF"));
    assert_eq!(a.media[0].payload_types, vec![0, 8], "PCMU and PCMA out of 111 63 9 0 8 13 110 126");
    assert_eq!(a.media[0].attrs_all("rtpmap"), vec!["0 PCMU/8000", "8 PCMA/8000"]);
}

#[test]
fn mid_rtcp_mux_and_bundle_are_mirrored_in_the_shape_a_browser_requires() {
    let (_, a) = answer_to(CHROME_OFFER);
    assert_eq!(attr(&a, 0, "mid"), Some("0"));
    assert!(attr(&a, 0, "rtcp-mux").is_some());
    assert!(a.attributes.iter().any(|(n, v)| n == "group" && v.as_deref() == Some("BUNDLE 0")), "the BUNDLE group names the accepted mid: {:?}", a.attributes);
}

#[test]
fn the_direction_is_the_mirror_of_the_offers() {
    for (offered, answered) in [("sendrecv", "sendrecv"), ("recvonly", "sendonly"), ("sendonly", "recvonly"), ("inactive", "inactive")] {
        let (_, a) = answer_to(&CHROME_OFFER.replace("a=sendrecv", &format!("a={offered}")));
        assert!(attr(&a, 0, answered).is_some(), "offered {offered}, expected {answered}: {:?}", a.media[0].attributes);
    }
}

#[test]
fn a_dtls_transport_gets_a_role_and_the_obviously_fake_fingerprint() {
    let (text, a) = answer_to(CHROME_OFFER);
    assert_eq!(attr(&a, 0, "setup"), Some("passive"), "an actpass offer is answered passive");
    let fp = attr(&a, 0, "fingerprint").unwrap();
    assert!(fp.starts_with("sha-256 DE:AD:BE:EF:"), "{fp}");
    assert_eq!(fp.split(' ').nth(1).unwrap().split(':').count(), 32, "a SHA-256 fingerprint is 32 bytes, or a browser refuses it");
    assert!(text.contains("DE:AD:BE:EF"), "and it says plainly that it is not real");
    let (_, passive_offer) = answer_to(&CHROME_OFFER.replace("a=setup:actpass", "a=setup:passive"));
    assert_eq!(attr(&passive_offer, 0, "setup"), Some("active"), "a passive offer must be answered active");
}

#[test]
fn a_plain_rtp_offer_gets_no_dtls_lines() {
    let plain = "v=0\r\no=- 1 1 IN IP4 10.0.1.1\r\ns=-\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0 8\r\nc=IN IP4 10.0.1.1\r\na=ice-ufrag:8hhy\r\na=ice-pwd:asd88fgpdd777uzjYhagZg\r\na=candidate:1 1 UDP 2130706431 10.0.1.1 4000 typ host\r\n";
    let (text, _) = answer_to(plain);
    assert!(!text.contains("fingerprint") && !text.contains("setup:"), "{text}");
}

#[test]
fn every_other_stream_is_declined_in_place_and_leaves_the_bundle() {
    let with_video = CHROME_OFFER.replace("a=group:BUNDLE 0", "a=group:BUNDLE 0 1")
        + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=mid:1\r\na=rtpmap:96 VP8/90000\r\na=sendrecv\r\n";
    let (_, a) = answer_to(&with_video);
    assert_eq!(a.media.len(), 2, "an answer has as many m= lines as the offer");
    assert_eq!((a.media[1].media_type.as_str(), a.media[1].port), ("video", 0));
    assert_eq!(attr(&a, 1, "mid"), Some("1"));
    assert!(attr(&a, 1, "inactive").is_some());
    assert!(a.attributes.iter().any(|(n, v)| n == "group" && v.as_deref() == Some("BUNDLE 0")), "only the accepted stream stays bundled: {:?}", a.attributes);
}

#[test]
fn an_offer_with_nothing_it_can_answer_is_refused() {
    let opus_only = CHROME_OFFER.replace("111 63 9 0 8 13 110 126", "111 63").replace("a=rtpmap:0 PCMU/8000\r\n", "").replace("a=rtpmap:8 PCMA/8000\r\n", "");
    assert_eq!(webrtc_answer(&parse(&opus_only), &local()), Err(ProbeError::NoAcceptableAudio));
    let video_only = "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nt=0 0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n";
    assert_eq!(webrtc_answer(&parse(video_only), &local()), Err(ProbeError::NoAcceptableAudio));
}

#[test]
fn the_answer_carries_this_sides_ice_and_names_its_default_candidate() {
    let (_, a) = answer_to(CHROME_OFFER);
    let d = a.ice_description(0).unwrap();
    assert_eq!((d.ufrag.as_deref(), d.pwd.as_deref()), (Some("lcl1"), Some("localPasswordLocalPass01")));
    assert_eq!(d.candidates.len(), 2);
    assert!(d.end_of_candidates);
    assert_eq!((a.media[0].port, a.media[0].connection.as_ref().unwrap().address.as_str()), (50000, "127.0.0.1"), "the m= and c= lines name the default candidate");
}

#[test]
fn a_firefox_style_offer_with_the_fingerprint_at_session_level_is_answered() {
    let firefox = "v=0\r\no=mozilla...THIS_IS_SDPARTA-99.0 6258418273108795021 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=sendrecv\r\n\
a=fingerprint:sha-256 AB:CD:12:34:56:78:9A:BC:DE:F0:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:01:02:03:04:05:06:07\r\n\
a=group:BUNDLE 0\r\na=ice-options:trickle\r\na=msid-semantic:WMS *\r\nm=audio 9 UDP/TLS/RTP/SAVPF 109 9 0 8 101\r\nc=IN IP4 0.0.0.0\r\n\
a=candidate:0 1 UDP 2122252543 192.168.1.5 54000 typ host\r\na=ice-pwd:0123456789abcdefghijklmn\r\na=ice-ufrag:abcd1234\r\na=mid:0\r\na=setup:actpass\r\na=rtcp-mux\r\n\
a=rtpmap:109 opus/48000/2\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n";
    let (_, a) = answer_to(firefox);
    assert_eq!(a.media[0].payload_types, vec![0, 8]);
    assert!(a.attributes.iter().any(|(n, v)| n == "group" && v.as_deref() == Some("BUNDLE 0")));
}

// ─── The local web server ──────────────────────────────────────────

fn probe_config(fixture_dir: Option<PathBuf>) -> ProbeConfig {
    ProbeConfig { session: session_cfg(), fixture_dir, observe_for: Duration::from_secs(30) }
}

async fn start_server(fixture_dir: Option<PathBuf>) -> (u16, UnboundedReceiver<ProbeEvent>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = unbounded_channel();
    tokio::spawn(serve(listener, probe_config(fixture_dir), tx));
    (port, rx)
}

/// Send raw bytes, read the whole response (the server closes the connection), and split it.
async fn raw(port: u16, request: &[u8]) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(request).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await.expect("the server answers").ok();
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (status, head.to_string(), body.to_string())
}

fn get(path: &str, host: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}
fn post(path: &str, host: &str, extra: &str, body: &str) -> Vec<u8> {
    format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

#[tokio::test]
async fn the_page_is_served_with_the_headers_that_keep_it_inert() {
    let (port, _rx) = start_server(None).await;
    let (status, head, body) = raw(port, &get("/", &format!("localhost:{port}"))).await;
    assert_eq!(status, 200);
    assert!(body.contains("ICE probe") && body.contains("RTCPeerConnection"));
    assert!(head.contains("Content-Type: text/html") && head.contains("Cache-Control: no-store") && head.contains("nosniff"), "{head}");
    assert!(head.contains(&format!("Content-Length: {}", body.len())), "a correct length, or the browser waits forever");
}

#[tokio::test]
async fn a_request_not_addressed_to_localhost_is_refused_which_is_the_dns_rebinding_defence() {
    let (port, _rx) = start_server(None).await;
    for host in [format!("evil.example:{port}"), "evil.example".to_string(), format!("localhost:{}", port.wrapping_add(1)), "10.0.0.5".to_string()] {
        let (status, _, _) = raw(port, &get("/", &host)).await;
        assert_eq!(status, 403, "Host: {host}");
    }
    let (status, _, _) = raw(port, b"GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(status, 403, "no Host header at all");
    assert_eq!(raw(port, &get("/", &format!("127.0.0.1:{port}"))).await.0, 200, "127.0.0.1 is fine too");
}

#[tokio::test]
async fn a_post_from_another_origin_is_refused() {
    let (port, _rx) = start_server(None).await;
    let host = format!("localhost:{port}");
    let (status, _, _) = raw(port, &post("/offer", &host, "Origin: http://evil.example\r\n", CHROME_OFFER)).await;
    assert_eq!(status, 403);
    let (status, _, _) = raw(port, &post("/offer", &host, &format!("Origin: http://localhost:{port}\r\n"), "not sdp")).await;
    assert_ne!(status, 403, "its own origin gets past the check (and then a 400 for the body)");
}

#[tokio::test]
async fn limits_methods_and_paths_are_enforced() {
    let (port, _rx) = start_server(None).await;
    let host = format!("localhost:{port}");
    assert_eq!(raw(port, &post("/offer", &host, "", &"x".repeat(300 * 1024))).await.0, 413);
    let big_header = format!("GET / HTTP/1.1\r\nHost: {host}\r\nX-Pad: {}\r\n\r\n", "a".repeat(20 * 1024));
    assert_eq!(raw(port, big_header.as_bytes()).await.0, 431);
    assert_eq!(raw(port, format!("POST /offer HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").as_bytes()).await.0, 501);
    assert_eq!(raw(port, &get("/nope", &host)).await.0, 404);
    assert_eq!(raw(port, &post("/", &host, "", "")).await.0, 405);
    assert_eq!(raw(port, format!("DELETE /offer HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).await.0, 405);
}

#[tokio::test]
async fn an_offer_the_probe_cannot_use_is_refused_with_a_reason_that_says_what_to_do() {
    let (port, _rx) = start_server(None).await;
    let host = format!("localhost:{port}");
    let (status, _, body) = raw(port, &post("/offer", &host, "", "this is not sdp at all")).await;
    assert!(status == 400 || status == 422, "{status}: {body}");

    // A browser that has hidden every host address behind mDNS names and has no STUN-found ones.
    let mdns_only = CHROME_OFFER
        .lines()
        .filter(|l| !l.starts_with("a=candidate:2") && !l.starts_with("a=candidate:3") && !l.starts_with("a=candidate:4") && !l.starts_with("a=candidate:5"))
        .collect::<Vec<_>>()
        .join("\r\n") + "\r\n";
    let (status, _, body) = raw(port, &post("/offer", &host, "", &mdns_only)).await;
    assert_eq!(status, 422, "{body}");
    assert!(body.contains("microphone") && body.contains(".local") && body.contains("Firefox") && body.contains("about:config"), "it must tell the user what to do, per browser: {body}");

    let video_only = "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nt=0 0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n";
    assert_eq!(raw(port, &post("/offer", &host, "", video_only)).await.0, 422);
}

/// An offer as a browser would send it, built by this project's own side: the "browser" in these tests.
fn browser_offer(local: &IceDescription) -> String {
    build_description(
        &Description {
            origin: Origin { username: "-".into(), session_id: 7, session_version: 2, address: "127.0.0.1".parse().unwrap() },
            session_attributes: vec!["group:BUNDLE 0".into()],
            sections: vec![Section::Active(MediaSection {
                media_type: "audio".into(), protocol: "UDP/TLS/RTP/SAVPF".into(),
                formats: vec![Format { payload_type: 0, rtpmap: Some("PCMU/8000".into()) }, Format { payload_type: 8, rtpmap: Some("PCMA/8000".into()) }],
                fallback: "127.0.0.1:9".parse().unwrap(), ice: Some(local.clone()),
                attributes: vec![
                    "mid:0".into(), "sendrecv".into(), "rtcp-mux".into(), "setup:actpass".into(),
                    "fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99".into(),
                ],
            })],
        },
        EncodeOptions::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn a_stand_in_browser_completes_ice_with_the_probe_over_real_http_and_real_sockets() {
    // The plumbing from end to end, with this project's own session as the "browser". It does not
    // show the probe works against a real browser, which is what the probe is for, but it shows
    // everything up to the browser is connected correctly.
    let (port, mut rx) = start_server(None).await;
    let cfg = session_cfg();
    let browser = Prepared::prepare(&cfg).unwrap();
    let offer = browser_offer(&browser.local_description());
    let (status, _, answer) = raw(port, &post("/offer", &format!("localhost:{port}"), "x-probe-browser: standin\r\n", &offer)).await;
    assert_eq!(status, 200, "{answer}");

    let remote = parse(&answer).ice_description(0).unwrap();
    check_remote(&remote).unwrap();
    let session = browser.start(&cfg, remote, IceRole::Controlling).unwrap();
    assert!(matches!(session.settled(Duration::from_secs(10)).await, SessionStatus::Completed(_)), "the stand-in browser completes");

    // And the probe reports it too.
    let (mut saw_completed, mut saw_offer) = (false, false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, rx.recv()).await {
        match ev {
            ProbeEvent::Offer { browser, .. } => saw_offer = browser == "standin",
            ProbeEvent::Answer { role, .. } => assert_eq!(role, IceRole::Controlled, "a browser that offers controls; the probe answers and is controlled"),
            ProbeEvent::Status { snapshot, .. } if matches!(snapshot.status, SessionStatus::Completed(_)) => {
                saw_completed = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_offer && saw_completed, "the probe must report the offer it received and the completion it saw");
}

#[tokio::test]
async fn the_sanitized_offer_is_saved_as_a_fixture_with_no_real_addresses_in_it() {
    let dir = std::env::temp_dir().join(format!("probe-fixtures-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (port, _rx) = start_server(Some(dir.clone())).await;
    let cfg = session_cfg();
    let browser = Prepared::prepare(&cfg).unwrap();
    let mut d = browser.local_description();
    d.candidates.push(Candidate::new(CandidateType::Host, "192.168.77.5:5555".parse().unwrap(), "192.168.77.5:5555".parse().unwrap(), 100, 1));
    let (status, _, body) = raw(port, &post("/offer", &format!("localhost:{port}"), "x-probe-browser: Chrome/../evil\r\n", &browser_offer(&d))).await;
    assert_eq!(status, 200, "{body}");

    let files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(files.len(), 1);
    let name = files[0].file_name().unwrap().to_string_lossy().to_string();
    assert!(name.starts_with("Chromeevil-") && name.ends_with(".sdp") && !name.contains('/') && !name.contains(".."), "the browser name is made safe for a file name: {name}");
    let saved = std::fs::read_to_string(&files[0]).unwrap();
    assert!(!saved.contains("192.168.77.5") && !saved.contains(&d.pwd.clone().unwrap()) && !saved.contains(&d.ufrag.clone().unwrap()), "{saved}");
    assert_eq!(parse(&saved).ice_description(0).unwrap().candidates.len(), parse(&browser_offer(&d)).ice_description(0).unwrap().candidates.len());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn several_browsers_at_once_each_get_their_own_session() {
    let (port, _rx) = start_server(None).await;
    let host = format!("localhost:{port}");
    let cfg = session_cfg();
    let mut credentials = Vec::new();
    let mut keep_open = Vec::new();
    for _ in 0..5 {
        let b = Prepared::prepare(&cfg).unwrap();
        let (status, _, answer) = raw(port, &post("/offer", &host, "", &browser_offer(&b.local_description()))).await;
        assert_eq!(status, 200, "{answer}");
        credentials.push(parse(&answer).ice_description(0).unwrap().ufrag.unwrap());
        keep_open.push(b);
    }
    let distinct: std::collections::HashSet<_> = credentials.iter().collect();
    assert_eq!(distinct.len(), 5, "five offers, five different answers' credentials");
}

// ─── Reading the result ────────────────────────────────────────────

fn snap(status: SessionStatus, stats: IceStats) -> Snapshot {
    Snapshot { status, stats }
}
fn said(s: &Snapshot, needle: &str) -> bool {
    diagnose(s).iter().any(|l| l.contains(needle))
}

#[test]
fn silence_is_named_as_silence() {
    assert!(said(&snap(SessionStatus::Checking, IceStats::default()), "No datagram from the browser has reached the agent"));
}

#[test]
fn packets_that_are_not_stun_are_told_apart_from_no_packets() {
    let s = snap(SessionStatus::Checking, IceStats { datagrams: 4, not_stun: 4, ..Default::default() });
    assert!(said(&s, "none was a STUN request") && !said(&s, "No datagram"));
}

#[test]
fn an_authentication_failure_is_called_out_as_the_finding_it_is() {
    let s = snap(SessionStatus::Checking, IceStats { datagrams: 3, requests: 3, unauthorized: 3, ..Default::default() });
    assert!(said(&s, "FAILED AUTHENTICATION") && said(&s, "disagree"), "{:?}", diagnose(&s));
}

#[test]
fn each_other_rejection_has_its_own_explanation() {
    assert!(said(&snap(SessionStatus::Checking, IceStats { datagrams: 1, requests: 1, ignored_requests: 1, ..Default::default() }), "not recognised as ICE checks"));
    assert!(said(&snap(SessionStatus::Checking, IceStats { datagrams: 1, requests: 1, bad_requests: 1, ..Default::default() }), "answered 400"));
    assert!(said(&snap(SessionStatus::Checking, IceStats { datagrams: 1, requests: 1, role_conflicts: 1, ..Default::default() }), "role conflict"));
}

#[test]
fn checks_answered_without_completion_point_at_the_other_direction() {
    let s = snap(SessionStatus::Failed, IceStats { datagrams: 5, requests: 5, answered: 5, ..Default::default() });
    assert!(said(&s, "answered successfully but ICE has not completed"), "{:?}", diagnose(&s));
}

#[test]
fn completion_is_reported_with_the_path_and_the_dtls_that_follows_is_recognised() {
    let path = SelectedPath { local: "192.0.2.1:5000".parse().unwrap(), remote: "192.0.2.9:6000".parse().unwrap(), local_type: CT::Host, remote_type: CT::Host };
    let s = snap(SessionStatus::Completed(path), IceStats { datagrams: 20, requests: 6, answered: 6, responses: 6, not_stun: 8, ..Default::default() });
    assert!(said(&s, "ICE COMPLETED: Host candidate on port 5000 <-> Host candidate on port 6000") && said(&s, "starting DTLS"), "{:?}", diagnose(&s));
    assert!(diagnose(&s).iter().all(|l| !l.contains("192.0.2")), "no address appears in what is meant to be pasted: {:?}", diagnose(&s));
    assert!(!said(&s, "No datagram") && !said(&s, "has not completed"));
}

#[tokio::test]
async fn an_ice_lite_offer_makes_the_probe_the_controlling_agent() {
    // A lite agent only answers checks, so someone has to drive: the full agent controls.
    let (port, mut rx) = start_server(None).await;
    let cfg = session_cfg();
    let browser = Prepared::prepare(&cfg).unwrap();
    let lite_offer = browser_offer(&browser.local_description()).replace("t=0 0\r\n", "t=0 0\r\na=ice-lite\r\n");
    let (status, _, body) = raw(port, &post("/offer", &format!("localhost:{port}"), "x-probe-browser: lite\r\n", &lite_offer)).await;
    assert_eq!(status, 200, "{body}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut role = None;
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, rx.recv()).await {
        if let ProbeEvent::Answer { role: r, .. } = ev {
            role = Some(r);
            break;
        }
    }
    assert_eq!(role, Some(IceRole::Controlling));
}

#[tokio::test]
async fn the_page_keeps_the_microphone_on_only_while_addresses_are_gathered_and_always_lets_it_go() {
    // Some browsers reveal real addresses only while the microphone is on, so the page turns it on. A
    // test page that left a microphone running would be a real harm, so this reads the page's source for
    // the three ways the microphone must be released. It cannot run the page; it keeps the release from
    // being deleted unnoticed.
    let (port, _rx) = start_server(None).await;
    let (_, _, page) = raw(port, &get("/", &format!("localhost:{port}"))).await;
    assert!(page.contains("mic.getTracks().forEach(t => t.stop())"), "the tracks are actually stopped");
    assert!(page.contains("addEventListener('beforeunload', releaseMicrophone)"), "closing the page releases it");
    assert!(page.contains("catch (e) { log('error: ' + e.name + ': ' + e.message); releaseMicrophone(); }"), "an error releases it");
    let gathered = page.find("pc.iceGatheringState === 'complete'").expect("the page waits for gathering");
    let released = page[gathered..].find("releaseMicrophone();").map(|i| gathered + i).expect("it is released once gathering is complete");
    let posted = page.find("fetch('/offer'").expect("the offer is posted");
    assert!(released < posted, "and that happens before the offer is even sent, so it is on for seconds, not for the whole test");
    assert!(page.contains("nothing is recorded, played or sent"), "and the page says what it does with it");
}
