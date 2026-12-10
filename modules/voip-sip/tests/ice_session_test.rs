//! One call's ICE session, on real sockets.

use nat_traversal::ice::interfaces::HostPolicy;
use nat_traversal::ice::sdp::IceDescription;
use nat_traversal::ice::{Candidate, CandidateType, IceConfig, IceRole, Nomination};
use nat_traversal::stun::attributes::{decode_attributes, Attribute, ATTR_ICE_CONTROLLED, ATTR_PRIORITY, ATTR_USERNAME};
use nat_traversal::stun::builder::{build_attribute, build_message};
use nat_traversal::stun::fingerprint::append_fingerprint;
use nat_traversal::stun::integrity::{append_integrity, verify_integrity};
use nat_traversal::stun::parser::{parse_message, MessageClass, Method};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use voip_sip::nat::session::{IceSession, Prepared, SessionConfig, SessionError, SessionStatus};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn fast_ice() -> IceConfig {
    IceConfig {
        ta: ms(20), min_rto: ms(100), max_transmissions: 7, final_wait_multiplier: 16,
        nomination: Nomination::Regular { delay: ms(100) },
    }
}
/// IPv4 only. Most of these tests are about sessions, not address families, and which families a
/// machine has varies: a development sandbox may have no IPv6 at all, while a laptop and a CI runner
/// have `::1`, and the default policy lists IPv6 first. Pinning the family makes the tests mean the
/// same on every machine. IPv6 has its own tests at the end of this file.
fn cfg() -> SessionConfig {
    SessionConfig {
        policy: HostPolicy { include_loopback: true, ipv6: false, ..HostPolicy::default() },
        ice: fast_ice(),
        max_duration: Duration::from_secs(60),
    }
}

/// Both families, IPv6 preferred, as a real machine offers them.
fn dual_stack() -> SessionConfig {
    SessionConfig { policy: HostPolicy { include_loopback: true, ..HostPolicy::default() }, ..cfg() }
}

fn ipv6_only() -> SessionConfig {
    SessionConfig { policy: HostPolicy { include_loopback: true, ipv4: false, ipv6: true, ..HostPolicy::default() }, ..cfg() }
}

/// Whether this machine can use IPv6 loopback at all.
fn has_ipv6_loopback() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

/// A test that needs IPv6 says so, visibly, when it cannot run. A silent pass would be a lie.
fn skip_without_ipv6() -> bool {
    if has_ipv6_loopback() {
        return false;
    }
    eprintln!("SKIPPED: this machine has no IPv6 loopback, so this test cannot run here");
    true
}

/// Two sessions facing each other: A offers and controls, B answers and is controlled.
fn connected(cfg: &SessionConfig) -> (IceSession, IceSession) {
    let (pa, pb) = (Prepared::prepare(cfg).unwrap(), Prepared::prepare(cfg).unwrap());
    let (da, db) = (pa.local_description(), pb.local_description());
    (pa.start(cfg, db, IceRole::Controlling).unwrap(), pb.start(cfg, da, IceRole::Controlled).unwrap())
}

/// True once nothing holds `addr` any more.
async fn becomes_free(addr: SocketAddr, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if UdpSocket::bind(addr).await.is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(ms(20)).await;
    }
}

fn addresses(s: &IceSession) -> Vec<SocketAddr> {
    s.local_description().candidates.iter().map(|c| c.transport_addr).collect()
}

/// A description of a peer that is not there: a bound-then-closed port, with plausible credentials.
async fn dead_peer() -> IceDescription {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);
    IceDescription {
        ufrag: Some("dead".into()),
        pwd: Some("deadPasswordDeadPassword01".into()),
        candidates: vec![Candidate::new(CandidateType::Host, addr, addr, 65535, 1)],
        ..Default::default()
    }
}

// ─── Preparing ─────────────────────────────────────────────────────

#[tokio::test]
async fn the_local_description_offers_every_socket_with_fresh_credentials() {
    let (p1, p2) = (Prepared::prepare(&cfg()).unwrap(), Prepared::prepare(&cfg()).unwrap());
    let (d1, d2) = (p1.local_description(), p2.local_description());
    assert!(!d1.candidates.is_empty());
    assert!(d1.candidates.iter().all(|c| c.candidate_type == CandidateType::Host && c.transport_addr.port() != 0));
    assert_eq!((d1.ufrag.as_ref().unwrap().len(), d1.pwd.as_ref().unwrap().len()), (8, 24));
    assert_ne!(d1.ufrag, d2.ufrag, "every call gets its own credentials");
    assert_ne!(d1.pwd, d2.pwd);
    assert!(d1.end_of_candidates, "everything is gathered before the SDP is written, and the description says so");
    let addrs1: HashSet<_> = d1.candidates.iter().map(|c| c.transport_addr).collect();
    let addrs2: HashSet<_> = d2.candidates.iter().map(|c| c.transport_addr).collect();
    assert!(addrs1.is_disjoint(&addrs2), "two calls never share a port");
}

#[tokio::test]
async fn preparing_with_nothing_to_offer_is_an_error_not_an_empty_description() {
    let nothing = SessionConfig { policy: HostPolicy { ipv4: false, ipv6: false, ..HostPolicy::default() }, ..cfg() };
    assert!(matches!(Prepared::prepare(&nothing), Err(SessionError::NoAddresses)));
}

#[tokio::test]
async fn starting_without_the_peers_credentials_is_an_error_and_releases_the_sockets() {
    let p = Prepared::prepare(&cfg()).unwrap();
    let addrs: Vec<SocketAddr> = p.local_description().candidates.iter().map(|c| c.transport_addr).collect();
    let mut remote = dead_peer().await;
    remote.pwd = None;
    assert!(matches!(p.start(&cfg(), remote, IceRole::Controlled), Err(SessionError::MissingRemoteCredentials)));
    for a in addrs {
        assert!(becomes_free(a, Duration::from_secs(1)).await, "{a} must be released");
    }
}

// ─── Running ───────────────────────────────────────────────────────

#[tokio::test]
async fn two_sessions_complete_and_agree_on_the_path() {
    let (a, b) = connected(&cfg());
    let (sa, sb) = tokio::join!(a.settled(Duration::from_secs(10)), b.settled(Duration::from_secs(10)));
    let (SessionStatus::Completed(pa), SessionStatus::Completed(pb)) = (sa, sb) else {
        panic!("both must complete: {sa:?} / {sb:?}");
    };
    assert!(addresses(&a).contains(&pa.local) && addresses(&b).contains(&pa.remote), "A's path runs from A to B: {pa:?}");
    assert_eq!((pa.local, pa.remote), (pb.remote, pb.local), "and B's is the same path seen from the other end");
}

#[tokio::test]
async fn the_snapshot_carries_the_agents_counters() {
    let (a, b) = connected(&cfg());
    tokio::join!(a.settled(Duration::from_secs(10)), b.settled(Duration::from_secs(10)));
    // B (controlled) answered A's checks; A received B's answers.
    assert!(b.stats().requests >= 1 && b.stats().answered >= 1, "{:?}", b.stats());
    assert!(a.stats().responses >= 1, "{:?}", a.stats());
    assert_eq!(a.snapshot().stats, a.stats());
}

#[tokio::test]
async fn many_calls_run_at_once_without_interfering() {
    let c = cfg();
    let pairs: Vec<(IceSession, IceSession)> = (0..6).map(|_| connected(&c)).collect();
    let mut ufrags = HashSet::new();
    for (a, b) in &pairs {
        ufrags.insert(a.local_description().ufrag.clone());
        ufrags.insert(b.local_description().ufrag.clone());
        let (sa, sb) = tokio::join!(a.settled(Duration::from_secs(15)), b.settled(Duration::from_secs(15)));
        assert!(matches!((sa, sb), (SessionStatus::Completed(_), SessionStatus::Completed(_))), "{sa:?} / {sb:?}");
    }
    assert_eq!(ufrags.len(), 12, "twelve sessions, twelve different credentials");
}

#[tokio::test]
async fn a_subscriber_is_woken_when_the_status_changes() {
    let (a, b) = connected(&cfg());
    let mut rx = a.subscribe();
    assert_eq!(rx.borrow().status, SessionStatus::Checking);
    let woke = tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|s| matches!(s.status, SessionStatus::Completed(_)))).await;
    assert!(woke.is_ok(), "the subscriber must be notified, not left waiting");
    drop(b);
}

// ─── Ending ────────────────────────────────────────────────────────

#[tokio::test]
async fn dropping_a_session_closes_every_one_of_its_sockets() {
    let (a, b) = connected(&cfg());
    let addrs = addresses(&a);
    tokio::join!(a.settled(Duration::from_secs(10)), b.settled(Duration::from_secs(10)));
    for addr in &addrs {
        assert!(!becomes_free(*addr, ms(50)).await, "setup: {addr} is held while the call is up");
    }
    drop(a);
    for addr in addrs {
        assert!(becomes_free(addr, Duration::from_secs(2)).await, "hanging up must free {addr}");
    }
}

#[tokio::test]
async fn a_session_nobody_answers_fails_in_time_rather_than_hanging() {
    let quick_to_give_up = SessionConfig {
        ice: IceConfig { ta: ms(10), min_rto: ms(50), max_transmissions: 3, final_wait_multiplier: 4, nomination: Nomination::Never },
        ..cfg()
    };
    let s = Prepared::prepare(&quick_to_give_up).unwrap().start(&quick_to_give_up, dead_peer().await, IceRole::Controlling).unwrap();
    assert_eq!(s.settled(Duration::from_secs(10)).await, SessionStatus::Failed);
}

#[tokio::test]
async fn a_session_that_runs_out_of_time_while_checking_says_so_and_frees_its_sockets() {
    // RFC-default timers take about 40 seconds to give up; the session is allowed 400ms. It must
    // report Failed, not stay "checking" behind a task that has ended.
    let impatient = SessionConfig { ice: IceConfig::default(), max_duration: ms(400), ..cfg() };
    let p = Prepared::prepare(&impatient).unwrap();
    let addrs: Vec<SocketAddr> = p.local_description().candidates.iter().map(|c| c.transport_addr).collect();
    let s = p.start(&impatient, dead_peer().await, IceRole::Controlling).unwrap();
    assert_eq!(s.settled(Duration::from_secs(5)).await, SessionStatus::Failed);
    for a in addrs {
        assert!(becomes_free(a, Duration::from_secs(2)).await, "a finished run must close its sockets too: {a}");
    }
}

// ─── Against an independent peer ───────────────────────────────────
//
// Two sessions running the same code agree with each other even if both have the credentials
// the wrong way round: each signs with what it thinks is the other's password, and the receiver
// checks against the same swapped value. So these tests use a raw socket as the peer and check
// what a session puts on the wire, and what it accepts, against the credentials its description
// *promised*, which is what a browser or any other stack will go by.
//
// Each runs under the IPv4-only policy and under the dual-stack one: a dual-stack machine lists
// IPv6 candidates first, and a test that took "the first loopback candidate" broke on exactly that.

const PEER_UFRAG: &str = "peer";
const PEER_PWD: &str = "peerPasswordPeerPassword01";

/// Wait for the reply to the request with this transaction ID. The session is itself sending
/// checks to the peer socket, so those are skipped.
async fn reply_to(peer: &UdpSocket, txn: [u8; 12]) -> Vec<u8> {
    let mut buf = [0u8; 1500];
    loop {
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf)).await.expect("a reply").unwrap();
        let m = parse_message(&buf[..n]).unwrap();
        if m.transaction_id == txn && m.class != MessageClass::Request {
            return buf[..n].to_vec();
        }
    }
}

/// An IPv4 peer, described as a remote candidate.
async fn ipv4_peer() -> (UdpSocket, IceDescription) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();
    let remote = IceDescription {
        ufrag: Some(PEER_UFRAG.into()), pwd: Some(PEER_PWD.into()),
        candidates: vec![Candidate::new(CandidateType::Host, addr, addr, 65535, 1)], ..Default::default()
    };
    (peer, remote)
}

async fn checks_are_addressed_and_signed_with_the_promised_credentials(config: SessionConfig) {
    let (peer, remote) = ipv4_peer().await;
    let p = Prepared::prepare(&config).unwrap();
    let (our_ufrag, our_pwd) = (p.local_description().ufrag.unwrap(), p.local_description().pwd.unwrap());
    let _session = p.start(&config, remote, IceRole::Controlling).unwrap();

    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf)).await.expect("a check arrives").unwrap();
    let raw = &buf[..n];
    let msg = parse_message(raw).expect("STUN");
    assert_eq!((msg.class, msg.method), (MessageClass::Request, Method::Binding));
    let attrs = decode_attributes(&msg.attributes_raw, &msg.transaction_id);
    let username = attrs.iter().find_map(|a| if let Attribute::Username(u) = a { Some(u.clone()) } else { None }).expect("USERNAME");
    assert_eq!(username, format!("{PEER_UFRAG}:{our_ufrag}"), "RFC 8445 §7.2.2: the peer's ufrag, then ours");
    assert!(verify_integrity(raw, PEER_PWD.as_bytes()), "signed with the PEER's password, which is how the peer will check it");
    assert!(!verify_integrity(raw, our_pwd.as_bytes()), "and not with our own");
}

#[tokio::test]
async fn a_session_addresses_and_signs_its_checks_with_the_credentials_the_sdp_promised() {
    checks_are_addressed_and_signed_with_the_promised_credentials(cfg()).await;
}

#[tokio::test]
async fn a_dual_stack_session_does_the_same_facing_an_ipv4_peer() {
    checks_are_addressed_and_signed_with_the_promised_credentials(dual_stack()).await;
}

async fn accepts_promised_credentials_and_refuses_the_other_way_round(config: SessionConfig) {
    let (peer, remote) = ipv4_peer().await;
    let p = Prepared::prepare(&config).unwrap();
    let local = p.local_description();
    let (our_ufrag, our_pwd) = (local.ufrag.clone().unwrap(), local.pwd.clone().unwrap());
    // The peer is an IPv4 socket, so it can only reach an IPv4 candidate, and on a dual-stack machine
    // the first loopback candidate is `::1`. Choose by family, not by position.
    let target = local
        .candidates
        .iter()
        .find(|c| c.transport_addr.is_ipv4() && c.transport_addr.ip().is_loopback())
        .expect("an IPv4 loopback candidate")
        .transport_addr;
    let session = p.start(&config, remote, IceRole::Controlling).unwrap();

    // A check, as the peer would build it from our SDP: USERNAME "our-ufrag:peer-ufrag", signed with OUR password.
    let check = |username: String, key: &str| {
        let mut attrs = build_attribute(ATTR_USERNAME, username.as_bytes());
        attrs.extend(build_attribute(ATTR_PRIORITY, &1_000_000u32.to_be_bytes()));
        attrs.extend(build_attribute(ATTR_ICE_CONTROLLED, &1u64.to_be_bytes()));
        let mut m = build_message(MessageClass::Request, Method::Binding, &[0x42; 12], &attrs);
        append_integrity(&mut m, key.as_bytes());
        append_fingerprint(&mut m);
        m
    };
    let class_of_reply = |raw: &[u8]| -> (MessageClass, u16) {
        let m = parse_message(raw).unwrap();
        let code = decode_attributes(&m.attributes_raw, &m.transaction_id)
            .iter()
            .find_map(|a| if let Attribute::ErrorCode { code, .. } = a { Some(*code) } else { None })
            .unwrap_or(0);
        (m.class, code)
    };

    peer.send_to(&check(format!("{our_ufrag}:{PEER_UFRAG}"), &our_pwd), target).await.unwrap();
    let ok = reply_to(&peer, [0x42; 12]).await;
    assert_eq!(class_of_reply(&ok), (MessageClass::SuccessResponse, 0), "the promised credentials are accepted");

    peer.send_to(&check(format!("{PEER_UFRAG}:{our_ufrag}"), PEER_PWD), target).await.unwrap();
    let refused = reply_to(&peer, [0x42; 12]).await;
    assert_eq!(class_of_reply(&refused), (MessageClass::ErrorResponse, 401), "the other way round is refused");
    assert_eq!((session.stats().answered, session.stats().unauthorized), (1, 1));
}

#[tokio::test]
async fn a_session_accepts_a_check_made_with_the_credentials_it_promised_and_refuses_the_other_way_round() {
    accepts_promised_credentials_and_refuses_the_other_way_round(cfg()).await;
}

#[tokio::test]
async fn a_dual_stack_session_does_the_same_when_ipv6_loopback_is_listed_first() {
    accepts_promised_credentials_and_refuses_the_other_way_round(dual_stack()).await;
}

// ─── Address families ──────────────────────────────────────────────

#[tokio::test]
async fn the_ipv4_only_policy_offers_no_ipv6_candidate_on_any_machine() {
    let d = Prepared::prepare(&cfg()).unwrap().local_description();
    assert!(!d.candidates.is_empty() && d.candidates.iter().all(|c| c.transport_addr.is_ipv4()), "{:?}", d.candidates);
}

#[tokio::test]
async fn two_sessions_complete_over_ipv6_when_the_machine_has_it() {
    if skip_without_ipv6() {
        return;
    }
    let c = ipv6_only();
    let (a, b) = connected(&c);
    assert!(addresses(&a).iter().all(|x| x.is_ipv6()) && !addresses(&a).is_empty(), "{:?}", addresses(&a));
    let (sa, sb) = tokio::join!(a.settled(Duration::from_secs(10)), b.settled(Duration::from_secs(10)));
    let (SessionStatus::Completed(pa), SessionStatus::Completed(_)) = (sa, sb) else { panic!("both must complete over IPv6: {sa:?} / {sb:?}") };
    assert!(pa.local.is_ipv6() && pa.remote.is_ipv6(), "{pa:?}");
    let addrs = addresses(&a);
    drop(a);
    for addr in addrs {
        assert!(becomes_free(addr, Duration::from_secs(2)).await, "hanging up must free {addr}");
    }
}

#[tokio::test]
async fn a_dual_stack_session_lists_ipv6_first_still_offers_ipv4_and_closes_both() {
    if skip_without_ipv6() {
        return;
    }
    let c = dual_stack();
    let (a, b) = connected(&c);
    let addrs = addresses(&a);
    assert!(addrs.first().is_some_and(|x| x.is_ipv6()), "IPv6 is preferred, so it comes first: {addrs:?}");
    assert!(addrs.iter().any(|x| x.is_ipv4()), "and IPv4 is still offered: {addrs:?}");
    let (sa, sb) = tokio::join!(a.settled(Duration::from_secs(10)), b.settled(Duration::from_secs(10)));
    assert!(matches!((sa, sb), (SessionStatus::Completed(_), SessionStatus::Completed(_))), "{sa:?} / {sb:?}");
    drop(a);
    for addr in addrs {
        assert!(becomes_free(addr, Duration::from_secs(2)).await, "hanging up must free {addr}, of either family");
    }
}
