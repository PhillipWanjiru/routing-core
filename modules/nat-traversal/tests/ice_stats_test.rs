//! The ICE agent's diagnostic counters.
//!
//! A rejected datagram is dropped without a word, which is right for security and useless for
//! finding out why a real peer's checks never complete. The counters record the stage at which
//! a peer's packets stop getting through. They are tested for what each one counts, and for the
//! two identities that make them trustworthy: every datagram lands in exactly one bucket, and
//! every request lands in exactly one outcome.

use nat_traversal::ice::{Candidate, CandidateType, IceAction, IceAgent, IceConfig, IceCredentials, IceRole, IceStats, Nomination};
use nat_traversal::stun::attributes::{ATTR_ICE_CONTROLLING, ATTR_USERNAME};
use nat_traversal::stun::builder::{build_attribute, build_message};
use nat_traversal::stun::fingerprint::append_fingerprint;
use nat_traversal::stun::integrity::append_integrity;
use nat_traversal::stun::parser::{MessageClass, Method};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const AAD: &str = "10.0.0.1:5000";
const BAD: &str = "10.0.0.2:6000";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn creds(tag: &str) -> IceCredentials {
    IceCredentials { ufrag: format!("{tag}frg"), password: format!("{tag}-password-0123456789abcd") }
}
fn host(addr: &str) -> Candidate {
    Candidate::new(CandidateType::Host, a(addr), a(addr), 65535, 1)
}
fn config() -> IceConfig {
    IceConfig {
        ta: Duration::from_millis(20), min_rto: Duration::from_millis(100), max_transmissions: 7, final_wait_multiplier: 16,
        nomination: Nomination::Regular { delay: Duration::from_millis(100) },
    }
}
/// An agent at `me`, facing a peer at `peer`, whose credentials are `peer_creds`.
fn agent(role: IceRole, tie: u64, me: &str, peer: &str, my: IceCredentials, peer_creds: IceCredentials, now: Instant) -> IceAgent {
    IceAgent::new(config(), role, tie, my, peer_creds, vec![host(me)], vec![host(peer)], now)
}
/// A (controlling) and B (controlled), each knowing the other's real credentials.
fn pair(now: Instant) -> (IceAgent, IceAgent) {
    (
        agent(IceRole::Controlling, 100, AAD, BAD, creds("a"), creds("b"), now),
        agent(IceRole::Controlled, 50, BAD, AAD, creds("b"), creds("a"), now),
    )
}
/// Give `to` every datagram in `actions`, returning what it sends back.
fn deliver(to: &mut IceAgent, actions: Vec<IceAction>, now: Instant) -> Vec<IceAction> {
    let mut out = Vec::new();
    for IceAction::Send { from, to: dst, data } in actions {
        out.extend(to.handle_datagram(from, dst, &data, now));
    }
    out
}
fn first_datagram(actions: &[IceAction]) -> Vec<u8> {
    let IceAction::Send { data, .. } = &actions[0];
    data.clone()
}

#[test]
fn a_new_agent_has_seen_nothing() {
    let (_, b) = pair(Instant::now());
    assert_eq!(b.stats(), IceStats::default());
}

#[test]
fn datagrams_that_are_not_stun_are_counted_as_such() {
    // What arrives on the nominated pair once ICE is done: media and a DTLS handshake.
    let now = Instant::now();
    let (_, mut b) = pair(now);
    let dtls = [0x16, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 1, 2, 3, 4, 5];
    let rtp = [0x80, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0xAB];
    for junk in [&b"hello world"[..], &dtls[..], &rtp[..]] {
        assert!(b.handle_datagram(a(AAD), a(BAD), junk, now).is_empty());
    }
    assert_eq!(b.stats(), IceStats { datagrams: 3, not_stun: 3, ..IceStats::default() });
}

#[test]
fn a_plain_stun_binding_request_is_dropped_silently_and_counted() {
    // A STUN client probing for its address, not an ICE check: no FINGERPRINT.
    let now = Instant::now();
    let (_, mut b) = pair(now);
    let probe = build_message(MessageClass::Request, Method::Binding, &[7; 12], &[]);
    assert!(b.handle_datagram(a(AAD), a(BAD), &probe, now).is_empty(), "nothing is sent back");
    assert_eq!(b.stats(), IceStats { datagrams: 1, requests: 1, ignored_requests: 1, ..IceStats::default() });
}

#[test]
fn a_stun_indication_is_counted_as_neither_request_nor_response() {
    let now = Instant::now();
    let (_, mut b) = pair(now);
    let ind = build_message(MessageClass::Indication, Method::Binding, &[9; 12], &[]);
    assert!(b.handle_datagram(a(AAD), a(BAD), &ind, now).is_empty());
    assert_eq!(b.stats(), IceStats { datagrams: 1, other: 1, ..IceStats::default() });
}

#[test]
fn a_check_with_no_credentials_is_answered_401_and_counted() {
    let now = Instant::now();
    let (_, mut b) = pair(now);
    let mut m = build_message(MessageClass::Request, Method::Binding, &[3; 12], &[]);
    append_fingerprint(&mut m);
    assert_eq!(b.handle_datagram(a(AAD), a(BAD), &m, now).len(), 1, "a 401 goes back");
    assert_eq!(b.stats(), IceStats { datagrams: 1, requests: 1, unauthorized: 1, ..IceStats::default() });
}

#[test]
fn a_check_signed_with_the_wrong_password_is_answered_401_and_counted_by_the_receiver_only() {
    let now = Instant::now();
    // A believes B's password is something else.
    let mut a_agent = agent(IceRole::Controlling, 100, AAD, BAD, creds("a"), IceCredentials { ufrag: "bfrg".into(), password: "not-the-password-0123456789".into() }, now);
    let mut b = agent(IceRole::Controlled, 50, BAD, AAD, creds("b"), creds("a"), now);
    let checks = a_agent.poll(now);
    assert!(!checks.is_empty());
    deliver(&mut b, checks, now);
    assert_eq!((b.stats().requests, b.stats().unauthorized, b.stats().answered), (1, 1, 0));
    assert_eq!(a_agent.stats(), IceStats::default(), "the sender has received nothing yet");
}

#[test]
fn an_authenticated_check_missing_what_a_check_needs_is_answered_400_and_counted() {
    // Correctly signed, with USERNAME and ICE-CONTROLLING but no PRIORITY.
    let now = Instant::now();
    let (_, mut b) = pair(now);
    let mut attrs = build_attribute(ATTR_USERNAME, b"bfrg:afrg");
    attrs.extend(build_attribute(ATTR_ICE_CONTROLLING, &100u64.to_be_bytes()));
    let mut m = build_message(MessageClass::Request, Method::Binding, &[5; 12], &attrs);
    append_integrity(&mut m, creds("b").password.as_bytes());
    append_fingerprint(&mut m);
    assert_eq!(b.handle_datagram(a(AAD), a(BAD), &m, now).len(), 1, "a 400 goes back");
    assert_eq!(b.stats(), IceStats { datagrams: 1, requests: 1, bad_requests: 1, ..IceStats::default() });
}

#[test]
fn a_valid_check_is_answered_and_its_response_is_counted_on_the_sender() {
    let now = Instant::now();
    let (mut a_agent, mut b) = pair(now);
    let responses = deliver(&mut b, a_agent.poll(now), now);
    assert_eq!((b.stats().requests, b.stats().answered), (1, 1));
    deliver(&mut a_agent, responses, now);
    assert_eq!((a_agent.stats().responses, a_agent.stats().datagrams), (1, 1));
}

#[test]
fn a_role_conflict_is_counted_by_the_agent_that_refuses_it() {
    // Both believe they control. A (tie-breaker 100) meets B's check (tie-breaker 50): A keeps
    // the role and refuses with 487.
    let now = Instant::now();
    let mut a_agent = agent(IceRole::Controlling, 100, AAD, BAD, creds("a"), creds("b"), now);
    let mut b = agent(IceRole::Controlling, 50, BAD, AAD, creds("b"), creds("a"), now);
    deliver(&mut a_agent, b.poll(now), now);
    assert_eq!((a_agent.stats().role_conflicts, a_agent.stats().answered), (1, 0));

    // And the mirror: both believe they are controlled. B (tie-breaker 50) meets A's check
    // (tie-breaker 100): B's is lower, so B refuses.
    let mut a2 = agent(IceRole::Controlled, 100, AAD, BAD, creds("a"), creds("b"), now);
    let mut b2 = agent(IceRole::Controlled, 50, BAD, AAD, creds("b"), creds("a"), now);
    deliver(&mut b2, a2.poll(now), now);
    assert_eq!((b2.stats().role_conflicts, b2.stats().answered), (1, 0));
}

// ─── The accounting identities ─────────────────────────────────────

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn every_datagram_lands_in_exactly_one_bucket_and_every_request_in_exactly_one_outcome() {
    let now = Instant::now();
    let (mut a_agent, mut b) = pair(now);
    let valid = first_datagram(&a_agent.poll(now));
    let mut wrong_pw = agent(IceRole::Controlling, 100, AAD, BAD, creds("a"), IceCredentials { ufrag: "bfrg".into(), password: "not-the-password-0123456789".into() }, now);
    let wrongly_signed = first_datagram(&wrong_pw.poll(now));
    let mut no_priority = build_attribute(ATTR_USERNAME, b"bfrg:afrg");
    no_priority.extend(build_attribute(ATTR_ICE_CONTROLLING, &100u64.to_be_bytes()));
    let mut missing = build_message(MessageClass::Request, Method::Binding, &[5; 12], &no_priority);
    append_integrity(&mut missing, creds("b").password.as_bytes());
    append_fingerprint(&mut missing);
    let indication = build_message(MessageClass::Indication, Method::Binding, &[9; 12], &[]);
    let plain = build_message(MessageClass::Request, Method::Binding, &[7; 12], &[]);

    let mut r = Rng(0x1CE5_7A75);
    let n = 8000u64;
    for _ in 0..n {
        let mut bytes = match r.below(8) {
            0 => valid.clone(),
            1 => wrongly_signed.clone(),
            2 => missing.clone(),
            3 => indication.clone(),
            4 => plain.clone(),
            _ => valid.clone(),
        };
        // Most of them are then damaged in some way.
        if r.below(10) < 7 && !bytes.is_empty() {
            let i = r.below(bytes.len() as u64) as usize;
            match r.below(5) {
                0 => bytes[i] ^= 1 << r.below(8),
                1 => bytes.truncate(i),
                2 => bytes.insert(i, r.below(256) as u8),
                3 => bytes[i] = 0,
                _ => {
                    let len = bytes.len();
                    bytes.extend(std::iter::repeat(0xAA).take(r.below(8) as usize % (len + 1)));
                }
            }
        }
        b.handle_datagram(a(AAD), a(BAD), &bytes, now);
    }

    let s = b.stats();
    assert_eq!(s.datagrams, n, "every datagram was counted");
    assert_eq!(s.datagrams, s.not_stun + s.requests + s.responses + s.other, "and in exactly one bucket: {s:?}");
    assert_eq!(s.requests, s.answered + s.unauthorized + s.bad_requests + s.role_conflicts + s.ignored_requests, "every request has exactly one outcome: {s:?}");
    for (name, count) in [("not_stun", s.not_stun), ("answered", s.answered), ("unauthorized", s.unauthorized), ("bad_requests", s.bad_requests), ("ignored_requests", s.ignored_requests), ("other", s.other)] {
        assert!(count > 0, "the mix must reach {name}, or the identities are tested on a trivial input: {s:?}");
    }
}
