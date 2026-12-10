//! A probe for testing ICE against a real browser.
//!
//! Every ICE test so far has had this project's code on both ends, so its tests can agree with
//! each other and still disagree with the rest of the world: a credential mix-up made the same
//! way on both sides, say, is invisible to them. A browser is an independent implementation, and
//! the only way to find out where this one differs is to run them against each other.
//!
//! The probe has three parts:
//!
//! * [`sanitize_sdp`]: a captured offer carries the machine's real addresses and live credentials,
//!   so before one is committed to a public repository as a test fixture every identifying value
//!   is replaced, with the structure left exactly as it was.
//! * [`webrtc_answer`]: the answer to a browser's offer, in the shape a browser will accept.
//!   **It is for the ICE probe only.** A browser insists on DTLS, which this project does not
//!   speak, so the answer carries a deliberately fake fingerprint: ICE can complete, and the DTLS
//!   handshake that follows will fail. That is enough, because ICE completing is what is being
//!   tested.
//! * [`http`]: a small local server that serves the test page and answers the offer it posts.

use crate::nat::session::{SessionStatus, Snapshot};
use crate::sip::sdp::{MediaDescription, SdpSession};
use crate::sip::sdp_builder::{build_description, BuildError, Description, Format, MediaSection, Origin, Section};
use nat_traversal::ice::sdp::{EncodeOptions, IceDescription};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod http;
pub mod report;

// ─── Sanitising a captured SDP ─────────────────────────────────────

/// A string of `len` characters cycling through `alphabet`, starting `seed` characters in.
fn filler(len: usize, alphabet: &str, seed: usize) -> String {
    let chars: Vec<char> = alphabet.chars().collect();
    (0..len).map(|i| chars[(i + seed) % chars.len()]).collect()
}

#[derive(Default)]
struct Replacements {
    ips: HashMap<IpAddr, IpAddr>,
    v4: usize,
    v6: usize,
    hosts: HashMap<String, String>,
    ufrags: HashMap<String, String>,
    foundations: HashMap<String, usize>,
}

impl Replacements {
    /// Documentation addresses, in the order the real ones first appear, so the same address
    /// always becomes the same stand-in and different addresses stay different.
    fn ip(&mut self, ip: IpAddr) -> IpAddr {
        if let Some(r) = self.ips.get(&ip) {
            return *r;
        }
        let r = match ip {
            IpAddr::V4(_) => {
                let n = self.v4;
                self.v4 += 1;
                let net = [(192, 0, 2), (198, 51, 100), (203, 0, 113)][(n / 254) % 3];
                IpAddr::V4(Ipv4Addr::new(net.0, net.1, net.2, (n % 254) as u8 + 1))
            }
            IpAddr::V6(_) => {
                self.v6 += 1;
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, self.v6 as u16))
            }
        };
        self.ips.insert(ip, r);
        r
    }

    /// A candidate's foundation as a small number, in the order foundations first appear. A foundation
    /// is only ever compared for equality, so a number keeps everything a test can use. A real one can
    /// hide the address it was derived from: this project's own is a hash of the candidate's type and
    /// address, which anyone can reverse by hashing every address in a /16 (a fraction of a second),
    /// and older libwebrtc used a CRC of the same.
    fn foundation(&mut self, foundation: &str) -> usize {
        let next = self.foundations.len() + 1;
        *self.foundations.entry(foundation.to_string()).or_insert(next)
    }

    fn host(&mut self, name: &str) -> String {
        let n = self.hosts.len() + 1;
        self.hosts.entry(name.to_string()).or_insert_with(|| format!("00000000-0000-4000-8000-{n:012}.local")).clone()
    }
}

/// Looks like the mDNS name a browser uses in place of a host address: `<uuid>.local`.
fn is_mdns_name(token: &str) -> bool {
    token.strip_suffix(".local").is_some_and(|u| u.len() == 36 && u.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
}

fn sanitize_line(line: &str, r: &mut Replacements) -> String {
    let attr = |prefix: &str| line.strip_prefix(prefix);
    if let Some(v) = attr("a=ice-ufrag:") {
        return format!("a=ice-ufrag:{}", r.ufrags.get(v).cloned().unwrap_or_else(|| filler(v.len(), "abcdefghijklmnopqrstuvwxyz", 0)));
    }
    if let Some(v) = attr("a=ice-pwd:") {
        let seed = r.ufrags.len();
        return format!("a=ice-pwd:{}", filler(v.len(), "0123456789abcdefghijklmnopqrstuvwxyz", seed));
    }
    if let Some(v) = attr("a=fingerprint:") {
        let (alg, bytes) = v.split_once(' ').unwrap_or((v, ""));
        let n = bytes.split(':').filter(|b| !b.is_empty()).count();
        let pattern: Vec<&str> = (0..n).map(|i| ["DE", "AD", "BE", "EF"][i % 4]).collect();
        return format!("a=fingerprint:{alg} {}", pattern.join(":"));
    }
    if let Some(v) = attr("a=ssrc:") {
        // `a=ssrc:<id> cname:<value>`: the id is random and harmless; the value identifies.
        if let Some((id, rest)) = v.split_once(' ') {
            if let Some((key, _)) = rest.split_once(':') {
                if ["cname", "msid", "mslabel", "label"].contains(&key) {
                    return format!("a=ssrc:{id} {key}:sanitized");
                }
            }
        }
    }
    if let Some(v) = attr("a=msid-semantic:") {
        // `a=msid-semantic: WMS <stream id>`: the stream id is chosen by the page and is a stable
        // identifier. A wildcard names nothing, so it stays.
        let lead = &v[..v.len() - v.trim_start().len()];
        let mut tokens = v.split_whitespace();
        let semantic = tokens.next().unwrap_or("WMS");
        let rest: String = tokens.map(|t| if t == "*" { " *".to_string() } else { " sanitized".to_string() }).collect();
        return format!("a=msid-semantic:{lead}{semantic}{rest}");
    }
    if attr("a=msid:").is_some() {
        return "a=msid:sanitized sanitized".to_string();
    }
    line.split(' ')
        .map(|tok| {
            if let Some(s) = r.ufrags.get(tok) {
                return s.clone();
            }
            if let Ok(ip) = tok.parse::<IpAddr>() {
                if ip.is_unspecified() || ip.is_loopback() {
                    return tok.to_string();
                }
                return r.ip(ip).to_string();
            }
            if is_mdns_name(tok) {
                return r.host(tok);
            }
            tok.to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Replace everything in `sdp` that identifies the machine or the session, leaving the structure
/// as it was. Addresses become documentation addresses, credentials and fingerprints become
/// fixed patterns of the same length, candidate foundations become small numbers, and identifiers
/// become placeholders. Line endings are kept.
///
/// Deterministic, and idempotent: sanitising its own output changes nothing.
pub fn sanitize_sdp(sdp: &str) -> String {
    let mut r = Replacements::default();
    // Each distinct ufrag gets its own stand-in, so candidate lines (which repeat it) still match.
    for line in sdp.lines() {
        if let Some(v) = line.trim_end_matches('\r').strip_prefix("a=ice-ufrag:") {
            let k = r.ufrags.len();
            r.ufrags.entry(v.to_string()).or_insert_with(|| filler(v.len(), "abcdefghijklmnopqrstuvwxyz", k * 7));
        }
    }
    let mut out = String::with_capacity(sdp.len());
    for raw in sdp.split_inclusive('\n') {
        let (body, ending) = match raw.strip_suffix("\r\n") {
            Some(b) => (b, "\r\n"),
            None => match raw.strip_suffix('\n') {
                Some(b) => (b, "\n"),
                None => (raw, ""),
            },
        };
        // `a=candidate:<foundation> ...`: the foundation first, then the rest of the line as any other.
        let body = match body.strip_prefix("a=candidate:") {
            Some(rest) => {
                let (foundation, tail) = rest.split_once(' ').unwrap_or((rest, ""));
                let n = r.foundation(foundation);
                if tail.is_empty() { format!("a=candidate:{n}") } else { format!("a=candidate:{n} {tail}") }
            }
            None => body.to_string(),
        };
        out.push_str(&sanitize_line(&body, &mut r));
        out.push_str(ending);
    }
    out
}

// ─── Answering a browser's offer ───────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// The offer has no audio stream this probe can answer: it needs PCMU or PCMA over RTP.
    NoAcceptableAudio,
    Build(BuildError),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::NoAcceptableAudio => write!(f, "the offer has no audio stream with PCMU or PCMA over RTP"),
            ProbeError::Build(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// The codecs the probe will answer with: the G.711 pair, which `voip-sip` implements.
const CODECS: [(u8, &str); 2] = [(0, "PCMU/8000"), (8, "PCMA/8000")];

/// The value of attribute `name` in `media`, if present. A flag with no value gives `Some("")`.
fn attribute<'a>(media: &'a MediaDescription, name: &str) -> Option<&'a str> {
    media.attributes.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_deref().unwrap_or(""))
}

pub(crate) fn can_answer(m: &MediaDescription) -> bool {
    m.media_type.eq_ignore_ascii_case("audio")
        && m.port != 0
        && m.protocol.contains("RTP/")
        && m.payload_types.iter().any(|pt| CODECS.iter().any(|(p, _)| p == pt))
}

/// The direction to answer with (RFC 3264 §6.1): the mirror of the offer's.
fn answered_direction(m: &MediaDescription) -> &'static str {
    ["sendonly", "recvonly", "inactive"]
        .iter()
        .find(|d| attribute(m, d).is_some())
        .map_or("sendrecv", |d| match *d {
            "sendonly" => "recvonly",
            "recvonly" => "sendonly",
            _ => "inactive",
        })
}

/// The answer to a browser's offer, for the ICE probe (see the module documentation).
///
/// It accepts the first audio stream it can (PCMU or PCMA), declines every other `m=` line as the
/// answer must, mirrors the offer's `mid`, direction and `rtcp-mux`, rewrites the BUNDLE group to
/// name only what was accepted, and carries `local`'s ICE credentials and candidates. A DTLS
/// transport also gets `a=setup` and the fake fingerprint.
pub fn webrtc_answer(offer: &SdpSession, local: &IceDescription) -> Result<String, ProbeError> {
    let chosen = offer.media.iter().position(can_answer).ok_or(ProbeError::NoAcceptableAudio)?;
    let m = &offer.media[chosen];
    let mid = attribute(m, "mid").map(str::to_string);

    let formats: Vec<Format> = m
        .payload_types
        .iter()
        .filter_map(|pt| CODECS.iter().find(|(p, _)| p == pt))
        .map(|(p, name)| Format { payload_type: *p, rtpmap: Some((*name).to_string()) })
        .collect();

    let mut attributes = Vec::new();
    if let Some(mid) = &mid {
        attributes.push(format!("mid:{mid}"));
    }
    attributes.push(answered_direction(m).to_string());
    if attribute(m, "rtcp-mux").is_some() {
        attributes.push("rtcp-mux".to_string());
    }
    if m.protocol.contains("TLS") {
        // The offerer is usually `actpass`; a DTLS answer takes one role or the other.
        let setup = match attribute(m, "setup") {
            Some("passive") => "active",
            _ => "passive",
        };
        attributes.push(format!("setup:{setup}"));
        let fake: Vec<&str> = (0..32).map(|i| ["DE", "AD", "BE", "EF"][i % 4]).collect();
        attributes.push(format!("fingerprint:sha-256 {}", fake.join(":")));
    }

    // Only the accepted mid stays in the BUNDLE group; the declined ones are no longer bundled.
    let mut session_attributes = Vec::new();
    let offered_bundle = offer.attributes.iter().any(|(n, v)| n.eq_ignore_ascii_case("group") && v.as_deref().is_some_and(|v| v.starts_with("BUNDLE")));
    if let (true, Some(mid)) = (offered_bundle, &mid) {
        session_attributes.push(format!("group:BUNDLE {mid}"));
    }

    let origin_ip = default_ip(local);
    let sections = offer
        .media
        .iter()
        .enumerate()
        .map(|(i, other)| {
            if i == chosen {
                Section::Active(MediaSection {
                    media_type: m.media_type.clone(),
                    protocol: m.protocol.clone(),
                    formats: formats.clone(),
                    fallback: std::net::SocketAddr::new(origin_ip, 9),
                    ice: Some(local.clone()),
                    attributes: attributes.clone(),
                })
            } else {
                let mut rejected = Vec::new();
                if let Some(mid) = attribute(other, "mid") {
                    rejected.push(format!("mid:{mid}"));
                }
                rejected.push("inactive".to_string());
                Section::Rejected {
                    media_type: other.media_type.clone(),
                    protocol: other.protocol.clone(),
                    format: other.payload_types.first().copied().unwrap_or(0),
                    attributes: rejected,
                }
            }
        })
        .collect();

    let description = Description {
        origin: Origin { username: "-".into(), session_id: 1, session_version: 1, address: origin_ip },
        session_attributes,
        sections,
    };
    build_description(&description, EncodeOptions::default()).map_err(ProbeError::Build)
}

/// The address to name in the `o=` line: the default candidate's, or loopback if there is none.
fn default_ip(local: &IceDescription) -> IpAddr {
    crate::nat::ice::default_candidate(&local.candidates).map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |c| c.transport_addr.ip())
}

// ─── Reading the result ────────────────────────────────────────────

/// What a session's status and counters say about how far the browser's packets got, in words.
///
/// A failed ICE run is not one failure but several, and each leaves a different trace: no packet
/// ever arrived, packets arrived but were not STUN, checks arrived but did not authenticate (the
/// case that means this agent and the browser disagree about something), and so on. Naming the
/// stage is the point of the counters, and of running against a real browser at all.
pub fn diagnose(snapshot: &Snapshot) -> Vec<String> {
    let st = &snapshot.stats;
    let completed = matches!(snapshot.status, SessionStatus::Completed(_));
    let mut out = Vec::new();
    if let SessionStatus::Completed(p) = snapshot.status {
        // Types and ports only: the log is meant to be pasted somewhere, and an address is not needed to read it.
        out.push(format!("ICE COMPLETED: {:?} candidate on port {} <-> {:?} candidate on port {}", p.local_type, p.local.port(), p.remote_type, p.remote.port()));
    }
    if st.datagrams == 0 {
        out.push(
            "No datagram from the browser has reached the agent at all. Either the browser sent its checks to addresses \
             this machine does not receive on (look at which candidates it offered), a firewall dropped them, or it \
             offered no usable candidates."
                .to_string(),
        );
    } else if st.requests == 0 && !completed {
        out.push(format!("{} datagram(s) arrived but none was a STUN request, so no ICE check was ever received.", st.datagrams));
    }
    if st.unauthorized > 0 {
        out.push(format!(
            "{} check(s) arrived but FAILED AUTHENTICATION (answered 401). The browser and this agent disagree about the \
             credentials, the username, or the integrity computation. This is the finding a test against our own code \
             could never produce.",
            st.unauthorized
        ));
    }
    if st.ignored_requests > 0 {
        out.push(format!("{} STUN request(s) were dropped without an answer: they were not recognised as ICE checks (no valid FINGERPRINT).", st.ignored_requests));
    }
    if st.bad_requests > 0 {
        out.push(format!("{} check(s) were answered 400: authenticated, but missing an attribute a check needs.", st.bad_requests));
    }
    if st.role_conflicts > 0 {
        out.push(format!("{} check(s) were answered 487 (role conflict): both ends believed they had the same role.", st.role_conflicts));
    }
    if st.answered > 0 && !completed {
        out.push(format!(
            "{} check(s) were answered successfully but ICE has not completed. The browser's checks are getting through; \
             either it has not nominated a pair, or this agent's own checks to the browser's candidates are not reaching it.",
            st.answered
        ));
    }
    if completed && st.not_stun > 0 {
        out.push(format!(
            "{} non-STUN datagram(s) arrived after ICE: that is the browser starting DTLS over the nominated pair, which proves \
             the pair carries traffic in both directions. (The handshake will fail; this probe does not speak DTLS.)",
            st.not_stun
        ));
    }
    if out.is_empty() {
        out.push("Still checking: nothing conclusive yet.".to_string());
    }
    out
}

/// An address that identifies nothing: loopback, unspecified, or one reserved for documentation
/// (RFC 5737 for IPv4, RFC 3849 for IPv6). The sanitizer produces these; anything else is a real
/// address of somebody's machine.
pub fn is_anonymous_ip(ip: IpAddr) -> bool {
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
