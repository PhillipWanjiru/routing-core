//! What the probe prints, and the guarantee that none of it names an address.
//!
//! Everything the probe prints is meant to be pasted into a bug report or a chat, so all of it goes
//! through this module, and a test feeds it events that carry real-looking addresses in every field
//! where one could appear. An earlier version printed the selected path of a completed session with
//! `{:?}`, which named both addresses; it was found when the first real run was pasted. As a last
//! line of defence every line is also passed through [`redact_addresses`], so a formatter that
//! forgets still cannot leak.

use super::http::ProbeEvent;
use super::{diagnose, is_anonymous_ip, sanitize_sdp};
use crate::nat::session::{SessionStatus, Snapshot};
use nat_traversal::ice::sdp::Skip;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

fn is_address(token: &str) -> Option<IpAddr> {
    // A scoped IPv6 address (`fe80::1%eth0`) names the interface; the address is what identifies.
    let bare = token.split('%').next().unwrap_or(token);
    let parse = |s: &str| s.parse::<IpAddr>().ok().or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()));
    parse(bare).or_else(|| parse(bare.trim_matches(|c| c == '.' || c == ':')))
}

/// Replace every IP address or socket address in `text` that identifies a machine. Loopback,
/// unspecified and documentation addresses (what the sanitizer produces) are left alone.
pub fn redact_addresses(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if token.is_empty() {
            return;
        }
        match is_address(token) {
            Some(ip) if !is_anonymous_ip(ip) => out.push_str("<address>"),
            _ => out.push_str(token),
        }
        token.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '[' | ']' | '%') {
            token.push(c);
        } else {
            flush(&mut token, &mut out);
            out.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

/// A session's status and counters, on one line, naming candidate types and ports but no address.
pub fn describe_status(s: &Snapshot) -> String {
    let st = &s.stats;
    let head = match s.status {
        SessionStatus::Checking => "Checking".to_string(),
        SessionStatus::Failed => "Failed".to_string(),
        SessionStatus::Completed(p) => format!(
            "Completed ({:?} candidate on port {} <-> {:?} candidate on port {})",
            p.local_type, p.local.port(), p.remote_type, p.remote.port()
        ),
    };
    format!(
        "{head}   [datagrams {}: not-STUN {}, requests {} (answered {}, 401 {}, 400 {}, 487 {}, dropped {}), responses {}, other {}]",
        st.datagrams, st.not_stun, st.requests, st.answered, st.unauthorized, st.bad_requests, st.role_conflicts, st.ignored_requests, st.responses, st.other
    )
}

fn describe_skip(s: &Skip) -> String {
    match s {
        Skip::Transport(t) => format!("a {t} candidate (only UDP is used)"),
        Skip::CandidateType(t) => format!("a candidate of type {t}"),
        Skip::Hostname(_) => "a candidate with a hostname, an mDNS .local name that is never resolved".to_string(),
        Skip::Component(c) => format!("a candidate for component {c}"),
    }
}

/// The lines to print for an event: the first is the headline, the rest continue it. No line names
/// an address.
pub fn report(event: &ProbeEvent) -> Vec<String> {
    let lines: Vec<String> = match event {
        ProbeEvent::Offer { browser, candidates, skipped, lite, trickle, saved } => {
            let mut v = vec![format!(
                "{browser}: offer received: {candidates} usable candidate(s), {} skipped as unsupported, lite={lite}, trickle={trickle}",
                skipped.len()
            )];
            v.extend(skipped.iter().map(|s| format!("      skipped: {}", describe_skip(s))));
            if let Some(name) = saved.as_ref().and_then(|p| p.file_name()) {
                v.push(format!("      sanitized fixture saved as {}", name.to_string_lossy()));
            }
            v
        }
        ProbeEvent::Answer { browser, sdp, role, offered } => {
            let mut v = vec![format!(
                "{browser}: answering as {role:?}, having been offered {offered} candidate(s). The answer (addresses and credentials replaced, so it is safe to paste), in case the browser refuses it:"
            )];
            v.extend(sanitize_sdp(sdp).lines().map(|l| format!("      | {l}")));
            v
        }
        ProbeEvent::Status { browser, snapshot } => vec![format!("{browser}: {}", describe_status(snapshot))],
        ProbeEvent::Closed { browser, last } => {
            let done = if matches!(last.status, SessionStatus::Completed(_)) { "completed" } else { "did not complete" };
            let mut v = vec![format!("{browser}: session ended ({done}).")];
            v.extend(diagnose(last).into_iter().map(|l| format!("      -> {l}")));
            v
        }
        ProbeEvent::Refused { status, reason } => vec![format!("refused a request ({status}): {reason}")],
    };
    lines.iter().map(|l| redact_addresses(l)).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Checking,
    Completed,
    Failed,
}

fn kind_of(s: &Snapshot) -> Kind {
    match s.status {
        SessionStatus::Checking => Kind::Checking,
        SessionStatus::Completed(_) => Kind::Completed,
        SessionStatus::Failed => Kind::Failed,
    }
}

/// Decides which status updates are worth printing. A completed session keeps receiving consent
/// checks for as long as the call lasts, and each one changes a counter, so printing every change
/// buries the one line that matters. A change of kind (checking, completed, failed) is always
/// printed; otherwise at most one update per `every`.
pub struct StatusThrottle {
    every: Duration,
    last: Option<(Kind, Instant)>,
}

impl StatusThrottle {
    pub fn new(every: Duration) -> Self {
        StatusThrottle { every, last: None }
    }

    pub fn admit(&mut self, snapshot: &Snapshot, now: Instant) -> bool {
        let kind = kind_of(snapshot);
        let admit = match self.last {
            None => true,
            Some((k, at)) => k != kind || now.duration_since(at) >= self.every,
        };
        if admit {
            self.last = Some((kind, now));
        }
        admit
    }
}
