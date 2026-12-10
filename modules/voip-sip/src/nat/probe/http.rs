//! The probe's local web server: serves the test page, and answers the offer the page posts.
//!
//! It listens on a port on the developer's machine and a browser talks to it, so it is held to the
//! standard of anything else that does:
//!
//! * The caller binds it to loopback. It never listens on the network.
//! * A request whose `Host` header is not `localhost` or `127.0.0.1` on this port is refused. That
//!   is the defence against DNS rebinding, where a hostile site points its own name at 127.0.0.1 so
//!   that the victim's browser sends it requests for the local server.
//! * A `POST` from another origin is refused.
//! * Headers, bodies and the time a request may take are all bounded.
//! * HTTP is only as much as this needs: one request per connection, no chunked bodies.

use super::{can_answer, sanitize_sdp, webrtc_answer};
use crate::nat::ice::{check_remote, role_for};
use crate::nat::session::{Prepared, SessionConfig, Snapshot};
use crate::sip::sdp::parse_sdp;
use nat_traversal::ice::sdp::Skip;
use nat_traversal::ice::IceRole;
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedSender;

const PAGE: &str = include_str!("page.html");
const MAX_HEADERS: usize = 16 * 1024;
const MAX_BODY: usize = 256 * 1024;
const REQUEST_TIME: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct ProbeConfig {
    pub session: SessionConfig,
    /// Where to write the sanitized offers, as ready-to-commit fixtures. `None` writes nothing.
    pub fixture_dir: Option<PathBuf>,
    /// How long to watch each session, and so how long its sockets stay open.
    pub observe_for: Duration,
}

/// What happened, for whoever is watching (the example prints these).
#[derive(Debug, Clone)]
pub enum ProbeEvent {
    Offer { browser: String, candidates: usize, skipped: Vec<Skip>, lite: bool, trickle: bool, saved: Option<PathBuf> },
    Answer { browser: String, sdp: String, role: IceRole, offered: usize },
    Status { browser: String, snapshot: Snapshot },
    Closed { browser: String, last: Snapshot },
    Refused { status: u16, reason: String },
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

type Failure = (u16, String);

fn fail<T>(status: u16, why: &str) -> Result<T, Failure> {
    Err((status, why.to_string()))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn read_request(stream: &mut TcpStream) -> Result<Request, Failure> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(p) = find(&buf, b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEADERS {
            return fail(431, "request headers too large");
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return fail(400, "connection closed before the request was complete"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).or_else(|_| fail(400, "headers are not text"))?;
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or("").split(' ');
    let (method, path) = (request_line.next().unwrap_or("").to_string(), request_line.next().unwrap_or("").to_string());
    let headers: HashMap<String, String> =
        lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    if headers.contains_key("transfer-encoding") {
        return fail(501, "chunked bodies are not supported");
    }
    let length: usize = match headers.get("content-length") {
        Some(v) => v.parse().or_else(|_| fail(400, "bad Content-Length"))?,
        None => 0,
    };
    if length > MAX_BODY {
        return fail(413, "body too large");
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return fail(400, "connection closed before the body was complete"),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    Ok(Request { method, path, headers, body })
}

async fn respond(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

fn local_origin(value: &str, port: u16) -> bool {
    [format!("localhost:{port}"), format!("127.0.0.1:{port}")].iter().any(|h| value == h)
}

/// Keep only what can safely be part of a file name.
fn file_safe(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(20).collect()
}

fn explain(skipped: &[Skip], why: String) -> String {
    if skipped.iter().any(|s| matches!(s, Skip::Hostname(_))) {
        format!(
            "{why}. The browser offered only .local (mDNS) names, which this probe never resolves. Chrome and Brave \
             reveal real addresses once the microphone is allowed; Firefox only while it is actually on, which the page \
             arranges while the browser gathers. If you still see this, allow the microphone for localhost and run the \
             test again, or turn off media.peerconnection.ice.obfuscate_host_addresses in about:config for the test \
             and restore it afterwards."
        )
    } else {
        why
    }
}

/// Answer an offer: parse it, check it, answer it, and start ICE.
fn answer_offer(req: &Request, cfg: &ProbeConfig, events: &UnboundedSender<ProbeEvent>) -> Result<String, Failure> {
    let browser = req.headers.get("x-probe-browser").map_or_else(|| "unknown".to_string(), |b| file_safe(b));
    let offer = parse_sdp(&req.body).map_err(|e| (400, format!("cannot parse the SDP: {e:?}")))?;
    let chosen = offer.media.iter().position(can_answer).ok_or((422, "the offer has no audio stream with PCMU or PCMA over RTP".to_string()))?;
    let remote = offer.ice_description(chosen).map_err(|e| (400, format!("the offer's ICE attributes are malformed: {e}")))?;

    let saved = cfg.fixture_dir.as_ref().and_then(|dir| {
        std::fs::create_dir_all(dir).ok()?;
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        let path = dir.join(format!("{browser}-{stamp}.sdp"));
        std::fs::write(&path, sanitize_sdp(&String::from_utf8_lossy(&req.body))).ok()?;
        Some(path)
    });
    let _ = events.send(ProbeEvent::Offer {
        browser: browser.clone(), candidates: remote.candidates.len(), skipped: remote.skipped.clone(), lite: remote.lite, trickle: remote.trickle, saved,
    });

    check_remote(&remote).map_err(|e| (422, explain(&remote.skipped, e.to_string())))?;
    let prepared = Prepared::prepare(&cfg.session).map_err(|e| (500, format!("cannot prepare ICE: {e}")))?;
    let local = prepared.local_description();
    let answer = webrtc_answer(&offer, &local).map_err(|e| (500, format!("cannot write the answer: {e}")))?;
    let role = role_for(false, remote.lite);
    let offered = remote.candidates.len();
    let session = prepared.start(&cfg.session, remote, role).map_err(|e| (500, format!("cannot start ICE: {e}")))?;
    let _ = events.send(ProbeEvent::Answer { browser: browser.clone(), sdp: answer.clone(), role, offered });

    // Watch the session, reporting each change, then let it go (which closes its sockets).
    let (events, window) = (events.clone(), cfg.observe_for);
    let mut rx = session.subscribe();
    tokio::spawn(async move {
        let deadline = Instant::now() + window;
        loop {
            let snapshot = *rx.borrow_and_update();
            let _ = events.send(ProbeEvent::Status { browser: browser.clone(), snapshot });
            let left = deadline.saturating_duration_since(Instant::now());
            if !matches!(tokio::time::timeout(left, rx.changed()).await, Ok(Ok(()))) {
                break;
            }
        }
        let _ = events.send(ProbeEvent::Closed { browser, last: session.snapshot() });
    });
    Ok(answer)
}

async fn handle(mut stream: TcpStream, port: u16, cfg: &ProbeConfig, events: &UnboundedSender<ProbeEvent>) -> io::Result<()> {
    let req = match read_request(&mut stream).await {
        Ok(r) => r,
        Err((status, why)) => {
            let _ = events.send(ProbeEvent::Refused { status, reason: why.clone() });
            return respond(&mut stream, status, "text/plain; charset=utf-8", why.as_bytes()).await;
        }
    };
    let allowed = req.headers.get("host").is_some_and(|h| local_origin(h, port));
    let origin_ok = req.headers.get("origin").map_or(true, |o| o.strip_prefix("http://").is_some_and(|rest| local_origin(rest, port)));
    if !allowed || (req.method == "POST" && !origin_ok) {
        let why = "refused: this server only answers requests addressed to localhost from its own page";
        let _ = events.send(ProbeEvent::Refused { status: 403, reason: why.into() });
        return respond(&mut stream, 403, "text/plain; charset=utf-8", why.as_bytes()).await;
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => respond(&mut stream, 200, "text/html; charset=utf-8", PAGE.as_bytes()).await,
        ("GET", "/favicon.ico") => respond(&mut stream, 204, "text/plain", b"").await,
        ("POST", "/offer") => match answer_offer(&req, cfg, events) {
            Ok(answer) => respond(&mut stream, 200, "text/plain; charset=utf-8", answer.as_bytes()).await,
            Err((status, why)) => {
                let _ = events.send(ProbeEvent::Refused { status, reason: why.clone() });
                respond(&mut stream, status, "text/plain; charset=utf-8", why.as_bytes()).await
            }
        },
        (_, "/") | (_, "/offer") | (_, "/favicon.ico") => respond(&mut stream, 405, "text/plain", b"method not allowed").await,
        _ => respond(&mut stream, 404, "text/plain", b"not found").await,
    }
}

/// Serve until the listener fails. Bind `listener` to loopback.
pub async fn serve(listener: TcpListener, cfg: ProbeConfig, events: UnboundedSender<ProbeEvent>) -> io::Result<()> {
    let port = listener.local_addr()?.port();
    let cfg = Arc::new(cfg);
    loop {
        let (stream, _) = listener.accept().await?;
        let (cfg, events) = (Arc::clone(&cfg), events.clone());
        tokio::spawn(async move {
            let _ = tokio::time::timeout(REQUEST_TIME, handle(stream, port, &cfg, &events)).await;
        });
    }
}
