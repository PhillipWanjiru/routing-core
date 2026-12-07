//! Test this project's ICE agent against a real browser.
//!
//! ```text
//! cargo run -p voip-sip --example browser_ice_probe
//! ```
//!
//! then open the address it prints in the browser, press the two buttons, and paste back both the
//! browser's log (the page has a "Copy log" button) and everything this prints.
//!
//! Options: `--port N` (default 8080), `--fixtures DIR` (default `browser-fixtures`: where the
//! sanitized offers are saved), `--observe SECONDS` (default 90: how long each session is watched),
//! `--loopback` (also offer 127.0.0.1, for a machine with no network address).

use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc::unbounded_channel;
use voip_sip::nat::probe::diagnose;
use voip_sip::nat::probe::http::{serve, ProbeConfig, ProbeEvent};
use voip_sip::nat::session::{SessionConfig, SessionStatus};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = arg(&args, "--port").and_then(|p| p.parse().ok()).unwrap_or(8080);
    let fixtures = PathBuf::from(arg(&args, "--fixtures").unwrap_or_else(|| "browser-fixtures".into()));
    let observe = Duration::from_secs(arg(&args, "--observe").and_then(|s| s.parse().ok()).unwrap_or(90));

    let mut session = SessionConfig::default();
    session.policy.include_loopback = args.iter().any(|a| a == "--loopback");

    // Loopback only: this must never listen on the network.
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    println!("ICE probe listening on http://localhost:{port}/   (loopback only)");
    println!("Open that address in a browser, press \"1. Allow microphone\" and then \"2. Run the test\".");
    println!("Sanitized offers are saved to {}/ and are safe to commit.\n", fixtures.display());

    let (tx, mut rx) = unbounded_channel();
    tokio::spawn(serve(listener, ProbeConfig { session, fixture_dir: Some(fixtures), observe_for: observe }, tx));

    let started = std::time::Instant::now();
    let at = move || format!("[{:>6.1}s]", started.elapsed().as_secs_f32());
    let mut last_status = None;
    while let Some(event) = rx.recv().await {
        match event {
            ProbeEvent::Offer { browser, candidates, skipped, lite, trickle, saved } => {
                println!("{} {browser}: offer received: {candidates} usable candidate(s), {} skipped as unsupported, lite={lite}, trickle={trickle}", at(), skipped.len());
                for s in &skipped {
                    println!("{}   skipped: {s:?}", at());
                }
                if let Some(path) = saved {
                    println!("{}   sanitized fixture saved: {}", at(), path.display());
                }
            }
            ProbeEvent::Answer { browser, sdp, role, offered } => {
                println!("{} {browser}: answering as {role:?}, having been offered {offered} candidate(s). The answer (addresses and credentials replaced, so this is safe to paste), in case the browser refuses it:", at());
                for line in voip_sip::nat::probe::sanitize_sdp(&sdp).lines() {
                    println!("      | {line}");
                }
            }
            ProbeEvent::Status { browser, snapshot } => {
                if last_status != Some(snapshot) {
                    let s = snapshot.stats;
                    println!(
                        "{} {browser}: {:?}   [datagrams {} = not-STUN {} + requests {} + responses {} + other {}; requests answered {}, 401 {}, 400 {}, 487 {}, dropped {}]",
                        at(), snapshot.status, s.datagrams, s.not_stun, s.requests, s.responses, s.other, s.answered, s.unauthorized, s.bad_requests, s.role_conflicts, s.ignored_requests
                    );
                    last_status = Some(snapshot);
                }
            }
            ProbeEvent::Closed { browser, last } => {
                println!("{} {browser}: session ended ({}).", at(), if matches!(last.status, SessionStatus::Completed(_)) { "completed" } else { "did not complete" });
                for line in diagnose(&last) {
                    println!("      -> {line}");
                }
                println!();
            }
            ProbeEvent::Refused { status, reason } => println!("{} refused a request ({status}): {reason}", at()),
        }
    }
    Ok(())
}
