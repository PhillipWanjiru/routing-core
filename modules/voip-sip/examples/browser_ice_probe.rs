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
use std::collections::HashMap;
use voip_sip::nat::probe::http::{serve, ProbeConfig, ProbeEvent};
use voip_sip::nat::probe::report::{report, StatusThrottle};
use voip_sip::nat::session::SessionConfig;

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
    // One throttle per browser, so two runs at once do not hide each other's updates.
    let mut throttles: HashMap<String, StatusThrottle> = HashMap::new();
    while let Some(event) = rx.recv().await {
        if let ProbeEvent::Status { browser, snapshot } = &event {
            let throttle = throttles.entry(browser.clone()).or_insert_with(|| StatusThrottle::new(Duration::from_secs(10)));
            if !throttle.admit(snapshot, std::time::Instant::now()) {
                continue;
            }
        }
        // Everything printed goes through `report`, which guarantees no line names an address.
        let mut lines = report(&event).into_iter();
        if let Some(headline) = lines.next() {
            println!("{} {headline}", at());
        }
        for line in lines {
            println!("{line}");
        }
        if matches!(event, ProbeEvent::Closed { .. }) {
            println!();
        }
    }
    Ok(())
}
