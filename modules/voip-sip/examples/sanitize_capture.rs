//! Sanitize saved captures in place.
//!
//! ```text
//! cargo run -p voip-sip --example sanitize_capture -- browser-fixtures/*.sdp
//! ```
//!
//! The probe sanitizes what it saves, so this is for captures made by an older version, whose
//! sanitizer missed something (the candidate foundations, before they were normalized). It is
//! idempotent: running it on a clean file changes nothing, and says so.

use voip_sip::nat::probe::sanitize_sdp;

fn main() {
    let files: Vec<String> = std::env::args().skip(1).collect();
    if files.is_empty() {
        eprintln!("usage: sanitize_capture FILE...");
        std::process::exit(2);
    }
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap_or_else(|e| {
            eprintln!("{file}: {e}");
            std::process::exit(1);
        });
        let clean = sanitize_sdp(&text);
        if clean == text {
            println!("{file}: already clean");
        } else {
            std::fs::write(&file, clean).unwrap_or_else(|e| {
                eprintln!("{file}: {e}");
                std::process::exit(1);
            });
            println!("{file}: re-sanitized");
        }
    }
}
