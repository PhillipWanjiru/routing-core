# Real browser offers

SDP offers captured from real browsers by the ICE probe (`cargo run -p voip-sip --example browser_ice_probe`),
used as test input by `browser_fixtures_test.rs`. See `docs/BROWSER_TESTING.md` for how to capture one.

**Every file here is sanitized.** The probe sanitizes before it writes: addresses become documentation
addresses, credentials and fingerprints become fixed patterns, identifiers become placeholders. The structure
is untouched, so the files still test the parser. A test fails the build if any file here still contains
a real address, a real-looking credential or a real fingerprint, because this repository is public and
what is committed stays committed.

Name: `<browser>-<unix seconds>.sdp`. Do not edit a fixture by hand.
