# Testing ICE against a real browser

Every ICE test in this repository, until this one, has had this project's code on both ends. Such tests
can agree with each other and still disagree with the rest of the world: for example, a mix-up of the
two sides' credentials made the same way on both ends is invisible to them. A browser is an independent
implementation. The probe runs this project's ICE agent against one, for real, and reports where they
agree and where they do not.

## What it does

The probe is a small web server on your own machine. A page it serves makes the browser create a WebRTC
connection and send its offer to the probe. The probe answers it with this project's ICE agent. ICE then
runs between the browser and the agent, over real UDP, on your network.

**It speaks ICE only.** A browser insists on DTLS, which this project does not implement, so the probe's
answer carries a deliberately fake fingerprint. ICE can complete; the DTLS handshake that follows will
fail, and the browser will say so (`connectionState: failed`). That is expected and is not a problem:
ICE completing is what is being tested. When DTLS packets arrive over the pair ICE nominated, the probe
says so, which proves the pair carries traffic in both directions.

## How to run it

```bash
cd ~/Desktop/routing-core
cargo run -p voip-sip --example browser_ice_probe
```

The first build takes a minute. It prints `ICE probe listening on http://localhost:8080/`.

1. Open that address in the browser.
2. Press **1. Allow microphone** and allow it. Browsers hide your real addresses behind `.local` names
   until you do, and Firefox only while the microphone is actually on; without real addresses the probe
   has no usable candidates to talk to. So the page keeps the microphone on for the few seconds your
   browser takes to gather its addresses, then releases it, and your browser shows its recording
   indicator meanwhile. Nothing is recorded, played or sent.
3. Press **2. Run the test** and wait about 25 seconds. The page prints each state change and, after 20
   seconds, a `RESULT` line.
4. In the terminal the probe prints what it saw and a plain-language diagnosis. Press Ctrl-C when it says
   `session ended`.
5. Repeat with the other browsers, and once more with the STUN checkbox ticked.

Options: `--port N`, `--fixtures DIR`, `--observe SECONDS`, `--loopback` (also offer 127.0.0.1, for a
machine with no network address).

## What to paste back

Two things: the page's log (the **Copy log** button) and everything the probe printed. **Both are safe to
share:** nothing the probe prints names an address (the answer is printed through the sanitizer, status and
diagnosis lines name candidate types and ports only, and a final pass redacts anything that slips through;
a test feeds it real-looking addresses, hostnames, paths and credentials to check this). The page's log
contains your browser's user-agent string and no addresses. Status lines are printed when the state changes
and then at most every ten seconds, because a completed session keeps receiving the browser's consent checks.

The most useful single line is the diagnosis at the end. It says how far the browser's packets got:
nothing arrived, packets arrived that were not STUN, checks arrived but failed authentication (the case
that means this agent and the browser disagree), or ICE completed.

## What each browser is expected to do

| Browser | Expectation |
|---|---|
| Chrome | Works (158 and 159); recorded in `docs/INTEROP.md`. Host addresses stay hidden behind `.local` until you allow the microphone. |
| Firefox | The first run (2026-12-10) was refused: Firefox offered only `.local` names even after microphone permission, because the page had stopped the microphone at once. The page now keeps it on while Firefox gathers, which is the likely fix and is untested until re-run. If it still fails, turn off `media.peerconnection.ice.obfuscate_host_addresses` in `about:config` for the test and restore it afterwards. |
| Brave | Works with its default settings (Chromium 159); recorded in `docs/INTEROP.md`. It has its own WebRTC IP-handling setting (`brave://settings/privacy`); if a different setting hides host candidates, the page reports 0 and that is itself a result. Brave and Chrome share an engine, so they are one implementation, not two. |
| Tor Browser | WebRTC is **disabled by design**; the page will say so. That is the correct result. Do not enable it: doing so defeats the protection Tor Browser exists to give. |

If nothing arrives at all, check for a firewall (`sudo ufw status`): the probe opens ordinary UDP ports,
and the browser has to reach them.

## Captured offers become test fixtures

Each offer the probe receives is saved, **sanitized**, to `browser-fixtures/<browser>-<time>.sdp`.
Sanitizing replaces addresses with documentation addresses (RFC 5737, RFC 3849), credentials and
fingerprints with fixed patterns, candidate foundations with small numbers (a foundation can be a hash of
the address it was derived from), and identifiers with placeholders, and leaves the structure exactly as
it was. `browser-fixtures/` is git-ignored: moving a capture into the tests is the decision to commit it.
To keep one as a test:

```bash
mv browser-fixtures/*.sdp modules/voip-sip/tests/fixtures/browser/
cargo test -p voip-sip --test browser_fixtures_test
```

A capture saved by an earlier version may still carry foundations that encode an address; this fixes
them in place, and does nothing to a file that is already clean:

```bash
cargo run -p voip-sip --example sanitize_capture -- browser-fixtures/*.sdp
```

That test fails the build if any file in the directory still contains a real-looking address,
credential or fingerprint. The repository is public, so what is committed stays committed. Commit
nothing from your machine except sanitized fixtures.

## The server is a security surface

It listens on a port, so it is held to that standard: loopback only; a request whose `Host` header is
not `localhost` or `127.0.0.1` on its port is refused (the defence against DNS rebinding); a `POST` from
another origin is refused; headers, bodies and request time are all bounded.
