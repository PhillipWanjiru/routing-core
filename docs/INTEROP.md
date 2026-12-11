# Interoperability results

A dated record of runs of this project's ICE agent against independent implementations. Every test
before the first of these had this project's code on both ends. Each entry says what was run, what
happened, and, as important, what the run does not show.

Runs are made with the probe (`docs/BROWSER_TESTING.md`). To add one, append an entry and commit the
sanitized capture the probe saved.

## 2026-12-09: Chrome 158, Linux x86_64

**Setup.** The probe at commit `23c89e5`, Chrome 158.0.0.0 on Kubuntu. Browser and probe on the same
machine, so the nominated pair is the machine's LAN address to itself. Microphone permission was granted,
so host addresses were not hidden behind `.local` names. The STUN checkbox was ticked.

**The offer.** Two usable UDP candidates; one TCP candidate, skipped because only UDP is used.
`lite=false`, `trickle=true`. Chrome took the controlling role; the agent was controlled.

**What happened.**

- Chrome accepted the agent's answer (`setRemoteDescription` succeeded) and reported
  `iceConnectionState: connected` in the same second.
- The agent completed on a host-to-host pair. Over the 34 seconds from completion to the last line
  captured, it answered 17 of Chrome's checks, **with no rejections of any kind**: 401, 400, 487 and
  dropped were all zero. Chrome sends these periodically for as long as a connection is up (consent
  freshness, RFC 7675), so this is the agent answering a real peer's checks well after ICE completed.
- The agent's own first check was answered by Chrome, so Chrome accepted its username and integrity.
- After ICE completed, 20 datagrams that were not STUN arrived over the nominated pair. They came in
  steps at roughly doubling intervals (about 0.1, 0.2, 0.4, 0.8, 1.6, 3.2, 6.4 and 12.8 seconds apart),
  which is what a DTLS handshake looks like when its first flight goes unanswered. The packets were
  counted, not decoded, so this is an inference from their timing.
- Chrome's `connectionState` stayed `connecting`. DTLS cannot complete, because the probe does not speak
  it. That is expected and is not part of what is being tested.

**What it shows.** A real browser and this agent agree about ICE in both directions: the browser's checks
authenticate against the credentials the agent advertised, and the agent's checks authenticate against the
browser's. That closes the specific blind spot found while testing the per-call session (see
`VERIFICATION.md`): a mix-up of the two sides' credentials, made identically on both ends, is invisible to
tests that only talk to themselves, and could not have survived this. It also shows the answer is
acceptable to Chrome, that the agent keeps answering after completion, and that the browser then uses the
nominated pair.

**What it does not show.**

- Any browser other than Chrome. Firefox and Brave are untested.
- IPv6, a NAT, a server-reflexive or relayed path. The pair was the machine's own IPv4 address to itself.
- This agent as the controlling side against a real implementation, or ICE restarts, or trickle.
- Media. There is no DTLS, so no media was exchanged.
- That it works on any machine but one.

The sanitized capture is committed as `modules/voip-sip/tests/fixtures/browser/chrome-158-linux.sdp`, the
repository's first offer that was captured and not remembered, with tests on what Chrome sent and on the
answer built for it. Two things in it differ from the offer the earlier tests had assumed: Chrome's `m=` line
names the server-reflexive candidate and not the host, and its `a=msid-semantic` carried no stream id.

**Evidence** (the last status line captured, 34.2 seconds after completion):
`datagrams 38 = not-STUN 20 + requests 17 + responses 1 + other 0; requests answered 17, 401 0, 400 0, 487 0, dropped 0`.

## 2026-12-10: Chrome 159, Brave and Firefox 162, Linux x86_64

**Setup.** The probe at commit `70d8fa1`, the same machine, each browser with microphone permission granted
and the STUN checkbox **not** ticked. Brave is Chromium 159 underneath; the page identified it through
`navigator.brave`.

**Chrome 159.** Two usable UDP candidates and one TCP candidate, skipped. ICE completed on a host-to-host
pair in the second the offer arrived, and Chrome reported `connected` in the same second. Over the 84.7
seconds from completion to the last status line, the agent answered 36 of Chrome's checks, none rejected.
22 datagrams that were not STUN arrived after ICE: 16 within the first ten seconds, in the doubling pattern
described above, then 2 more at intervals and none after that.

**Brave.** One usable UDP candidate and one TCP candidate, skipped; Chrome, on the same machine, offered
two usable ones, and the reason was not investigated. ICE completed on a host-to-host pair and Brave
reported `connected`. Over the same 84.7 seconds the agent answered 36 checks, none rejected, and the same 22
non-STUN datagrams arrived.

**Firefox 162.** Refused, and no ICE ran. Firefox offered four candidates, every one either a TCP candidate
or a `.local` (mDNS) name, so the probe had nothing it could use, although microphone permission had been
granted. The page had stopped the microphone the instant permission was granted. Chrome and Brave keep
revealing real addresses after that; Firefox's address hiding is documented to relax while capture is
active, so the page now keeps the microphone on while the browser gathers. That this fixes it is a
hypothesis until Firefox has been run again.

**What it shows.** The Chrome result repeats on a newer version and on Brave. Chrome and Brave share
Chromium's libwebrtc, so they are one implementation, not two, and Brave completing says something about
Brave's configuration, not about a second implementation agreeing. It says nothing about Firefox's ICE, which has not
run.

**What it does not show.** Anything about Firefox's ICE; NAT, server-reflexive or relayed paths (every
selected pair was host to host); IPv6 peers; this agent as the controlling side; media.

**Evidence** (Chrome at 112.0 s, Brave at 158.1 s, both 84.7 s after completion):
`datagrams 59: not-STUN 22, requests 36 (answered 36, 401 0, 400 0, 487 0, dropped 0), responses 1, other 0`.
