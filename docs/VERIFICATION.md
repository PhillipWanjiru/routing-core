# Verification

A passing test suite proves little if the tests share the code's
misunderstanding. This project layers several kinds of check so that no single
one can quietly agree with a wrong implementation.

## Layers

1. **Reference vectors.** Hash and checksum primitives are checked against
   published values: MD5, SHA-1, HMAC-SHA1 (RFC 2202 case 1) and the standard
   CRC-32 check value.
2. **An independent oracle.** Messages are built by a separate Python
   implementation (`hmac`, `hashlib`, `zlib`) from the RFC's construction
   rules, and the oracle re-parses its own output to confirm the HMAC and CRC
   before writing a fixture. Fixtures are *generated*, never hand-copied. The
   Rust builders must reproduce them byte-for-byte and the validators must
   accept them. This is how the MESSAGE-INTEGRITY "adjusted length" trap — the
   most common STUN/TURN interoperability bug — was checked in both the build
   and verify directions. The SDP codec got a stricter form of this: a separate
   Python implementation of the RFC 8839 grammar was run against about 25,000
   generated lines (valid, unsupported, malformed and byte-mutated) and 4,000
   encoder specs with no disagreement, and its verdicts on 76 decode cases and
   27 encode cases are embedded as fixtures. One limit worth knowing: for its
   whitespace rule the oracle was at first aligned with Rust's own `trim`, so it
   could not have caught the decision that Unicode line separators count as
   padding. A hand-written test did, and the oracle now states the intended
   ASCII-only policy independently.
3. **Exhaustive properties.** Every single-bit flip is detected by CRC-32 and by
   the HMAC, over every bit of every byte of a message; every role and
   tie-breaker combination ends with exactly one controlling agent.
4. **Virtual-time simulation.** State machines run on an explicit clock. Two
   agents negotiate through an in-memory network with injectable loss, latency
   and NAT models (address-restricted cone and symmetric), including the
   *negative* case: two symmetric NATs must fail, and the agents must conclude
   so rather than hang.
5. **Real sockets.** The same state machine is driven over UDP on loopback with
   the wall clock, and the TURN server and the relay path run over real UDP
   against each other. Each real-socket suite was run 25 times in a row to look
   for timing flakiness; none.
6. **Mutation testing.** For each security- or timing-critical rule, the rule is
   broken on purpose and the test written for it must fail.
7. **Smoke fuzzing.** Parsers are fed randomised and mutated inputs and must
   never panic.

## Mutation results

| Area | Rules broken | Caught by their intended test |
|---|---|---|
| ICE connectivity-check agent, initiator | 8 | 8 |
| ICE responder, triggered checks, role conflicts | 15 | 15 |
| ICE nomination and completion | 14 | 14 |
| TURN server core | 16 | 16 |
| TURN client | 12 | 12 |
| ICE over TURN: bridge rules and relayed priority | 8 | 8 |
| TURN server UDP driver | 7 | 7 |
| Relay-aware ICE driver and `TurnRelay` | 8 | 8 |
| SDP codec (`ice::sdp`) | 17 | 17 |
| Interface discovery: selection, the `getifaddrs` parser, gathering | 18 | 18 |
| Randomness: no fallback, held handle | 4 | 4 |
| SIP-side ICE: parsing, roles, default candidate, SDP writer | 32 | 32 |
| ICE credential generation | 3 | 3 |
| ICE driver: cancellation, observer, synchronous bind | 3 | 3 |
| ICE agent diagnostic counters | 12 | 12 |
| Per-call ICE session | 11 | 11 |
| Browser probe: sanitizer, answer builder, diagnosis, local web server | 51 | 51 |
| Fixture anonymity guard | 9 | 9 |
| Probe output: no address, throttled status | 17 | 17 |

Each count is *after* the test fixes described below; the first pass found
weak tests in three of the four areas.

## What mutation testing caught

Tests that could not fail, found because breaking the rule left them green:

- A NAT test named "through triggered checks" still passed with triggered
  checks disabled, because ordinary retransmission eventually connected. Fixed
  with a timing bound only a triggered check can meet.
- "Expiry clears permissions" passed vacuously: a 300 s permission is already
  dead when a 600 s allocation expires. Rewritten to refresh the permission
  late, so only the sweep can remove it.
- "A controlled agent never nominates" missed a controlled agent nominating
  itself, because the message builder strips USE-CANDIDATE for that role and
  the mutant sent a plain-looking check. The assertion became "sends nothing".
- A guard preventing a completed agent from learning new candidates had no test
  at all.

A harness artifact is recorded too: one "missed" mutation was only cargo
stopping at the first failing test binary; `--no-fail-fast` showed the intended
test did fail.

Reading code, not only testing it, found five defects in the TURN relay that
its tests had been written around: the relayed address advertised the client's
IP; handlers read the system clock; peer data reached the client with no
indication of which peer sent it; deallocation left permissions behind; and a
Refresh for an unknown allocation got silence rather than 437. One existing test
had enshrined the missing Data indication as expected behaviour.

Reading the ICE candidate documentation found a further error before any relay
code was written: it gave a relayed candidate the local socket as its base, which
would have sent its checks around the relay and pruned the relayed pair as a
duplicate of the host pair. A regression test reproduces the pruning.

Writing the SDP encoder found another: the foundations the ICE layer computes
(`Host-192.168.1.10`, and for IPv6 up to 55 characters) are not valid SDP, which
allows only letters, digits, `+` and `/`, at most 32. Encoding them as they stood
would have produced descriptions a browser rejects.

The first test written for the one `unsafe` function, a `sockaddr` at a misaligned
address, failed. The function read the address family with a plain dereference, which
assumes alignment, while reading everything else unaligned. The operating system always
returns aligned memory, so no test against the real machine could ever have found it;
the safety contract now says what it requires and every read is unaligned.

Writing credential generation meant reading the randomness module, which had a documented
but silent weakness: if `/dev/urandom` could not be read it fell back to a predictable
generator, with nothing to tell anyone. The likeliest trigger was running out of file
descriptors, because every call opened the device afresh, which is what a flooded server
experiences. The architecture's security table claimed transaction IDs come from the OS
CSPRNG, which was true only until the source failed. It now fails closed, and the test that
pins it exhausts the process's descriptors, which the old per-call open could not survive.

The SIP side's SDP parser dropped every attribute before the first `m=` line. Nothing had
noticed, because nothing read ICE from it; the first test of session-level credentials
failed. A legal ICE offer with its credentials at session level looked as if it had none.

Designing a call's ICE session found a leak in the driver: a run that was cancelled left its
socket reader tasks, and so its UDP ports, alive, because dropping a task handle does not stop
the task. A test aborts a run and checks the port really is free. A second mutant, leaving a
synchronously bound socket in blocking mode, first survived: tokio waits for readiness before
reading, so the test I had written passed either way. It now takes the socket back from tokio
and asks the kernel whether a read would block.

Mutation-checking the per-call session found a blind spot in the test strategy itself. Swapping the
local and remote credentials inside it passed every test, because both ends of every test ran this
project's code, and a symmetric swap is self-consistent: each side signs with what it takes to be the
other's password, and the receiver checks against the same swapped value. Two tests now use a raw
socket as an independent peer and check what the session puts on the wire, and what it accepts,
against the credentials its SDP promised. Only a real implementation can finish the job, which is
what the browser probe is for.

The first test of the probe's sanitizer found that Chrome puts a stable stream id in the session-level
`a=msid-semantic` line, which the sanitizer had not handled; it would have put a persistent identifier
into a public repository. Because the repository is public, a guard test now fails the build if any
committed fixture still contains a real address, credential or fingerprint, and the guard is itself
mutation-checked, so it cannot silently check nothing.

The first run on a real machine found a failure no test here could. A session test took the first
loopback candidate and sent to it from an IPv4 socket; on a machine with IPv6 the default policy lists
`::1` first, so exactly one test failed there and in CI, while the development sandbox, which has no
IPv6 at all, passed it every time. It was identified from the arithmetic of the failing total (the
tests that ran added up to exactly one short of the end of `ice_session_test`), reproduced by injecting
an IPv6 loopback candidate at the front of the list, and fixed by pinning the tests that are not about
families to IPv4 and writing the ones that are.

The same first run found a second thing. The probe printed the selected path of a completed session with
`{:?}`, which names both addresses, although its output had been described as free of them. The check
had been made against a session that never completed, so the path was never printed: it looked at the one
case that could not leak. All output now goes through one module, a test feeds it real-looking addresses,
hostnames, paths and credentials in every field where one could appear, a final pass redacts anything that
slips through anyway, and the real binary was run against a peer that completes, in a network namespace
where the loopback interface held a convincing LAN address, and its output searched for that address.

The next pasted log showed the guarantee was still not true. The answer the probe printed, described as
safe to paste, carried a candidate foundation, and this project's foundation is a hash of the candidate's
type and address (`Host-<address>`, FNV-1a). The sanitizer replaced every address and never looked at
foundations, so hashing every address in a /16 and comparing recovered the machine's address from the
printed value in 0.15 seconds, which was done, from the pasted log, to confirm it. The same recovery was
tried on Chrome 158's foundations, assuming the CRC of type, address and protocol that older libwebrtc
computed, and found nothing, so Chrome's current ones are apparently not reversible that way. Foundations
are normalized regardless, because the guarantee should not depend on a browser's implementation, and a
foundation is only ever compared for equality, so a small number loses nothing a test can use. The
fixture guard refuses any foundation that is not a small number, and `browser-fixtures/` is git-ignored.

## What is not verified

- **IPv6 beyond loopback.** The IPv6 session tests ran on the maintainer's machine and passed (no SKIPPED was
  reported), so sessions work over IPv6 on real sockets there. That machine's probe answer offered a single
  IPv4 candidate, which suggests it has no global IPv6 address, so nothing here has used one, or a real
  IPv6 peer. The development sandbox has no IPv6 and prints SKIPPED.
- **Interoperability.** The oracle is this project's own reading of the RFCs. ICE has been run against
  Chromium's libwebrtc (below) and against nothing else: testing against a third-party TURN server, a SIP
  stack or a second ICE implementation is still to do.
- **Real browsers, beyond Chromium's.** Chrome (158, 159) and Brave completed ICE on one Linux machine over
  IPv4 host candidates (`docs/INTEROP.md`). Both are Chromium's libwebrtc, so they are one implementation,
  not two. Firefox's first run was refused, because it offered only mDNS names; a fix is in and has not been
  re-run. NAT, server-reflexive and relayed paths, IPv6 peers, and this agent as the controlling side are
  untested. The Firefox and SIP-stack offers in the tests are still written from memory; the Chrome one is
  now a capture.
- **Real NATs.** The models are simplifications.
- **A live IPv6 interface, beyond loopback.** The interface parser's IPv6 branch was checked with hand-built
  address structures, because the machine it was developed on had no IPv6 interface. It has since run on a
  real dual-stack machine, where the IPv6 session tests gather `::1` through it and passed. A global IPv6
  address, a scoped link-local one and a privacy address have not been exercised.
- **Coverage-guided fuzzing**, which needs a nightly toolchain.
- **Recalled constants.** Attribute and error-code numbers recalled from memory
  rather than checked against the RFC text are flagged where they are defined.
