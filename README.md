# routing-core

[![CI](https://github.com/PhillipWanjiru/routing-core/actions/workflows/ci.yml/badge.svg)](https://github.com/PhillipWanjiru/routing-core/actions/workflows/ci.yml)

A multi-protocol telecom routing core built from the RFCs up — no Asterisk, no
Twilio. SIP signalling, RTP/SRTP media and NAT traversal (STUN, TURN, ICE) are
implemented directly in Rust, and each protocol adapter is designed to run as
an independent, supervised OS process so that one failing adapter cannot take
the others down.

## What is distinctive

- **Protocol logic is sans-IO.** The ICE agent and the TURN server own no
  sockets and read no clock: every call takes `now` and returns the actions to
  perform. Timers and NAT behaviour are therefore tested exactly, on a virtual
  clock, with two agents negotiating through simulated NATs in memory.
- **Correctness is checked against independent sources, then attacked.**
  Wire formats are compared byte-for-byte with messages built by a separate
  implementation, and security rules are *mutation-tested*: break the rule on
  purpose, and the test written for it must fail. See
  [docs/VERIFICATION.md](docs/VERIFICATION.md).
- **Honest about gaps.** Constants recalled from memory are flagged in the
  source, and the limits of the verification are written down.

## Status

| Area | State |
|---|---|
| Core: IPC framing, link-state routing (Dijkstra, Yen), Erlang B/C capacity maths | Implemented |
| SIP: parser, SDP, transactions, registrar, UDP user-agent server | Implemented. Dialog, proxy and B2BUA are present but not yet tested |
| Media: RTP, adaptive jitter buffer, G.711, SRTP with SDES, MOS (E-model) | Implemented (G.711 only; Opus and G.722 planned) |
| STUN: message codec, Binding server | Implemented |
| TURN server: authentication, allocation, permissions, ChannelBind, relay | Implemented: a sans-IO core and a UDP driver with one relay socket per allocation |
| TURN client | Implemented (sans-IO); signed-response verification, refresh, permissions, channels |
| ICE: gathering, pairing, checks, triggered checks, role conflicts, nomination, real-socket driver | Implemented |
| ICE over TURN: relayed candidates, permission management, routing agent traffic through an allocation | Implemented: a sans-IO bridge, proven in simulation for two symmetric NATs, and a real-socket driver, proven over loopback against a real TURN server |
| Host candidate discovery: listing the machine's addresses (`getifaddrs`), a selection policy, and binding a socket for each | Implemented for Unix. The selection rules are pure and tested with synthetic data; the one `unsafe` function is unit-tested with hand-built address structures |
| SDP candidate attributes (RFC 8839): `a=candidate`, `a=ice-ufrag`, `a=ice-pwd`; decode and encode | Implemented: a strict decoder that skips what it cannot use, an injection-safe encoder, checked against an independent oracle; used by the SIP layer as below |
| ICE in SIP offer/answer (`voip_sip::nat::ice`, `sip::sdp`, `sip::sdp_builder`): reading ICE from an SDP with RFC 8839's session-level inheritance, writing offers and answers with ICE, roles, the default candidate, credential generation | Implemented as a library layer, exercised end to end over real sockets; not yet called from the UAS, which still answers every INVITE with a fixed SDP |
| Per-call ICE session (`voip_sip::nat::session`): sockets, credentials, a running agent with live status and counters, cleaned up on hang-up | Implemented; tested on real sockets, including against a raw-socket peer that stands in for an independent implementation |
| Browser ICE probe (`browser_ice_probe` example, `voip_sip::nat::probe`): runs this agent against a real browser and diagnoses where they disagree; captured offers become sanitized fixtures | ICE completes against Chrome (158, 159) and Brave on Linux: one machine, host candidates, and both are Chromium's libwebrtc (`docs/INTEROP.md`). Firefox's first run was refused (it offered only mDNS names); a fix is in and untested. IPv6 peers, NAT and relayed paths are untested |
| QoS (DSCP, admission control), dynamic firewall, XDP flood mitigation, fraud detection | Planned |
| CDR pipeline, WebRTC gateway, dashboard | Planned |

Two agents behind two **symmetric** NATs cannot connect directly — the test
suite asserts this. Through a TURN relay they do: an end-to-end test runs two
real ICE agents, two real TURN clients and a real TURN server over simulated
symmetric NATs, in virtual time, and checks that media flows both ways.

## Repository layout

| Path | Contents |
|---|---|
| `core/` | IPC framing, routing engine, capacity maths, tracing |
| `modules/voip-sip/` | SIP stack, RTP/SRTP media plane, call-quality scoring |
| `modules/nat-traversal/` | STUN, TURN, ICE |
| `docs/` | [Architecture](docs/ARCHITECTURE.md) and [verification](docs/VERIFICATION.md) |

## Build and test

Rust 1.75 (stable) on Linux.

```bash
cargo build --workspace
cargo test --workspace
```

The tree builds without warnings, and CI enforces it (`-D warnings`). A few
tests open real UDP sockets on loopback and use the wall clock; everything else
runs on a virtual clock.

## Known gaps

- Real-browser runs so far are Chrome (158, 159) and Brave on one Linux machine, over IPv4 host candidates.
  Both are Chromium's libwebrtc, so they count as one implementation, not two. Firefox's first run was
  refused (it offered only mDNS names), a fix is in, and it has not been re-run. No run has used a NAT, a
  relayed path or a real IPv6 peer, and the Firefox and SIP-stack offers in the tests are written from memory.
- IPv6: the session tests ran over IPv6 on the maintainer's machine and passed. The sandbox this is
  developed in has no IPv6, so there they print SKIPPED. No run has used a global IPv6 address.
- Coverage-guided fuzzing has not been run (it needs a nightly toolchain); the
  parsers are exercised by a randomised smoke-fuzz harness instead.
- The IPC bus has not yet been exercised between two live processes.
- Interoperability with third-party SIP/ICE/TURN stacks is untested: the
  oracle used to check wire formats is this project's own reading of the RFCs,
  not the RFCs' published vectors.
- NAT behaviour is modelled (address-restricted cone and symmetric), not
  measured on real devices.
- Interface enumeration is Unix-only (other platforms get an error), and IPv6
  link-local addresses are never bound because a candidate carries no scope id.
  The IPv6 branch of the interface parser is verified with hand-built address
  structures; it was developed on a machine with no live IPv6 interface.
- `unsafe` is denied across the crate. One function, the interface lister, opts
  back in; a test checks that nothing else does.
- SDP: TCP candidates are not supported, and mDNS hostnames are skipped, never
  resolved. The UAS does not yet use the SDP layer: it still answers every INVITE with a fixed SDP.
- ICE over TURN has run over real sockets only on loopback, with a relay-only
  policy (loopback has no NAT to defeat the direct path). The symmetric-NAT case
  is proven in simulation. Nothing has run against a third-party TURN server or
  client.

## Roadmap

1. Re-run Firefox with the microphone fix, commit the captured offers, and record the results in
   `docs/INTEROP.md`.
2. The symmetric-NAT case on a real kernel's NAT (network namespaces with
   conntrack) rather than a model, and a bound channel for the selected relayed
   pair.
3. Calling the ICE layer from the UAS: an agent per call, an answer with ICE, and
   RTP bound to the selected pair.
4. QoS: DSCP marking, Erlang-B admission control, dynamic firewall rules.
5. Flood mitigation and fraud detection.
6. Observability, CDR pipeline and a WebRTC gateway.

## Development

Developed collaboratively with an AI assistant (Claude, by Anthropic). Every
change is held to the verification standard above — an automated test suite
plus deliberate rule-breaking — rather than to review by eye. Contribution and
commit conventions are in [CONTRIBUTING.md](CONTRIBUTING.md); history by
version is in [CHANGELOG.md](CHANGELOG.md).

The history up to v0.5.0 was reconstructed from milestone snapshots taken while
the project was built: one commit per milestone, dated from when that snapshot
was created (June to October 2026), and each tagged release builds and passes
its recorded test count. From there on, changes are committed as they are made.

## License

No license has been chosen yet; until one is added, all rights are reserved.
