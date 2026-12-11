# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/); while the major version is 0, a
minor release may change interfaces.

## [Unreleased]

### Added
- `TurnClient`: a sans-IO TURN client. Allocates through the long-term-credential
  challenge, believes only signed success responses, refreshes the allocation,
  permissions and channel bindings, and sends and receives peer data as
  indications or ChannelData.
- `ice_turn::TurnBridge`: joins an ICE agent to a TURN client. Gathers the
  relayed candidate, routes the agent's sends from it through the allocation,
  unwraps what comes back (STUN to the agent, media to the caller), and keeps
  TURN permissions in step with the peer's candidate list.
- `Candidate::relayed`.
- `turn::driver::run_turn_server`: runs a `TurnServer` over real UDP sockets. It opens
  and closes one relay socket per allocation, sweeps expired state on a timer, and
  shuts down cleanly, returning the server.
- `TurnServer::abandon`: gives up an allocation whose relay socket could not be
  opened, so no success is sent for a relay that does not exist.
- `ice::run_agent_relayed` and the `RelayPath` trait: the real-socket ICE driver can
  carry an agent's traffic through a relay without knowing anything about TURN.
  `ice_turn::TurnRelay` is the TURN implementation, and `ice_turn::driver` has
  `allocate_relay` and `install_permissions` for the steps before ICE starts.
- An end-to-end test: two symmetric NATs, which ICE alone cannot connect, now
  connect through a relay, with media flowing both ways.
- A real-socket test: two agents complete ICE through a real TURN server over
  loopback, and media flows both ways over the nominated relay path.
- `ice::sdp`: the text form of ICE (RFC 8839). `decode_candidate` and `encode_candidate`
  for `a=candidate`, and `parse_ice_attributes` and `format_ice_attributes` for a whole
  description including `ice-ufrag`, `ice-pwd`, `ice-options`, `ice-lite` and
  `end-of-candidates`. The decoder is strict: a malformed line is an error, while a
  well-formed one it cannot use (TCP, an mDNS hostname, an unknown type) is skipped and
  counted. Hostnames are never resolved. The encoder validates every field it writes, so
  nothing can inject lines into a description, and it hides the related address by
  default.
- `ice::sdp::wire_foundation`. The foundations this crate computes (`Host-192.168.1.10`)
  are readable but not valid SDP, so they are written as a stable hash.
- `ice::interfaces`: finding the host's own addresses. `enumerate_interfaces` lists them
  through `getifaddrs`; `select_host_addresses` decides which become host candidates
  (up and running, not loopback, not link-local, never unspecified, multicast or
  IPv4-mapped, each address once) and gives each a distinct local preference, IPv6 first;
  `bind_host_sockets` and `gather_host_sockets` bind a socket for each. An address that
  cannot be bound is skipped rather than failing the gather.
- `unsafe` is now denied across the crate. The one exception is the `getifaddrs` wrapper,
  and a test checks that nothing else opts back in.
- `voip_sip::nat::ice`: the SIP side's decisions about ICE. `role_for` (RFC 8445 §6.1.1),
  `default_candidate` (relayed, then reflexive, then host; component 1 only) and
  `check_remote`.
- `voip_sip::sip::sdp_builder`: writes SDP offers and answers with ICE. The `m=` and `c=`
  lines carry the default candidate, and every value written is validated, so nothing can
  add lines to a description.
- `SdpSession::ice_description`: a media section's ICE attributes with RFC 8839's
  session-level inheritance, candidates checked by the strict codec.
- `IceCredentials::generate`: a random ufrag (48 bits) and password (144 bits).
- `IceAgent::stats` and `IceStats`: counters for what the agent did with each datagram (not STUN,
  request, response, answered, 401, 400, 487, dropped), with exact accounting: every datagram
  lands in one bucket and every request in one outcome. A rejected datagram is dropped silently,
  which is right for security and useless for finding out why a real peer's checks never complete.
- `sip::sdp_builder::build_description`, `Description` and `Section::Rejected`: declined streams and
  session-level attributes. An answer has as many `m=` lines as its offer, in the same order, and a
  WebRTC answer carries the `a=group:BUNDLE` line.
- `voip_sip::nat::probe`, the `browser_ice_probe` example and `docs/BROWSER_TESTING.md`: runs this
  project's ICE agent against a real browser. A loopback-only web server serves a page that makes the
  browser offer; the probe answers (ICE only, with a deliberately fake DTLS fingerprint) and ICE runs
  over real UDP. `diagnose` names, in words, how far the browser's packets got. Each offer is
  sanitized (`sanitize_sdp`) and saved as a test fixture.
- `tests/fixtures/browser/` and a guard test that fails the build if any committed fixture still holds a
  real address, credential or fingerprint.
- `tests/fixtures/browser/chrome-158-linux.sdp`: the first captured, not remembered, offer, with tests on
  what Chrome actually sent and on the answer built for it.
- The `sanitize_capture` example, which sanitizes saved captures in place, for ones made before the
  foundation fix. It is idempotent.
- `voip_sip::nat::probe::report`: everything the probe prints goes through one module that names
  candidate types and ports and never an address, redacts any address that slips through, and throttles
  status lines; `is_anonymous_ip` says which addresses name nobody.
- `docs/INTEROP.md`: a dated record of runs against independent implementations, with what each run does
  not show. The first entry is Chrome 158.
- `voip_sip::nat::session`: one call's ICE session. `Prepared::prepare` binds a socket per address
  and generates credentials, so there is something to put in the SDP; `start` runs the agent against
  the peer's description as a task and keeps answering for as long as the call lasts; dropping the
  `IceSession` stops it and closes every socket. The session publishes its status and the agent's
  counters as they change, reports Failed rather than "checking" when it runs out of time, and
  refuses to start without credentials or addresses.
- `ice::run_agent_observed`: `run_agent`, calling an observer on every pass of the loop, so a
  caller can publish "checking", "completed" and "failed" while the agent goes on answering the
  peer, rather than learning the outcome only when the run ends.
- `bind_host_sockets_now` and `gather_host_sockets_now`: the host-socket bind without an `await`,
  for a synchronous caller such as a SIP engine's entry point. They need a Tokio runtime to be
  current on the calling thread.

### Changed
- The `nat-traversal` and `voip-sip` binaries use their library crates instead of recompiling
  the modules.
- `voip-sip` depends on `nat-traversal`: the client side of NAT traversal is linked into the
  media endpoint rather than reached over the IPC bus (see ARCHITECTURE).

### Fixed
- The probe's page stopped the microphone the moment permission was granted. Chrome and Brave keep
  revealing real addresses after that; Firefox does not, so its first run offered only `.local` names and
  the probe refused it. The page now keeps the microphone on only while the browser gathers its addresses,
  a few seconds, releases it the moment gathering completes, and releases it on an error and when the page
  closes. A test reads the page for each release path, since a page that left a microphone running would
  be a real harm. The refusal message now says what to do for each browser. That this fixes Firefox is a
  hypothesis until it has been re-run.
- The sanitizer left candidate foundations alone. This project's own foundation is a hash of the
  candidate's type and address, which anyone can recover by hashing every address in a /16, so the
  "sanitized" answer the probe printed, and any capture, still encoded the machine's address. Foundations
  are now numbered 1, 2, 3 in order of first appearance (equality is all a foundation is used for), the
  fixture guard refuses any other, and `browser-fixtures/` is git-ignored so a capture is committed only
  by deciding to move it.
- The probe printed the selected path of a completed session with `{:?}`, which names both addresses,
  although its output was described as free of them. It was found when the first real run was pasted:
  the earlier check had used a session that never completed, so the path was never printed. All output
  now goes through `probe::report`; a test feeds it real-looking addresses, hostnames, paths and
  credentials in every field; and the real binary was run against a completing peer in a network
  namespace holding a convincing LAN address.
- The probe printed a status line for every consent check a completed session answered, burying the
  result under dozens of near-identical lines. Status lines are now printed on a change of state and then
  at most every ten seconds.
- A session test took the first loopback candidate and sent to it from an IPv4 socket. On a machine
  with IPv6 the default policy lists `::1` first, so it failed there, and failed CI, while the
  development sandbox, which has no IPv6, passed it. The session and probe tests are now pinned to
  IPv4; the two credential tests run under both the IPv4 and the dual-stack policy and choose their
  target by address family, not by position; and IPv6 has its own tests, which print SKIPPED on a
  machine without it instead of passing silently.
- A cancelled ICE run left its sockets open. `run_agent` spawns a reader task per socket and
  tracked them in a plain `Vec<JoinHandle>`, but dropping a `JoinHandle` does not stop a task, so
  aborting a run (which is how a call's ICE session ends) left every reader alive, each holding
  its UDP port inside `recv_from` until a stray packet arrived. A busy UAS would have leaked ports
  on every hang-up. The readers now stop when the run does.
- The SDP parser dropped every attribute before the first `m=` line, so an offer with its
  `ice-ufrag` and `ice-pwd` at session level, which RFC 8839 allows, looked as if it had no
  ICE credentials.
- Randomness for ICE and TURN (transaction IDs, tie-breakers) no longer falls back to a
  predictable generator when `/dev/urandom` cannot be read. It used to, silently, and the
  likeliest trigger was running out of file descriptors, since every call opened the device
  afresh. The device is now opened once and kept; `try_random_bytes` returns the error and
  `random_bytes` refuses to continue. `weak_fallback_bytes` is removed.
- The `Candidate` documentation gave a relayed candidate the local socket as its
  base. A relayed candidate is its own base (RFC 8445), or its checks bypass the
  relay and its pair is pruned as a duplicate of the host pair.

### Planned
- A bound channel for the selected relayed pair (ChannelData's smaller overhead).
- A real-NAT test rig using network namespaces.

## [0.5.0] - 2026-10-26

### Added
- `TurnServer`: a sans-IO TURN server core composing allocation, permissions,
  channels and relay decisions, with relay-socket open/close events.
- ChannelBind handler; DATA, CHANNEL-NUMBER and REQUESTED-TRANSPORT
  attributes; Send and Data indication builders.
- Signed TURN success responses, so a client can reject a forged one.

### Changed
- TURN handlers take `now` and the relay IP explicitly rather than reading the
  system clock and assuming the client's address.

### Fixed
- Allocate advertised the client's IP as the relayed address.
- Peer data reached the client as a bare payload; it now arrives as a Data
  indication naming the peer.
- Deallocation left permissions and channel bindings behind, so a new
  allocation from the same address inherited them.
- Refresh for an unknown allocation returned nothing instead of 437.

## [0.4.0] - 2026-10-17

### Added
- ICE agent: gathering, pairing, connectivity checks, triggered checks,
  role-conflict resolution, regular nomination and completion.
- Short-term-credential MESSAGE-INTEGRITY that tolerates a trailing
  FINGERPRINT; CRC-32 and FINGERPRINT.
- `ice::run_agent`: a driver over real UDP sockets.

## [0.3.0] - 2026-09-15

### Added
- STUN message codec and Binding server.
- TURN: long-term authentication, allocation lifecycle, permissions,
  ChannelData framing and the relay forwarding decisions.

## [0.2.0] - 2026-07-13

### Added
- Media plane: RTP, adaptive jitter buffer, G.711, SRTP with SDES key exchange,
  E-model call-quality scoring.
- SIP user-agent server and a loopback call flow.

## [0.1.0] - 2026-06-30

### Added
- Workspace, IPC framing, Erlang B/C capacity maths, link-state routing with
  Dijkstra and Yen's k-shortest paths.
- SIP and SDP parsers, transaction state machines, registrar.

[Unreleased]: https://github.com/PhillipWanjiru/routing-core/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/PhillipWanjiru/routing-core/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/PhillipWanjiru/routing-core/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/PhillipWanjiru/routing-core/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/PhillipWanjiru/routing-core/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/PhillipWanjiru/routing-core/releases/tag/v0.1.0
