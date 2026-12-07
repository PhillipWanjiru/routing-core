# Architecture

## Process model

Each protocol adapter is designed to run as its own supervised OS process. The
core owns the message bus between them (length-prefixed frames, with a hard cap
on frame size so a corrupt length cannot force a huge allocation) and a module
registry for health and supervision. A failure in one adapter is contained to
its process.

Today the adapters exist as separate crates in a single workspace. Live IPC
between two running processes has not been exercised yet.

| Crate | Responsibility |
|---|---|
| `core` | IPC framing, link-state routing, capacity maths, tracing |
| `voip-sip` | SIP signalling, RTP/SRTP media plane, call-quality scoring |
| `nat-traversal` | STUN, TURN, ICE |

## Sans-IO state machines

The two most involved components — the ICE agent and the TURN server — are
written so that they **do no I/O and read no clock**:

```mermaid
flowchart LR
  net[(UDP sockets)] -->|datagram + now| drv[driver]
  drv -->|handle_datagram / poll| sm["state machine<br/>IceAgent · TurnServer"]
  sm -->|actions: Send, RelayOpened, ...| drv
  drv -->|send_to| net
```

Every input carries the current time, and every output is a value describing
what to send. Consequences:

- **Timers are tested exactly.** The STUN retransmission schedule is asserted to
  the millisecond (sends at 0, 0.5, 1.5, 3.5, 7.5, 15.5 and 31.5 s; failure at
  39.5 s) without waiting for any of it.
- **Whole negotiations run in memory.** Two agents, a virtual network and NAT
  models are wired together in a test, with loss, latency and role conflicts
  injected deterministically.
- **The driver is small.** `ice::run_agent` is the only code that touches
  sockets and the wall clock. A finished agent keeps answering for a linger
  period, because the controlled side completes only after the controlling side
  answers its check.

The ICE agent and the TURN server each have a real-socket driver. The TURN client has none of its own: while ICE runs it is driven by the ICE driver, and `ice_turn::driver` holds the two steps that come before (allocate a relay, install permissions).

## NAT traversal

STUN discovers an endpoint's public address; TURN supplies a relayed address when
no direct path exists; ICE gathers candidates, probes pairs, and nominates the
best working one.

```mermaid
sequenceDiagram
  participant A as Agent A (controlling)
  participant B as Agent B (controlled)
  A->>B: check (Binding request)
  B->>A: check (Binding request)
  B-->>A: success (reports A's address)
  A-->>B: success (reports B's address)
  Note over A: first valid pair: wait briefly for a better one
  A->>B: check + USE-CANDIDATE
  B-->>A: success: A nominates, ICE complete
  Note over B: its own check on that pair already succeeded: nominated
```

Behaviours worth knowing:

- **Triggered checks** make hole-punching work through address-restricted NATs:
  each side's first check is dropped, but sending it opens the permission the
  other side's check needs.
- **Peer-reflexive candidates** are learned from checks that arrive from an
  address nobody advertised (a symmetric NAT's per-destination mapping).
- **Regular nomination with a short delay.** The highest-priority pair is often
  a dead private address; waiting for it to time out would stall a working path
  for the full transaction timeout (about 40 s with RFC defaults).
- **A relayed candidate is its own base.** The agent sends a pair's checks from
  the local candidate's base, so a relayed candidate's checks leave through the
  allocation rather than the host socket. Any other base would bypass the relay
  and get the relayed pair pruned as a duplicate of the host pair.

### Over a relay

`ice_turn::TurnBridge` joins an ICE agent to a TURN client without either
knowing about the other. The agent names its local candidates by address, and a
relayed candidate is an address that is not a real socket; the bridge makes it
one. Sends from the relayed address are wrapped for the TURN server, and dropped
rather than diverted to the host socket if the allocation is gone. Data
indications and ChannelData from the server are unwrapped: STUN payloads go to
the agent as arriving at the relayed address, and anything else is returned as
media.

The ICE driver knows nothing about TURN. It is given a `RelayPath`, which says
which sends to wrap and which datagrams from the relay server to unwrap, and it
does the I/O; so `ice` does not depend on `turn`. The relay client shares a socket
with the agent, and the server's address tells relayed traffic from direct.

TURN permissions are by IP only, so the bridge asks for every remote candidate's
IP, and again as the list grows. One relay is often enough: a client behind a
symmetric NAT can send to the other side's relayed address directly, and the
relay forwards to it. The relay is also the last resort: it ranks below every
other candidate type, so when a direct path exists it is not chosen.

### SDP

`ice::sdp` is where attacker-controlled text becomes candidates, and it is written
to that standard. The decoder refuses what is malformed and never guesses; it skips,
and counts, what is well-formed but unusable here (TCP, unknown types, hostnames),
because a receiver must not fail a whole negotiation over one exotic candidate.
It never resolves a hostname: browsers send mDNS names, and resolving one named by
the other end of a call would make the parser a network client for the attacker.
Only ASCII padding is tolerated, because Unicode line separators are line breaks to
some parsers and treating them as padding would be a parser differential.

The encoder is held to the mirror-image rule: every field it writes is validated,
so a foundation, ufrag or password cannot add lines to a description. It hides the
related address (`raddr`/`rport`) by default, as browsers do, since for a
server-reflexive candidate that address is the host's own.

### Host addresses

Finding the machine's own addresses is split in two. Choosing which become candidates is
pure: `select_host_addresses` takes a list of interface addresses and a policy, and does no
I/O, so every rule is tested with synthetic data. Asking the operating system for the list
is one small `unsafe` function over `getifaddrs`, kept as thin as it can be: it turns the C
list into owned Rust values and frees it on every path out.

By default an address is offered only if its interface is up and has a link, and it is
neither loopback nor link-local, and never unspecified, multicast or IPv4-mapped. Each
address is offered once, with a distinct local preference counting down from 65535, native
IPv6 first, so that check order is deterministic (RFC 8445 §5.1.2.2).

### Where NAT traversal lives

The `nat-traversal` crate holds two different kinds of thing. Its STUN and TURN *servers*
are network services and belong in a supervised process. Its ICE agent, TURN client, SDP
codec and interface discovery are the client side of a media endpoint, so they are linked
into whatever terminates the call, which today is `voip-sip` (`voip_sip::nat`). ICE traffic
never crosses the IPC bus.

That was a choice between two designs. The bus carries control-plane messages between
processes (registration, health, call setup, routing, firewall commands). Today it is a
registration and heartbeat hub: it reads frames but does not yet route messages between
modules, so there is nothing for candidates to travel on even if they should. And ICE is not
control-plane: it is per-call client logic that needs the call's sockets and clock, which is
what a library is for. Process isolation is kept where it pays: the servers.

### Testing against a real browser

Every ICE test has had this project's code on both ends, so tests can agree with each other and still
disagree with the rest of the world. `voip_sip::nat::probe` runs the agent against a browser: a
loopback-only web server serves a page that makes the browser offer, the agent answers (ICE only: a
browser insists on DTLS, which this project does not speak, so the answer carries a deliberately fake
fingerprint), and ICE runs between them over real UDP. The agent's counters say how far the browser's
packets got when something goes wrong, and each captured offer is sanitized and saved as a test
fixture. See `docs/BROWSER_TESTING.md`.

## Security model

| Layer | Mechanism |
|---|---|
| TURN control messages | Long-term credentials; success responses are signed so a client can reject a forged one |
| ICE connectivity checks | Short-term credentials (the ICE password); FINGERPRINT is only a checksum, never trusted for security |
| TURN data path | No per-packet authentication, by design of the protocol, so the **permission table is the only barrier** between a relay and an open proxy |
| Transaction IDs | OS CSPRNG, with no fallback: if it cannot be read the process refuses to continue. An unsigned error response is guarded by nothing else |

Rules the code holds to:

- A request that fails authentication creates nothing — no pair, candidate,
  allocation or permission.
- Only an *authenticated* role-conflict error may flip an agent's role.
- State tied to an allocation (permissions, channel bindings) dies with it.
- A response that fails validation is discarded and the transaction continues,
  so forging one cannot end a check.

## Design decisions

| Decision | Why | Cost |
|---|---|---|
| Sans-IO state machines | Deterministic, exact timer tests, in-memory simulation | A thin driver per component |
| Regular nomination with a delay | Aggressive nomination is deprecated; the delay avoids dead-pair stalls | Up to the delay (default 100 ms) added to setup |
| Permissions keyed by peer IP, not IP:port | What RFC 5766 specifies | Broader than port-level filtering |
| Separate integrity verifier for ICE | A trailing FINGERPRINT makes the TURN verifier reject every valid ICE message | Two code paths; a test shows the new one also accepts TURN messages |
| Hash primitives implemented in-tree | No dependency; checked against reference vectors | Less battle-tested than an audited library |
| JSON IPC payloads rather than protobuf | Toolchain constraint at the time (Rust 1.75) | Larger frames; to be revisited |
