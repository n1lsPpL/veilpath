# Veilpath implementation journal

## Specification and decisions

Primary: `TOR_CLIENT_IMPLEMENTATION_GUIDE.md`. Secondary: the supplied
`tor-source/tor-main/` snapshot (0.5.0.0-alpha-dev). The user's HTTP-only,
RAM-only requirements override the guide's SOCKS and persistent-cache examples.

Protocol map: guide chapters 10–12 → directory; 13–15 → relay selection;
17–19 → authenticated link; 20–28 → cells, ntor, TOR1, circuits;
30/32/33 → streams, remote DNS, SENDME; 35–39 → errors and resource bounds.
Appendix A supplies the exact wire grammars; appendix D and the actual source
are used to resolve verification details. No Tor/Arti client crates or processes.

Architecture: immutable shared directory snapshots, per-instance circuit pools,
one owning task for each circuit's cryptographic state, bounded stream channels,
Hyper HTTP framing, Axum control API, egui native UI, common application service.

Initial interoperable profile: microdescriptor consensus, Link 4/5, modern
Ed25519/RSA CERTS, ntor/TOR1, three-hop exit circuits and SENDME v1. Optional
protocols must not be advertised until implemented and validated. New circuits
must reject unsupported authenticated client requirements.

## Implemented / tested

Implemented the ordinary exit-traffic profile end to end. Rust modules cover
directory trust, link authentication, cell codecs, three-hop ntor circuits, TOR1,
SENDME, streams, per-instance pools, HTTP proxy, REST/SSE and native egui UI.

The source was consulted directly for these details:

| Implementation | Primary guide | Supplied Tor reference |
| --- | --- | --- |
| Authority trust roots | Directory bootstrap | `src/app/config/auth_dirs.inc` |
| Certificate fingerprint, crosscert, raw RSA signatures | Directory trust | `src/feature/dirparse/authcert_parse.c` |
| Consensus signing boundary and quorum | Consensus | `src/feature/dirparse/ns_parse.c` |
| Exact microdescriptor hash bytes | Microdescriptors | `src/feature/dirparse/microdesc_parse.c` |
| CERTS chain, signing extensions and TLS DER digest | Link authentication; Appendix A | `src/feature/nodelist/torcert.c`, `src/core/or/channeltls.c` |
| Link framing and CREATE2/EXTEND2 | Cells; Appendix A | `src/trunnel/` grammars |
| ntor tweaks, transcript, AUTH and KDF | ntor; Appendix E | `src/core/crypto/onion_ntor.c`, `src/test/ntor_ref.py` |
| Legacy relay crypto and credit tags | TOR1, SENDME | `src/core/or/relay_msg.c`, `src/core/or/sendme.c` |
| Late-cell credit after stream closure | Stream lifecycle | `src/core/or/connection_edge.c`, `connection_half_edge_*` |
| Required protocol versions | Capability negotiation | `src/core/or/protover.c` |
| Role weights, family and subnet separation | Path selection | `src/feature/nodelist/node_select.c` |

Independent validation includes Python-generated directory and CERTS fixtures,
the reference Python ntor handshake, independent multi-hop AES/SHA1 vectors,
NIST AES-CTR vectors, negative tests and randomized parser inputs. The guide's
unmodified Appendix E Python checker produced 53 PASS / 0 FAIL. Its CGO and
ntor-v3 checks validate that reference checker; they do **not** imply those
optional protocols are implemented in Rust.

Live validation on 2026-09-15 verified eight authority signatures and an actual
three-hop circuit. HTTP exited successfully. Two concurrent HTTPS CONNECT
requests through one proxy listener used distinct instance-owned circuits with
verified pins. Detailed final acceptance evidence belongs in `TESTING.md`.

Review fixes included atomic policy publication versus builds, preserving the
session guard on exit-only changes, draining response bytes after remote END,
holding the global stream permit until the pump exits, bounded half-closed
stream credit, strict duplicate fields, cancellation cleanup, and shared tunnel
activity tracking. Crypto-state allocations use isolated best-effort OS locking
and volatile erasure. Windows required direct heap initialization to avoid a
large over-aligned stack temporary; its regression test passes.

Final GUI testing also exposed a stalled descriptor source. The descriptor
stage now has a 90-second budget; authenticated partial results can be used
only when sufficient suitable relays exist. Missing descriptors remain explicit
and excluded from selection. The final release passes all offline gates. The
headless acceptance proves separate pinned entry/exit pairs and four concurrent
HTTPS tunnels through one listener. See `TESTING.md` for counts and limits.

## Remaining work outside the interoperable exit profile

Onion-service client access, ntor-v3, CGO, modern congestion control, relay-link
multiplexing, full Tor guard sampling/rotation, circuit build-time learning,
circuit padding/fingerprinting defenses, directory fallback caches and broad
adversarial/soak testing remain separate substantial engineering work. They are
not represented by placeholder success responses. Unsupported required
capabilities fail closed; `.onion` names are rejected before creating an exit
stream. See `STATUS.md` for explicit scope and limits.

## Known limits / assumptions

No security audit or production readiness claim. Guard state is intentionally
process-local. OS swap and crash dumps remain outside application persistence
guarantees. Onion services need a separate descriptor/introduction/rendezvous
implementation and must never be sent to an exit resolver.
