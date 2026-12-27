# Implementation status — 0.1.0

Veilpath is a functioning experimental **ordinary Tor exit client**. It is not
the fully hardened, feature-complete Tor implementation described as the final
long-term objective in the supplied project request.

## Implemented and exercised

- Standalone Rust protocol implementation; no Tor/Arti process or client crate.
- Signed microdescriptor directory bootstrap with nine embedded authority
  roots, strict majority, signing-certificate authentication and expiry checks.
- Authenticated Link 4/5, RSA/Ed25519 CERTS and TLS binding.
- Three-hop ntor/TOR1 circuits, remote-DNS exit streams and authenticated SENDME.
- Shared HTTP proxy, mandatory instance header, ordinary HTTP and HTTPS CONNECT.
- Separate per-instance pools and keys, automatic or strict pinned entry/exit,
  weighted middle selection, family/subnet separation and exit port checks.
- Native egui GUI and headless mode in one release binary.
- Authenticated REST, relay database pagination, circuit/stream inspection,
  route validation, filtered SSE, metrics and diagnostics; embedded OpenAPI.
- Bounded queues, stream/circuit limits, timeout/cancellation paths, RAM-only
  application state and best-effort locking of selected cryptographic state.
- Independent crypto/trust fixtures, parser/property tests, release compilation,
  GUI interaction and actual public-network HTTP/HTTPS acceptance.

## Explicitly not implemented

| Area | Current behavior / remaining work |
| --- | --- |
| Onion services | Names rejected before exit routing. Descriptor discovery, introduction and rendezvous are absent. |
| ntor-v3, CGO, modern congestion control | Not negotiated; ntor/TOR1 and legacy SENDME profile only. |
| Tor-equivalent privacy defenses | Full guard sampling/rotation, padding, TLS fingerprint matching and learned circuit-build timeouts are absent. |
| Shared relay connections | One link per circuit; no multiple-circuit link actor. |
| Directory fallbacks / diffs | Authority bootstrap only, full refresh; no fallback-cache list, consensus diffs or descriptor cache persistence. |
| Standalone DNS operation | RESOLVED parser exists; application hostname resolution uses BEGIN. No public RESOLVE service/API. |
| GeoIP / geography selection | No country database, country filters or geographic guarantees. |
| HTTP extensions | HTTP/1 listener; no SOCKS, UDP, transparent interception or ordinary HTTP Upgrade. CONNECT can carry other TCP protocols. |
| Configuration persistence | CLI and RAM-only API configuration; no configuration-file import/export or saved instance profiles. |
| Event durability | Bounded in-memory history; no durable replay. |
| Transport bounds | Proxy connections/streams are capped. Control HTTP connections are managed by Axum; a dedicated connection-level API cap remains hardening work. |
| Platform validation | Windows x64 tested. Linux/macOS source paths exist but have not been executed here. |

## Validation still needed

Independent security review, dependency advisory audit, fully instrumented
long-running fuzzing, Miri/sanitizers, controlled malicious-relay interoperability,
bulk-transfer/long-duration stress, packet-capture DNS analysis, and cross-platform
packaging. In particular, a handful of successful live circuits does not prove
robustness against every malicious network or complete anonymity.

The precise executed commands and results are in [TESTING.md](TESTING.md).
This list is an explicit remaining-work record, not placeholder implementations
returning false success.
