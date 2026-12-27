# Architecture

## Ownership and data flow

```text
Native egui GUI ─┐
                ├─ App service ─ instance A ─ circuit actors ─ Tor links
Axum REST / SSE ─┘             └ instance B ─ circuit actors ─ Tor links
                   │
Hyper HTTP proxy ───┘          shared immutable verified directory snapshot
   per-request instance ID
```

`App` is the common service for GUI and API. IDs are monotonically allocated
within the process. Instances own separate pools. A circuit actor owns one TLS
link, three non-cloneable cryptographic hop states, stream IDs and flow-control
windows. No circuit is shared between instances. This version deliberately uses
one connection per circuit; link multiplexing is not implemented.

The directory manager downloads numeric authority endpoints with environment
proxies and redirects disabled. It authenticates authority signing certificates,
requires a strict majority of the nine embedded trust roots, checks consensus
validity and capabilities, and binds microdescriptors to signed SHA-256 digests.
Only then does it publish a snapshot through `ArcSwapOption`. Relay records and
the original consensus are retained in RAM. Snapshot replacement is atomic;
existing circuits keep their `Arc<Relay>` references. No directory writer exists.

## Protocol profile

| Layer | Implemented behavior |
| --- | --- |
| Directory | v3 microdescriptor consensus; RSA authority certificates, signing-key crosscerts, SHA-1/SHA-256 signatures; validity and majority checks |
| TLS/link | TLS 1.2/1.3; Link 4/5; RSA/Ed25519 identity chain and TLS DER binding; VERSIONS, CERTS, AUTH_CHALLENGE, NETINFO |
| Circuit | Client high-bit circuit ID; CREATE2/CREATED2; two EXTEND2/EXTENDED2 operations; three hops |
| Handshake | ntor `ntor-curve25519-sha256-1`; X25519; authenticated transcript; HKDF-SHA256 |
| Relay crypto | TOR1 continuous AES-128-CTR and running SHA-1 per direction/hop; candidate digest commits only on recognition |
| Streams | BEGIN, CONNECTED, DATA, END; remote DNS through BEGIN; IPv4 and IPv6 CONNECTED parsing |
| Flow control | Legacy circuit 1000/100 windows with authenticated SENDME v1; stream 500/50 windows |
| Transport | HTTP/1 forward proxy and CONNECT; incremental body streaming and bounded duplex buffers |

Optional modern capabilities are not negotiated. Authenticated consensus
requirements outside the supported capability set stop new bootstrap use.

## State and failure boundaries

Circuits progress through `connecting_entry`, `creating_first_hop`,
`extending_middle`, `extending_exit`, `ready`, and then `retiring`, `closed` or
`failed`. Candidate handshake material is consumed on authentication. A cell
write failure after cipher advancement is fatal; cipher state is never replayed
or rolled back. Invalid recognized relay messages, digest failures and forged
SENDMEs destroy the affected circuit.

The actor serializes every mutation of hop state. Stream pumps communicate with
bounded channels. At most one outgoing DATA cell per stream waits for credit.
Circuit credit is authenticated; stream receive credit is returned after a DATA
body drains into the bounded local transport. A slow stream cannot create an
unbounded receive queue. Pending response bytes drain after remote END even
when an outstanding upload is rejected.

Stream IDs are never reused in a circuit. Locally closed streams retain bounded
remaining DATA/SENDME/CONNECTED credit, verified against the reference Tor
half-stream rules. Remote END removes that residual state. At 1024 outstanding
half-streams the circuit fails instead of growing without bound.

Policy updates and route publication share a short synchronous lock. No network
await holds it. Updates retire already-published builds before they can accept
new streams. A published handle reserves a pool position before its actor enters the
instance and process admission queues. Two handshakes per instance and sixteen
per process can run at once. Demand requests reserve stream capacity before
waiting for readiness and can switch to a compatible ready circuit. One
additional compatible build may start after 500 ms of shared demand on a
single pending build. Explicit builds always request a separate circuit.
Slot release wakes waiters in a full pool. The stream actor and pump share
the permits until both have released them. Exit-only
or label-only changes retain the selected session guard. Entry changes reset
that choice. Pins and normal selection enforce relay identity, mutual families,
family IDs, subnet separation and port policy.

Shutdown cancels instances, circuit builds and network tasks. Normal circuit
shutdown attempts DESTROY within a bounded deadline. No guarantee is made that
a failed or disconnected peer receives DESTROY. OS process termination still
reclaims sockets and memory.

## Module map

| Module | Responsibility |
| --- | --- |
| `types`, `error` | Strong IDs, fingerprints, checked reader, typed errors |
| `cell` | Incremental link framing and relay payload grammar |
| `crypto`, `memory` | ntor, TOR1, raw RSA verification, isolated locked allocations |
| `directory`, `relay` | Authenticated snapshots, parsers, role weights and path policy |
| `link` | TLS handshake and Tor identity authentication |
| `flow`, `circuit` | Actor-owned circuits, streams and credit state |
| `app` | Instance lifecycle, pools, events and metrics |
| `proxy`, `api` | Separate HTTP data and control listeners |
| `gui`, `main`, `config` | Native frontend, runtime supervision and startup configuration |
