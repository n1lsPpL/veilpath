# Security model and limits

Veilpath 0.1.0 is experimental protocol software. Successful interoperability
and negative tests are not an independent audit, an anonymity proof, or evidence
of complete Tor-client equivalence. Do not rely on it for high-risk anonymity.

## Trust and network boundaries

- Embedded authority identities form the directory trust root. A single
  directory server cannot supply a usable unsigned or minority-signed network
  view. Certificates and consensus timing depend on a reasonably correct clock.
- Directory download transport is direct HTTP to numeric authority addresses.
  Directory authenticity comes from Tor signatures. The network can observe
  these downloads and connections to guards.
- The TLS certificate verifier defers relay identity authentication to Tor
  CERTS while still checking TLS handshake signatures. It is private and only
  used by the Tor link connector. The connector returns only after RSA and
  Ed25519 identities and the TLS certificate binding are verified.
- Target hostname strings only enter Tor BEGIN; proxy code has no direct target
  TCP connector. `.onion` is rejected before exit routing. Applications must
  actually use the configured proxy; Veilpath cannot intercept their other
  connections, DNS, UDP, WebRTC or operating-system traffic.
- HTTP is plaintext beyond the exit. HTTPS protects application content between
  the application and destination, subject to the application's certificate
  validation. CONNECT payloads are opaque to this proxy.

## Isolation and authentication

There is no default instance and no fallback to another instance. Pins fail
closed. Each instance has independent circuits, stream state and keys. Shared
directory objects contain public authenticated information. Physical relays,
timing, the machine, OS and process are still shared; this is routing isolation,
not a claim of independent identities against traffic analysis.

The control API requires a 32–256-byte printable Bearer token, rejects duplicate
Authorization and browser Origin headers, and limits JSON bodies to 16 KiB.
Loopback is the default. Remote binding is explicit but does not enable TLS:
protect it with a trusted encrypted transport. The proxy itself is loopback-only
and is accessible to local processes that know instance IDs. The header is not
an authentication credential. API access exposes destinations, relay paths,
status and operations including shutdown; protect the token accordingly.

Ordinary HTTP forwarding strips routing metadata, proxy credentials, nominated
hop-by-hop fields and an accidentally supplied matching API Bearer token. For
CONNECT, place the instance header on the CONNECT request, never inside the
end-to-end HTTPS request. Veilpath cannot remove a header encrypted by the
application inside that tunnel.

## Memory and disk

There are no application writes of consensus, descriptors, guards, circuit
keys, configuration or logs to disk. Logging defaults to process output. A caller
may redirect that output. The GUI persistence feature is not enabled. Tokens
and payloads are not intentionally logged. Tokens copied from the GUI enter
the system clipboard and may be retained by clipboard history.

Pending ntor secrets and established AES/SHA1 hop states live in dedicated
page-isolated heap allocations. Alignment is 4 KiB on Windows x86/x64 and
64 KiB on other targets. `VirtualLock`/`mlock` is attempted without
changing system privileges. Failures are counted and shown in diagnostics.
Allocations are erased with volatile zeroization before unlock/deallocation;
RustCrypto AES/CTR and X25519 zeroization features are enabled. The small unsafe
boundary is confined to `memory.rs`, with ownership/safety comments and a
destructor/alignment regression test.

This covers only those allocations. Stack temporaries, HMAC/HKDF internals,
TLS library buffers, directory text and application payload buffers are not all
locked or erased. The OS may write swap, hibernation data or crash dumps.
Privileged software, debugger access, allocator behavior and hardware attacks
are outside this guarantee. A live Windows test reported partial locking and
lock failures, correctly surfaced by the API. No all-memory protection claim
is made.

## Privacy differences from Tor

The requested RAM-only guard state means a process restart samples a new guard.
Repeated restarts and manual entry pinning change exposure to entry relays.
Veilpath does not implement Tor's complete persistent guard sampling, adaptive
build-time model, circuit padding, connection fingerprinting defenses or modern
congestion control. Its TLS and connection behavior may be distinguishable.
Onion-service client access and pluggable transports are unavailable.

## Verification limits

Reviewed source paths enforce signature boundaries, transcript ordering,
constant-time authentication comparisons, bounded queues and isolation.
Synthetic malformed inputs and independent cryptographic fixtures are tested.
Public-network HTTP and HTTPS work. Long-duration fuzzing, Miri/sanitizers,
packet-capture DNS auditing, exhaustive HTTP request-smuggling review, dependency
advisory auditing, and an independent security assessment remain outstanding.
Report suspected issues privately to the project owner before publishing
exploit details; no public security contact has been configured yet.
