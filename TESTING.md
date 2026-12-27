# Validation record

The [Windows performance comparison](perf/VERGLEICH.md) documents the current
release, the loopback test peer, concurrent scheduler regressions, heap profiles
and the public HTTP/HTTPS acceptance. Run the local suite with
`.\tools\perf\compare.ps1 -Repeat 3`. Earlier validation follows.

Recorded on 2026-09-15, Windows x64, Rust/Cargo 1.97.1. Results describe tests that
were executed, not a security certification.

## Offline gates

```text
cargo test --all-targets
cargo fmt -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check --no-default-features --all-targets
cargo build --release
cargo check --manifest-path fuzz/Cargo.toml
```

The Rust suite currently contains 25 passing unit/property tests plus one
offline socket integration test. It covers
fragmented cell decoding and version-width changes, relay payload bounds,
malformed parser inputs, NIST AES-CTR continuity, reference ntor AUTH/KDF,
independent forward/backward multi-hop TOR1 vectors, exact microdescriptor
hashing, duplicate directory fields, authority quorum and tampering, CERTS/TLS
binding, SENDME FIFO authentication and no replay, slow-consumer credit,
finite late-stream credits, draining queued response bytes after END, target
validation/onion rejection, header removal and instance/API isolation. The
socket integration test verifies that four requests on one HTTP keep-alive
connection select the instance anew and never acquire an implicit default.

The `tests/reference` fixtures come from separate Python implementations:

- `generate_ntor_vectors.py` invokes the supplied Tor `ntor_ref.py` server and
  client oracle, and Python cryptography for independent TOR1 layering.
- `generate_trust_vectors.py` produces public synthetic authority and CERTS
  chains. Tests require five distinct signatures out of nine roots, reject four
  and repeated signatures, modified signed bytes, expiry, identity substitution,
  TLS substitution, missing/duplicate certs and unknown critical extensions.
- `tor_snapshot_crypto_check.py` is the unmodified checker extracted from guide
  Appendix E. It produced **53 PASS, 0 FAIL, 0 INVALID_SOURCE_VECTOR**. This
  includes optional protocol reference vectors; only implemented Rust features
  are covered by the Rust tests. Private values in ntor fixture JSON are public
  synthetic test secrets, never runtime keys.

Regeneration requires Python and `cryptography`. Fixture generation is optional
for ordinary Cargo tests; JSON fixtures are checked in. Regenerating RSA trust
fixtures creates different valid random test keys and discards private keys.

## Public-network tests

The first live Rust acceptance built a real three-hop circuit after verifying
eight authority signatures and received an HTTP response through a Tor exit.
A subsequent run verified 9344 relays/descriptors and received two concurrent
HTTPS responses through a single HTTP proxy listener, with distinct circuits
belonging to two instances and checked entry/exit pins.

A later Rust live run completed in 25.97 seconds with 9262 verified relays and
descriptors, ordinary HTTP through the proxy and two simultaneous HTTPS CONNECT
responses using distinct pinned entry/exit pairs. Final GUI inspection exposed
a slowly responding descriptor source; descriptor collection now has a 90-second
stage budget and retains only authenticated partial results.

```text
cargo test --test live -- --ignored --nocapture
python tools/headless_acceptance.py
```

The release **headless process** acceptance used only REST and the shared proxy:

```text
Verified authority signatures: 8
Current relays / descriptors: 9262 / 9262
Distinct pinned entry identities: 2
Distinct pinned exit identities: 2
Successful circuits: 2
Failed circuit attempts: 1
Ordinary HTTP response: 559 bytes
Concurrent HTTPS A / B / A / B: 559 / 559 / 559 / 559 bytes
Proxy requests / CONNECT tunnels: 5 / 4
Runtime: 109.73 seconds
API instance deletion and process shutdown: successful
```

The failed initial build was not hidden: the automation explicitly changed its
pin to another candidate and the API retained the failure counter. Production
pinning never performs this fallback automatically. The test checks the selected
fingerprints against actual circuit paths and validates destination HTTPS using
Python's normal certificate verification.

The test inventories workspace files before/after execution, excluding build,
reference-source and VCS trees. No new application/cache files appeared. Source
inspection also found no runtime filesystem writer, SQLite store or enabled GUI
persistence feature. This is not a full OS syscall trace and does not rule out
OS swap, crash dumps or external program behavior.

## GUI

Launched the optimized native binary and inspected Dashboard, Instances and
Circuits using Windows computer automation. Created an instance and observed
directory progress and background circuit construction. Fixed unsupported
symbol glyphs and relay-card layout. The final visual pass confirmed corrected
cards with an actual Ready three-hop circuit, the memory-lock status, and the
relay database with pin controls. GUI and API both call `App`; the GUI contains
no second network engine.

## Fuzzing and performance

`fuzz/fuzz_targets/parsers.rs` targets cells, relay messages, RESOLVED,
microdescriptors, CERTS, protocols, exit policies and destinations. Its separate
manifest compiles. For a fully instrumented campaign on a supported host with
nightly and cargo-fuzz installed:

```text
cargo +nightly fuzz run parsers -- -max_len=65536 -max_total_time=600
```

A local Windows smoke run also executed successfully:

```text
cargo run --manifest-path fuzz/Cargo.toml --bin parsers -- -runs=10000 -max_len=4096
```

It completed 10,000 inputs without a crash. This stable-build run had **no
coverage or sanitizer instrumentation** and started from an empty corpus; its
coverage is shallow. The initial MSVC entry-point link failure was fixed by
retaining the libFuzzer `main` object in the fuzz package build script.

Long-running instrumented fuzzing, sanitizer/Miri runs and controlled
malicious-relay integration are not completed. A separate local synthetic
release crypto benchmark is runnable with `cargo bench --bench protocol`;
interpret its results using [PERFORMANCE.md](PERFORMANCE.md).

No packet capture established a system-wide DNS-leak guarantee. The implementation
separates numeric directory/relay sockets from unresolved target names, and tests
reject malformed/onion destinations. Applications can still bypass their proxy.
