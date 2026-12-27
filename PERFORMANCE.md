# Performance and resource bounds

## Current Windows release comparison

The [report](perf/VERGLEICH.md) covers the scheduler, directory, protected
allocations, process memory and active streams. The [scenario tables](perf/results/MESSWERTE.md)
include failures, successful-request percentiles, CPU time and success deadlines.

```powershell
.\tools\perf\compare.ps1 -Repeat 3
```

Use Windows x64, Cargo, Python 3.12+, `psutil` and `cryptography`.
The saved source under `perf/baseline/source` supplies the baseline.
The harness builds separate lab executables and starts a loopback peer
on port 9001. Only staged copies receive the test authority list.
Both versions use the same signed fixture. The harness regenerates it
when its validity window expires.

## Historical measurement

On the Windows x64 development host, Rust 1.97.1 release optimization, the local
`cargo bench --bench protocol` test processed 500,000 synthetic relay cells in
0.2015 seconds: approximately **2.48 million cells/s**, or **1204 MiB/s** of
509-byte payloads. Each iteration updates the exit's SHA-1 digest and applies
three continuous AES-128-CTR layers. The result uses hardware-accelerated crypto
where the dependency supports it.

This microbenchmark excludes allocation, wire framing, TLS, scheduling, copying,
network latency and receiver processing. It is **not Tor throughput** and is not
a general performance promise. Debug builds are much slower. Run it again on
the deployment machine rather than extrapolating this figure.

The release headless acceptance workflow completed in 109.73 seconds, including
a failed first build and an explicitly selected replacement route. It downloaded
21,531,171 compressed directory-body bytes in 147 successful HTTP downloads.
Two circuits carried one HTTP request and four concurrent HTTPS requests.
Observed working set at one headless checkpoint was about 76.8 MiB; the native
GUI at an earlier checkpoint was about 171.2 MiB. These are point-in-time OS
measurements, not peaks, retained-heap counts, or minimum requirements.

The final GUI-capable Windows executable is 12,848,640 bytes (about 12.25 MiB).

## Bounds

| Resource | Bound/default |
| --- | --- |
| Instances | 100 |
| Circuits per instance | Default 4; configurable 1–16 |
| Active streams per circuit | Default 32; configurable 1–64 |
| Proxy connections and global stream permits | Default 256; configurable 1–4096 |
| Concurrent circuit builds | 2 per instance, 16 per process |
| Circuit command channel | 128 commands |
| Stream receive channel | 501 items, each DATA body at most 498 bytes |
| Stream duplex buffer | 32 KiB |
| Pending upload | At most one DATA cell per stream |
| Half-closed streams | At most 1024 retained per circuit |
| Circuit ID / stream IDs | Monotonic process ID / never-reused 16-bit circuit-local IDs |
| Directory compressed/decompressed document | 32 MiB each |
| Microdescriptor / authority cert | 32 KiB / 128 KiB |
| Relay count / authority certificate count | 20,000 / 128 |
| Descriptor download concurrency / batch size | 4 / 64 digests |
| Proxy request headers | 100 headers, 32-KiB parser buffer |
| API request body | 16 KiB |
| Relay page | Default 100; capped at 1000 |
| Event broadcast / retained history | 256 / 512 |
| Locked crypto allocation | 4-KiB alignment on Windows x86/x64, 64 KiB on other targets |

Limits compose: worst-case buffered stream data can still be substantial at a
4096-connection setting. Keep defaults unless the machine and intended workload
justify larger limits. GUI relay rows are virtualized. The sorted fingerprint index is reused
until the filter, search or snapshot changes. Immutable directory records are shared
across instances, not copied into independent full databases.

## Timers and backpressure

- Proxy header read: 15 s; stream/open handling: 30 s internally, 90 s proxy wait.
- Admission: up to 60 s. Admitted handshake: up to 60 s; link establishment: 45 s; initial relay TCP: 15 s.
- Upstream HTTP response headers: 120 s.
- CONNECT idle activity: 300 s, checked every 30 s across both directions.
- Blocked local stream writes: 300 s. Relay cell writes: 30 s.
- Circuit rotation age: default 600 s for new streams; old streams drain.
- Directory connect/request: 10/60 s; failed refresh uses jittered backoff.
- Descriptor collection stage: 90 s total. A partial authenticated snapshot can
  become usable if it contains enough verified relays; missing descriptors are
  explicit and never selected.

The circuit actor continues processing other streams while a receive consumer
is backpressured. It does not create an unbounded task or allocation per DATA
cell. Ready circuits remain accessible during other builds. Traffic totals
survive circuit pruning for an existing instance; deletion intentionally removes
that instance's byte totals from aggregate metrics.

## Further work

The loopback suite measures SENDME transfers, concurrent requests, refresh
peaks, slow consumers and allocator retention. Longer deployments and
control-listener pressure remain separate investigations. Link multiplexing and
modern congestion control may improve resource use and throughput but require
additional protocol implementation and independent validation first.
