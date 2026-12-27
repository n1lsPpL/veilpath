
# Veilpath

An independent Tor client written in Rust, featuring a native GUI, headless
operation, and a shared HTTP proxy for isolated routing instances.

**Experimental release 0.1.0:** Standard HTTP/HTTPS exit traffic works with
the public Tor network. Onion services, modern optional Tor protocol features,
and an independent security audit are not yet available. Veilpath is not a
complete replacement for the established Tor client. See [STATUS.md](STATUS.md)
for details.

## Getting Started

Build requirements: Rust 1.88 or newer, Cargo, and the system's native C/C++
linker. Tested on Windows x64 with Rust 1.97.1. Linux and macOS have not yet
been validated in practice.

```powershell
cargo build --release
.\target\release\veilpath.exe
```

The GUI starts the directory bootstrap process and both listeners. Create an
instance under **Instances**. The **Relay Explorer** allows you to pin specific
entry and exit relays. The API token can be viewed and copied in the **API**
section. It is never logged.

To run in headless mode, open a separate terminal:

```powershell
$env:VEILPATH_API_TOKEN = python -c "import secrets; print(secrets.token_hex(32))"
.\target\release\veilpath.exe --headless
```

Default addresses:

| Service | Address |
| --- | --- |
| Shared HTTP forward proxy | `127.0.0.1:8118` |
| Authenticated control API | `127.0.0.1:8181` |

A single binary includes both the GUI and headless mode. Optionally, a smaller
headless-only variant can be built using
`cargo build --release --no-default-features`. This variant requires the
`--headless` argument at startup.

## First Request

In a terminal using the same API token:

```powershell
$headers = @{ Authorization = "Bearer $env:VEILPATH_API_TOKEN" }
Invoke-RestMethod http://127.0.0.1:8181/v1/status -Headers $headers
$instance = Invoke-RestMethod http://127.0.0.1:8181/v1/instances `
  -Method Post -Headers $headers -ContentType application/json `
  -Body '{"label":"My Route","min_ready_circuits":0}'

curl.exe --proxy http://127.0.0.1:8118 `
  --proxy-header "X-Route-Instance-ID: $($instance.id)" https://example.com/
```

A proxy request made during startup waits up to 30 seconds for a usable
directory. Circuit construction begins afterward. For an explicit circuit
build, `directory_usable: true` indicates readiness. The same proxy
configuration works for standard HTTP using `http://example.com/`.

## Routing Rules

- **Every proxy request** requires exactly one `X-Route-Instance-ID` header
  containing a positive decimal instance ID. There is no default instance.
- With HTTP keep-alive, each new request is evaluated independently. For
  CONNECT requests, the selected instance remains active for the entire
  lifetime of the tunnel.
- Before forwarding standard HTTP requests, the proxy removes this header,
  additional `X-Route-*` and `X-Veilpath-*` headers, proxy credentials, and
  hop-by-hop headers.
- CONNECT returns status 200 only after receiving Tor's `CONNECTED` response.
  TLS remains between the application and the destination server; Veilpath
  does not decrypt TLS traffic.
- Destination hostnames are passed to the exit relay through Tor's `BEGIN`
  command. Only directory and relay IP addresses are contacted directly.
  `.onion` destinations are explicitly rejected.
- Each instance maintains its own circuits, cryptographic key states, and
  streams. A failed relay pin does not trigger a fallback to another instance
  or relay. Only verified directory snapshots are shared.

The application does not provide a SOCKS listener. Proxy headers control
route selection, while the bearer token exclusively authenticates the
control API.

## Documentation

- [Architecture and Protocol Profile](ARCHITECTURE.md)
- [Control API and Examples](API.md), [OpenAPI](docs/openapi.json)
- [Security and Memory Limits](SECURITY.md)
- [Testing and Reproducible Acceptance Tests](TESTING.md)
- [Performance and Resource Limits](PERFORMANCE.md)
- [Implementation Status](STATUS.md), [Implementation Decisions](IMPLEMENTATION.md)

The `TOR_CLIENT_IMPLEMENTATION_GUIDE.md` document serves as the primary
technical specification. The reference source code in `tor-source/tor-main/`
was used directly to verify cryptography, wire formats, certificates, protocol
states, and error conditions.

The Rust architecture is independent. No Tor or Arti process, nor any existing
Tor client crate, implements the protocol stack on behalf of Veilpath.

## Verification

```powershell
cargo test --all-targets
cargo fmt -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check --no-default-features --all-targets
cargo build --release
```

Explicit tests requiring access to the public network:

```powershell
cargo test --test live -- --ignored --nocapture
python tools/headless_acceptance.py
```

## Operation

The `--help` argument displays bind addresses, connection limits, and logging
options. The proxy may only listen on loopback interfaces. Binding the API to
an external address requires `--allow-remote-api` and an explicit token.
The API itself does not provide TLS.

A protected transport is required when accessing the API from other machines.

Directory data, instances, guards, and cryptographic keys remain local to the
process. Every restart begins with a fresh bootstrap. Operating system swap,
hibernation, crash dumps, and clipboard contents are not automatically
excluded from this behavior.

The status endpoint reports the actual best-effort memory protection status.

Veilpath can be shut down through the GUI, by pressing Ctrl+C in the headless
terminal, or by calling `POST /v1/shutdown`. Active tunnels are closed during
shutdown.

Invalid CLI arguments and occupied ports cause startup to fail before any
directory network access begins.
