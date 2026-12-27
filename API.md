# Control API

The API listens at `http://127.0.0.1:8181` by default. Every endpoint, including
health, events and OpenAPI, requires `Authorization: Bearer <token>`. There is no
cookie login, CORS allowance or anonymous health endpoint. Requests with `Origin`
are forbidden. Request bodies use JSON and are limited to 16 KiB.

The complete machine-readable request/response contract is
[docs/openapi.json](docs/openapi.json), also served at `/v1/openapi.json`.
Regenerate it with `python tools/generate_openapi.py` after changing endpoints.

## Endpoint inventory

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/v1/system`, `/v1/status`, `/v1/health` | Process status and readiness fields |
| GET | `/v1/version`, `/v1/bootstrap` | Version and bootstrap progress |
| GET | `/v1/metrics`, `/v1/diagnostics` | Counters, limits, memory locking and circuit state |
| POST | `/v1/shutdown` | Gracefully close GUI/headless process and active traffic |
| GET, POST | `/v1/instances` | List or create |
| GET, PATCH, DELETE | `/v1/instances/{id}` | Inspect, atomically change supplied fields, delete |
| POST | `/v1/instances/{id}/start`, `/stop`, `/restart` | Lifecycle |
| PUT | `/v1/instances/{id}/entry`, `/exit` | Automatic or strict fingerprint pin |
| POST | `/v1/instances/{id}/validate-route` | Validate a proposed current policy without a handshake |
| GET, POST | `/v1/instances/{id}/circuits` | List or build an additional circuit |
| GET | `/v1/instances/{id}/streams` | Active/opening streams |
| GET | `/v1/circuits` | Known circuits, including retained failed/closed entries |
| GET, DELETE | `/v1/circuits/{id}` | Inspect or close immediately |
| POST | `/v1/circuits/{id}/retire` | Stop new streams, drain existing streams |
| GET | `/v1/streams` | Active/opening streams across instances |
| GET | `/v1/streams/{circuit}/{stream}` | Inspect a circuit-local stream ID |
| GET | `/v1/relays`, `/v1/relays/{fingerprint}` | Paginated relay database or a relay |
| GET | `/v1/directory/status`, `/consensus`, `/authorities` | Directory progress, metadata and trust roots |
| GET | `/v1/directory/consensus/raw` | Explicit original consensus text response |
| GET | `/v1/events`, `/v1/events/recent` | SSE or recent event history |
| GET | `/v1/openapi.json` | Embedded OpenAPI 3.1 document |

There is no fallback directory list endpoint because this profile bootstraps
directly from authorities and does not implement a fallback-cache list. Unknown
endpoints return an ordinary 404, not fabricated data.

## Instance configuration

```json
{
  "label": "Route A",
  "entry": {"mode": "automatic"},
  "exit": {"mode": "automatic"},
  "max_circuits": 4,
  "min_ready_circuits": 1,
  "max_streams_per_circuit": 32,
  "max_circuit_age_secs": 600
}
```

Creation permits omitted fields and returns 201 with an integer `id`. PATCH
changes only supplied fields. IDs reset on process restart; never assume a
previous process's ID names the same route. Instances are initially enabled.
Minimum ready maintenance uses a representative port-443 target. Set it to zero
for entirely demand-driven builds.

Entry/exit PUT accepts either `{"mode":"automatic"}` or
`{"mode":"pinned","fingerprint":"<40 hex digits>"}`. Fingerprints identify
relays; nicknames and addresses do not. A pin can be stored before bootstrap,
but building requires a suitable current verified relay. Invalid or unavailable
pins fail closed. The strict failure policy and per-instance isolation cannot
be relaxed through configuration.

Route changes retire old circuits. Active streams drain; subsequent requests
use the new policy. Stop/restart/delete close active traffic. Label changes do
not retire circuits; exit changes retain the session guard. A new automatic
entry is not silently sampled just because the current guard fails.

Build/validate POST body:

```json
{"host":"example.com","port":443}
```

The build response waits for an authenticated three-hop circuit. It does not
open a destination connection. An automatic route chosen by validation can
differ on a later build; use pins when specific entry/exit identities matter.

## Relays

`GET /v1/relays?flag=Exit&supports_port=443&sort=bandwidth&offset=0&limit=100`
returns `{total, offset, relays}`. Fetch further pages to retrieve the full
database. Default limit is 100; values are capped at 1000. Optional filters are
`flag`, `nickname`, `fingerprint`, `min_bandwidth`, `supports_port`, `running`.
Ordering is by fingerprint unless `sort=bandwidth` selects descending bandwidth.
Consensus bandwidth values are in KB/s. Missing verified descriptors are `null`;
such relays cannot be selected. Public cryptographic keys/digests are byte arrays.

## Status, events and metrics

Health returning 200 means the process responds, not that Tor is ready. Inspect
`directory_usable`, bootstrap progress and circuit states. Times are Unix seconds;
ages are seconds, build durations milliseconds and traffic counters bytes.
Circuit and instance traffic counters count relay DATA payload bytes. Instance
counters retain traffic from pruned circuits; deleting an instance removes its
contribution to aggregate byte totals. Build/request/download counters last for
the process lifetime. `directory_bytes` counts received compressed document
bodies, not TLS/TCP overhead. CONNECT count increases after local upgrade.

SSE emits `event: veilpath`, an ID, and JSON matching the Event schema. Filters:
`instance`, `circuit`, `severity=info|error`, `event_type`. A 15-second keepalive
prevents silent idle connections. Slow subscribers receive `event: lagged` and
must resynchronize from status/history; `Last-Event-ID` replay is not supported.
History retains at most 512 entries before filtering. Circuit-close events have
a circuit ID; they currently do not carry an instance ID.

## Errors

Service errors return `{ "error": "code", "message": "description" }`.
Malformed JSON, query/path extraction and unknown routes may use Axum's plain
text rejection responses. The OpenAPI contract allows both forms for errors.
Typical statuses: 400 invalid input, 401 token, 403 Origin, 404 unknown instance,
409 stopped, 422 unavailable pinned route, 429 resource limit, 501 unsupported
capability, 503 unavailable circuit/directory, 504 timeout. Proxy errors use
separate HTTP/plain-text responses; do not treat them as the control API.

The executable example [tools/headless_acceptance.py](tools/headless_acceptance.py)
demonstrates bootstrap, paging/filtering, pins, builds, concurrent proxy requests,
metrics, deletion and shutdown using only this API.

### Build timing and capacity

`POST /v1/instances/{id}/circuits` requests one additional circuit. Queued
actors count toward `max_circuits`. A full pool returns 429 for this operation.
A proxy request can wait up to 30 seconds in total for a usable directory or
for compatible stream capacity when the pool is occupied. The existing outer proxy deadline still applies.
An admitted build belongs to the instance pool if its HTTP caller disconnects.
Stop, delete and shutdown cancel its actor.

Circuit responses include `phase`, `phase_ms` (monotonic milliseconds by stage)
and nullable `build_failure`. Failed builds also record `build_ms`. A build
error preserves `error` and `message` and adds a `build` object with `kind`,
`phase`, `elapsed_ms`, `phase_ms` and `detail`. A handshake timeout returns
504. Cancellation during admission or handshake returns 409. Other build
failures return 503 with error code `build_failed`. Stream views include
nullable `open_ms` from stream creation through Tor CONNECTED.

`/v1/status` includes `directory_timing`. Download, decode, certificate,
consensus verification, consensus parsing and descriptor parsing use cumulative
microseconds. Concurrent downloads overlap. First and final publication use
elapsed monotonic milliseconds from bootstrap start. `directory_usable` can
become true while descriptor collection continues. Early cold publication
requires 95% of requested digests, 95% of signed bandwidth, a witnessed valid
HTTPS route, and a 150 ms grace period.
