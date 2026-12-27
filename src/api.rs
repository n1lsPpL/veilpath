use crate::{
    app::{App, InstanceView},
    circuit::{CircuitView, StreamView},
    directory::AUTHORITIES,
    error::{Error, Result},
    relay::{InstanceConfig, RelayChoice, Target},
    types::{CircuitId, Fingerprint, InstanceId},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{get, post, put},
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::{convert::Infallible, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio_stream::wrappers::BroadcastStream;

#[derive(Serialize)]
pub struct ApiError {
    pub error: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<crate::error::BuildFailure>,
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Error::Build(f) if f.kind == crate::error::BuildFailureKind::Timeout => {
                (StatusCode::GATEWAY_TIMEOUT, "timeout")
            }
            Error::Build(f) if f.kind == crate::error::BuildFailureKind::Stopped => {
                (StatusCode::CONFLICT, "stopped")
            }
            Error::Build(_) => (StatusCode::SERVICE_UNAVAILABLE, "build_failed"),
            Error::UnknownInstance => (StatusCode::NOT_FOUND, "unknown_instance"),
            Error::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Error::Stopped => (StatusCode::CONFLICT, "stopped"),
            Error::Unsupported(_) => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
            Error::Limit(_) => (StatusCode::TOO_MANY_REQUESTS, "resource_limit"),
            Error::Timeout => (StatusCode::GATEWAY_TIMEOUT, "timeout"),
            Error::Route(_) => (StatusCode::UNPROCESSABLE_ENTITY, "route_unavailable"),
            _ => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
        (
            status,
            Json(ApiError {
                error: code,
                message: self.to_string(),
                build: if let Error::Build(f) = self {
                    Some(f)
                } else {
                    None
                },
            }),
        )
            .into_response()
    }
}
pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/system", get(system))
        .route("/v1/status", get(system))
        .route("/v1/health", get(system))
        .route("/v1/version", get(version))
        .route("/v1/bootstrap", get(bootstrap))
        .route("/v1/metrics", get(metrics))
        .route("/v1/diagnostics", get(diagnostics))
        .route("/v1/shutdown", post(shutdown))
        .route("/v1/instances", get(instances).post(create))
        .route(
            "/v1/instances/{id}",
            get(instance).patch(update).delete(delete_instance),
        )
        .route("/v1/instances/{id}/start", post(start))
        .route("/v1/instances/{id}/stop", post(stop))
        .route("/v1/instances/{id}/restart", post(restart))
        .route("/v1/instances/{id}/entry", put(entry))
        .route("/v1/instances/{id}/exit", put(exit))
        .route(
            "/v1/instances/{id}/circuits",
            get(instance_circuits).post(build),
        )
        .route("/v1/instances/{id}/streams", get(instance_streams))
        .route("/v1/instances/{id}/validate-route", post(validate_route))
        .route("/v1/circuits", get(circuits))
        .route("/v1/circuits/{id}", get(circuit).delete(close))
        .route("/v1/circuits/{id}/retire", post(retire))
        .route("/v1/streams", get(streams))
        .route("/v1/streams/{circuit}/{stream}", get(stream_detail))
        .route("/v1/relays", get(relays))
        .route("/v1/relays/{fingerprint}", get(relay))
        .route("/v1/directory/status", get(bootstrap))
        .route("/v1/directory/consensus", get(consensus_info))
        .route("/v1/directory/consensus/raw", get(consensus_raw))
        .route("/v1/directory/authorities", get(authorities))
        .route("/v1/events", get(events))
        .route("/v1/events/recent", get(recent_events))
        .route("/v1/openapi.json", get(openapi))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn_with_state(app.clone(), authenticate))
        .with_state(app)
}
async fn authenticate(State(app): State<Arc<App>>, request: Request<Body>, next: Next) -> Response {
    // No browser origins: prevents authenticated local API use from hostile pages.
    if request.headers().contains_key("origin") {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiError {
                build: None,
                error: "origin_forbidden",
                message: "browser-origin requests are disabled".into(),
            }),
        )
            .into_response();
    }
    let mut headers = request.headers().get_all("authorization").iter();
    let supplied = headers
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    if headers.next().is_some()
        || !bool::from(supplied.as_bytes().ct_eq(app.config.api_token.as_bytes()))
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiError {
                build: None,
                error: "unauthorized",
                message: "Bearer token required".into(),
            }),
        )
            .into_response();
    }
    next.run(request).await
}
async fn system(State(a): State<Arc<App>>) -> Json<crate::app::SystemView> {
    Json(a.system())
}
async fn metrics(State(a): State<Arc<App>>) -> Json<crate::app::Metrics> {
    Json(a.metrics())
}
async fn shutdown(State(a): State<Arc<App>>) -> StatusCode {
    a.shutdown();
    StatusCode::NO_CONTENT
}
#[derive(Serialize)]
struct Diagnostics {
    directory: crate::directory::Bootstrap,
    memory_lock: crate::memory::LockStatus,
    circuits: Vec<CircuitView>,
    max_proxy_connections: usize,
    circuit_command_capacity: usize,
    stream_receive_capacity: usize,
    stream_buffer_bytes: usize,
}
async fn diagnostics(State(a): State<Arc<App>>) -> Json<Diagnostics> {
    Json(Diagnostics {
        directory: a.directory.status.borrow().clone(),
        memory_lock: crate::memory::status(),
        circuits: a.circuits(),
        max_proxy_connections: a.config.max_connections,
        circuit_command_capacity: 128,
        stream_receive_capacity: 501,
        stream_buffer_bytes: 32768,
    })
}
#[derive(Serialize)]
struct Version {
    name: &'static str,
    version: &'static str,
}
async fn version() -> Json<Version> {
    Json(Version {
        name: "Veilpath",
        version: env!("CARGO_PKG_VERSION"),
    })
}
async fn bootstrap(State(a): State<Arc<App>>) -> Json<crate::directory::Bootstrap> {
    Json(a.directory.status.borrow().clone())
}
async fn instances(State(a): State<Arc<App>>) -> Json<Vec<InstanceView>> {
    Json(a.instances())
}
async fn instance(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<Json<InstanceView>> {
    Ok(Json(a.get_instance(InstanceId(id))?))
}
async fn create(
    State(a): State<Arc<App>>,
    Json(cfg): Json<InstanceConfig>,
) -> Result<(StatusCode, Json<InstanceView>)> {
    Ok((StatusCode::CREATED, Json(a.create(cfg)?)))
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InstancePatch {
    label: Option<String>,
    entry: Option<RelayChoice>,
    exit: Option<RelayChoice>,
    max_circuits: Option<usize>,
    min_ready_circuits: Option<usize>,
    max_streams_per_circuit: Option<usize>,
    max_circuit_age_secs: Option<u64>,
}
async fn update(
    State(a): State<Arc<App>>,
    Path(id): Path<u64>,
    Json(p): Json<InstancePatch>,
) -> Result<Json<InstanceView>> {
    let id = InstanceId(id);
    Ok(Json(a.change(id, |cfg| {
        if let Some(v) = p.label {
            cfg.label = v;
        }
        if let Some(v) = p.entry {
            cfg.entry = v;
        }
        if let Some(v) = p.exit {
            cfg.exit = v;
        }
        if let Some(v) = p.max_circuits {
            cfg.max_circuits = v;
        }
        if let Some(v) = p.min_ready_circuits {
            cfg.min_ready_circuits = v;
        }
        if let Some(v) = p.max_streams_per_circuit {
            cfg.max_streams_per_circuit = v;
        }
        if let Some(v) = p.max_circuit_age_secs {
            cfg.max_circuit_age_secs = v;
        }
    })?))
}
async fn delete_instance(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<StatusCode> {
    a.delete(InstanceId(id))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn start(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<Json<InstanceView>> {
    Ok(Json(a.set_enabled(InstanceId(id), true)?))
}
async fn stop(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<Json<InstanceView>> {
    Ok(Json(a.set_enabled(InstanceId(id), false)?))
}
async fn restart(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<Json<InstanceView>> {
    a.set_enabled(InstanceId(id), false)?;
    Ok(Json(a.set_enabled(InstanceId(id), true)?))
}
async fn entry(
    State(a): State<Arc<App>>,
    Path(id): Path<u64>,
    Json(choice): Json<RelayChoice>,
) -> Result<Json<InstanceView>> {
    Ok(Json(a.set_entry(InstanceId(id), choice)?))
}
async fn exit(
    State(a): State<Arc<App>>,
    Path(id): Path<u64>,
    Json(choice): Json<RelayChoice>,
) -> Result<Json<InstanceView>> {
    Ok(Json(a.set_exit(InstanceId(id), choice)?))
}
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BuildRequest {
    host: String,
    port: u16,
}
impl Default for BuildRequest {
    fn default() -> Self {
        Self {
            host: "example.com".into(),
            port: 443,
        }
    }
}
async fn build(
    State(a): State<Arc<App>>,
    Path(id): Path<u64>,
    Json(request): Json<BuildRequest>,
) -> Result<Json<CircuitView>> {
    Ok(Json(
        a.build(InstanceId(id), Target::new(&request.host, request.port)?)
            .await?,
    ))
}
#[derive(Serialize)]
struct RouteValidation {
    valid: bool,
    path: Vec<Fingerprint>,
}
async fn validate_route(
    State(a): State<Arc<App>>,
    Path(id): Path<u64>,
    Json(request): Json<BuildRequest>,
) -> Result<Json<RouteValidation>> {
    let path = a.validate_route(InstanceId(id), &Target::new(&request.host, request.port)?)?;
    Ok(Json(RouteValidation { valid: true, path }))
}
async fn circuits(State(a): State<Arc<App>>) -> Json<Vec<CircuitView>> {
    Json(a.circuits())
}
async fn circuit(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<Json<CircuitView>> {
    Ok(Json(
        a.circuits()
            .into_iter()
            .find(|c| c.id == CircuitId(id))
            .ok_or(Error::Invalid("unknown circuit"))?,
    ))
}
async fn instance_circuits(
    State(a): State<Arc<App>>,
    Path(id): Path<u64>,
) -> Result<Json<Vec<CircuitView>>> {
    a.get_instance(InstanceId(id))?;
    Ok(Json(
        a.circuits()
            .into_iter()
            .filter(|c| c.instance_id == InstanceId(id))
            .collect(),
    ))
}
async fn close(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<StatusCode> {
    a.close_circuit(CircuitId(id), false)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn retire(State(a): State<Arc<App>>, Path(id): Path<u64>) -> Result<StatusCode> {
    a.close_circuit(CircuitId(id), true)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn streams(State(a): State<Arc<App>>) -> Json<Vec<StreamView>> {
    Json(a.streams())
}
async fn stream_detail(
    State(a): State<Arc<App>>,
    Path((circuit, stream)): Path<(u64, u16)>,
) -> Result<Json<StreamView>> {
    Ok(Json(
        a.streams()
            .into_iter()
            .find(|s| s.circuit_id == CircuitId(circuit) && s.id == stream)
            .ok_or(Error::Invalid("unknown stream"))?,
    ))
}
async fn instance_streams(
    State(a): State<Arc<App>>,
    Path(id): Path<u64>,
) -> Result<Json<Vec<StreamView>>> {
    a.get_instance(InstanceId(id))?;
    Ok(Json(
        a.streams()
            .into_iter()
            .filter(|s| s.instance_id == InstanceId(id))
            .collect(),
    ))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RelayQuery {
    offset: usize,
    limit: Option<usize>,
    flag: Option<String>,
    nickname: Option<String>,
    fingerprint: Option<String>,
    min_bandwidth: Option<u32>,
    supports_port: Option<u16>,
    running: Option<bool>,
    sort: Option<String>,
}
#[derive(Serialize)]
struct RelayPage {
    total: usize,
    offset: usize,
    relays: Vec<Arc<crate::relay::Relay>>,
}
async fn relays(State(a): State<Arc<App>>, Query(q): Query<RelayQuery>) -> Result<Json<RelayPage>> {
    let d = a.directory.current()?;
    let limit = q.limit.unwrap_or(100).min(1000);
    let nickname = q.nickname.as_ref().map(|s| s.to_lowercase());
    let fingerprint = q.fingerprint.as_ref().map(|s| s.to_uppercase());
    let mut relays: Vec<_> = d
        .relays
        .values()
        .filter(|r| {
            q.flag.as_ref().is_none_or(|f| r.flag(f))
                && nickname
                    .as_ref()
                    .is_none_or(|s| r.nickname.to_lowercase().contains(s))
                && fingerprint
                    .as_ref()
                    .is_none_or(|s| r.fingerprint.to_string().contains(s))
                && q.min_bandwidth.is_none_or(|b| r.bandwidth >= b)
                && q.supports_port.is_none_or(|p| r.exit(p, false))
                && q.running.is_none_or(|v| r.flag("Running") == v)
        })
        .collect();
    if q.sort.as_deref() == Some("bandwidth") {
        relays.sort_by_key(|r| std::cmp::Reverse(r.bandwidth));
    }
    let total = relays.len();
    Ok(Json(RelayPage {
        total,
        offset: q.offset,
        relays: relays
            .into_iter()
            .skip(q.offset)
            .take(limit)
            .cloned()
            .collect(),
    }))
}
async fn relay(
    State(a): State<Arc<App>>,
    Path(fp): Path<Fingerprint>,
) -> Result<Json<Arc<crate::relay::Relay>>> {
    Ok(Json(
        a.directory
            .current()?
            .relays
            .get(&fp)
            .cloned()
            .ok_or(Error::Invalid("unknown relay fingerprint"))?,
    ))
}
async fn authorities() -> Json<Vec<crate::directory::Authority>> {
    Json(AUTHORITIES.to_vec())
}
#[derive(Serialize)]
struct ConsensusInfo {
    valid_after: i64,
    fresh_until: i64,
    valid_until: i64,
    verified_signatures: usize,
    relays: usize,
    descriptors: usize,
}
async fn consensus_info(State(a): State<Arc<App>>) -> Result<Json<ConsensusInfo>> {
    let d = a.directory.current()?;
    Ok(Json(ConsensusInfo {
        valid_after: d.valid_after,
        fresh_until: d.fresh_until,
        valid_until: d.valid_until,
        verified_signatures: d.signatures,
        relays: d.relays.len(),
        descriptors: d.descriptor_count(),
    }))
}
async fn consensus_raw(State(a): State<Arc<App>>) -> Result<String> {
    Ok(a.directory.current()?.consensus().into())
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EventQuery {
    instance: Option<InstanceId>,
    circuit: Option<CircuitId>,
    severity: Option<String>,
    event_type: Option<String>,
}
impl EventQuery {
    fn matches(&self, event: &crate::app::Event) -> bool {
        use crate::app::EventKind::*;
        let (instance, circuit, name) = match event.kind {
            InstanceCreated { instance } => (Some(instance), None, "instance_created"),
            InstanceUpdated { instance } => (Some(instance), None, "instance_updated"),
            InstanceStopped { instance } => (Some(instance), None, "instance_stopped"),
            InstanceDeleted { instance } => (Some(instance), None, "instance_deleted"),
            CircuitBuildStarted { instance, circuit } => {
                (Some(instance), Some(circuit), "circuit_build_started")
            }
            CircuitReady { instance, circuit } => (Some(instance), Some(circuit), "circuit_ready"),
            CircuitFailed { instance, circuit } => {
                (Some(instance), Some(circuit), "circuit_failed")
            }
            CircuitClosed { circuit } => (None, Some(circuit), "circuit_closed"),
            DirectoryChanged { .. } => (None, None, "directory_changed"),
        };
        self.instance.is_none_or(|i| Some(i) == instance)
            && self.circuit.is_none_or(|c| Some(c) == circuit)
            && self.severity.as_deref().is_none_or(|s| s == event.severity)
            && self.event_type.as_deref().is_none_or(|s| s == name)
    }
}
async fn recent_events(
    State(a): State<Arc<App>>,
    Query(q): Query<EventQuery>,
) -> Json<Vec<crate::app::Event>> {
    Json(a.history().into_iter().filter(|e| q.matches(e)).collect())
}
async fn events(
    State(a): State<Arc<App>>,
    Query(q): Query<EventQuery>,
) -> Sse<impl futures_util::Stream<Item = std::result::Result<Event, Infallible>>> {
    let stream = BroadcastStream::new(a.events.subscribe()).filter_map(move |event| {
        if event.as_ref().is_ok_and(|e| !q.matches(e)) {
            return std::future::ready(None);
        }
        let result = match event {
            Ok(event) => Event::default()
                .id(event.sequence.to_string())
                .event("veilpath")
                .json_data(event)
                .unwrap_or_else(|_| Event::default().event("encoding_error")),
            Err(_) => Event::default()
                .event("lagged")
                .data("resync using /v1/status"),
        };
        std::future::ready(Some(Ok(result)))
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}
async fn openapi() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        include_str!("../docs/openapi.json"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;
    fn app() -> Arc<App> {
        App::new(
            crate::config::Cli {
                headless: true,
                proxy_bind: "127.0.0.1:8118".parse().unwrap(),
                api_bind: "127.0.0.1:8181".parse().unwrap(),
                api_token: Some("test-token-at-least-thirty-two-bytes-long".into()),
                allow_remote_api: false,
                log_level: "off".into(),
                max_connections: 8,
            }
            .validate()
            .unwrap(),
        )
        .unwrap()
    }
    #[tokio::test]
    async fn unauthorized_and_cross_origin_requests_fail() {
        let app = app();
        let route = router(app.clone());
        let response = route
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/instances")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
        let response = route
            .oneshot(
                Request::builder()
                    .uri("/v1/instances")
                    .header(
                        "authorization",
                        format!("Bearer {}", app.config.api_token.as_str()),
                    )
                    .header("origin", "https://hostile.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
    }
    #[tokio::test]
    async fn independent_instance_lifecycle() {
        let a = app();
        let cfg = InstanceConfig {
            min_ready_circuits: 0,
            ..Default::default()
        };
        let one = a.create(cfg.clone()).unwrap();
        let two = a.create(cfg).unwrap();
        a.set_enabled(one.id, false).unwrap();
        assert!(a.get_instance(two.id).unwrap().enabled);
        a.delete(one.id).unwrap();
        assert!(a.get_instance(one.id).is_err());
        assert!(a.get_instance(two.id).is_ok());
        a.shutdown();
    }
}
