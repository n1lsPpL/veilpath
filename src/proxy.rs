//! HTTP/1 forward proxy. Hyper owns framing, streaming bodies and keep-alive.
//! Target hostnames only enter RELAY_BEGIN; no destination TCP/DNS connector exists.
use crate::{
    app::App,
    error::{Error, Result},
    relay::Target,
    types::InstanceId,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderMap, HeaderName, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::{net::TcpListener, sync::Semaphore};

struct ActivityIo<T> {
    inner: T,
    origin: std::time::Instant,
    activity: Arc<AtomicU64>,
}
impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.activity
                .store(this.origin.elapsed().as_secs(), Ordering::Relaxed);
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
async fn tunnel<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
    a: A,
    b: B,
) -> Result<()> {
    let origin = std::time::Instant::now();
    let activity = Arc::new(AtomicU64::new(0));
    let mut a = ActivityIo {
        inner: a,
        origin,
        activity: activity.clone(),
    };
    let mut b = ActivityIo {
        inner: b,
        origin,
        activity: activity.clone(),
    };
    let idle = async {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if origin
                .elapsed()
                .as_secs()
                .saturating_sub(activity.load(Ordering::Relaxed))
                >= 300
            {
                break;
            }
        }
    };
    tokio::select! { result = tokio::io::copy_bidirectional(&mut a, &mut b) => {result?; Ok(())}, _ = idle => Err(Error::Timeout) }
}

pub const INSTANCE_HEADER: &str = "x-route-instance-id";
type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Body = BoxBody<Bytes, BoxError>;
fn full(text: impl Into<Bytes>) -> Body {
    Full::new(text.into())
        .map_err(|never| match never {})
        .boxed()
}
fn error_response(error: Error) -> Response<Body> {
    let status = match &error {
        Error::Invalid(_) => StatusCode::BAD_REQUEST,
        Error::UnknownInstance => StatusCode::NOT_FOUND,
        Error::Stopped | Error::Directory(_) | Error::Closed | Error::Limit(_) => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        Error::Build(f) if f.kind == crate::error::BuildFailureKind::Timeout => {
            StatusCode::GATEWAY_TIMEOUT
        }
        Error::Build(_) => StatusCode::SERVICE_UNAVAILABLE,
        Error::Timeout => StatusCode::GATEWAY_TIMEOUT,
        Error::Unsupported(_) => StatusCode::NOT_IMPLEMENTED,
        _ => StatusCode::BAD_GATEWAY,
    };
    let mut response = Response::new(full(format!("Veilpath: {error}\n")));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}
pub fn instance_id(headers: &HeaderMap) -> Result<InstanceId> {
    let mut values = headers.get_all(INSTANCE_HEADER).iter();
    let value = values
        .next()
        .ok_or(Error::Invalid("missing X-Route-Instance-ID"))?;
    if values.next().is_some() {
        return Err(Error::Invalid("duplicate X-Route-Instance-ID"));
    }
    let value = value.to_str().map_err(|_| Error::Invalid("instance ID"))?;
    if value.is_empty()
        || value.len() > 20
        || !value.bytes().all(|b| b.is_ascii_digit())
        || value.starts_with('0')
    {
        return Err(Error::Invalid("instance ID"));
    }
    Ok(InstanceId(
        value.parse().map_err(|_| Error::Invalid("instance ID"))?,
    ))
}
pub fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|s| s.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|s| HeaderName::from_bytes(s.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        INSTANCE_HEADER,
    ] {
        headers.remove(name);
    }
    let internal: Vec<_> = headers
        .keys()
        .filter(|n| n.as_str().starts_with("x-veilpath-") || n.as_str().starts_with("x-route-"))
        .cloned()
        .collect();
    for name in internal {
        headers.remove(name);
    }
}

pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<()> {
    let permits = Arc::new(Semaphore::new(app.config.max_connections));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _=app.cancel.cancelled()=>break,
            Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=listener.accept()=>{
                let (socket,_)=accepted?;
                let Ok(permit)=permits.clone().try_acquire_owned()else{drop(socket);continue;};
                let permit=Arc::new(permit);let state=app.clone();
                tasks.spawn(async move {
                    let service_state=state.clone();
                    let service=service_fn(move|req|{let app=service_state.clone();let permit=permit.clone();async move{Ok::<_,Infallible>(match process(app,req,permit).await{Ok(r)=>r,Err(e)=>error_response(e)})}});
                    let mut builder=hyper::server::conn::http1::Builder::new();
                    builder.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(15)).max_headers(100).max_buf_size(32768).keep_alive(true);
                    let connection=builder.serve_connection(TokioIo::new(socket),service).with_upgrades();
                    tokio::select!{_=state.cancel.cancelled()=>{},result=connection=>{if let Err(error)=result{tracing::debug!(%error,"local proxy connection ended");}}}
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
async fn process(
    app: Arc<App>,
    mut request: Request<Incoming>,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Response<Body>> {
    app.requests.fetch_add(1, Ordering::Relaxed);
    let id = instance_id(request.headers())?;
    // Validate instance even for errors; no implicit default or cross-instance fallback.
    let instance = app.get_instance(id)?;
    if !instance.enabled {
        return Err(Error::Stopped);
    }
    let authority = request
        .uri()
        .authority()
        .ok_or(Error::Invalid("proxy request authority"))?
        .clone();
    if authority.as_str().contains('@') {
        return Err(Error::Invalid("userinfo in authority"));
    }
    let connect = request.method() == Method::CONNECT;
    if connect {
        if request.uri().scheme().is_some()
            || request.uri().path_and_query().is_some()
            || request.headers().contains_key(header::TRANSFER_ENCODING)
            || request
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v != "0")
        {
            return Err(Error::Invalid("CONNECT framing"));
        }
        let port = authority.port_u16().ok_or(Error::Invalid("CONNECT port"))?;
        let target = Target::new(authority.host(), port)?;
        let stream = tokio::time::timeout(Duration::from_secs(90), app.open(id, target)).await??;
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(upgraded)) = tokio::time::timeout(Duration::from_secs(15), upgrade).await {
                app.connect_tunnels.fetch_add(1, Ordering::Relaxed);
                let client = TokioIo::new(upgraded);
                tokio::select! {_=app.cancel.cancelled()=>{},_=tunnel(client,stream)=>{}}
            }
        });
        return Ok(Response::new(full(Bytes::new())));
    }
    if request.uri().scheme_str() != Some("http") {
        return Err(Error::Invalid(
            "absolute http URI required; HTTPS uses CONNECT",
        ));
    }
    if request.headers().contains_key(header::UPGRADE) {
        return Err(Error::Unsupported("HTTP Upgrade; use CONNECT".into()));
    }
    let target = Target::new(authority.host(), authority.port_u16().unwrap_or(80))?;
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_owned();
    let stream = tokio::time::timeout(Duration::from_secs(90), app.open(id, target)).await??;
    strip_hop_headers(request.headers_mut());
    // Control credentials accidentally used on the proxy must not reach a target.
    let api_auth = format!("Bearer {}", app.config.api_token.as_str());
    if request
        .headers()
        .get(header::AUTHORIZATION)
        .is_some_and(|v| v.as_bytes() == api_auth.as_bytes())
    {
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    request.headers_mut().insert(
        header::HOST,
        HeaderValue::from_str(authority.as_str()).map_err(|_| Error::Invalid("Host"))?,
    );
    *request.uri_mut() = path.parse().map_err(|_| Error::Invalid("origin path"))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Error::Protocol("HTTP upstream handshake"))?;
    let cancel = app.cancel.clone();
    tokio::spawn(async move {
        tokio::select! {_=cancel.cancelled()=>{},_=connection=>{}}
    });
    let response = tokio::time::timeout(Duration::from_secs(120), sender.send_request(request))
        .await?
        .map_err(|_| Error::Protocol("upstream HTTP response"))?;
    let (mut parts, body) = response.into_parts();
    strip_hop_headers(&mut parts.headers);
    Ok(Response::from_parts(
        parts,
        body.map_err(|e| Box::new(e) as BoxError).boxed(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mandatory_and_unique_selection() {
        let mut h = HeaderMap::new();
        assert!(instance_id(&h).is_err());
        h.insert(INSTANCE_HEADER, HeaderValue::from_static("2"));
        assert_eq!(instance_id(&h).unwrap(), InstanceId(2));
        h.append(INSTANCE_HEADER, HeaderValue::from_static("3"));
        assert!(instance_id(&h).is_err());
    }
    #[test]
    fn strips_local_metadata_and_connection_nominations() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            (INSTANCE_HEADER, "3"),
            ("proxy-authorization", "secret"),
            ("x-veilpath-circuit", "9"),
            ("connection", "x-hidden"),
            ("x-hidden", "secret"),
            ("authorization", "Basic destination"),
        ] {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        strip_hop_headers(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("authorization"));
    }
}
