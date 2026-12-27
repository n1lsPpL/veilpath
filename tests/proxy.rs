//! Offline socket-level checks: every request on one HTTP connection selects anew.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::time::Duration;
use veilpath::{app::App, config::Cli, relay::InstanceConfig};

#[tokio::test]
async fn keep_alive_does_not_cache_an_instance_or_supply_a_default() {
    let app = App::new(
        Cli {
            headless: true,
            proxy_bind: "127.0.0.1:8118".parse().unwrap(),
            api_bind: "127.0.0.1:8181".parse().unwrap(),
            api_token: Some("offline-test-token-at-least-thirty-two-bytes".into()),
            allow_remote_api: false,
            log_level: "off".into(),
            max_connections: 8,
        }
        .validate()
        .unwrap(),
    )
    .unwrap();
    let one = app
        .create(InstanceConfig {
            min_ready_circuits: 0,
            ..Default::default()
        })
        .unwrap();
    let two = app
        .create(InstanceConfig {
            min_ready_circuits: 0,
            ..Default::default()
        })
        .unwrap();
    app.set_enabled(one.id, false).unwrap();
    app.set_enabled(two.id, false).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(veilpath::proxy::serve(app.clone(), listener));
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    for (header, expected) in [
        (Some("9999"), StatusCode::NOT_FOUND),
        (Some("1"), StatusCode::SERVICE_UNAVAILABLE),
        (None, StatusCode::BAD_REQUEST),
        (Some("2"), StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let mut request = Request::builder().uri("http://destination.invalid/");
        if let Some(value) = header {
            request = request.header("x-route-instance-id", value);
        }
        let response = tokio::time::timeout(
            Duration::from_secs(3),
            sender.send_request(request.body(Full::new(Bytes::new())).unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), expected);
        response.into_body().collect().await.unwrap();
    }
    assert_eq!(app.system().proxy_requests, 4);
    assert!(app.circuits().is_empty());
    drop(sender);
    app.shutdown();
    task.await.unwrap().unwrap();
    let _ = connection.await;
}
