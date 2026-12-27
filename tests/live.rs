//! Opt-in public-network acceptance. Never stores network directory documents.
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veilpath::{
    app::App,
    config::Cli,
    error::Result,
    relay::{InstanceConfig, RelayChoice, Target},
};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires public Tor reachability; downloads directory data into RAM"]
async fn fresh_directory_and_three_hop_exit_stream() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("veilpath=debug")
        .with_test_writer()
        .try_init();
    let config = Cli {
        headless: true,
        proxy_bind: "127.0.0.1:18118".parse().unwrap(),
        api_bind: "127.0.0.1:18181".parse().unwrap(),
        api_token: Some("ephemeral-live-test-token-not-for-deployment".into()),
        allow_remote_api: false,
        log_level: "info".into(),
        max_connections: 16,
    }
    .validate()?;
    let app = App::new(config)?;
    let snapshot =
        tokio::time::timeout(Duration::from_secs(240), app.directory.bootstrap()).await??;
    println!(
        "Verified {} authority signatures, {} relays, {} descriptors",
        snapshot.signatures,
        snapshot.relays.len(),
        snapshot.descriptor_count()
    );
    let target = Target::new("example.com", 80)?;
    let guard = veilpath::relay::select_guard(&snapshot, &RelayChoice::Automatic)?;
    let route = veilpath::relay::path(&snapshot, guard, &RelayChoice::Automatic, &target)?;
    let mut alternative = None;
    for _ in 0..32 {
        let guard = veilpath::relay::select_guard(&snapshot, &RelayChoice::Automatic)?;
        let candidate = veilpath::relay::path(&snapshot, guard, &RelayChoice::Automatic, &target)?;
        if candidate[0].fingerprint != route[0].fingerprint
            && candidate[2].fingerprint != route[2].fingerprint
        {
            alternative = Some(candidate);
            break;
        }
    }
    let route_b = alternative.expect("distinct relay choices available");
    let config = InstanceConfig {
        label: "Live acceptance".into(),
        entry: RelayChoice::Pinned {
            fingerprint: route[0].fingerprint,
        },
        exit: RelayChoice::Pinned {
            fingerprint: route[2].fingerprint,
        },
        min_ready_circuits: 0,
        ..Default::default()
    };
    app.directory.snapshot.store(Some(Arc::new(snapshot)));
    let instance = app.create(config.clone())?;
    let second = app.create(InstanceConfig {
        label: "Separate live instance".into(),
        entry: RelayChoice::Pinned {
            fingerprint: route_b[0].fingerprint,
        },
        exit: RelayChoice::Pinned {
            fingerprint: route_b[2].fingerprint,
        },
        ..config
    })?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let proxy = tokio::spawn(veilpath::proxy::serve(app.clone(), listener));
    let result = async {
        let circuit = app.build(instance.id, target.clone()).await?;
        println!(
            "Built circuit {} through {} → {} → {}",
            circuit.id.0,
            circuit.path[0].nickname,
            circuit.path[1].nickname,
            circuit.path[2].nickname
        );
        let mut stream = app.open(instance.id, target).await?;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await?;
        let mut body = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(45),
            stream.take(65536).read_to_end(&mut body),
        )
        .await??;
        assert!(body.starts_with(b"HTTP/1."));
        assert!(body.windows(14).any(|s| s == b"Example Domain"));
        println!("Received valid HTTP response: {} bytes", body.len());
        let make_client = |id: veilpath::types::InstanceId| -> Result<reqwest::Client> {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("x-route-instance-id", id.0.to_string().parse().unwrap());
            Ok(reqwest::Client::builder().no_proxy().proxy(
                reqwest::Proxy::all(format!("http://{address}"))?.headers(headers)
            ).timeout(Duration::from_secs(120)).build()?)
        };
        let a = make_client(instance.id)?;
        let b = make_client(second.id)?;
        let plain = a.get("http://example.com/").send().await?.text().await?;
        assert!(plain.contains("Example Domain"));
        println!("Ordinary absolute-URI HTTP through the proxy also passed");
        let fetch = |client: reqwest::Client| async move {
            let response = client.get("https://example.com/").send().await?;
            assert!(response.status().is_success());
            let body = response.text().await?;
            assert!(body.contains("Example Domain"));
            Ok::<_, veilpath::error::Error>(body.len())
        };
        let (a_bytes, b_bytes) = tokio::try_join!(fetch(a), fetch(b))?;
        let circuits = app.circuits();
        let a_circuit = circuits.iter().find(|c| c.instance_id == instance.id).unwrap();
        let b_circuit = circuits.iter().find(|c| c.instance_id == second.id).unwrap();
        assert_ne!(a_circuit.id, b_circuit.id);
        for (circuit, expected) in [(a_circuit, &route), (b_circuit, &route_b)] {
            assert_eq!(circuit.path[0].fingerprint, expected[0].fingerprint);
            assert_eq!(circuit.path[2].fingerprint, expected[2].fingerprint);
        }
        println!("Single proxy listener: two concurrent HTTPS CONNECT responses ({a_bytes}/{b_bytes} bytes), distinct circuits, strict pins verified");
        Ok(())
    }
    .await;
    app.shutdown();
    let _ = proxy.await;
    result
}
