use clap::Parser;
use std::sync::Arc;
use veilpath::{app::App, config::Cli};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_new(&cli.log_level)?)
        .with_target(false)
        .init();
    let config = cli.validate()?;
    let headless = config.headless;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let app = App::new(config)?;
    // Bind both interfaces transactionally before starting bootstrap or GUI.
    let (proxy, api) = runtime.block_on(async {
        let proxy = tokio::net::TcpListener::bind(app.config.proxy_bind).await?;
        let api = tokio::net::TcpListener::bind(app.config.api_bind).await?;
        Ok::<_, std::io::Error>((proxy, api))
    })?;
    let _enter = runtime.enter();
    app.start();
    let proxy_app = app.clone();
    let proxy_task = runtime.spawn(async move {
        let result = veilpath::proxy::serve(proxy_app.clone(), proxy).await;
        if let Err(error) = &result {
            tracing::error!(%error, "proxy listener failed");
        }
        proxy_app.shutdown();
        result
    });
    let api_app = app.clone();
    let cancel = app.cancel.clone();
    let api_task = runtime.spawn(async move {
        let result = axum::serve(api, veilpath::api::router(api_app.clone()))
            .with_graceful_shutdown(cancel.cancelled_owned())
            .await;
        if let Err(error) = &result {
            tracing::error!(%error, "API listener failed");
        }
        api_app.shutdown();
        result
    });
    tracing::info!(proxy=%app.config.proxy_bind,api=%app.config.api_bind,"Veilpath started; directory state is RAM-only");
    if headless {
        runtime.block_on(async {
            tokio::select! {_=tokio::signal::ctrl_c()=>{},_=app.cancel.cancelled()=>{}}
        });
    } else {
        run_gui(app.clone(), runtime.handle().clone())?;
    }
    app.shutdown();
    runtime.block_on(async {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let _ = proxy_task.await;
            let _ = api_task.await;
        })
        .await;
    });
    drop(_enter);
    runtime.shutdown_timeout(std::time::Duration::from_secs(3));
    Ok(())
}
#[cfg(feature = "gui")]
fn run_gui(
    app: Arc<App>,
    runtime: tokio::runtime::Handle,
) -> Result<(), Box<dyn std::error::Error>> {
    veilpath::gui::run(app, runtime).map_err(|e| e.to_string().into())
}
#[cfg(not(feature = "gui"))]
fn run_gui(_: Arc<App>, _: tokio::runtime::Handle) -> Result<(), Box<dyn std::error::Error>> {
    Err("GUI feature not built; use --headless".into())
}
