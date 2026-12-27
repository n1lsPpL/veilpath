use crate::error::{Error, Result};
use clap::Parser;
use rand::RngCore;
use std::net::SocketAddr;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "veilpath",
    version,
    about = "Independent Tor client with one instance-aware HTTP proxy"
)]
pub struct Cli {
    /// Run without a native window (provide VEILPATH_API_TOKEN).
    #[arg(long)]
    pub headless: bool,
    #[arg(long, default_value = "127.0.0.1:8118")]
    pub proxy_bind: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:8181")]
    pub api_bind: SocketAddr,
    /// Control credential, preferably supplied via environment rather than command history.
    #[arg(long, env = "VEILPATH_API_TOKEN", hide_env_values = true)]
    pub api_token: Option<String>,
    /// Explicitly allow the authenticated API to listen beyond loopback.
    #[arg(long)]
    pub allow_remote_api: bool,
    #[arg(long, default_value = "info")]
    pub log_level: String,
    /// Maximum simultaneous proxy connections, including tunnels.
    #[arg(long, default_value_t = 256)]
    pub max_connections: usize,
}
pub struct Config {
    pub headless: bool,
    pub proxy_bind: SocketAddr,
    pub api_bind: SocketAddr,
    pub api_token: Zeroizing<String>,
    pub max_connections: usize,
}
impl Cli {
    pub fn validate(self) -> Result<Config> {
        if !self.proxy_bind.ip().is_loopback() {
            return Err(Error::Invalid("proxy binding must be loopback"));
        }
        if !self.api_bind.ip().is_loopback() && (!self.allow_remote_api || self.api_token.is_none())
        {
            return Err(Error::Invalid(
                "remote API needs --allow-remote-api and an explicit token",
            ));
        }
        if self.headless && self.api_token.is_none() {
            return Err(Error::Invalid(
                "headless mode requires VEILPATH_API_TOKEN or --api-token",
            ));
        }
        if self.proxy_bind == self.api_bind || !(1..=4096).contains(&self.max_connections) {
            return Err(Error::Invalid("listener configuration"));
        }
        let token = match self.api_token {
            Some(s) => s,
            None => {
                let mut bytes = [0; 32];
                rand::rngs::OsRng.fill_bytes(&mut bytes);
                hex::encode(bytes)
            }
        };
        if token.len() < 32 || token.len() > 256 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Invalid(
                "API token must contain 32–256 printable ASCII characters",
            ));
        }
        Ok(Config {
            headless: self.headless,
            proxy_bind: self.proxy_bind,
            api_bind: self.api_bind,
            api_token: Zeroizing::new(token),
            max_connections: self.max_connections,
        })
    }
}
