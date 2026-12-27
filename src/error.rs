use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Error)]
#[serde(rename_all = "snake_case")]
pub enum BuildFailureKind {
    #[error("timeout")]
    Timeout,
    #[error("relay_destroy")]
    RelayDestroy,
    #[error("authentication")]
    Authentication,
    #[error("io")]
    Io,
    #[error("stopped")]
    Stopped,
    #[error("closed")]
    Closed,
    #[error("protocol")]
    Protocol,
}
#[derive(Clone, Debug, serde::Serialize, Error)]
#[error("{kind} during {phase} after {elapsed_ms} ms ({phase_ms} ms in phase): {detail}")]
pub struct BuildFailure {
    pub kind: BuildFailureKind,
    pub phase: &'static str,
    pub elapsed_ms: u64,
    pub phase_ms: u64,
    pub detail: String,
}
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("authentication failed: {0}")]
    Authentication(&'static str),
    #[error("directory unavailable: {0}")]
    Directory(String),
    #[error("unsupported capability: {0}")]
    Unsupported(String),
    #[error("route unavailable: {0}")]
    Route(&'static str),
    #[error("unknown instance")]
    UnknownInstance,
    #[error("instance stopped")]
    Stopped,
    #[error("resource limit: {0}")]
    Limit(&'static str),
    #[error("operation timed out")]
    Timeout,
    #[error(transparent)]
    Build(#[from] BuildFailure),
    #[error("circuit closed")]
    Closed,
    #[error("exit ended stream (reason {0})")]
    StreamEnd(u8),
    #[error("relay destroyed circuit (reason {0})")]
    Destroy(u8),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP transport: {0}")]
    Http(#[from] reqwest::Error),
}

impl From<tokio::time::error::Elapsed> for Error {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Timeout
    }
}
