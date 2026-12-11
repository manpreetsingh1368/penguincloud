#![forbid(unsafe_code)]

mod envelope;
mod files;
mod remote;
mod state;
mod sync;

pub use sync::{Daemon, Settings};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid daemon configuration")]
    Configuration,
    #[error("local I/O failed")]
    Io(#[from] std::io::Error),
    #[error("local state operation failed")]
    Sqlite(#[from] rusqlite::Error),
    #[error("local state is inconsistent or belongs to a different vault")]
    State,
    #[error("local file changed during reconciliation")]
    Changed,
    #[error("local file or directory exceeds the sync limits")]
    Limit,
    #[error("invalid encrypted revision or version chain")]
    Revision,
    #[error("server is missing a previously verified revision")]
    Rollback,
    #[error("server request failed")]
    Network(#[from] reqwest::Error),
    #[error("server rejected the request with HTTP {0}")]
    Status(u16),
    #[error("local encryption operation failed")]
    Crypto(#[from] penguincloud_crypto::CryptoError),
    #[error("secure random generation failed")]
    Random,
}

impl From<rustix::io::Errno> for Error {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(error.into())
    }
}

type Result<T> = std::result::Result<T, Error>;
