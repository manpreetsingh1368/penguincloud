#![forbid(unsafe_code)]

mod config;
mod development_storage;
mod http;
mod object_store;
mod objects_http;

use std::{future::Future, io, time::Duration};

use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::timeout};

pub use config::{Config, ConfigError};
pub use development_storage::DevelopmentStorage;

const MAX_CONNECTIONS: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_BUFFER: usize = 16 * 1024;

/// Serve probes from a bound loopback listener until the shutdown future completes.
///
/// After shutdown, existing requests can finish within the configured request deadline.
pub async fn serve(
    listener: TcpListener,
    config: Config,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    serve_with_storage(listener, config, None, shutdown).await
}

/// Serve probes and optional development object storage on loopback.
pub async fn serve_with_storage(
    listener: TcpListener,
    config: Config,
    storage: Option<DevelopmentStorage>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "listener must be loopback",
        ));
    }

    let (drain, draining) = watch::channel(false);
    let app = http::router(config, draining.clone(), storage);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    let result = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            Some(result) = connections.join_next() => {
                if result.is_err() {
                    tracing::error!("connection task failed");
                }
            }
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let (stream, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error),
                };
                let service = TowerToHyperService::new(app.clone());
                let mut draining = draining.clone();
                connections.spawn(async move {
                    let connection = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_TIMEOUT)
                        .max_buf_size(MAX_HTTP_BUFFER)
                        .serve_connection(TokioIo::new(stream), service);
                    tokio::pin!(connection);
                    let result = tokio::select! {
                        result = &mut connection => result,
                        _ = draining.changed() => {
                            connection.as_mut().graceful_shutdown();
                            connection.await
                        }
                    };
                    if result.is_err() {
                        tracing::debug!("HTTP connection ended with a transport error");
                    }
                });
            }
        }
    };

    drop(listener);
    drain.send_replace(true);
    tracing::info!("draining connections");
    let grace_period = config.request_timeout + Duration::from_secs(1);
    if timeout(grace_period, async {
        while let Some(result) = connections.join_next().await {
            if result.is_err() {
                tracing::error!("connection task failed while draining");
            }
        }
    })
    .await
    .is_err()
    {
        tracing::warn!("shutdown deadline reached");
        connections.shutdown().await;
    }
    result
}
