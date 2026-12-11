#![forbid(unsafe_code)]

use std::{error::Error, io, process::ExitCode};

use cloud_server::{Config, DevelopmentStorage, serve_with_storage};
use tokio::{
    net::TcpListener,
    signal::unix::{Signal, SignalKind, signal},
};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_writer(io::stderr)
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "server stopped with an error");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let config = Config::from_env()?;
    let storage = DevelopmentStorage::from_env()?;
    let listener = TcpListener::bind(config.bind_address()).await?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tracing::info!(address = %listener.local_addr()?, object_storage = storage.is_some(), "listening");
    serve_with_storage(
        listener,
        config,
        storage,
        shutdown(&mut interrupt, &mut terminate),
    )
    .await?;
    tracing::info!("server stopped");
    Ok(())
}

async fn shutdown(interrupt: &mut Signal, terminate: &mut Signal) {
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}
