#![forbid(unsafe_code)]

use std::{
    env, io,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use linux_daemon::{Daemon, Error, Settings};
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use sd_notify::NotifyState;
use signal_hook::{
    consts::{SIGINT, SIGTERM, SIGUSR1},
    flag,
};

const POLL_INTERVAL: Duration = Duration::from_secs(10);
const DEBOUNCE: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_writer(io::stderr)
        .init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "sync daemon stopped");
            if matches!(error, Error::Configuration | Error::State) {
                ExitCode::from(78)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn run() -> Result<(), Error> {
    let (settings, once) = match env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [] => (settings()?, false),
        [option] if option == "--once" => (settings()?, true),
        [option] if option == "--desktop" => (Settings::from_file(&desktop_profile()?)?, false),
        [option, path] if option == "--check-config" => {
            return Settings::from_file(Path::new(path))?.validate();
        }
        _ => return Err(Error::Configuration),
    };
    let root = settings.root.clone();
    let mut daemon = Daemon::open(settings)?;
    if once {
        return daemon.reconcile();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let sync_now = Arc::new(AtomicBool::new(false));
    flag::register(SIGTERM, stop.clone())?;
    flag::register(SIGINT, stop.clone())?;
    flag::register(SIGUSR1, sync_now.clone())?;

    let (wake, events) = mpsc::sync_channel(1);
    let mut watcher = RecommendedWatcher::new(
        move |event: notify::Result<Event>| {
            if event.is_err() || event.is_ok_and(|event| !event.kind.is_access()) {
                let _ = wake.try_send(());
            }
        },
        Config::default().with_follow_symlinks(false),
    )
    .and_then(|mut watcher| {
        watcher.watch(&root, RecursiveMode::Recursive)?;
        Ok(watcher)
    })
    .ok();
    if watcher.is_none() {
        tracing::warn!("filesystem notifications unavailable, using periodic scans");
    }

    tracing::info!(notifications = watcher.is_some(), "sync daemon started");
    let _ = sd_notify::notify(&[NotifyState::Ready, NotifyState::Status("Starting sync")]);
    let mut backoff = Duration::from_secs(1);
    while !stop.load(Ordering::Relaxed) {
        let _ = sd_notify::notify(&[NotifyState::Status("Syncing")]);
        let wait = match daemon.reconcile_until(&stop) {
            Ok(()) => {
                let _ = sd_notify::notify(&[NotifyState::Status("Up to date")]);
                backoff = Duration::from_secs(1);
                POLL_INTERVAL
            }
            Err(error) => {
                tracing::warn!(%error, retry_in_seconds = backoff.as_secs(), "reconciliation failed");
                let status = format!("{error}. Retrying in {} seconds", backoff.as_secs());
                let _ = sd_notify::notify(&[NotifyState::Status(&status)]);
                let delay = backoff;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                delay
            }
        };

        let backoff_active = backoff > Duration::from_secs(1);
        let next_pass = Instant::now() + wait;
        while !stop.load(Ordering::Relaxed) {
            let remaining = next_pass.saturating_duration_since(Instant::now());
            if remaining.is_zero() || sync_now.swap(false, Ordering::Relaxed) {
                break;
            }
            let timeout = remaining.min(Duration::from_millis(500));
            if watcher.is_some() {
                match events.recv_timeout(timeout) {
                    Ok(()) if !backoff_active => {
                        std::thread::sleep(DEBOUNCE);
                        let _ = events.try_recv();
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        watcher = None;
                    }
                    _ => {}
                }
            } else {
                std::thread::sleep(timeout);
            }
        }
    }
    let _ = sd_notify::notify(&[NotifyState::Stopping, NotifyState::Status("Stopping sync")]);
    Ok(())
}

fn desktop_profile() -> Result<PathBuf, Error> {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(".config"))
        })
        .map(|path| path.join("penguincloud/sync.json"))
        .ok_or(Error::Configuration)
}

fn settings() -> Result<Settings, Error> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let root = env::var_os("PENGUINCLOUD_SYNC_ROOT")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|path| path.join("PenguinCloud")))
        .ok_or(Error::Configuration)?;
    let state = env::var_os("PENGUINCLOUD_SYNC_STATE")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .or_else(|| home.as_ref().map(|path| path.join(".local/state")))
                .map(|path| path.join("penguincloud"))
        })
        .ok_or(Error::Configuration)?;
    let endpoint = match env::var("PENGUINCLOUD_SYNC_ENDPOINT") {
        Ok(endpoint) => endpoint,
        Err(env::VarError::NotPresent) => "http://127.0.0.1:8080".to_owned(),
        Err(_) => return Err(Error::Configuration),
    };
    let secret_path = |var| {
        env::var_os(var)
            .map(PathBuf::from)
            .ok_or(Error::Configuration)
    };
    Ok(Settings {
        root,
        state,
        endpoint,
        token_file: secret_path("PENGUINCLOUD_SYNC_TOKEN_FILE")?,
        vault_key_file: secret_path("PENGUINCLOUD_SYNC_KEY_FILE")?,
    })
}
