use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, symlink},
    path::{Path, PathBuf},
};

use cloud_server::{Config, DevelopmentStorage, serve_with_storage};
use linux_daemon::{Daemon, Error, Settings};
use sha2::{Digest, Sha256};
use tokio::{net::TcpListener, runtime::Runtime, sync::oneshot, task::JoinHandle};

const OWNER: &str = "77777777777777777777777777777777";
const OTHER_TOKEN: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Relay {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Relay {
    fn start(runtime: &Runtime, root: &Path, address: Option<SocketAddr>) -> Self {
        let storage = DevelopmentStorage::open(
            root,
            &format!(
                "{OWNER}={:x},99999999999999999999999999999999={:x}",
                Sha256::digest(TOKEN),
                Sha256::digest(OTHER_TOKEN),
            ),
        )
        .unwrap();
        runtime.block_on(async {
            let listener =
                TcpListener::bind(address.unwrap_or_else(|| "127.0.0.1:0".parse().unwrap()))
                    .await
                    .unwrap();
            let address = listener.local_addr().unwrap();
            let (stop, wait) = oneshot::channel();
            let task = tokio::spawn(serve_with_storage(
                listener,
                Config::default(),
                Some(storage),
                async {
                    let _ = wait.await;
                },
            ));
            Self {
                address,
                stop,
                task,
            }
        })
    }

    fn stop(self, runtime: &Runtime) {
        self.stop.send(()).unwrap();
        runtime.block_on(self.task).unwrap().unwrap();
    }
}

struct Workspace {
    root: PathBuf,
    state: PathBuf,
    token: PathBuf,
    key: PathBuf,
}

impl Workspace {
    fn new(base: &Path, client: &str) -> Self {
        let root = base.join(format!("{client}-files"));
        let state = base.join(format!("{client}-state"));
        let token = base.join(format!("{client}-token"));
        let key = base.join(format!("{client}-key"));
        write_secret(&token, TOKEN.as_bytes());
        write_secret(&key, &[42; 32]);
        Self {
            root,
            state,
            token,
            key,
        }
    }

    fn settings(&self, address: SocketAddr) -> Settings {
        Settings {
            root: self.root.clone(),
            state: self.state.clone(),
            endpoint: format!("http://{address}"),
            token_file: self.token.clone(),
            vault_key_file: self.key.clone(),
        }
    }

    fn open(&self, address: SocketAddr) -> Daemon {
        Daemon::open(self.settings(address)).unwrap()
    }
}

fn write_secret(path: &Path, data: &[u8]) {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(data)
        .unwrap();
}

#[test]
fn syncs_between_clients_and_preserves_offline_edits_and_conflicts() {
    assert_eq!(TOKEN.len(), 64);
    let runtime = Runtime::new().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("relay");
    let relay = Relay::start(&runtime, &store, None);
    let address = relay.address;
    let a = Workspace::new(temp.path(), "a");
    let b = Workspace::new(temp.path(), "b");
    let mut alice = a.open(address);
    let mut bob = b.open(address);

    fs::create_dir(a.root.join("folder")).unwrap();
    let original = a.root.join("folder/note.txt");
    let replica = b.root.join("folder/note.txt");
    fs::write(&original, b"base content").unwrap();
    alice.reconcile().unwrap();
    bob.reconcile().unwrap();
    assert_eq!(fs::read(&replica).unwrap(), b"base content");

    relay.stop(&runtime);
    fs::write(&original, b"edited offline").unwrap();
    assert!(matches!(alice.reconcile(), Err(Error::Network(_))));
    assert_eq!(fs::read(&original).unwrap(), b"edited offline");
    let relay = Relay::start(&runtime, &store, Some(address));
    alice.reconcile().unwrap();
    bob.reconcile().unwrap();
    assert_eq!(fs::read(&replica).unwrap(), b"edited offline");
    let history = b.root.join(".penguincloud-history");
    assert!(
        fs::read_dir(history)
            .unwrap()
            .flatten()
            .any(|entry| { fs::read(entry.path()).is_ok_and(|bytes| bytes == b"base content") })
    );

    fs::write(&original, b"A divergent edit").unwrap();
    fs::write(&replica, b"B divergent edit").unwrap();
    alice.reconcile().unwrap();
    bob.reconcile().unwrap();
    alice.reconcile().unwrap();
    assert_eq!(fs::read(&original).unwrap(), b"A divergent edit");
    assert_eq!(fs::read(&replica).unwrap(), b"B divergent edit");
    assert!(contains_conflict(&a.root, b"B divergent edit"));
    assert!(contains_conflict(&b.root, b"A divergent edit"));
    drop(bob);

    let mut bob = b.open(address);
    let entries_before = fs::read_dir(&store).unwrap().count();
    bob.reconcile().unwrap();
    assert_eq!(fs::read_dir(&store).unwrap().count(), entries_before);
    fs::remove_file(&replica).unwrap();
    bob.reconcile().unwrap();
    assert!(!replica.exists());

    for entry in fs::read_dir(&store).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with("sync-") {
            let bytes = fs::read(entry.path()).unwrap();
            assert!(bytes.starts_with(b"PCSY"));
            assert!(
                !bytes
                    .windows(b"folder/note.txt".len())
                    .any(|window| window == b"folder/note.txt")
            );
        }
    }
    relay.stop(&runtime);
}

fn contains_conflict(root: &Path, expected: &[u8]) -> bool {
    fs::read_dir(root.join("PenguinCloud Conflicts"))
        .unwrap()
        .flatten()
        .any(|entry| {
            fs::read(entry.path().join("folder/note.txt")).is_ok_and(|bytes| bytes == expected)
        })
}

#[test]
fn pending_upload_reuses_the_same_bytes_after_restart() {
    let runtime = Runtime::new().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("relay");
    fs::create_dir(&store).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    for slot in 0..penguincloud_protocol::MAX_RELAY_OBJECTS {
        fs::write(store.join(format!(".upload-test-{slot}")), []).unwrap();
    }

    let relay = Relay::start(&runtime, &store, None);
    let address = relay.address;
    let workspace = Workspace::new(temp.path(), "retry");
    let mut daemon = workspace.open(address);
    fs::write(workspace.root.join("note.txt"), b"queued before restart").unwrap();
    assert!(matches!(daemon.reconcile(), Err(Error::Status(507))));
    drop(daemon);
    let database = rusqlite::Connection::open(workspace.state.join("sync.sqlite3")).unwrap();
    let (id, bytes): (String, Vec<u8>) = database
        .query_row("SELECT id, wire FROM pending", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    drop(database);
    relay.stop(&runtime);

    fs::remove_file(store.join(".upload-test-0")).unwrap();
    let relay = Relay::start(&runtime, &store, Some(address));
    workspace.open(address).reconcile().unwrap();
    assert!(fs::read(store.join(format!("sync-{OWNER}-{id}"))).unwrap() == bytes);
    let database = rusqlite::Connection::open(workspace.state.join("sync.sqlite3")).unwrap();
    let count: u32 = database
        .query_row("SELECT count(*) FROM pending", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    relay.stop(&runtime);
}

#[test]
fn refuses_symlink_traversal_and_withheld_history() {
    let runtime = Runtime::new().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("relay");
    let relay = Relay::start(&runtime, &store, None);
    let a = Workspace::new(temp.path(), "a");
    let b = Workspace::new(temp.path(), "b");
    let mut alice = a.open(relay.address);
    let mut bob = b.open(relay.address);
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("note.txt"), b"outside").unwrap();
    symlink(&outside, b.root.join("folder")).unwrap();

    fs::create_dir(a.root.join("folder")).unwrap();
    fs::write(a.root.join("folder/note.txt"), b"from relay").unwrap();
    alice.reconcile().unwrap();
    bob.reconcile().unwrap();
    assert_eq!(fs::read(outside.join("note.txt")).unwrap(), b"outside");
    assert!(contains_conflict(&b.root, b"from relay"));

    let journal = format!("http://{}/v1/sync", relay.address);
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    assert_eq!(client.get(&journal).send().unwrap().status(), 401);
    let other: Vec<String> = client
        .get(&journal)
        .bearer_auth(OTHER_TOKEN)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();
    assert!(other.is_empty());

    let record = fs::read_dir(store)
        .unwrap()
        .flatten()
        .find(|entry| entry.file_name().to_string_lossy().starts_with("sync-"))
        .unwrap();
    fs::remove_file(record.path()).unwrap();
    assert!(matches!(bob.reconcile(), Err(Error::Rollback)));
    relay.stop(&runtime);
}

#[test]
fn desktop_profile_validation_is_read_only_and_respects_existing_state() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = Workspace::new(temp.path(), "desktop");
    let endpoint = "http://127.0.0.1:8080";
    let profile = temp.path().join("profile.json");
    write_secret(
        &profile,
        &serde_json::to_vec(&serde_json::json!({
            "root": workspace.root,
            "state": workspace.state,
            "endpoint": endpoint,
            "token_file": workspace.token,
            "vault_key_file": workspace.key,
        }))
        .unwrap(),
    );

    let settings = Settings::from_file(&profile).unwrap();
    settings.validate().unwrap();
    assert!(!workspace.root.exists());
    assert!(!workspace.state.exists());
    let _running = Daemon::open(settings).unwrap();
    Settings::from_file(&profile).unwrap().validate().unwrap();

    let other_key = temp.path().join("other-key");
    write_secret(&other_key, &[1; 32]);
    let mut mismatch = Settings::from_file(&profile).unwrap();
    mismatch.vault_key_file = other_key;
    assert!(matches!(mismatch.validate(), Err(Error::State)));

    let mut unsafe_layout = Settings::from_file(&profile).unwrap();
    unsafe_layout.root = temp.path().to_owned();
    assert!(matches!(
        unsafe_layout.validate(),
        Err(Error::Configuration)
    ));
}
