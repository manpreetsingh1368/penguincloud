use std::{fs, path::Path, time::Duration};

use cloud_server::{Config, DevelopmentStorage, serve_with_storage};
use penguincloud_crypto::encrypt;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};

const OWNER_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OWNER_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TOKEN_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OBJECT: &str = "/v1/objects/00000000000000000000000000000001";

fn credentials() -> String {
    format!(
        "{OWNER_A}={:x},{OWNER_B}={:x}",
        Sha256::digest(TOKEN_A),
        Sha256::digest(TOKEN_B)
    )
}

fn encrypted(path: &Path, data: &[u8]) -> Vec<u8> {
    let _key = encrypt(data, data.len() as u64, path).unwrap();
    fs::read(path).unwrap()
}

struct Server {
    address: std::net::SocketAddr,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Server {
    async fn start(storage: Option<DevelopmentStorage>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(serve_with_storage(
            listener,
            Config::default(),
            storage,
            async {
                let _ = signal.await;
            },
        ));
        Self {
            address,
            shutdown,
            task,
        }
    }

    async fn request(&self, head: &str, body: &[u8]) -> Response {
        timeout(Duration::from_secs(8), async {
            let mut client = TcpStream::connect(self.address).await.unwrap();
            client.write_all(head.as_bytes()).await.unwrap();
            client.write_all(body).await.unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            let end = raw
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap();
            let headers = String::from_utf8(raw[..end].to_vec()).unwrap();
            let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
            Response {
                status,
                headers,
                body: raw.split_off(end + 4),
            }
        })
        .await
        .expect("HTTP exchange timed out")
    }

    async fn get(&self, token: &str, path: &str) -> Response {
        self.request(
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\r\n"),
            &[],
        ).await
    }

    async fn put(&self, token: &str, bytes: &[u8]) -> Response {
        self.request(
            &format!("PUT {OBJECT} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n", bytes.len()),
            bytes,
        ).await
    }

    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

struct Response {
    status: u16,
    headers: String,
    body: Vec<u8>,
}

#[tokio::test]
async fn storage_is_disabled_by_default_and_authenticates_before_reading_uploads() {
    let server = Server::start(None).await;
    assert_eq!(server.get(TOKEN_A, OBJECT).await.status, 404);
    server.stop().await;

    let directory = tempfile::tempdir().unwrap();
    let server = Server::start(Some(
        DevelopmentStorage::open(&directory.path().join("objects"), &credentials()).unwrap(),
    ))
    .await;
    let response = server.request(
        &format!("PUT {OBJECT} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: 9999999\r\nExpect: 100-continue\r\n\r\n"),
        &[],
    ).await;
    assert_eq!(response.status, 401);
    assert!(response.headers.contains("www-authenticate: Bearer"));
    assert!(response.headers.contains("cache-control: no-store"));
    assert_eq!(server.get(&"c".repeat(64), OBJECT).await.status, 401);
    let duplicated = server.request(
        &format!("GET {OBJECT} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN_A}\r\nAuthorization: Bearer {TOKEN_B}\r\nConnection: close\r\n\r\n"),
        &[],
    ).await;
    assert_eq!(duplicated.status, 401);
    server.stop().await;
}

#[tokio::test]
async fn round_trips_ciphertext_across_restart_and_isolates_owners() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("objects");
    let a = encrypted(&directory.path().join("a"), &vec![42; 1_048_577]);
    let b = encrypted(&directory.path().join("b"), b"owner B");
    let storage = DevelopmentStorage::open(&root, &credentials()).unwrap();
    let server = Server::start(Some(storage)).await;

    assert_eq!(server.put(TOKEN_A, &a).await.status, 201);
    assert_eq!(server.put(TOKEN_A, &a).await.status, 204);
    assert_eq!(server.put(TOKEN_A, &b).await.status, 409);
    assert_eq!(server.get(TOKEN_B, OBJECT).await.status, 404);
    assert_eq!(server.put(TOKEN_B, &b).await.status, 201);
    server.stop().await;

    let server = Server::start(Some(
        DevelopmentStorage::open(&root, &credentials()).unwrap(),
    ))
    .await;
    let first = server.get(TOKEN_A, OBJECT).await;
    assert_eq!(first.status, 200);
    assert!(
        first
            .headers
            .contains("content-type: application/octet-stream")
    );
    assert!(first.headers.contains("cache-control: no-store"));
    assert!(first.body == a);
    let second = server.get(TOKEN_B, OBJECT).await;
    assert_eq!(second.status, 200);
    assert!(second.body == b);
    assert_eq!(fs::read_dir(root).unwrap().count(), 3);
    server.stop().await;
}

#[tokio::test]
async fn rejects_invalid_identifiers_media_framing_and_oversized_bodies() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("objects");
    let ciphertext = encrypted(&directory.path().join("source"), b"source");
    let server = Server::start(Some(
        DevelopmentStorage::open(&root, &credentials()).unwrap(),
    ))
    .await;

    for path in [
        "/v1/objects/%2e%2e%2foutside",
        "/v1/objects/%ff",
        "/v1/objects/not-an-id",
    ] {
        assert_eq!(server.get(TOKEN_A, path).await.status, 400);
    }
    let wrong_media = server.request(
        &format!("PUT {OBJECT} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {TOKEN_A}\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n"),
        &[],
    ).await;
    assert_eq!(wrong_media.status, 415);

    assert_eq!(server.put(TOKEN_A, b"ordinary plaintext").await.status, 422);
    assert_eq!(
        server
            .put(TOKEN_A, &ciphertext[..ciphertext.len() - 1])
            .await
            .status,
        422
    );
    let declared = server.request(
        &format!("PUT {OBJECT} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {TOKEN_A}\r\nContent-Type: application/octet-stream\r\nContent-Length: 2097153\r\n\r\n"),
        &[],
    ).await;
    assert_eq!(declared.status, 413);

    let mut chunks = b"200001\r\n".to_vec();
    chunks.resize(chunks.len() + 2_097_153, b'x');
    chunks.extend_from_slice(b"\r\n0\r\n\r\n");
    let chunked = server.request(
        &format!("PUT {OBJECT} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {TOKEN_A}\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n"),
        &chunks,
    ).await;
    assert_eq!(chunked.status, 413);
    assert_eq!(server.get(TOKEN_A, OBJECT).await.status, 404);
    server.stop().await;
}

#[tokio::test]
async fn competing_uploads_cannot_replace_each_other() {
    let directory = tempfile::tempdir().unwrap();
    let a = encrypted(&directory.path().join("a"), b"first");
    let b = encrypted(&directory.path().join("b"), b"second");
    let server = Server::start(Some(
        DevelopmentStorage::open(&directory.path().join("objects"), &credentials()).unwrap(),
    ))
    .await;

    let (first, second) = tokio::join!(server.put(TOKEN_A, &a), server.put(TOKEN_A, &b));
    let winning = match (first.status, second.status) {
        (201, 409) => a,
        (409, 201) => b,
        statuses => panic!("unexpected competing upload statuses {statuses:?}"),
    };
    assert!(server.get(TOKEN_A, OBJECT).await.body == winning);
    server.stop().await;
}

#[test]
fn rejects_duplicate_credentials_and_exclusive_store_open() {
    let directory = tempfile::tempdir().unwrap();
    let hash = format!("{:x}", Sha256::digest(TOKEN_A));
    assert!(
        DevelopmentStorage::open(
            &directory.path().join("objects"),
            &format!("{OWNER_A}={hash},{OWNER_B}={hash}")
        )
        .is_err()
    );
    assert!(
        DevelopmentStorage::open(
            &directory.path().join("objects"),
            &format!("{OWNER_A}={hash},{OWNER_A}={:x}", Sha256::digest(TOKEN_B))
        )
        .is_err()
    );
    let store =
        DevelopmentStorage::open(&directory.path().join("objects"), &credentials()).unwrap();
    assert!(DevelopmentStorage::open(&directory.path().join("objects"), &credentials()).is_err());
    drop(store);
    assert!(DevelopmentStorage::open(&directory.path().join("objects"), &credentials()).is_ok());
}
