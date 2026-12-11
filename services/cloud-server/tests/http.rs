use std::time::Duration;

use cloud_server::{Config, serve};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

async fn request(raw: &[u8]) -> (u16, String, Value) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, signal) = oneshot::channel();
    let server = tokio::spawn(serve(listener, Config::default(), async {
        let _ = signal.await;
    }));

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(raw).await.unwrap();
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(8), client.read_to_end(&mut bytes))
        .await
        .expect("server must close the HTTP connection")
        .unwrap();
    let response = String::from_utf8(bytes).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body).unwrap()
    };
    shutdown.send(()).unwrap();
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    (status, headers.into(), body)
}

#[tokio::test]
async fn health_and_readiness_return_json() {
    for (path, expected) in [("/healthz", "ok"), ("/readyz", "ready")] {
        let raw = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (status, headers, body) = request(raw.as_bytes()).await;
        assert_eq!(status, 200);
        assert!(headers.contains("content-type: application/json"));
        assert_eq!(body, json!({"status": expected}));
    }
}

#[tokio::test]
async fn routing_errors_use_fixed_messages() {
    for (method, path, status, error) in [
        ("GET", "/missing?token=private-value", 404, "not_found"),
        ("POST", "/healthz", 405, "method_not_allowed"),
    ] {
        let raw =
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (actual, headers, body) = request(raw.as_bytes()).await;
        assert_eq!(actual, status);
        assert_eq!(body, json!({"error": error}));
        if status == 405 {
            assert!(headers.contains("allow: GET,HEAD"));
        }
    }
}

#[tokio::test]
async fn rejects_oversized_declared_body_before_reading_it() {
    let (status, _, body) = request(
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 65537\r\n\r\n",
    ).await;
    assert_eq!(status, 413);
    assert_eq!(body, json!({"error": "request_body_too_large"}));
}

#[tokio::test]
async fn rejects_oversized_chunked_body() {
    let payload = vec![b'x'; 8193];
    let mut raw = b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2001\r\n".to_vec();
    raw.extend(payload);
    raw.extend(b"\r\n0\r\n\r\n");
    let (status, _, body) = request(&raw).await;
    assert_eq!(status, 413);
    assert_eq!(body, json!({"error": "request_body_too_large"}));
}

#[tokio::test]
async fn times_out_incomplete_body() {
    let (status, _, body) = request(
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 4\r\n\r\nx",
    ).await;
    assert_eq!(status, 408);
    assert_eq!(body, json!({"error": "request_timeout"}));
}

#[tokio::test]
async fn shutdown_finishes_an_in_flight_request_and_closes_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (shutdown, signal) = oneshot::channel();
    let server = tokio::spawn(serve(listener, Config::default(), async {
        let _ = signal.await;
    }));

    client.write_all(
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n",
    ).await.unwrap();
    let expected = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut interim = [0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
    timeout(Duration::from_secs(2), client.read_exact(&mut interim))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&interim, expected);

    shutdown.send(()).unwrap();
    client.write_all(b"x").await.unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(2), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(r#"{"status":"ok"}"#));
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
