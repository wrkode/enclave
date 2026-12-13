//! The registry server over TLS, with clients that trust only the certificate they were given.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use common::*;
use enclave::serve::{self, TlsFiles};
use reqwest::StatusCode;

struct Cert {
    pem: String,
    key: String,
}

fn new_cert() -> Cert {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    Cert {
        pem: generated.cert.pem(),
        key: generated.signing_key.serialize_pem(),
    }
}

fn write(dir: &Path, cert: &Cert) -> TlsFiles {
    let files = TlsFiles {
        cert: dir.join("tls.crt"),
        key: dir.join("tls.key"),
    };
    std::fs::write(&files.cert, &cert.pem).unwrap();
    std::fs::write(&files.key, &cert.key).unwrap();
    files
}

// A new client for each request, so no connection is reused across a certificate change.
fn trusting(cert: &Cert) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(cert.pem.as_bytes()).unwrap())
        .build()
        .unwrap()
}

async fn start_tls(dir: &Path, files: TlsFiles, reload_every: Duration) -> SocketAddr {
    let store = new_store(dir, "store");
    put_image(&store, "docker.io/library/busybox:1.36", 31);
    let listener = serve::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve::run_tls(
        listener,
        serve::registry::router(store),
        files,
        reload_every,
        std::future::pending(),
    ));
    addr
}

#[tokio::test]
async fn the_registry_is_served_over_tls() {
    let dir = tempfile::tempdir().unwrap();
    let cert = new_cert();
    let files = write(dir.path(), &cert);
    let addr = start_tls(dir.path(), files, Duration::from_secs(3600)).await;

    let base = format!("https://localhost:{}/v2/", addr.port());
    let response = trusting(&cert).get(&base).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let tags = trusting(&cert)
        .get(format!("{base}library/busybox/tags/list?ns=docker.io"))
        .send()
        .await
        .unwrap();
    assert_eq!(tags.status(), StatusCode::OK);

    let plain = reqwest::get(format!("http://localhost:{}/v2/", addr.port())).await;
    assert!(plain.map(|r| r.status() != StatusCode::OK).unwrap_or(true));
    let stranger = trusting(&new_cert()).get(&base).send().await;
    assert!(stranger.is_err());
}

#[tokio::test]
async fn a_replaced_certificate_is_served_without_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let first = new_cert();
    let files = write(dir.path(), &first);
    let addr = start_tls(dir.path(), files, Duration::from_millis(100)).await;
    let base = format!("https://localhost:{}/v2/", addr.port());
    assert!(trusting(&first).get(&base).send().await.is_ok());

    let second = new_cert();
    write(dir.path(), &second);
    let mut served = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if trusting(&second).get(&base).send().await.is_ok() {
            served = true;
            break;
        }
    }
    assert!(served, "the second certificate was never served");
    assert!(trusting(&first).get(&base).send().await.is_err());
}

#[tokio::test]
async fn a_broken_certificate_keeps_the_one_served() {
    let dir = tempfile::tempdir().unwrap();
    let cert = new_cert();
    let files = write(dir.path(), &cert);
    let addr = start_tls(dir.path(), files.clone(), Duration::from_millis(50)).await;
    let base = format!("https://localhost:{}/v2/", addr.port());
    assert!(trusting(&cert).get(&base).send().await.is_ok());

    std::fs::write(&files.key, "not a key").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let response = trusting(&cert).get(&base).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_missing_key_stops_the_server_from_starting() {
    let dir = tempfile::tempdir().unwrap();
    let mut files = write(dir.path(), &new_cert());
    files.key = dir.path().join("missing.key");
    let store = new_store(dir.path(), "store");
    let listener = serve::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let result = serve::run_tls(
        listener,
        serve::registry::router(store),
        files,
        Duration::from_secs(60),
        std::future::pending(),
    )
    .await;
    assert!(result.unwrap_err().to_string().contains("missing.key"));
}
