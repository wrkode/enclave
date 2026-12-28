//! Blob downloads that are interrupted resume from the bytes already kept, in the same run
//! and in a later one, and recover when the kept bytes or the server's answer are not usable.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use common::*;
use enclave::digest::Digest;
use enclave::image::{add_image, ImageOptions};
use enclave::oci::{Descriptor, Document};
use enclave::reference::Reference;
use enclave::registry_client::Remote;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::Store;

const BLOB_LEN: usize = 300_000;

/// How the test server answers the nth request (counting from zero).
#[derive(Clone, Copy)]
enum Answer {
    /// Sends the status line, headers and the first bytes of the body, then hangs up.
    CutAfter(usize),
    /// Sends what was asked for, honouring a `bytes=N-` range.
    Honour,
    /// Sends the whole blob whatever was asked for.
    IgnoreRange,
}

struct BlobServer {
    addr: SocketAddr,
    ranges: Arc<Mutex<Vec<Option<u64>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for BlobServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl BlobServer {
    // The range start each request asked for, `None` for a request without a range.
    fn ranges(&self) -> Vec<Option<u64>> {
        self.ranges.lock().unwrap().clone()
    }

    fn remote(&self) -> Remote {
        Remote {
            registry: self.addr.to_string(),
            repository: "test/app".to_string(),
            plain_http: true,
        }
    }
}

// A minimal HTTP/1.1 server, so that a response can be cut off part way, which an HTTP
// server library would not do. The answer to request n is `answers[n]`, or the last one.
async fn blob_server(blob: Vec<u8>, answers: Vec<Answer>) -> BlobServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ranges = Arc::new(Mutex::new(Vec::new()));
    let log = ranges.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if socket.read(&mut byte).await.unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_lowercase();
            let start = head
                .lines()
                .find_map(|line| line.strip_prefix("range: bytes="))
                .and_then(|spec| spec.trim().trim_end_matches('-').parse::<u64>().ok());
            let n = {
                let mut log = log.lock().unwrap();
                log.push(start);
                log.len() - 1
            };
            let answer = *answers.get(n).or(answers.last()).unwrap();
            let len = blob.len();
            let response = match (answer, start) {
                (Answer::CutAfter(cut), _) => {
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n"
                    )
                    .into_bytes();
                    r.extend_from_slice(&blob[..cut]);
                    r
                }
                (Answer::Honour, Some(first)) => {
                    let first = first as usize;
                    let mut r = format!(
                        "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes {first}-{}/{len}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        len - 1,
                        len - first
                    )
                    .into_bytes();
                    r.extend_from_slice(&blob[first..]);
                    r
                }
                _ => {
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n"
                    )
                    .into_bytes();
                    r.extend_from_slice(&blob);
                    r
                }
            };
            let _ = socket.write_all(&response).await;
            let _ = socket.shutdown().await;
        }
    });
    BlobServer { addr, ranges, task }
}

fn descriptor(blob: &[u8]) -> Descriptor {
    Descriptor::new(
        "application/octet-stream",
        Digest::of(blob),
        blob.len() as u64,
    )
}

fn partial_path(store: &Store, digest: &Digest) -> PathBuf {
    store.root().join("tmp").join("partial").join(digest.hex())
}

fn keep_partial(store: &Store, digest: &Digest, bytes: &[u8]) {
    let path = partial_path(store, digest);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

#[tokio::test]
async fn a_cut_connection_is_resumed_in_the_same_run() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let blob = filler(1, BLOB_LEN);
    let server = blob_server(
        blob.clone(),
        vec![Answer::CutAfter(120_000), Answer::Honour],
    )
    .await;

    let descriptor = descriptor(&blob);
    assert!(client()
        .pull_blob(&server.remote(), &descriptor, &store)
        .await
        .unwrap());

    assert_eq!(server.ranges(), vec![None, Some(120_000)]);
    assert_eq!(
        std::fs::read(store.blob_path(&descriptor.digest)).unwrap(),
        blob
    );
    assert!(!partial_path(&store, &descriptor.digest).exists());
}

#[tokio::test]
async fn a_download_that_gives_up_keeps_its_bytes_for_the_next_run() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let blob = filler(2, BLOB_LEN);
    let descriptor = descriptor(&blob);

    let failing = blob_server(
        blob.clone(),
        vec![Answer::CutAfter(100_000), Answer::CutAfter(0)],
    )
    .await;
    assert!(client()
        .pull_blob(&failing.remote(), &descriptor, &store)
        .await
        .is_err());
    assert!(!store.has_blob(&descriptor.digest));
    let kept = std::fs::metadata(partial_path(&store, &descriptor.digest))
        .unwrap()
        .len();
    assert_eq!(kept, 100_000);

    let working = blob_server(blob.clone(), vec![Answer::Honour]).await;
    assert!(client()
        .pull_blob(&working.remote(), &descriptor, &store)
        .await
        .unwrap());
    assert_eq!(working.ranges(), vec![Some(100_000)]);
    assert_eq!(
        std::fs::read(store.blob_path(&descriptor.digest)).unwrap(),
        blob
    );
}

#[tokio::test]
async fn a_server_that_ignores_the_range_sends_the_blob_again() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let blob = filler(3, BLOB_LEN);
    let descriptor = descriptor(&blob);
    keep_partial(&store, &descriptor.digest, &blob[..50_000]);
    let server = blob_server(blob.clone(), vec![Answer::IgnoreRange]).await;

    client()
        .pull_blob(&server.remote(), &descriptor, &store)
        .await
        .unwrap();

    assert_eq!(server.ranges(), vec![Some(50_000)]);
    assert_eq!(
        std::fs::read(store.blob_path(&descriptor.digest)).unwrap(),
        blob
    );
}

#[tokio::test]
async fn kept_bytes_that_do_not_belong_to_the_blob_are_discarded() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let blob = filler(4, BLOB_LEN);
    let descriptor = descriptor(&blob);
    keep_partial(&store, &descriptor.digest, &filler(99, 70_000));
    let server = blob_server(blob.clone(), vec![Answer::Honour]).await;

    client()
        .pull_blob(&server.remote(), &descriptor, &store)
        .await
        .unwrap();

    assert_eq!(server.ranges(), vec![Some(70_000), None]);
    assert_eq!(
        std::fs::read(store.blob_path(&descriptor.digest)).unwrap(),
        blob
    );
    assert!(!partial_path(&store, &descriptor.digest).exists());
}

#[tokio::test]
async fn more_kept_bytes_than_the_blob_has_start_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let blob = filler(5, BLOB_LEN);
    let descriptor = descriptor(&blob);
    keep_partial(&store, &descriptor.digest, &filler(98, BLOB_LEN + 10));
    let server = blob_server(blob.clone(), vec![Answer::Honour]).await;

    client()
        .pull_blob(&server.remote(), &descriptor, &store)
        .await
        .unwrap();

    assert_eq!(server.ranges(), vec![None]);
    assert_eq!(
        std::fs::read(store.blob_path(&descriptor.digest)).unwrap(),
        blob
    );
}

#[tokio::test]
async fn a_url_download_with_a_known_digest_is_resumed() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let blob = filler(6, BLOB_LEN);
    let digest = Digest::of(&blob);
    let server = blob_server(
        blob.clone(),
        vec![Answer::CutAfter(200_000), Answer::Honour],
    )
    .await;
    let url = format!("http://{}/charts/demo-1.0.0.tgz", server.addr);

    let (stored, size) = client()
        .download(&url, true, &store, Some(&digest))
        .await
        .unwrap();

    assert_eq!((stored, size), (digest, BLOB_LEN as u64));
    assert_eq!(server.ranges(), vec![None, Some(200_000)]);
}

#[tokio::test]
async fn a_url_download_without_a_digest_is_not_resumed() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let blob = filler(7, BLOB_LEN);
    let server = blob_server(
        blob.clone(),
        vec![Answer::CutAfter(200_000), Answer::Honour],
    )
    .await;
    let url = format!("http://{}/files/rootfs.img", server.addr);

    assert!(client().download(&url, true, &store, None).await.is_err());
    assert_eq!(server.ranges(), vec![None]);
    assert!(
        !store.root().join("tmp").join("partial").exists()
            || std::fs::read_dir(store.root().join("tmp").join("partial"))
                .unwrap()
                .next()
                .is_none()
    );
}

#[tokio::test]
async fn an_image_pull_resumes_a_layer_from_enclaves_own_registry() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let image = put_image(&source, "example.test/team/demo:1.0", 71);
    let Document::Manifest(manifest) = source.read_document(&image.amd64.digest).unwrap() else {
        panic!("not an image manifest");
    };
    let layer = manifest.layers[0].clone();
    let layer_bytes = std::fs::read(source.blob_path(&layer.digest)).unwrap();
    let server = start(serve::registry::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let half = layer_bytes.len() / 2;
    keep_partial(&pulled, &layer.digest, &layer_bytes[..half]);
    let reference = Reference::parse(&format!("{}/team/demo:1.0", server.host())).unwrap();
    let options = ImageOptions {
        plain_http: true,
        ..ImageOptions::default()
    };
    add_image(&pulled, &client(), &reference, &options, &Silent)
        .await
        .unwrap();

    assert_verified(&pulled);
    assert_eq!(
        std::fs::read(pulled.blob_path(&layer.digest)).unwrap(),
        layer_bytes
    );
    assert!(!partial_path(&pulled, &layer.digest).exists());
}
