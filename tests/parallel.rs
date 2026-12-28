//! Blobs are downloaded several at once, never more than the client allows, and each digest
//! only once, even when platforms share a layer.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;

use common::*;
use enclave::image::{add_image, ImageOptions};
use enclave::reference::Reference;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::Store;

#[derive(Default)]
struct Tracker {
    active: AtomicUsize,
    most: AtomicUsize,
    paths: Mutex<Vec<String>>,
}

impl Tracker {
    fn most_at_once(&self) -> usize {
        self.most.load(Ordering::SeqCst)
    }

    fn blob_requests(&self) -> Vec<String> {
        let mut paths = self.paths.lock().unwrap().clone();
        paths.sort();
        paths
    }
}

// Holds each blob request for a moment, so that requests sent together overlap.
async fn track(State(tracker): State<Arc<Tracker>>, request: Request, next: Next) -> Response {
    let blob = request.uri().path().contains("/blobs/");
    if blob {
        tracker
            .paths
            .lock()
            .unwrap()
            .push(request.uri().path().to_string());
        let now = tracker.active.fetch_add(1, Ordering::SeqCst) + 1;
        tracker.most.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let response = next.run(request).await;
    if blob {
        tracker.active.fetch_sub(1, Ordering::SeqCst);
    }
    response
}

async fn tracked_registry(source: &Store) -> (Server, Arc<Tracker>) {
    let tracker = Arc::new(Tracker::default());
    let router = serve::registry::router(source.clone())
        .layer(middleware::from_fn_with_state(tracker.clone(), track));
    (start(router).await, tracker)
}

fn options() -> ImageOptions {
    ImageOptions {
        plain_http: true,
        signatures: false,
        ..ImageOptions::default()
    }
}

#[tokio::test]
async fn blobs_are_fetched_together_and_each_digest_once() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, "example.test/team/demo:1.0", 81);
    let (server, tracker) = tracked_registry(&source).await;

    let pulled = new_store(dir.path(), "pulled");
    let reference = Reference::parse(&format!("{}/team/demo:1.0", server.host())).unwrap();
    let outcome = add_image(&pulled, &client(), &reference, &options(), &Silent)
        .await
        .unwrap();

    // Two configs, a layer both platforms share and one layer each.
    assert_eq!((outcome.fetched, outcome.reused), (5, 1));
    let requests = tracker.blob_requests();
    let mut unique = requests.clone();
    unique.dedup();
    assert_eq!(requests.len(), 5);
    assert_eq!(unique, requests, "a blob was requested twice");
    let most = tracker.most_at_once();
    assert!((2..=4).contains(&most), "{most} downloads at once");
    assert_verified(&pulled);
}

#[tokio::test]
async fn one_download_at_a_time_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, "example.test/team/demo:1.0", 82);
    let (server, tracker) = tracked_registry(&source).await;

    let pulled = new_store(dir.path(), "pulled");
    let reference = Reference::parse(&format!("{}/team/demo:1.0", server.host())).unwrap();
    add_image(
        &pulled,
        &client().with_parallel_downloads(1),
        &reference,
        &options(),
        &Silent,
    )
    .await
    .unwrap();

    assert_eq!(tracker.most_at_once(), 1);
    assert_verified(&pulled);
}

#[tokio::test]
async fn a_missing_blob_fails_the_image_and_records_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let image = put_image(&source, "example.test/team/demo:1.0", 83);
    let Ok(enclave::oci::Document::Manifest(manifest)) = source.read_document(&image.arm64.digest)
    else {
        panic!("not an image manifest");
    };
    std::fs::remove_file(source.blob_path(&manifest.layers[1].digest)).unwrap();
    let (server, _tracker) = tracked_registry(&source).await;

    let pulled = new_store(dir.path(), "pulled");
    let reference = Reference::parse(&format!("{}/team/demo:1.0", server.host())).unwrap();
    assert!(
        add_image(&pulled, &client(), &reference, &options(), &Silent)
            .await
            .is_err()
    );

    assert!(pulled.find(&reference.canonical()).unwrap().is_none());
    assert!(!pulled.has_blob(&image.arm64.digest));
    assert!(!pulled.has_blob(&image.amd64.digest));
}
