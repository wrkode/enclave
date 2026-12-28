//! Blobs are downloaded several at once, never more than the client allows, and each digest
//! only once, even when platforms share a layer. The items of a sync are added several at
//! once in the same way.

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;

use common::*;
use enclave::image::{add_image, ImageOptions};
use enclave::manifest::{sync, ContentManifest};
use enclave::reference::Reference;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::Store;

#[derive(Default)]
struct Tracker {
    active: AtomicUsize,
    most: AtomicUsize,
    paths: Mutex<Vec<String>>,
    manifests_active: AtomicUsize,
    manifests_most: AtomicUsize,
}

impl Tracker {
    fn most_at_once(&self) -> usize {
        self.most.load(Ordering::SeqCst)
    }

    // Each image asks for its manifests one after the other, so only images added at the same
    // time make these requests overlap.
    fn most_manifests_at_once(&self) -> usize {
        self.manifests_most.load(Ordering::SeqCst)
    }

    fn blob_requests(&self) -> Vec<String> {
        let mut paths = self.paths.lock().unwrap().clone();
        paths.sort();
        paths
    }
}

// Holds each blob and manifest request for a moment, so that requests sent together overlap.
async fn track(State(tracker): State<Arc<Tracker>>, request: Request, next: Next) -> Response {
    let blob = request.uri().path().contains("/blobs/");
    let manifest = request.uri().path().contains("/manifests/");
    if manifest {
        let now = tracker.manifests_active.fetch_add(1, Ordering::SeqCst) + 1;
        tracker.manifests_most.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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
    if manifest {
        tracker.manifests_active.fetch_sub(1, Ordering::SeqCst);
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

// Four images in one registry, listed in a manifest for sync.
async fn four_images() -> (tempfile::TempDir, Server, Arc<Tracker>, ContentManifest) {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    for (i, name) in ["one", "two", "three", "four"].iter().enumerate() {
        put_image(
            &source,
            &format!("example.test/team/{name}:1.0"),
            90 + i as u64,
        );
    }
    let (server, tracker) = tracked_registry(&source).await;
    let images: String = ["one", "two", "three", "four"]
        .iter()
        .map(|name| {
            format!(
                "    - ref: {}/team/{name}:1.0\n      plainHttp: true\n",
                server.host()
            )
        })
        .collect();
    let manifest = ContentManifest::parse(&format!(
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec:\n  images:\n{images}"
    ))
    .unwrap();
    (dir, server, tracker, manifest)
}

#[tokio::test]
async fn sync_adds_several_items_at_once_and_reports_them_in_order() {
    let (dir, server, tracker, manifest) = four_images().await;
    let target = new_store(dir.path(), "target");

    let report = sync(
        &target,
        &client(),
        &manifest,
        dir.path(),
        Path::new("helm"),
        None,
        &Silent,
    )
    .await
    .unwrap();

    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let expected: Vec<String> = ["one", "two", "three", "four"]
        .iter()
        .map(|name| format!("{}/team/{name}:1.0", server.host()))
        .collect();
    assert_eq!(report.added, expected);
    let most = tracker.most_manifests_at_once();
    assert!((2..=4).contains(&most), "{most} items at once");
    assert!(tracker.most_at_once() <= 4);
    assert_eq!(target.entries().unwrap().len(), 4);
    assert_verified(&target);
}

#[tokio::test]
async fn sync_adds_one_item_at_a_time_when_asked() {
    let (dir, _server, tracker, manifest) = four_images().await;
    let target = new_store(dir.path(), "target");

    let report = sync(
        &target,
        &client().with_parallel_downloads(1),
        &manifest,
        dir.path(),
        Path::new("helm"),
        None,
        &Silent,
    )
    .await
    .unwrap();

    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(tracker.most_manifests_at_once(), 1);
    assert_eq!(tracker.most_at_once(), 1);
    assert_eq!(target.entries().unwrap().len(), 4);
    assert_verified(&target);
}

#[tokio::test]
async fn the_same_image_listed_twice_keeps_both_platforms() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, "example.test/team/demo:1.0", 95);
    let (server, tracker) = tracked_registry(&source).await;
    let manifest = ContentManifest::parse(&format!(
        r#"
apiVersion: enclave.wrkode.dev/v1alpha1
kind: ContentManifest
spec:
  images:
    - ref: {registry}/team/demo:1.0
      platforms: [linux/amd64]
      plainHttp: true
    - ref: {registry}/team/demo:1.0
      platforms: [linux/arm64]
      plainHttp: true
"#,
        registry = server.host(),
    ))
    .unwrap();
    let target = new_store(dir.path(), "target");

    let report = sync(
        &target,
        &client(),
        &manifest,
        dir.path(),
        Path::new("helm"),
        None,
        &Silent,
    )
    .await
    .unwrap();

    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let entry = target
        .find(&format!("{}/team/demo:1.0", server.host()))
        .unwrap()
        .unwrap();
    let kept: Vec<String> = entry
        .kept_platforms()
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(kept, ["linux/amd64", "linux/arm64"]);
    let requests = tracker.blob_requests();
    let mut unique = requests.clone();
    unique.dedup();
    assert_eq!(unique, requests, "a blob was requested twice");
    assert_verified(&target);
}
