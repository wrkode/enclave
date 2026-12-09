//! Pushing a store to another registry, against a minimal writable registry fixture.

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use common::*;
use enclave::copy::{copy, CopyOptions};
use enclave::file::{add_file, FileOptions};
use enclave::image::{add_image, ImageOptions};
use enclave::reference::Reference;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::Store;
use enclave::Error;

async fn source_store(dir: &std::path::Path) -> (Store, ImageFixture) {
    let store = new_store(dir, "source");
    let image = put_image(&store, "registry.example.test/team/demo:1.0", 41);
    put_signature(
        &store,
        "registry.example.test/team/demo",
        &image.index.digest,
    );
    put_chart(&store, &demo_chart("1.2.3"));
    std::fs::write(dir.join("tool.bin"), filler(42, 20_000)).unwrap();
    add_file(
        &store,
        &client(),
        dir.join("tool.bin").to_str().unwrap(),
        &FileOptions::default(),
    )
    .await
    .unwrap();
    (store, image)
}

#[tokio::test]
async fn everything_is_pushed_under_the_prefix_and_pulls_back_identical() {
    let dir = tempfile::tempdir().unwrap();
    let (source, image) = source_store(dir.path()).await;
    let registry = Arc::new(PushRegistry::default());
    let server = start(push_router(registry.clone())).await;

    let options = CopyOptions {
        to: format!("{}/mirror", server.host()),
        plain_http: true,
    };
    let report = copy(&source, &client(), &options, &Silent).await.unwrap();
    assert_eq!(report.pushed.len(), 4);
    assert!(report.skipped.is_empty());
    assert_eq!(registry.blobs.lock().unwrap().len(), report.blobs_uploaded);
    {
        let manifests = registry.manifests.lock().unwrap();
        for (repository, tag) in [
            ("mirror/team/demo", "1.0".to_string()),
            (
                "mirror/team/demo",
                format!("sha256-{}.sig", image.index.digest.hex()),
            ),
            ("mirror/team/demo", image.arm64.digest.to_string()),
            ("mirror/demo", "1.2.3".to_string()),
            ("mirror/files/tool.bin", "latest".to_string()),
        ] {
            assert!(
                manifests.contains_key(&(repository.to_string(), tag.clone())),
                "{repository}:{tag} was not pushed"
            );
        }
    }

    let pulled = new_store(dir.path(), "pulled");
    let reference = Reference::parse(&format!("{}/mirror/team/demo:1.0", server.host())).unwrap();
    let options = ImageOptions {
        plain_http: true,
        ..ImageOptions::default()
    };
    let outcome = add_image(&pulled, &client(), &reference, &options, &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.digest, image.index.digest);
    assert!(outcome.signature);
    assert_verified(&pulled);

    // A second run finds every blob already there.
    let again = copy(
        &source,
        &client(),
        &CopyOptions {
            to: format!("{}/mirror", server.host()),
            plain_http: true,
        },
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(again.blobs_uploaded, 0);
}

#[tokio::test]
async fn a_token_challenge_is_answered_once_per_repository() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _) = source_store(dir.path()).await;
    let registry = Arc::new(PushRegistry {
        token: Some("fixture-token".to_string()),
        ..PushRegistry::default()
    });
    let server = start(push_router(registry.clone())).await;

    let options = CopyOptions {
        to: server.host(),
        plain_http: true,
    };
    let report = copy(&source, &client(), &options, &Silent).await.unwrap();
    assert_eq!(report.pushed.len(), 4);
    // Three repositories are written: team/demo, demo and files/tool.bin.
    assert_eq!(registry.token_requests.load(Ordering::SeqCst), 3);
    let scopes = registry.token_scopes.lock().unwrap().clone();
    assert!(
        scopes.contains(&"repository:team/demo:pull,push".to_string()),
        "{scopes:?}"
    );

    let pulled = new_store(dir.path(), "pulled");
    let reference = Reference::parse(&format!("{}/team/demo:1.0", server.host())).unwrap();
    let options = ImageOptions {
        plain_http: true,
        ..ImageOptions::default()
    };
    add_image(&pulled, &client(), &reference, &options, &Silent)
        .await
        .unwrap();
    assert_verified(&pulled);
    assert!(registry
        .token_scopes
        .lock()
        .unwrap()
        .contains(&"repository:team/demo:pull".to_string()));
}

#[tokio::test]
async fn copying_into_the_read_only_registry_fails_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _) = source_store(dir.path()).await;
    let target = new_store(dir.path(), "target");
    put_chart(&target, &demo_chart("0.1.0"));
    let server = start(serve::registry::router(target.clone())).await;

    let options = CopyOptions {
        to: server.host(),
        plain_http: true,
    };
    let err = copy(&source, &client(), &options, &Silent)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Status { status: 405, .. }), "{err}");
    assert_eq!(target.entries().unwrap().len(), 1);
}
