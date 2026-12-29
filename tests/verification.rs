//! Verification policies end to end without internet: an image is recorded only when its
//! signature satisfies the policy, when added, synced or loaded.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use enclave::archive;
use enclave::image::{add_image, ImageOptions};
use enclave::manifest::{sync, ContentManifest};
use enclave::reference::Reference;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::{Kind, Store};
use enclave::verify::Policy;
use enclave::Error;

const IMAGE: &str = "registry.example.test/team/demo:1.0";
const REPOSITORY: &str = "registry.example.test/team/demo";

// Signs `subject` the way cosign did before bundles, under the signature tag.
fn sign(store: &Store, key: &Key, subject: &enclave::digest::Digest) {
    let name = format!("{REPOSITORY}:sha256-{}.sig", subject.hex());
    sign_as(store, key, subject, REPOSITORY, &name, None);
}

fn policy(dir: &Path, key: &Key, pattern: &str) -> Arc<Policy> {
    std::fs::write(dir.join("site.pub"), &key.pem).unwrap();
    Arc::new(
        Policy::parse(
            &format!(
                "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: VerificationPolicy\nspec:\n  images:\n    - match: \"{pattern}\"\n      keys: [site.pub]\n"
            ),
            dir,
        )
        .unwrap(),
    )
}

fn options(policy: Option<Arc<Policy>>) -> ImageOptions {
    ImageOptions {
        plain_http: true,
        policy,
        ..ImageOptions::default()
    }
}

fn names(store: &Store) -> Vec<(Kind, String)> {
    let mut names: Vec<(Kind, String)> = store
        .entries()
        .unwrap()
        .into_iter()
        .map(|e| (e.kind, e.name))
        .collect();
    names.sort_by(|a, b| a.1.cmp(&b.1));
    names
}

#[tokio::test]
async fn a_signed_image_is_added_and_an_unsigned_one_is_not_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let signed = put_image(&source, IMAGE, 91);
    let site = key();
    sign(&source, &site, &signed.index.digest);
    put_image(&source, "registry.example.test/team/unsigned:1.0", 92);
    let server = start(serve::registry::router(source.clone())).await;
    let policy = policy(dir.path(), &site, "*");

    let target = new_store(dir.path(), "target");
    let reference = Reference::parse(&format!("{}/team/demo:1.0", server.host())).unwrap();
    let outcome = add_image(
        &target,
        &client(),
        &reference,
        &options(Some(policy.clone())),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.verified.as_deref(),
        Some("signed with the key site.pub")
    );
    assert!(outcome.signature);
    assert_eq!(names(&target).len(), 2);
    assert_verified(&target);

    let unsigned = Reference::parse(&format!("{}/team/unsigned:1.0", server.host())).unwrap();
    let error = add_image(
        &target,
        &client(),
        &unsigned,
        &options(Some(policy)),
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, Error::NotVerified { .. }), "{error}");
    assert!(error.to_string().contains("has no signature"), "{error}");
    // Nothing of the refused image is in the index.
    assert_eq!(names(&target).len(), 2);
    assert!(!names(&target).iter().any(|(_, n)| n.contains("unsigned")));
}

#[tokio::test]
async fn a_signature_by_another_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let image = put_image(&source, IMAGE, 93);
    sign(&source, &key(), &image.index.digest);
    let server = start(serve::registry::router(source.clone())).await;

    let target = new_store(dir.path(), "target");
    let reference = Reference::parse(&format!("{}/team/demo:1.0", server.host())).unwrap();
    let error = add_image(
        &target,
        &client(),
        &reference,
        &options(Some(policy(dir.path(), &key(), "*"))),
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("none of the rule's keys verifies"),
        "{error}"
    );
    assert!(names(&target).is_empty());
}

#[tokio::test]
async fn a_policy_cannot_be_used_without_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let target = new_store(dir.path(), "target");
    let options = ImageOptions {
        signatures: false,
        ..options(Some(policy(dir.path(), &key(), "*")))
    };
    let reference = Reference::parse("127.0.0.1:1/team/demo:1.0").unwrap();
    let error = add_image(&target, &client(), &reference, &options, &Silent)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cannot be skipped"), "{error}");
}

#[tokio::test]
async fn sync_reports_an_image_stored_before_the_policy_as_failed_and_keeps_it() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, IMAGE, 94);
    let server = start(serve::registry::router(source.clone())).await;
    let manifest = ContentManifest::parse(&format!(
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec:\n  images:\n    - ref: {}/team/demo:1.0\n      plainHttp: true\n",
        server.host()
    ))
    .unwrap();
    let target = new_store(dir.path(), "target");
    let helm = Path::new("helm");
    let first = sync(
        &target,
        &client(),
        &manifest,
        dir.path(),
        helm,
        None,
        &Silent,
    )
    .await
    .unwrap();
    assert!(first.failed.is_empty(), "{:?}", first.failed);

    let policy = policy(dir.path(), &key(), "*");
    let second = sync(
        &target,
        &client(),
        &manifest,
        dir.path(),
        helm,
        Some(policy),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(second.failed.len(), 1, "{:?}", second);
    assert!(
        second.failed[0].1.contains("has no signature"),
        "{:?}",
        second.failed
    );
    assert!(second.present.is_empty());
    assert_eq!(names(&target).len(), 1);
}

#[tokio::test]
async fn an_archive_is_loaded_only_when_every_image_satisfies_the_policy() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let image = put_image(&source, IMAGE, 95);
    let site = key();
    sign(&source, &site, &image.index.digest);
    let archive_path = dir.path().join("site.tar.zst");
    archive::save(&source, &archive_path).unwrap();

    let accepted = new_store(dir.path(), "accepted");
    let report = archive::load_with_policy(
        &accepted,
        &archive_path,
        Some(&policy(dir.path(), &site, REPOSITORY)),
    )
    .unwrap();
    assert_eq!(report.entries, 2);

    let refused = new_store(dir.path(), "refused");
    let error = archive::load_with_policy(
        &refused,
        &archive_path,
        Some(&policy(dir.path(), &key(), REPOSITORY)),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("the archive was not loaded"), "{error}");
    assert!(error.contains(IMAGE), "{error}");
    assert!(names(&refused).is_empty());
}
