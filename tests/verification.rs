//! Verification policies end to end without internet: an image is recorded only when its
//! signature satisfies the policy, when added, synced or loaded.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use common::*;
use enclave::archive;
use enclave::image::{add_image, ImageOptions};
use enclave::manifest::{sync, ContentManifest};
use enclave::oci::{Manifest, ANN_SUBJECT, MEDIA_OCI_MANIFEST};
use enclave::reference::Reference;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::{Kind, Store};
use enclave::verify::Policy;
use enclave::Error;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

const IMAGE: &str = "registry.example.test/team/demo:1.0";
const REPOSITORY: &str = "registry.example.test/team/demo";

struct Key {
    pair: EcdsaKeyPair,
    pem: String,
}

// A P-256 key, with its public half written the way `cosign generate-key-pair` writes it.
fn key() -> Key {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    // SubjectPublicKeyInfo for id-ecPublicKey on prime256v1, then the 65-byte point.
    let mut spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    spki.extend_from_slice(pair.public_key().as_ref());
    let body = base64::engine::general_purpose::STANDARD.encode(&spki);
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
    Key { pair, pem }
}

// Signs `subject` the way cosign did before bundles: a payload naming the image, and its
// signature in an annotation, under the signature tag.
fn sign(store: &Store, key: &Key, subject: &enclave::digest::Digest) {
    let payload = format!(
        "{{\"critical\":{{\"identity\":{{\"docker-reference\":\"{REPOSITORY}\"}},\"image\":{{\"docker-manifest-digest\":\"{subject}\"}},\"type\":\"cosign container image signature\"}},\"optional\":null}}"
    );
    let signature = key
        .pair
        .sign(&SystemRandom::new(), payload.as_bytes())
        .unwrap();
    let mut layer = blob(
        store,
        payload.as_bytes(),
        "application/vnd.dev.cosign.simplesigning.v1+json",
    );
    layer.annotations.insert(
        "dev.cosignproject.cosign/signature".to_string(),
        base64::engine::general_purpose::STANDARD.encode(signature.as_ref()),
    );
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: None,
        config: blob(store, b"{}", "application/vnd.oci.image.config.v1+json"),
        layers: vec![layer],
        subject: None,
        annotations: BTreeMap::new(),
    };
    let mut descriptor = blob(
        store,
        &serde_json::to_vec(&manifest).unwrap(),
        MEDIA_OCI_MANIFEST,
    );
    descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), subject.to_string());
    store
        .put_entry(
            &format!("{REPOSITORY}:sha256-{}.sig", subject.hex()),
            Kind::Signature,
            descriptor,
        )
        .unwrap();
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
