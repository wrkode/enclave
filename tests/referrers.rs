//! Referrers end to end without internet: fetched through the API or the fallback tag,
//! kept through archives and filters, served both ways, and pushed to other registries.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use enclave::archive;
use enclave::copy::{copy, CopyOptions};
use enclave::digest::Digest;
use enclave::image::{add_image, ImageOptions};
use enclave::manifest::{sync, ContentManifest};
use enclave::oci::Descriptor;
use enclave::oci::{Platform, MEDIA_OCI_INDEX};
use enclave::reference::Reference;
use enclave::referrers::fallback_tag;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::{Kind, Store};

const REPOSITORY: &str = "registry.example.test/team/demo";
const IMAGE: &str = "registry.example.test/team/demo:1.0";

struct Source {
    store: Store,
    image: ImageFixture,
    on_index: enclave::oci::Descriptor,
    sbom_on_index: enclave::oci::Descriptor,
    on_amd64: enclave::oci::Descriptor,
    on_arm64: enclave::oci::Descriptor,
}

// An image signed as a whole and per platform, with a second kind of referrer on the index.
fn source(dir: &std::path::Path, seed: u64) -> Source {
    let store = new_store(dir, "source");
    let image = put_image(&store, IMAGE, seed);
    let on_index = put_referrer(
        &store,
        REPOSITORY,
        &image.index,
        BUNDLE_TYPE,
        b"signature of the index",
    );
    let sbom_on_index = put_referrer(
        &store,
        REPOSITORY,
        &image.index,
        SBOM_TYPE,
        b"bill of materials",
    );
    let on_amd64 = put_referrer(
        &store,
        REPOSITORY,
        &image.amd64,
        BUNDLE_TYPE,
        b"signature of amd64",
    );
    let on_arm64 = put_referrer(
        &store,
        REPOSITORY,
        &image.arm64,
        BUNDLE_TYPE,
        b"signature of arm64",
    );
    Source {
        store,
        image,
        on_index,
        sbom_on_index,
        on_amd64,
        on_arm64,
    }
}

fn plain_http() -> ImageOptions {
    ImageOptions {
        plain_http: true,
        ..ImageOptions::default()
    }
}

fn reference(server: &Server, rest: &str) -> Reference {
    Reference::parse(&format!("{}/{rest}", server.host())).unwrap()
}

async fn copy_to(store: &Store, server: &Server) -> enclave::copy::CopyReport {
    let options = CopyOptions {
        to: server.host(),
        plain_http: true,
    };
    copy(store, &client(), &options, &Silent).await.unwrap()
}

fn header(response: &reqwest::Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

async fn listed_digests(response: reqwest::Response) -> Vec<String> {
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(body["schemaVersion"], 2);
    assert_eq!(body["mediaType"], MEDIA_OCI_INDEX);
    body["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["digest"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn referrers_come_through_the_api_and_survive_save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 61);
    let server = start(serve::registry::router(source.store.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let image = reference(&server, "team/demo:1.0");
    let outcome = add_image(&pulled, &client(), &image, &plain_http(), &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.referrers, 4);
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source.store));
    assert_eq!(blob_names(&pulled), blob_names(&source.store));
    assert_verified(&pulled);

    let listing = pulled.list().unwrap();
    let row = listing.iter().find(|l| l.kind == Kind::Image).unwrap();
    assert_eq!(row.referrers, Some(4));
    let referrer = listing
        .iter()
        .find(|l| l.digest == source.on_index.digest)
        .unwrap();
    assert_eq!(referrer.kind, Kind::Referrer);
    assert_eq!(
        referrer.subject.as_deref(),
        Some(source.image.index.digest.as_str())
    );
    assert_eq!(referrer.artifact_type.as_deref(), Some(BUNDLE_TYPE));

    let archive_path = dir.path().join("site.tar.zst");
    archive::save(&pulled, &archive_path).unwrap();
    let loaded = new_store(dir.path(), "loaded");
    archive::load(&loaded, &archive_path).unwrap();
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&pulled));
    assert_eq!(referrer_digests(&loaded), referrer_digests(&source.store));

    // Fetching again finds everything in place.
    let again = add_image(&pulled, &client(), &image, &plain_http(), &Silent)
        .await
        .unwrap();
    assert_eq!((again.fetched, again.referrers), (0, 4));
    assert_eq!(pulled.entries().unwrap().len(), 5);
}

#[tokio::test]
async fn referrers_come_through_the_fallback_tag_when_there_is_no_api() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 62);
    let registry = Arc::new(PushRegistry::default());
    let server = start(push_router(registry.clone())).await;

    // Copying there has to maintain the tags, since nothing else will list the referrers.
    let report = copy_to(&source.store, &server).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.pushed.len(), 5);
    {
        let manifests = registry.manifests.lock().unwrap();
        let listed = |subject: &Digest| -> Vec<String> {
            let key = ("team/demo".to_string(), fallback_tag(subject));
            let (media_type, bytes) = manifests.get(&key).expect("the fallback tag exists");
            assert_eq!(media_type, MEDIA_OCI_INDEX);
            let index: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            let entries = index["manifests"].as_array().unwrap();
            assert!(entries.iter().all(|m| m["artifactType"].is_string()));
            assert!(entries
                .iter()
                .all(|m| m["annotations"]["dev.sigstore.bundle.content"] == "dsse-envelope"));
            entries
                .iter()
                .map(|m| m["digest"].as_str().unwrap().to_string())
                .collect()
        };
        let mut on_index = listed(&source.image.index.digest);
        on_index.sort();
        let mut expected = vec![
            source.on_index.digest.to_string(),
            source.sbom_on_index.digest.to_string(),
        ];
        expected.sort();
        assert_eq!(on_index, expected);
        assert_eq!(
            listed(&source.image.arm64.digest),
            vec![source.on_arm64.digest.to_string()]
        );
    }

    let pulled = new_store(dir.path(), "pulled");
    let outcome = add_image(
        &pulled,
        &client(),
        &reference(&server, "team/demo:1.0"),
        &plain_http(),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(outcome.referrers, 4);
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source.store));
    assert_verified(&pulled);

    // A second copy changes nothing: the listings already name every referrer.
    let before = registry.manifests.lock().unwrap().len();
    let again = copy_to(&source.store, &server).await;
    assert!(again.failed.is_empty());
    assert_eq!(again.blobs_uploaded, 0);
    assert_eq!(registry.manifests.lock().unwrap().len(), before);
}

#[tokio::test]
async fn copying_to_a_registry_with_the_api_leaves_no_fallback_tags() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 63);
    let registry = Arc::new(PushRegistry {
        referrers_api: true,
        ..PushRegistry::default()
    });
    let server = start(push_router(registry.clone())).await;

    let report = copy_to(&source.store, &server).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let tags: Vec<String> = registry
        .manifests
        .lock()
        .unwrap()
        .keys()
        .map(|(_, reference)| reference.clone())
        .filter(|reference| !reference.starts_with("sha256:"))
        .collect();
    assert_eq!(tags, vec!["1.0".to_string()]);

    let pulled = new_store(dir.path(), "pulled");
    let outcome = add_image(
        &pulled,
        &client(),
        &reference(&server, "team/demo:1.0"),
        &plain_http(),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(outcome.referrers, 4);
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source.store));
}

#[tokio::test]
async fn a_platform_filter_takes_the_referrers_of_what_it_keeps() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 64);
    let server = start(serve::registry::router(source.store.clone())).await;
    let pulled = new_store(dir.path(), "pulled");
    let image = reference(&server, "team/demo:1.0");

    let arm_only = ImageOptions {
        platforms: vec![Platform::parse("linux/arm64").unwrap()],
        ..plain_http()
    };
    let outcome = add_image(&pulled, &client(), &image, &arm_only, &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.referrers, 3);
    let stored = referrer_digests(&pulled);
    assert!(stored.contains(source.on_index.digest.as_str()));
    assert!(stored.contains(source.sbom_on_index.digest.as_str()));
    assert!(stored.contains(source.on_arm64.digest.as_str()));
    assert!(!stored.contains(source.on_amd64.digest.as_str()));
    assert!(!pulled.has_blob(&source.on_amd64.digest));
    assert_verified(&pulled);
    assert_eq!(
        pulled
            .list()
            .unwrap()
            .iter()
            .find(|l| l.kind == Kind::Image)
            .unwrap()
            .referrers,
        Some(3)
    );

    // Widening the filter brings the referrer of the added platform.
    let amd_only = ImageOptions {
        platforms: vec![Platform::parse("linux/amd64").unwrap()],
        ..plain_http()
    };
    add_image(&pulled, &client(), &image, &amd_only, &Silent)
        .await
        .unwrap();
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source.store));
    assert_verified(&pulled);
}

#[tokio::test]
async fn no_signatures_skips_referrers_too() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 65);
    let server = start(serve::registry::router(source.store.clone())).await;
    let pulled = new_store(dir.path(), "pulled");
    let options = ImageOptions {
        signatures: false,
        ..plain_http()
    };
    let outcome = add_image(
        &pulled,
        &client(),
        &reference(&server, "team/demo:1.0"),
        &options,
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(outcome.referrers, 0);
    assert!(referrer_digests(&pulled).is_empty());
    assert_eq!(pulled.entries().unwrap().len(), 1);
}

fn sync_manifest(server: &Server, platforms: &str) -> ContentManifest {
    ContentManifest::parse(&format!(
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec:\n  images:\n    \
         - ref: {}/team/demo:1.0\n      platforms: [{platforms}]\n      plainHttp: true\n",
        server.host()
    ))
    .unwrap()
}

async fn sync_with(store: &Store, manifest: &ContentManifest, out: &Recorder) {
    let report = sync(
        store,
        &client(),
        manifest,
        Path::new("."),
        Path::new("helm"),
        None,
        out,
    )
    .await
    .unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
}

#[tokio::test]
async fn sync_picks_up_signatures_and_referrers_published_after_the_image_was_added() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let image = put_image(&source, IMAGE, 81);
    put_referrer(&source, REPOSITORY, &image.index, BUNDLE_TYPE, b"first");
    let server = start(serve::registry::router(source.clone())).await;
    let manifest = sync_manifest(&server, "");
    let pulled = new_store(dir.path(), "pulled");
    sync_with(&pulled, &manifest, &Recorder::default()).await;
    assert_eq!(referrer_digests(&pulled).len(), 1);

    // Signed again after the first sync: a referrer on a platform and a signature tag.
    let later = put_referrer(&source, REPOSITORY, &image.arm64, BUNDLE_TYPE, b"later");
    put_signature(&source, REPOSITORY, &image.index.digest);

    let recorder = Recorder::default();
    let report = sync(
        &pulled,
        &client(),
        &manifest,
        Path::new("."),
        Path::new("helm"),
        None,
        &recorder,
    )
    .await
    .unwrap();
    assert!(report.added.is_empty(), "{:?}", report.added);
    assert_eq!(report.present.len(), 1);
    let text = recorder.text();
    assert!(text.contains("new signature stored"), "{text}");
    assert!(text.contains("1 new referrer(s) stored"), "{text}");
    assert!(referrer_digests(&pulled).contains(later.digest.as_str()));
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source));
    assert!(pulled
        .entries()
        .unwrap()
        .iter()
        .any(|e| e.kind == Kind::Signature));
    assert_eq!(blob_names(&pulled), blob_names(&source));
    assert_verified(&pulled);

    // Nothing new the third time, so nothing is said about it.
    let recorder = Recorder::default();
    sync_with(&pulled, &manifest, &recorder).await;
    assert!(!recorder.text().contains("stored"), "{}", recorder.text());
}

#[tokio::test]
async fn a_stored_image_kept_for_one_platform_is_asked_about_that_platform_only() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let image = put_image(&source, IMAGE, 82);
    let server = start(serve::registry::router(source.clone())).await;
    let manifest = sync_manifest(&server, "linux/amd64");
    let pulled = new_store(dir.path(), "pulled");
    sync_with(&pulled, &manifest, &Recorder::default()).await;
    assert!(referrer_digests(&pulled).is_empty());

    let on_amd64 = put_referrer(&source, REPOSITORY, &image.amd64, BUNDLE_TYPE, b"amd64");
    put_referrer(&source, REPOSITORY, &image.arm64, BUNDLE_TYPE, b"arm64");
    sync_with(&pulled, &manifest, &Recorder::default()).await;
    assert_eq!(
        referrer_digests(&pulled),
        [on_amd64.digest.to_string()].into_iter().collect()
    );
    assert_verified(&pulled);
}

#[tokio::test]
async fn a_stored_image_without_signatures_asks_the_registry_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, IMAGE, 83);
    let server = start(serve::registry::router(source.clone())).await;
    let image = reference(&server, "team/demo:1.0");
    let options = ImageOptions {
        signatures: false,
        skip_if_present: true,
        ..plain_http()
    };
    let pulled = new_store(dir.path(), "pulled");
    add_image(&pulled, &client(), &image, &options, &Silent)
        .await
        .unwrap();

    drop(server);
    let recorder = Recorder::default();
    let outcome = add_image(&pulled, &client(), &image, &options, &recorder)
        .await
        .unwrap();
    assert!(outcome.already_present);
    assert!(recorder.text().is_empty(), "{}", recorder.text());
}

#[tokio::test]
async fn removing_the_image_removes_its_referrers_and_their_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 66);
    let server = start(serve::registry::router(source.store.clone())).await;
    let pulled = new_store(dir.path(), "pulled");
    let image = reference(&server, "team/demo:1.0");
    add_image(&pulled, &client(), &image, &plain_http(), &Silent)
        .await
        .unwrap();

    // A second image that shares nothing with the first must be left alone.
    let other = put_image(&pulled, "registry.example.test/team/other:1.0", 67);
    let kept = put_referrer(
        &pulled,
        "registry.example.test/team/other",
        &other.index,
        BUNDLE_TYPE,
        b"other",
    );
    let expected_left = {
        let only_other = new_store(dir.path(), "only-other");
        let image = put_image(&only_other, "registry.example.test/team/other:1.0", 67);
        put_referrer(
            &only_other,
            "registry.example.test/team/other",
            &image.index,
            BUNDLE_TYPE,
            b"other",
        );
        blob_names(&only_other)
    };

    let (removed, gc) = pulled.remove(&image.canonical()).unwrap();
    assert_eq!(removed.len(), 5, "{removed:?}");
    assert!(gc.removed > 0);
    assert_eq!(referrer_digests(&pulled), [kept.digest.to_string()].into());
    assert_eq!(blob_names(&pulled), expected_left);
    assert_verified(&pulled);
}

#[tokio::test]
async fn a_tag_that_moves_drops_the_referrers_of_the_digest_it_left() {
    let dir = tempfile::tempdir().unwrap();
    let first = source(dir.path(), 68);
    let server = start(serve::registry::router(first.store.clone())).await;
    let pulled = new_store(dir.path(), "pulled");
    let image = reference(&server, "team/demo:1.0");
    add_image(&pulled, &client(), &image, &plain_http(), &Silent)
        .await
        .unwrap();
    assert_eq!(referrer_digests(&pulled).len(), 4);

    // The same tag now names another image, which nobody has signed.
    let replacement = put_image(&first.store, IMAGE, 69);
    let outcome = add_image(&pulled, &client(), &image, &plain_http(), &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.digest, replacement.index.digest);
    assert!(referrer_digests(&pulled).is_empty());
    pulled.gc().unwrap();
    assert_verified(&pulled);
    assert!(!pulled.has_blob(&first.on_index.digest));
}

#[tokio::test]
async fn a_listed_manifest_that_names_another_subject_is_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 70);
    let registry = Arc::new(PushRegistry::default());
    let server = start(push_router(registry.clone())).await;
    copy_to(&source.store, &server).await;

    // The listing for the arm64 manifest is replaced by one that points at amd64's signature.
    let forged = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_OCI_INDEX,
        "manifests": [{
            "mediaType": source.on_amd64.media_type,
            "digest": source.on_amd64.digest,
            "size": source.on_amd64.size,
        }],
    });
    registry.manifests.lock().unwrap().insert(
        (
            "team/demo".to_string(),
            fallback_tag(&source.image.arm64.digest),
        ),
        (MEDIA_OCI_INDEX.to_string(), forged.to_string().into_bytes()),
    );

    let pulled = new_store(dir.path(), "pulled");
    let recorder = Recorder::default();
    let outcome = add_image(
        &pulled,
        &client(),
        &reference(&server, "team/demo:1.0"),
        &plain_http(),
        &recorder,
    )
    .await
    .unwrap();
    // The index's two and amd64's own; arm64's real one is no longer listed anywhere.
    assert_eq!(outcome.referrers, 3);
    assert!(!referrer_digests(&pulled).contains(source.on_arm64.digest.as_str()));
    assert!(
        recorder.text().contains("does not name it as its subject"),
        "{}",
        recorder.text()
    );
    for entry in pulled
        .entries()
        .unwrap()
        .iter()
        .filter(|e| e.kind == Kind::Referrer)
    {
        let subject = entry.subject().unwrap();
        assert_ne!(subject, source.image.arm64.digest.as_str());
    }
    assert_verified(&pulled);
}

#[tokio::test]
async fn the_referrers_api_lists_filters_and_never_answers_404_for_a_known_repository() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 71);
    let server = start(serve::registry::router(source.store.clone())).await;
    let http = reqwest::Client::new();
    let index = &source.image.index.digest;

    let response = http
        .get(server.url(&format!("/v2/team/demo/referrers/{index}")))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(header(&response, "content-type"), MEDIA_OCI_INDEX);
    assert_eq!(header(&response, "oci-filters-applied"), "");
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    let listed = body["manifests"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    let signature = listed
        .iter()
        .find(|m| m["digest"] == source.on_index.digest.as_str())
        .unwrap();
    assert_eq!(signature["artifactType"], BUNDLE_TYPE);
    assert_eq!(signature["size"], source.on_index.size);
    assert_eq!(
        signature["annotations"]["dev.sigstore.bundle.content"],
        "dsse-envelope"
    );
    assert!(signature["annotations"]
        .get("dev.wrkode.enclave.subject")
        .is_none());

    // The listed manifest and its blobs are served from the same repository.
    let manifest = http
        .get(server.url(&format!(
            "/v2/team/demo/manifests/{}",
            source.on_index.digest
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(manifest.status().as_u16(), 200);
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest.bytes().await.unwrap()).unwrap();
    assert_eq!(manifest["subject"]["digest"], index.as_str());
    let layer = manifest["layers"][0]["digest"].as_str().unwrap();
    let blob = http
        .get(server.url(&format!("/v2/team/demo/blobs/{layer}")))
        .send()
        .await
        .unwrap();
    assert_eq!(
        blob.bytes().await.unwrap().as_ref(),
        b"signature of the index"
    );

    let filtered = http
        .get(server.url(&format!(
            "/v2/team/demo/referrers/{index}?artifactType={}",
            SBOM_TYPE.replace('+', "%2B")
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(header(&filtered, "oci-filters-applied"), "artifactType");
    assert_eq!(
        listed_digests(filtered).await,
        vec![source.sbom_on_index.digest.to_string()]
    );

    let unsigned = Digest::of(b"a manifest nobody refers to");
    let empty = http
        .get(server.url(&format!("/v2/team/demo/referrers/{unsigned}")))
        .send()
        .await
        .unwrap();
    assert_eq!(empty.status().as_u16(), 200);
    assert_eq!(header(&empty, "content-type"), MEDIA_OCI_INDEX);
    assert!(listed_digests(empty).await.is_empty());

    for (path, status) in [
        ("/v2/team/demo/referrers/sha256:nothex".to_string(), 400),
        (format!("/v2/nobody/home/referrers/{index}"), 404),
    ] {
        let response = http.get(server.url(&path)).send().await.unwrap();
        assert_eq!(response.status().as_u16(), status, "{path}");
    }
    let write = http
        .post(server.url(&format!("/v2/team/demo/referrers/{index}")))
        .send()
        .await
        .unwrap();
    assert_eq!(write.status().as_u16(), 405);
}

#[tokio::test]
async fn the_fallback_tag_serves_the_same_listing_by_tag_and_by_digest() {
    let dir = tempfile::tempdir().unwrap();
    let source = source(dir.path(), 72);
    let server = start(serve::registry::router(source.store.clone())).await;
    let http = reqwest::Client::new();
    let tag_url = server.url(&format!(
        "/v2/team/demo/manifests/{}",
        fallback_tag(&source.image.index.digest)
    ));

    let by_tag = http.get(&tag_url).send().await.unwrap();
    assert_eq!(by_tag.status().as_u16(), 200);
    assert_eq!(header(&by_tag, "content-type"), MEDIA_OCI_INDEX);
    let claimed = header(&by_tag, "docker-content-digest");
    let bytes = by_tag.bytes().await.unwrap();
    assert_eq!(Digest::of(&bytes).as_str(), claimed);
    let api = http
        .get(server.url(&format!(
            "/v2/team/demo/referrers/{}",
            source.image.index.digest
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(api.bytes().await.unwrap(), bytes);

    let head = http.head(&tag_url).send().await.unwrap();
    assert_eq!(head.status().as_u16(), 200);
    assert_eq!(header(&head, "docker-content-digest"), claimed);
    assert_eq!(header(&head, "content-length"), bytes.len().to_string());

    let by_digest = http
        .get(server.url(&format!("/v2/team/demo/manifests/{claimed}")))
        .send()
        .await
        .unwrap();
    assert_eq!(by_digest.status().as_u16(), 200);
    assert_eq!(by_digest.bytes().await.unwrap(), bytes);

    // Nothing refers to this digest, so there is no such tag; the API still answers.
    let unsigned = Digest::of(b"a manifest nobody refers to");
    let absent = http
        .get(server.url(&format!(
            "/v2/team/demo/manifests/{}",
            fallback_tag(&unsigned)
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(absent.status().as_u16(), 404);

    // The tags are an answer to clients that ask for them, not part of the tag list.
    let tags: serde_json::Value = serde_json::from_slice(
        &http
            .get(server.url("/v2/team/demo/tags/list"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(tags["tags"], serde_json::json!(["1.0"]));
}

// An image with one referrer that is an index of two artifacts, as a tool that attaches one
// bill of materials per platform in a single referrer publishes it.
fn index_referrer_source(
    dir: &Path,
    seed: u64,
) -> (Store, ImageFixture, Descriptor, Vec<Descriptor>) {
    let store = new_store(dir, "source");
    let image = put_image(&store, IMAGE, seed);
    let parts = vec![
        put_artifact(&store, SBOM_TYPE, b"bill of materials for amd64"),
        put_artifact(&store, SBOM_TYPE, b"bill of materials for arm64"),
    ];
    let referrer = put_index_referrer(&store, REPOSITORY, &image.index, SBOM_TYPE, parts.clone());
    (store, image, referrer, parts)
}

#[tokio::test]
async fn a_referrer_that_is_an_index_comes_with_its_manifests() {
    let dir = tempfile::tempdir().unwrap();
    let (source, image, referrer, parts) = index_referrer_source(dir.path(), 91);
    let server = start(serve::registry::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let first = add_image(
        &pulled,
        &client(),
        &reference(&server, "team/demo:1.0"),
        &plain_http(),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(first.referrers, 1);
    assert_eq!(blob_names(&pulled), blob_names(&source));
    assert_verified(&pulled);
    let listing = pulled.list().unwrap();
    let row = listing
        .iter()
        .find(|l| l.digest == referrer.digest)
        .unwrap();
    assert_eq!(row.kind, Kind::Referrer);
    assert_eq!(row.artifact_type.as_deref(), Some(SBOM_TYPE));
    let image_row = listing.iter().find(|l| l.kind == Kind::Image).unwrap();
    assert_eq!(image_row.referrers, Some(1));

    // Served again: listed as an index with its type, and each of its manifests is there.
    let served = start(serve::registry::router(pulled.clone())).await;
    let http = reqwest::Client::new();
    let listed = http
        .get(served.url(&format!("/v2/team/demo/referrers/{}", image.index.digest)))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&listed.bytes().await.unwrap()).unwrap();
    let only = &body["manifests"][0];
    assert_eq!(only["digest"], referrer.digest.as_str());
    assert_eq!(only["mediaType"], MEDIA_OCI_INDEX);
    assert_eq!(only["artifactType"], SBOM_TYPE);
    assert_eq!(only["annotations"]["org.example.kind"], "per-platform");
    assert_eq!(body["manifests"].as_array().unwrap().len(), 1);
    for part in &parts {
        let response = http
            .get(served.url(&format!("/v2/team/demo/manifests/{}", part.digest)))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
    }

    // Copied to a registry without the referrers API, the index is listed under the
    // fallback tag, and can be pulled back from there.
    let registry = Arc::new(PushRegistry::default());
    let target = start(push_router(registry.clone())).await;
    let report = copy_to(&pulled, &target).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    {
        let manifests = registry.manifests.lock().unwrap();
        let key = ("team/demo".to_string(), fallback_tag(&image.index.digest));
        let (_, bytes) = manifests.get(&key).expect("the fallback tag exists");
        let index: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(index["manifests"][0]["digest"], referrer.digest.as_str());
        assert_eq!(index["manifests"][0]["artifactType"], SBOM_TYPE);
    }
    let again = new_store(dir.path(), "again");
    let outcome = add_image(
        &again,
        &client(),
        &reference(&target, "team/demo:1.0"),
        &plain_http(),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(outcome.referrers, 1);
    assert_eq!(blob_names(&again), blob_names(&source));

    // Removing the image takes the index and its manifests with it.
    pulled.remove(&first.name).unwrap();
    assert!(referrer_digests(&pulled).is_empty());
    assert!(blob_names(&pulled).is_empty(), "{:?}", blob_names(&pulled));
}

#[tokio::test]
async fn a_referrer_index_that_lists_an_index_is_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let image = put_image(&source, IMAGE, 92);
    let nested = put_index_referrer(
        &source,
        REPOSITORY,
        &image.amd64,
        SBOM_TYPE,
        vec![image.index.clone()],
    );
    let server = start(serve::registry::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let recorder = Recorder::default();
    let outcome = add_image(
        &pulled,
        &client(),
        &reference(&server, "team/demo:1.0"),
        &plain_http(),
        &recorder,
    )
    .await
    .unwrap();
    assert_eq!(outcome.referrers, 0);
    assert!(referrer_digests(&pulled).is_empty());
    assert!(!pulled.has_blob(&nested.digest));
    let text = recorder.text();
    assert!(
        text.contains(&format!("could not store referrer {}", nested.digest)),
        "{text}"
    );
    assert!(text.contains("where a manifest is expected"), "{text}");
    assert_verified(&pulled);
}
