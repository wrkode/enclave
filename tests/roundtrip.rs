//! Round trips without internet: enclave's servers serve a fixture store, its client fills
//! a second store from them, and an archive of that is loaded into a third and compared.

mod common;

use std::path::Path;

use common::*;
use enclave::archive;
use enclave::chart::{add_chart, ChartOptions};
use enclave::extract::extract;
use enclave::file::{add_file, FileOptions};
use enclave::image::{add_image, ImageOptions};
use enclave::manifest::{sync, ContentManifest};
use enclave::oci::Platform;
use enclave::reference::Reference;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::{Kind, Store};
use enclave::Error;

const SOURCE_IMAGE: &str = "registry.example.test/team/demo:1.0";

fn plain_http() -> ImageOptions {
    ImageOptions {
        plain_http: true,
        ..ImageOptions::default()
    }
}

fn local_ref(server: &Server, rest: &str) -> Reference {
    Reference::parse(&format!("{}/{rest}", server.host())).unwrap()
}

fn save_and_load(from: &Store, dir: &Path, name: &str) -> Store {
    let archive_path = dir.join(format!("{name}.tar.zst"));
    archive::save(from, &archive_path).unwrap();
    let target = new_store(dir, name);
    archive::load(&target, &archive_path).unwrap();
    target
}

#[tokio::test]
async fn image_survives_registry_pull_then_save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_image(&source, SOURCE_IMAGE, 1);
    let signature = put_signature(
        &source,
        "registry.example.test/team/demo",
        &fixture.index.digest,
    );
    let server = start(serve::registry::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let reference = local_ref(&server, "team/demo:1.0");
    let outcome = add_image(&pulled, &client(), &reference, &plain_http(), &Silent)
        .await
        .unwrap();

    assert_eq!(outcome.digest, fixture.index.digest);
    assert!(outcome.signature);
    // Two configs, one shared and two distinct layers, then the signature's config and payload.
    assert_eq!((outcome.fetched, outcome.reused), (7, 1));
    assert_eq!(blob_names(&pulled), blob_names(&source));
    assert_verified(&pulled);

    let entry = pulled.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(entry.kind, Kind::Image);
    assert_eq!(pulled.platforms(&entry), vec!["linux/amd64", "linux/arm64"]);
    let signature_name = format!(
        "{}/team/demo:sha256-{}.sig",
        server.host(),
        fixture.index.digest.hex()
    );
    let stored_signature = pulled.find(&signature_name).unwrap().unwrap();
    assert_eq!(stored_signature.kind, Kind::Signature);
    assert_eq!(stored_signature.descriptor.digest, signature.digest);

    let loaded = save_and_load(&pulled, dir.path(), "loaded");
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&pulled));
    assert_eq!(blob_names(&loaded), blob_names(&source));
}

#[tokio::test]
async fn pulling_again_fetches_no_blob_twice() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, SOURCE_IMAGE, 2);
    let server = start(serve::registry::router(source)).await;
    let pulled = new_store(dir.path(), "pulled");
    let reference = local_ref(&server, "team/demo:1.0");

    add_image(&pulled, &client(), &reference, &plain_http(), &Silent)
        .await
        .unwrap();
    let again = add_image(&pulled, &client(), &reference, &plain_http(), &Silent)
        .await
        .unwrap();
    assert_eq!(again.fetched, 0);
    assert!(!again.signature);
    assert_eq!(pulled.entries().unwrap().len(), 1);
}

#[tokio::test]
async fn a_platform_filter_keeps_the_index_and_only_the_chosen_platform() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_image(&source, SOURCE_IMAGE, 3);
    let server = start(serve::registry::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let reference = local_ref(&server, "team/demo:1.0");
    let arm_only = ImageOptions {
        platforms: vec![Platform::parse("linux/arm64").unwrap()],
        ..plain_http()
    };
    let outcome = add_image(&pulled, &client(), &reference, &arm_only, &Silent)
        .await
        .unwrap();

    // The index is stored unchanged, so the image keeps its digest and its signature stays valid.
    assert_eq!(outcome.digest, fixture.index.digest);
    assert!(pulled.has_blob(&fixture.arm64.digest));
    assert!(!pulled.has_blob(&fixture.amd64.digest));
    assert_verified(&pulled);
    let entry = pulled.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(pulled.platforms(&entry), vec!["linux/arm64"]);

    // Served again, the platform that was left out is absent rather than broken.
    let mirror = start(serve::registry::router(pulled.clone())).await;
    let http = reqwest::Client::new();
    let status = |digest: String| {
        let url = mirror.url(&format!("/v2/team/demo/manifests/{digest}"));
        let http = http.clone();
        async move { http.get(url).send().await.unwrap().status().as_u16() }
    };
    assert_eq!(status(fixture.arm64.digest.to_string()).await, 200);
    assert_eq!(status(fixture.amd64.digest.to_string()).await, 404);
    assert_eq!(status(fixture.index.digest.to_string()).await, 200);

    let loaded = save_and_load(&pulled, dir.path(), "loaded");
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&pulled));

    // Asking for the other platform later widens the entry instead of replacing it.
    let amd_only = ImageOptions {
        platforms: vec![Platform::parse("linux/amd64").unwrap()],
        ..plain_http()
    };
    add_image(&pulled, &client(), &reference, &amd_only, &Silent)
        .await
        .unwrap();
    let entry = pulled.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(pulled.platforms(&entry), vec!["linux/amd64", "linux/arm64"]);
    assert_eq!(blob_names(&pulled), blob_names(&source));
    assert_verified(&pulled);
}

#[tokio::test]
async fn a_platform_nobody_publishes_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, SOURCE_IMAGE, 4);
    let server = start(serve::registry::router(source)).await;
    let pulled = new_store(dir.path(), "pulled");
    let options = ImageOptions {
        platforms: vec![Platform::parse("linux/riscv64").unwrap()],
        ..plain_http()
    };
    let err = add_image(
        &pulled,
        &client(),
        &local_ref(&server, "team/demo:1.0"),
        &options,
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("linux/amd64"), "{err}");
    assert!(pulled.entries().unwrap().is_empty());
}

#[tokio::test]
async fn an_image_can_be_added_by_digest() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_image(&source, SOURCE_IMAGE, 5);
    let server = start(serve::registry::router(source)).await;
    let pulled = new_store(dir.path(), "pulled");

    let reference = local_ref(&server, &format!("team/demo@{}", fixture.amd64.digest));
    let outcome = add_image(&pulled, &client(), &reference, &plain_http(), &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.digest, fixture.amd64.digest);
    let entry = pulled.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(pulled.platforms(&entry), vec!["linux/amd64"]);
    assert_verified(&pulled);
}

#[tokio::test]
async fn a_missing_image_is_reported_as_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, SOURCE_IMAGE, 6);
    let server = start(serve::registry::router(source)).await;
    let pulled = new_store(dir.path(), "pulled");
    let err = add_image(
        &pulled,
        &client(),
        &local_ref(&server, "team/demo:9.9"),
        &plain_http(),
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::NotFound(_)), "{err}");
}

#[tokio::test]
async fn a_layer_altered_at_the_source_is_rejected_and_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, SOURCE_IMAGE, 7);
    // Same length, different content: only the digest check can notice.
    let layer = enclave::digest::Digest::of(&filler(7, LAYER_LEN));
    std::fs::write(source.blob_path(&layer), filler(99, LAYER_LEN)).unwrap();
    let server = start(serve::registry::router(source)).await;

    let pulled = new_store(dir.path(), "pulled");
    let err = add_image(
        &pulled,
        &client(),
        &local_ref(&server, "team/demo:1.0"),
        &plain_http(),
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::DigestMismatch { .. }), "{err}");
    assert!(pulled.entries().unwrap().is_empty());
    assert!(!pulled.has_blob(&layer));
}

#[tokio::test]
async fn plain_http_is_refused_unless_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, SOURCE_IMAGE, 8);
    let server = start(serve::registry::router(source)).await;
    let pulled = new_store(dir.path(), "pulled");
    // Without the flag the client speaks TLS, which a plain HTTP server cannot answer.
    let result = add_image(
        &pulled,
        &client(),
        &local_ref(&server, "team/demo:1.0"),
        &ImageOptions::default(),
        &Silent,
    )
    .await;
    assert!(matches!(result, Err(Error::Http { .. })));
}

#[tokio::test]
async fn chart_survives_oci_pull_then_save_load_and_extract() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let archive_bytes = demo_chart("1.2.3");
    put_chart(&source, &demo_chart("1.0.0"));
    let newest = put_chart(&source, &archive_bytes);
    put_chart(&source, &demo_chart("2.0.0-rc.1"));
    let server = start(serve::registry::router(source.clone())).await;

    // No version is given, so the tag list decides: the highest release that is not a pre-release.
    let pulled = new_store(dir.path(), "pulled");
    let mut options = ChartOptions::new(&format!("oci://{}", server.host()));
    options.plain_http = true;
    let outcome = add_chart(&pulled, &client(), "demo", &options, &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.name, "demo:1.2.3");
    assert_eq!(outcome.digest, newest.descriptor.digest);
    assert_eq!(pulled.entries().unwrap().len(), 1);
    assert_verified(&pulled);

    let loaded = save_and_load(&pulled, dir.path(), "loaded");
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&pulled));

    let written = extract(&loaded, "demo", &dir.path().join("out")).unwrap();
    assert_eq!(written.file_name().unwrap(), "demo-1.2.3.tgz");
    assert_eq!(std::fs::read(written).unwrap(), archive_bytes);
}

#[tokio::test]
async fn chart_survives_classic_repository_then_save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let archive_bytes = demo_chart("1.2.3+build.5");
    let original = put_chart(&source, &archive_bytes);
    put_chart(&source, &demo_chart("0.9.0"));
    let server = start(serve::files::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let mut options = ChartOptions::new(&server.url(""));
    options.plain_http = true;
    let outcome = add_chart(&pulled, &client(), "demo", &options, &Silent)
        .await
        .unwrap();
    // The artifact is rebuilt from the archive, and comes out identical to the original.
    assert_eq!(outcome.name, "demo:1.2.3_build.5");
    assert_eq!(outcome.digest, original.descriptor.digest);
    assert_verified(&pulled);

    options.version = Some("0.9.0".to_string());
    let older = add_chart(&pulled, &client(), "demo", &options, &Silent)
        .await
        .unwrap();
    assert_eq!(older.name, "demo:0.9.0");

    let loaded = save_and_load(&pulled, dir.path(), "loaded");
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&source));
    let written = extract(&loaded, "demo:1.2.3_build.5", &dir.path().join("out")).unwrap();
    assert_eq!(written.file_name().unwrap(), "demo-1.2.3+build.5.tgz");
    assert_eq!(std::fs::read(written).unwrap(), archive_bytes);

    options.version = Some("7.7.7".to_string());
    let missing = add_chart(&pulled, &client(), "demo", &options, &Silent).await;
    assert!(matches!(missing, Err(Error::NotFound(_))));
    let unknown = add_chart(
        &pulled,
        &client(),
        "nope",
        &ChartOptions {
            version: None,
            ..options
        },
        &Silent,
    )
    .await;
    assert!(matches!(unknown, Err(Error::NotFound(_))));
}

#[tokio::test]
async fn file_survives_download_then_save_load_and_extract() {
    let dir = tempfile::tempdir().unwrap();
    let content = filler(11, 300_000);
    let local = dir.path().join("rootfs.img");
    std::fs::write(&local, &content).unwrap();

    let source = new_store(dir.path(), "source");
    let added = add_file(
        &source,
        &client(),
        local.to_str().unwrap(),
        &FileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(added.name, "rootfs.img");
    assert_eq!(added.size, content.len() as u64);
    let server = start(serve::files::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let options = FileOptions {
        plain_http: true,
        ..FileOptions::default()
    };
    let fetched = add_file(&pulled, &client(), &server.url("/rootfs.img"), &options)
        .await
        .unwrap();
    assert_eq!(fetched.digest, added.digest);
    assert_verified(&pulled);

    let renamed = FileOptions {
        name: Some("disk.raw".to_string()),
        ..options.clone()
    };
    add_file(&pulled, &client(), &server.url("/rootfs.img"), &renamed)
        .await
        .unwrap();

    let loaded = save_and_load(&pulled, dir.path(), "loaded");
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&pulled));
    for name in ["rootfs.img", "disk.raw"] {
        let written = extract(&loaded, name, &dir.path().join("out")).unwrap();
        assert_eq!(std::fs::read(written).unwrap(), content);
    }

    let refused = add_file(
        &pulled,
        &client(),
        &server.url("/rootfs.img"),
        &FileOptions::default(),
    )
    .await;
    assert!(matches!(refused, Err(Error::InvalidUrl { .. })));
    let absent = add_file(&pulled, &client(), &server.url("/nothing"), &options).await;
    assert!(matches!(absent, Err(Error::Status { status: 404, .. })));
}

#[tokio::test]
async fn sync_adds_everything_once_and_fetches_nothing_again_the_second_time() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, SOURCE_IMAGE, 12);
    put_chart(&source, &demo_chart("1.2.3"));
    std::fs::write(dir.path().join("notes.txt"), b"local notes").unwrap();
    std::fs::write(dir.path().join("payload.bin"), filler(13, 50_000)).unwrap();
    add_file(
        &source,
        &client(),
        dir.path().join("payload.bin").to_str().unwrap(),
        &FileOptions::default(),
    )
    .await
    .unwrap();
    let registry = start(serve::registry::router(source.clone())).await;
    let files = start(serve::files::router(source.clone())).await;

    let manifest = ContentManifest::parse(&format!(
        r#"
apiVersion: enclave.wrkode.dev/v1alpha1
kind: ContentManifest
spec:
  images:
    - ref: {registry}/team/demo:1.0
      platforms: [linux/amd64]
      plainHttp: true
  charts:
    - name: demo
      repo: oci://{registry}
      version: 1.2.3
      plainHttp: true
  files:
    - url: {files}/payload.bin
      plainHttp: true
    - path: notes.txt
      name: site-notes.txt
"#,
        registry = registry.host(),
        files = files.url(""),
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
    assert_eq!(first.added.len(), 4, "{:?}", first.added);
    assert!(first.present.is_empty());
    assert_verified(&target);
    let after_first = entry_digests(&target);

    // With both servers gone, a second run can only succeed by not fetching anything. Looking
    // for new signatures and referrers fails, and is reported once for the image and once for
    // the chart, without failing either.
    drop(registry);
    drop(files);
    let recorder = Recorder::default();
    let second = sync(
        &target,
        &client(),
        &manifest,
        dir.path(),
        helm,
        None,
        &recorder,
    )
    .await
    .unwrap();
    assert!(second.failed.is_empty(), "{:?}", second.failed);
    let warnings: Vec<String> = recorder
        .lines
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.starts_with("warning:"))
        .cloned()
        .collect();
    // Items run together, so the two warnings may come in either order.
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("could not look for new signatures or referrers")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.starts_with("warning: demo:1.2.3: could not list the referrers of")),
        "{warnings:?}"
    );
    assert!(second.added.is_empty(), "{:?}", second.added);
    assert_eq!(second.present.len(), 4);
    assert_eq!(entry_digests(&target), after_first);
}

#[tokio::test]
async fn sync_reports_a_failing_item_and_still_adds_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, SOURCE_IMAGE, 14);
    let registry = start(serve::registry::router(source)).await;
    let manifest = ContentManifest::parse(&format!(
        r#"
apiVersion: enclave.wrkode.dev/v1alpha1
kind: ContentManifest
spec:
  images:
    - ref: {registry}/team/absent:1.0
      plainHttp: true
    - ref: {registry}/team/demo:1.0
      plainHttp: true
"#,
        registry = registry.host(),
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
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.added.len(), 1);
    assert_verified(&target);
}

#[tokio::test]
async fn removing_an_image_leaves_a_store_that_still_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_image(&source, SOURCE_IMAGE, 15);
    put_signature(
        &source,
        "registry.example.test/team/demo",
        &fixture.index.digest,
    );
    put_chart(&source, &demo_chart("1.2.3"));
    let before_chart_only = {
        let only_chart = new_store(dir.path(), "only-chart");
        put_chart(&only_chart, &demo_chart("1.2.3"));
        blob_names(&only_chart)
    };

    let (removed, gc) = source.remove(SOURCE_IMAGE).unwrap();
    assert_eq!(removed.len(), 2);
    assert!(gc.removed > 0);
    assert_eq!(blob_names(&source), before_chart_only);
    assert_verified(&source);
}

#[tokio::test]
async fn a_single_platform_image_of_the_wrong_platform_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_image(&source, SOURCE_IMAGE, 16);
    let server = start(serve::registry::router(source)).await;
    let pulled = new_store(dir.path(), "pulled");

    let reference = local_ref(&server, &format!("team/demo@{}", fixture.amd64.digest));
    let options = ImageOptions {
        platforms: vec![Platform::parse("linux/arm64").unwrap()],
        ..plain_http()
    };
    let err = add_image(&pulled, &client(), &reference, &options, &Silent)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("linux/amd64"), "{err}");
    assert!(pulled.entries().unwrap().is_empty());
    assert!(blob_names(&pulled).is_empty());
}

#[tokio::test]
async fn a_platform_filter_keeps_every_attestation_and_drops_only_the_other_platform() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_attested_image(&source, SOURCE_IMAGE, 17);
    let server = start(serve::registry::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let reference = local_ref(&server, "team/demo:1.0");
    let arm_only = ImageOptions {
        platforms: vec![Platform::parse("linux/arm64").unwrap()],
        ..plain_http()
    };
    let outcome = add_image(&pulled, &client(), &reference, &arm_only, &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.digest, fixture.image.index.digest);

    // The index, the arm64 image and the attestations of both platforms, with their blobs.
    let mut expected = manifest_blobs(&source, &fixture.image.arm64);
    expected.extend(manifest_blobs(&source, &fixture.arm64_attestation));
    expected.extend(manifest_blobs(&source, &fixture.amd64_attestation));
    expected.insert(fixture.image.index.digest.hex().to_string());
    assert_eq!(blob_names(&pulled), expected);
    assert_verified(&pulled);

    // Of the amd64 image itself nothing is stored: not its manifest, config or own layer.
    let amd64_only: Vec<String> = manifest_blobs(&source, &fixture.image.amd64)
        .difference(&expected)
        .cloned()
        .collect();
    assert_eq!(amd64_only.len(), 3, "{amd64_only:?}");

    // Attestations are kept for the clients that fetch them, and are not platforms.
    let entry = pulled.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(pulled.platforms(&entry), vec!["linux/arm64"]);

    let mirror = start(serve::registry::router(pulled.clone())).await;
    let http = reqwest::Client::new();
    for (manifest, status) in [
        (&fixture.image.arm64, 200),
        (&fixture.arm64_attestation, 200),
        (&fixture.amd64_attestation, 200),
        (&fixture.image.amd64, 404),
    ] {
        let url = mirror.url(&format!("/v2/team/demo/manifests/{}", manifest.digest));
        let answer = http.get(url).send().await.unwrap().status().as_u16();
        assert_eq!(answer, status, "{}", manifest.digest);
    }
    for hex in &amd64_only {
        let url = mirror.url(&format!("/v2/team/demo/blobs/sha256:{hex}"));
        assert_eq!(http.get(url).send().await.unwrap().status().as_u16(), 404);
    }

    let loaded = save_and_load(&pulled, dir.path(), "loaded");
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&pulled));
    assert_eq!(blob_names(&loaded), expected);

    let (_, gc) = loaded.remove(&reference.canonical()).unwrap();
    assert_eq!(gc.removed, expected.len());
    assert!(blob_names(&loaded).is_empty());
}

async fn fetch_json(http: &reqwest::Client, url: String) -> serde_json::Value {
    let response = http.get(&url).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200, "{url}");
    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap()
}

// A strict client resolves the index, then fetches the manifest of its platform and of every
// entry that names no concrete platform, with all their blobs, and fails on any 404.
#[tokio::test]
async fn a_client_that_fetches_every_platformless_entry_finds_all_of_them() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_attested_image(&source, SOURCE_IMAGE, 20);
    let server = start(serve::registry::router(source)).await;

    let pulled = new_store(dir.path(), "pulled");
    let options = ImageOptions {
        platforms: vec![Platform::parse("linux/amd64").unwrap()],
        ..plain_http()
    };
    add_image(
        &pulled,
        &client(),
        &local_ref(&server, "team/demo:1.0"),
        &options,
        &Silent,
    )
    .await
    .unwrap();
    let loaded = save_and_load(&pulled, dir.path(), "loaded");
    let mirror = start(serve::registry::router(loaded)).await;

    let http = reqwest::Client::new();
    let index = fetch_json(&http, mirror.url("/v2/team/demo/manifests/1.0")).await;
    let mut manifests = 0;
    let mut blobs = 0;
    for entry in index["manifests"].as_array().unwrap() {
        let architecture = entry["platform"]["architecture"]
            .as_str()
            .unwrap_or("unknown");
        if architecture != "amd64" && architecture != "unknown" {
            continue;
        }
        let digest = entry["digest"].as_str().unwrap();
        let manifest = fetch_json(
            &http,
            mirror.url(&format!("/v2/team/demo/manifests/{digest}")),
        )
        .await;
        manifests += 1;
        let layers = manifest["layers"].as_array().unwrap().iter();
        for blob in std::iter::once(&manifest["config"]).chain(layers) {
            let url = mirror.url(&format!(
                "/v2/team/demo/blobs/{}",
                blob["digest"].as_str().unwrap()
            ));
            let response = http.get(&url).send().await.unwrap();
            assert_eq!(response.status().as_u16(), 200, "{url}");
            let body = response.bytes().await.unwrap();
            assert_eq!(body.len() as u64, blob["size"].as_u64().unwrap(), "{url}");
            blobs += 1;
        }
    }
    // The amd64 image and both attestations; three blobs for the image, two per attestation.
    assert_eq!((manifests, blobs), (3, 7));
}

#[tokio::test]
async fn attestations_alone_do_not_satisfy_a_filter_nobody_publishes() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_attested_image(&source, SOURCE_IMAGE, 21);
    let server = start(serve::registry::router(source)).await;
    let pulled = new_store(dir.path(), "pulled");
    let options = ImageOptions {
        platforms: vec![Platform::parse("linux/riscv64").unwrap()],
        ..plain_http()
    };
    let err = add_image(
        &pulled,
        &client(),
        &local_ref(&server, "team/demo:1.0"),
        &options,
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("available: linux/amd64, linux/arm64"),
        "{err}"
    );
    assert!(pulled.entries().unwrap().is_empty());
    assert!(blob_names(&pulled).is_empty());
}

#[tokio::test]
async fn without_a_filter_every_attestation_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_attested_image(&source, SOURCE_IMAGE, 18);
    let server = start(serve::registry::router(source.clone())).await;
    let pulled = new_store(dir.path(), "pulled");
    let reference = local_ref(&server, "team/demo:1.0");
    add_image(&pulled, &client(), &reference, &plain_http(), &Silent)
        .await
        .unwrap();

    assert_eq!(blob_names(&pulled), blob_names(&source));
    assert!(pulled.has_blob(&fixture.amd64_attestation.digest));
    let entry = pulled.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(pulled.platforms(&entry), vec!["linux/amd64", "linux/arm64"]);
    assert_verified(&pulled);
}

// The store is built for other machines, so the architecture it runs on must not matter:
// an image for the other architecture is stored, served and filtered like any other.
#[tokio::test]
async fn an_image_for_another_architecture_than_the_host_is_handled_alike() {
    let foreign = match std::env::consts::ARCH {
        "aarch64" => "linux/amd64",
        _ => "linux/arm64",
    };
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    let fixture = put_image(&source, SOURCE_IMAGE, 19);
    let foreign_manifest = if foreign == "linux/amd64" {
        &fixture.amd64
    } else {
        &fixture.arm64
    };
    let server = start(serve::registry::router(source.clone())).await;

    // Unfiltered, every platform is kept, whichever one the host happens to be.
    let everything = new_store(dir.path(), "everything");
    let reference = local_ref(&server, "team/demo:1.0");
    add_image(&everything, &client(), &reference, &plain_http(), &Silent)
        .await
        .unwrap();
    let entry = everything.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(
        everything.platforms(&entry),
        vec!["linux/amd64", "linux/arm64"]
    );

    // Filtered to the architecture this host is not, only that one is kept and served.
    let only_foreign = new_store(dir.path(), "only-foreign");
    let options = ImageOptions {
        platforms: vec![Platform::parse(foreign).unwrap()],
        ..plain_http()
    };
    add_image(&only_foreign, &client(), &reference, &options, &Silent)
        .await
        .unwrap();
    let entry = only_foreign.find(&reference.canonical()).unwrap().unwrap();
    assert_eq!(only_foreign.platforms(&entry), vec![foreign]);
    assert!(only_foreign.has_blob(&foreign_manifest.digest));
    assert_verified(&only_foreign);

    let mirror = start(serve::registry::router(only_foreign.clone())).await;
    let url = mirror.url(&format!(
        "/v2/team/demo/manifests/{}",
        foreign_manifest.digest
    ));
    let served = reqwest::get(url).await.unwrap();
    assert_eq!(served.status().as_u16(), 200);
    let body = served.bytes().await.unwrap();
    assert_eq!(enclave::digest::Digest::of(&body), foreign_manifest.digest);
}
