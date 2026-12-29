//! Referrers of charts without internet: fetched with a chart from an OCI repository, filed
//! with it, served and copied under the chart's name, refreshed by sync and removed with it.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use enclave::archive;
use enclave::chart::{add_chart, ChartOptions};
use enclave::copy::{copy, CopyOptions};
use enclave::manifest::{sync, ContentManifest};
use enclave::referrers::fallback_tag;
use enclave::report::Silent;
use enclave::serve;
use enclave::store::{Entry, Kind, Store};

const SOURCE_REPOSITORY: &str = "registry.example.test/charts/demo";

// A chart published to an OCI repository with a signature attached through `subject`.
fn source(dir: &Path) -> (Store, Entry, enclave::oci::Descriptor) {
    let store = new_store(dir, "source");
    let chart = put_chart(&store, &demo_chart("1.0.0"));
    let signature = put_chart_referrer(
        &store,
        SOURCE_REPOSITORY,
        &chart,
        BUNDLE_TYPE,
        b"signature of the chart",
    );
    (store, chart, signature)
}

fn options(server: &Server) -> ChartOptions {
    let mut options = ChartOptions::new(&format!("oci://{}", server.host()));
    options.version = Some("1.0.0".to_string());
    options.plain_http = true;
    options
}

async fn listed(response: reqwest::Response) -> Vec<String> {
    assert_eq!(response.status().as_u16(), 200);
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    body["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["digest"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn a_chart_comes_with_its_referrers_and_they_are_served_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let (source, chart, signature) = source(dir.path());
    let server = start(serve::registry::router(source.clone())).await;

    let pulled = new_store(dir.path(), "pulled");
    let outcome = add_chart(&pulled, &client(), "demo", &options(&server), &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.digest, chart.descriptor.digest);
    assert_eq!(outcome.referrers, 1);
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source));
    assert_eq!(blob_names(&pulled), blob_names(&source));
    assert_verified(&pulled);
    let stored = pulled
        .entries()
        .unwrap()
        .into_iter()
        .find(|e| e.kind == Kind::Referrer)
        .unwrap();
    assert_eq!(stored.chart(), Some("demo"));
    assert_eq!(
        stored.name,
        format!("{}/demo@{}", server.host(), signature.digest)
    );
    let row = pulled
        .list()
        .unwrap()
        .into_iter()
        .find(|l| l.kind == Kind::Chart)
        .unwrap();
    assert_eq!(row.referrers, Some(1));

    // Served under the chart's name, through the API and the fallback tag alike.
    let served = start(serve::registry::router(pulled.clone())).await;
    let http = reqwest::Client::new();
    let get = |path: String| http.get(served.url(&path)).send();
    let digest = &chart.descriptor.digest;
    let api = listed(get(format!("/v2/demo/referrers/{digest}")).await.unwrap()).await;
    assert_eq!(api, vec![signature.digest.to_string()]);
    let tag = listed(
        get(format!("/v2/demo/manifests/{}", fallback_tag(digest)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(tag, api);
    let fetched = get(format!("/v2/demo/manifests/{}", signature.digest))
        .await
        .unwrap();
    assert_eq!(fetched.status().as_u16(), 200);
    let tags = get("/v2/demo/tags/list".to_string()).await.unwrap();
    let tags: serde_json::Value = serde_json::from_slice(&tags.bytes().await.unwrap()).unwrap();
    assert_eq!(tags["tags"], serde_json::json!(["1.0.0"]));

    // Kept through an archive.
    let archive_path = dir.path().join("site.tar.zst");
    archive::save(&pulled, &archive_path).unwrap();
    let loaded = new_store(dir.path(), "loaded");
    archive::load(&loaded, &archive_path).unwrap();
    assert_verified(&loaded);
    assert_eq!(entry_digests(&loaded), entry_digests(&pulled));

    // Adding the chart again finds the referrer in place.
    let again = add_chart(&pulled, &client(), "demo", &options(&server), &Silent)
        .await
        .unwrap();
    assert_eq!(again.referrers, 1);
    assert_eq!(pulled.entries().unwrap().len(), 2);
}

#[tokio::test]
async fn copying_a_chart_takes_its_referrers_to_the_chart_repository() {
    let dir = tempfile::tempdir().unwrap();
    let (source, chart, signature) = source(dir.path());
    let registry = Arc::new(PushRegistry::default());
    let target = start(push_router(registry.clone())).await;

    let options = CopyOptions {
        to: format!("{}/mirror", target.host()),
        plain_http: true,
    };
    let report = copy(&source, &client(), &options, &Silent).await.unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(
        report.pushed,
        vec![
            format!("{}/mirror/demo:1.0.0", target.host()),
            format!("{}/mirror/demo@{}", target.host(), signature.digest),
        ]
    );
    {
        let manifests = registry.manifests.lock().unwrap();
        let key = (
            "mirror/demo".to_string(),
            fallback_tag(&chart.descriptor.digest),
        );
        let (_, bytes) = manifests.get(&key).expect("the fallback tag exists");
        let index: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(index["manifests"][0]["digest"], signature.digest.as_str());
    }

    // And a chart pulled from there brings the signature along.
    let pulled = new_store(dir.path(), "pulled");
    let mut options = ChartOptions::new(&format!("oci://{}/mirror", target.host()));
    options.version = Some("1.0.0".to_string());
    options.plain_http = true;
    let outcome = add_chart(&pulled, &client(), "demo", &options, &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.referrers, 1);
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source));
    assert_verified(&pulled);
}

fn sync_manifest(server: &Server, signatures: bool) -> ContentManifest {
    ContentManifest::parse(&format!(
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec:\n  charts:\n    \
         - name: demo\n      repo: oci://{}\n      version: 1.0.0\n      plainHttp: true\n      \
         signatures: {signatures}\n",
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
async fn sync_picks_up_referrers_published_after_the_chart_was_added() {
    let dir = tempfile::tempdir().unwrap();
    let (source, chart, _) = source(dir.path());
    let server = start(serve::registry::router(source.clone())).await;
    let manifest = sync_manifest(&server, true);
    let pulled = new_store(dir.path(), "pulled");
    sync_with(&pulled, &manifest, &Recorder::default()).await;
    assert_eq!(referrer_digests(&pulled).len(), 1);

    let later = put_chart_referrer(&source, SOURCE_REPOSITORY, &chart, SBOM_TYPE, b"later");
    let recorder = Recorder::default();
    sync_with(&pulled, &manifest, &recorder).await;
    let text = recorder.text();
    assert!(
        text.contains("demo:1.0.0: 1 new referrer(s) stored"),
        "{text}"
    );
    assert!(referrer_digests(&pulled).contains(later.digest.as_str()));
    assert_eq!(referrer_digests(&pulled), referrer_digests(&source));
    assert_verified(&pulled);

    // Nothing new the third time, so nothing is said about it.
    let recorder = Recorder::default();
    sync_with(&pulled, &manifest, &recorder).await;
    assert!(!recorder.text().contains("stored"), "{}", recorder.text());
}

#[tokio::test]
async fn signatures_false_skips_the_referrers_of_a_chart() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _, _) = source(dir.path());
    let server = start(serve::registry::router(source.clone())).await;
    let manifest = sync_manifest(&server, false);
    let pulled = new_store(dir.path(), "pulled");
    sync_with(&pulled, &manifest, &Recorder::default()).await;
    assert!(referrer_digests(&pulled).is_empty());

    // A stored chart is not asked about either: with the source gone, nothing is reported.
    drop(server);
    let recorder = Recorder::default();
    sync_with(&pulled, &manifest, &recorder).await;
    assert!(recorder.text().is_empty(), "{}", recorder.text());
}

#[tokio::test]
async fn removing_the_chart_or_replacing_its_version_drops_its_referrers() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _, _) = source(dir.path());
    let server = start(serve::registry::router(source.clone())).await;
    let pulled = new_store(dir.path(), "pulled");
    add_chart(&pulled, &client(), "demo", &options(&server), &Silent)
        .await
        .unwrap();

    // The same version published again with other content, which nobody has signed.
    let replacement = put_chart(
        &source,
        &package_chart(&[
            (
                "demo/Chart.yaml",
                "apiVersion: v2\nname: demo\nversion: 1.0.0\n",
            ),
            ("demo/values.yaml", "replicas: 3\n"),
        ]),
    );
    let outcome = add_chart(&pulled, &client(), "demo", &options(&server), &Silent)
        .await
        .unwrap();
    assert_eq!(outcome.digest, replacement.descriptor.digest);
    assert_eq!(outcome.referrers, 0);
    assert!(referrer_digests(&pulled).is_empty());

    let (removed, _) = pulled.remove("demo:1.0.0").unwrap();
    assert_eq!(removed, vec!["demo:1.0.0".to_string()]);
    assert!(blob_names(&pulled).is_empty(), "{:?}", blob_names(&pulled));
}
