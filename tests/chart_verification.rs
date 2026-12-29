//! Chart signatures and the policy for charts without internet: the older cosign signature
//! under the `.sig` tag is fetched, filed, served, copied and removed with the chart, and a
//! policy with rules for charts decides whether a chart is recorded, when it is added, synced,
//! loaded or verified.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use enclave::archive;
use enclave::chart::{add_chart, ChartOptions};
use enclave::copy::{copy, CopyOptions};
use enclave::digest::Digest;
use enclave::manifest::{sync, ContentManifest};
use enclave::report::Silent;
use enclave::serve;
use enclave::store::{Entry, Kind, Store};
use enclave::verify::Policy;
use enclave::Error;

const SOURCE_REPOSITORY: &str = "registry.example.test/charts/demo";

fn signature_name(subject: &Digest) -> String {
    format!("demo:sha256-{}.sig", subject.hex())
}

// A chart published to an OCI repository, signed with `key` under its `.sig` tag when given.
fn source(dir: &Path, key: Option<&Key>) -> (Store, Entry) {
    let store = new_store(dir, "source");
    let chart = put_chart(&store, &demo_chart("1.0.0"));
    if let Some(key) = key {
        sign_chart(&store, key, &chart);
    }
    (store, chart)
}

fn sign_chart(store: &Store, key: &Key, chart: &Entry) {
    let subject = &chart.descriptor.digest;
    sign_as(
        store,
        key,
        subject,
        SOURCE_REPOSITORY,
        &signature_name(subject),
        Some("demo"),
    );
}

fn options(server: &Server, policy: Option<Arc<Policy>>) -> ChartOptions {
    let mut options = ChartOptions::new(&format!("oci://{}", server.host()));
    options.version = Some("1.0.0".to_string());
    options.plain_http = true;
    options.policy = policy;
    options
}

// A policy whose `spec` is `spec`, with the key `site.pub` written next to it.
fn policy(dir: &Path, key: &Key, spec: &str) -> Arc<Policy> {
    std::fs::write(dir.join("site.pub"), &key.pem).unwrap();
    Arc::new(
        Policy::parse(
            &format!(
                "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: VerificationPolicy\nspec:\n{spec}"
            ),
            dir,
        )
        .unwrap(),
    )
}

fn chart_rule(pattern: &str) -> String {
    format!("  charts:\n    - match: \"{pattern}\"\n      keys: [site.pub]\n")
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
async fn a_signed_chart_comes_with_its_signature_and_satisfies_the_policy() {
    let dir = tempfile::tempdir().unwrap();
    let site = key();
    let (source, chart) = source(dir.path(), Some(&site));
    let server = start(serve::registry::router(source.clone())).await;
    let policy = policy(dir.path(), &site, &chart_rule("demo"));

    let pulled = new_store(dir.path(), "pulled");
    let outcome = add_chart(
        &pulled,
        &client(),
        "demo",
        &options(&server, Some(policy.clone())),
        &Silent,
    )
    .await
    .unwrap();
    assert!(outcome.signature);
    assert_eq!(outcome.referrers, 0);
    assert_eq!(
        outcome.verified.as_deref(),
        Some("signed with the key site.pub")
    );
    let digest = &chart.descriptor.digest;
    assert_eq!(
        names(&pulled),
        vec![
            (Kind::Chart, "demo:1.0.0".to_string()),
            (Kind::Signature, signature_name(digest)),
        ]
    );
    let signature = pulled.find(&signature_name(digest)).unwrap().unwrap();
    assert_eq!(signature.chart(), Some("demo"));
    assert_eq!(signature.subject(), Some(digest.as_str()));
    assert_eq!(blob_names(&pulled), blob_names(&source));
    assert_verified(&pulled);

    // Served under the chart's name, where cosign looks for it.
    let served = start(serve::registry::router(pulled.clone())).await;
    let path = format!("/v2/demo/manifests/sha256-{}.sig", digest.hex());
    let response = reqwest::get(served.url(&path)).await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(
        Digest::of(&response.bytes().await.unwrap()),
        signature.descriptor.digest
    );

    // Adding the chart again finds it and its signature in place, and checks it again.
    let mut again = options(&server, Some(policy));
    again.skip_if_present = true;
    let outcome = add_chart(&pulled, &client(), "demo", &again, &Silent)
        .await
        .unwrap();
    assert!(outcome.already_present);
    assert!(!outcome.signature);
    assert!(outcome.verified.is_some());
    assert_eq!(names(&pulled).len(), 2);
}

#[tokio::test]
async fn a_chart_signed_with_another_key_or_unsigned_is_not_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let (signed, _) = source(dir.path(), Some(&key()));
    let server = start(serve::registry::router(signed)).await;
    let pulled = new_store(dir.path(), "pulled");
    let policy = policy(dir.path(), &key(), &chart_rule("demo"));
    let error = add_chart(
        &pulled,
        &client(),
        "demo",
        &options(&server, Some(policy.clone())),
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, Error::NotVerified { .. }), "{error}");
    let message = error.to_string();
    assert!(message.contains("demo:1.0.0"), "{message}");
    assert!(
        message.contains("none of the rule's keys verifies"),
        "{message}"
    );
    assert!(names(&pulled).is_empty());

    let other = tempfile::tempdir().unwrap();
    let (unsigned, _) = source(other.path(), None);
    let server = start(serve::registry::router(unsigned)).await;
    let error = add_chart(
        &pulled,
        &client(),
        "demo",
        &options(&server, Some(policy)),
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("has no signature"), "{error}");
    assert!(names(&pulled).is_empty());
}

#[tokio::test]
async fn only_a_policy_with_rules_for_charts_judges_them() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _) = source(dir.path(), None);
    let server = start(serve::registry::router(source)).await;
    let site = key();

    // Rules for images only, with unmatched refused: charts are not checked at all.
    let images_only = policy(
        dir.path(),
        &site,
        "  images:\n    - match: \"*\"\n      keys: [site.pub]\n",
    );
    let pulled = new_store(dir.path(), "images-only");
    let outcome = add_chart(
        &pulled,
        &client(),
        "demo",
        &options(&server, Some(images_only)),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(outcome.verified, None);

    // Rules for other charts: unmatched decides.
    let other = chart_rule("other");
    let refusing = policy(dir.path(), &site, &other);
    let pulled = new_store(dir.path(), "refusing");
    let error = add_chart(
        &pulled,
        &client(),
        "demo",
        &options(&server, Some(refusing)),
        &Silent,
    )
    .await
    .unwrap_err();
    assert!(error
        .to_string()
        .contains("no rule of the policy matches it"));
    assert!(names(&pulled).is_empty());

    let allowing = policy(dir.path(), &site, &format!("{other}  unmatched: allow\n"));
    let outcome = add_chart(
        &pulled,
        &client(),
        "demo",
        &options(&server, Some(allowing)),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.verified.as_deref(),
        Some("no rule matches; the policy allows it")
    );

    // A rule for images, even one matching everything, does not apply to a chart.
    let crossed = policy(
        dir.path(),
        &site,
        "  images:\n    - match: \"*\"\n      keys: [site.pub]\n  charts: []\n  unmatched: allow\n",
    );
    let pulled = new_store(dir.path(), "crossed");
    let outcome = add_chart(
        &pulled,
        &client(),
        "demo",
        &options(&server, Some(crossed)),
        &Silent,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.verified.as_deref(),
        Some("no rule matches; the policy allows it")
    );
}

#[tokio::test]
async fn a_chart_from_a_classic_repository_is_decided_on_before_it_is_fetched() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    // Nothing listens there: a refusal must come before any request.
    let mut options = ChartOptions::new("http://127.0.0.1:1/charts");
    options.plain_http = true;
    options.policy = Some(policy(dir.path(), &key(), &chart_rule("demo")));
    let error = add_chart(&store, &client(), "demo", &options, &Silent)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::NotVerified { .. }), "{error}");
    assert!(
        error.to_string().contains("carries no signatures"),
        "{error}"
    );

    // Allowed, it is fetched, and here that fails.
    options.policy = Some(policy(
        dir.path(),
        &key(),
        &format!("{}  unmatched: allow\n", chart_rule("other")),
    ));
    let error = add_chart(&store, &client(), "demo", &options, &Silent)
        .await
        .unwrap_err();
    assert!(!matches!(error, Error::NotVerified { .. }), "{error}");
}

#[tokio::test]
async fn a_policy_for_charts_cannot_be_used_without_their_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let mut options = ChartOptions::new("oci://127.0.0.1:1/charts");
    options.referrers = false;
    options.policy = Some(policy(dir.path(), &key(), &chart_rule("*")));
    let error = add_chart(&store, &client(), "demo", &options, &Silent)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cannot be skipped"), "{error}");
}

fn sync_manifest(server: &Server) -> ContentManifest {
    ContentManifest::parse(&format!(
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec:\n  charts:\n    \
         - name: demo\n      repo: oci://{}\n      version: 1.0.0\n      plainHttp: true\n",
        server.host()
    ))
    .unwrap()
}

async fn sync_with(
    store: &Store,
    manifest: &ContentManifest,
    policy: Option<Arc<Policy>>,
    out: &Recorder,
) -> enclave::manifest::SyncReport {
    sync(
        store,
        &client(),
        manifest,
        Path::new("."),
        Path::new("helm"),
        policy,
        out,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn sync_holds_a_stored_chart_to_the_policy_and_picks_up_a_later_signature() {
    let dir = tempfile::tempdir().unwrap();
    let (source, chart) = source(dir.path(), None);
    let server = start(serve::registry::router(source.clone())).await;
    let manifest = sync_manifest(&server);
    let pulled = new_store(dir.path(), "pulled");
    let first = sync_with(&pulled, &manifest, None, &Recorder::default()).await;
    assert!(first.failed.is_empty(), "{:?}", first.failed);

    // Stored before the policy applied, and unsigned: reported, and kept.
    let site = key();
    let policy = policy(dir.path(), &site, &chart_rule("demo"));
    let second = sync_with(
        &pulled,
        &manifest,
        Some(policy.clone()),
        &Recorder::default(),
    )
    .await;
    assert_eq!(second.failed.len(), 1, "{second:?}");
    assert!(
        second.failed[0].1.contains("has no signature"),
        "{:?}",
        second.failed
    );
    assert_eq!(names(&pulled).len(), 1);

    // Signed since: the next sync stores the signature and the chart passes.
    sign_chart(&source, &site, &chart);
    let recorder = Recorder::default();
    let third = sync_with(&pulled, &manifest, Some(policy.clone()), &recorder).await;
    assert!(third.failed.is_empty(), "{:?}", third.failed);
    let text = recorder.text();
    assert!(text.contains("demo:1.0.0: new signature stored"), "{text}");
    assert!(
        text.contains("demo:1.0.0: verified: signed with the key site.pub"),
        "{text}"
    );
    assert_eq!(names(&pulled).len(), 2);
    assert_verified(&pulled);

    // Without network, the stored signature is enough.
    drop(server);
    let fourth = sync_with(&pulled, &manifest, Some(policy), &Recorder::default()).await;
    assert!(fourth.failed.is_empty(), "{:?}", fourth.failed);
}

#[tokio::test]
async fn an_archive_is_loaded_only_when_its_charts_satisfy_the_policy() {
    let dir = tempfile::tempdir().unwrap();
    let site = key();
    let (source, _) = source(dir.path(), Some(&site));
    let archive_path = dir.path().join("site.tar.zst");
    archive::save(&source, &archive_path).unwrap();

    let accepted = new_store(dir.path(), "accepted");
    let report = archive::load_with_policy(
        &accepted,
        &archive_path,
        Some(&policy(dir.path(), &site, &chart_rule("demo"))),
    )
    .unwrap();
    assert_eq!(report.entries, 2);

    let refused = new_store(dir.path(), "refused");
    let error = archive::load_with_policy(
        &refused,
        &archive_path,
        Some(&policy(dir.path(), &key(), &chart_rule("demo"))),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("the archive was not loaded"), "{error}");
    assert!(error.contains("1 item(s)"), "{error}");
    assert!(error.contains("demo:1.0.0"), "{error}");
    assert!(names(&refused).is_empty());
}

#[tokio::test]
async fn copying_a_chart_takes_its_signature_along_and_removing_it_drops_the_signature() {
    let dir = tempfile::tempdir().unwrap();
    let site = key();
    let (source, chart) = source(dir.path(), Some(&site));
    let registry = Arc::new(PushRegistry::default());
    let target = start(push_router(registry.clone())).await;

    let options = CopyOptions {
        to: format!("{}/mirror", target.host()),
        plain_http: true,
    };
    let report = copy(&source, &client(), &options, &Silent).await.unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let tag = format!("sha256-{}.sig", chart.descriptor.digest.hex());
    assert!(
        report
            .pushed
            .contains(&format!("{}/mirror/demo:{tag}", target.host())),
        "{:?}",
        report.pushed
    );

    // A chart pulled from the mirror brings the signature along and passes the policy.
    let pulled = new_store(dir.path(), "pulled");
    let mut options = ChartOptions::new(&format!("oci://{}/mirror", target.host()));
    options.version = Some("1.0.0".to_string());
    options.plain_http = true;
    options.policy = Some(policy(dir.path(), &site, &chart_rule("demo")));
    let outcome = add_chart(&pulled, &client(), "demo", &options, &Silent)
        .await
        .unwrap();
    assert!(outcome.signature);
    assert!(outcome.verified.is_some());

    let (removed, _) = pulled.remove("demo:1.0.0").unwrap();
    assert_eq!(removed.len(), 2, "{removed:?}");
    assert!(names(&pulled).is_empty());
    assert!(blob_names(&pulled).is_empty(), "{:?}", blob_names(&pulled));
}
