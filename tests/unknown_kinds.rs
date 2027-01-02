//! A store or archive that holds an entry of a kind this release does not know, as a newer
//! release may write one: it is read, but never changed, and the entry is not served,
//! extracted or copied.

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use common::*;
use enclave::copy::{copy, CopyOptions};
use enclave::error::Error;
use enclave::serve;
use enclave::store::{Kind, Store};

const NEWER: &str = "site-a.bundle";
const REFUSAL: &str = "which this release of enclave does not know";

// A store with an image, a file and an entry of the kind "bundle", recorded the way a newer
// release would record it, written straight into `index.json` because this release refuses to.
fn newer_store(dir: &Path) -> (Store, ImageFixture) {
    let store = new_store(dir, "store");
    let image = put_image(&store, "registry.example.test/team/demo:1.0", 71);
    let file = put_artifact(&store, "application/vnd.wrkode.enclave.file.v1", b"hello\n");
    store.put_entry("notes.txt", Kind::File, file).unwrap();
    let bundle = put_artifact(&store, "application/vnd.example.bundle.v1", b"bundle");

    let path = store.root().join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut descriptor = serde_json::to_value(&bundle).unwrap();
    descriptor["annotations"] = serde_json::json!({
        "org.opencontainers.image.ref.name": NEWER,
        "dev.wrkode.enclave.kind": "bundle",
    });
    index["manifests"].as_array_mut().unwrap().push(descriptor);
    std::fs::write(&path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();
    (store, image)
}

fn enclave(store: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_enclave"))
        .arg("--store")
        .arg(store)
        .args(args)
        .env_remove("ENCLAVE_STORE")
        .env_remove("ENCLAVE_POLICY")
        .output()
        .unwrap()
}

// What a command must leave alone: the index and every blob file.
fn snapshot(store: &Store) -> (Vec<u8>, BTreeSet<String>) {
    (
        std::fs::read(store.root().join("index.json")).unwrap(),
        blob_names(store),
    )
}

fn assert_refused(output: &Output, remedy: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(NEWER), "{stderr}");
    assert!(stderr.contains("\"bundle\""), "{stderr}");
    assert!(stderr.contains(REFUSAL), "{stderr}");
    assert!(stderr.contains(remedy), "{stderr}");
}

#[test]
fn the_entry_is_read_with_its_recorded_kind() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = newer_store(dir.path());

    let entry = store.find(NEWER).unwrap().unwrap();
    assert_eq!(entry.kind, Kind::Unknown);
    assert_eq!(entry.kind_name(), "bundle");
    let listing = store.list().unwrap();
    let row = listing.iter().find(|l| l.name == NEWER).unwrap();
    assert_eq!(row.kind, "bundle");

    let listed = enclave(store.root(), &["list", "-o", "json"]);
    assert!(listed.status.success());
    let json: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let row = json
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == NEWER)
        .unwrap();
    assert_eq!(row["kind"], "bundle");

    let verified = enclave(store.root(), &["verify"]);
    let stdout = String::from_utf8_lossy(&verified.stdout);
    assert!(verified.status.success(), "{stdout}");
    assert!(stdout.contains("0 problem(s)"), "{stdout}");
}

#[test]
fn an_entry_without_a_kind_is_still_an_image() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    put_image(&store, "registry.example.test/team/demo:1.0", 72);
    let path = store.root().join("index.json");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("\"dev.wrkode.enclave.kind\"", "\"x-other\""),
    )
    .unwrap();

    let entry = store
        .find("registry.example.test/team/demo:1.0")
        .unwrap()
        .unwrap();
    assert_eq!(entry.kind, Kind::Image);
    store.check_writable().unwrap();
}

#[test]
fn commands_that_change_the_store_refuse_and_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (store, image) = newer_store(dir.path());
    let root = store.root().to_path_buf();
    // A blob nothing refers to, which garbage collection would delete.
    blob(&store, b"unreferenced", "application/octet-stream");
    let before = snapshot(&store);

    std::fs::write(dir.path().join("more.txt"), b"more\n").unwrap();
    std::fs::write(
        dir.path().join("site.yaml"),
        "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec:\n  files:\n    - path: more.txt\n",
    )
    .unwrap();
    let other = new_store(dir.path(), "other");
    put_image(&other, "registry.example.test/team/other:1.0", 73);
    let archive = dir.path().join("other.tar.zst");
    enclave::archive::save(&other, &archive).unwrap();

    let remedy = "change this store with that release or a later one";
    let more = dir.path().join("more.txt");
    let manifest = dir.path().join("site.yaml");
    for args in [
        vec!["add", "file", more.to_str().unwrap()],
        vec!["remove", &image.name],
        vec!["remove", NEWER],
        vec!["sync", "-f", manifest.to_str().unwrap()],
        vec!["sync", "-f", manifest.to_str().unwrap(), "--prune"],
        vec!["load", archive.to_str().unwrap()],
    ] {
        assert_refused(&enclave(&root, &args), remedy);
        assert_eq!(snapshot(&store), before, "{args:?} changed the store");
    }

    let file = put_artifact(&store, "application/vnd.wrkode.enclave.file.v1", b"more\n");
    let refused = [
        store.put_entry("more.txt", Kind::File, file).err(),
        store.remove("notes.txt").err(),
        store.retain(&BTreeSet::new()).err(),
        store.gc().err(),
        store.check_writable().err(),
        store.lock(|| {}).err(),
        Store::open_locked(&root, || {}).err(),
    ];
    for error in refused {
        assert!(
            matches!(error, Some(Error::UnknownKind { .. })),
            "{error:?}"
        );
    }
    let (index, blobs) = snapshot(&store);
    assert_eq!(index, before.0);
    assert!(blobs.is_superset(&before.1));
}

#[test]
fn an_archive_from_a_newer_release_is_refused_before_any_blob_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = newer_store(dir.path());
    let archive = dir.path().join("newer.tar.zst");
    enclave::archive::save(&store, &archive).unwrap();

    let empty = new_store(dir.path(), "empty");
    let error = enclave::archive::load(&empty, &archive).unwrap_err();
    assert!(matches!(error, Error::UnknownKind { .. }), "{error}");
    assert!(
        error
            .to_string()
            .contains("load this archive with that release or a later one"),
        "{error}"
    );
    assert!(blob_names(&empty).is_empty());
    assert!(empty.entries().unwrap().is_empty());

    let fresh = dir.path().join("fresh");
    assert_refused(
        &enclave(&fresh, &["load", archive.to_str().unwrap()]),
        "load this archive with that release or a later one",
    );
}

#[test]
fn the_entry_is_not_extracted() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = newer_store(dir.path());
    let out = dir.path().join("out");
    assert_refused(
        &enclave(
            store.root(),
            &["extract", NEWER, "-o", out.to_str().unwrap()],
        ),
        "Extract it with the release that added that kind, or a later one.",
    );
    assert!(!out.join(NEWER).exists());
}

#[tokio::test]
async fn the_entry_is_not_served() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = newer_store(dir.path());
    let bundle = store.find(NEWER).unwrap().unwrap();

    let registry = start(serve::registry::router(store.clone())).await;
    let http = reqwest::Client::new();
    let catalog = http
        .get(registry.url("/v2/_catalog"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(catalog.contains("team/demo"), "{catalog}");
    assert!(catalog.contains("files/notes.txt"), "{catalog}");
    assert!(!catalog.contains("bundle"), "{catalog}");
    let manifest = http
        .get(registry.url(&format!(
            "/v2/files/{NEWER}/manifests/{}",
            bundle.descriptor.digest
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(manifest.status(), 404);

    let files = start(serve::files::router(store.clone())).await;
    let listing = http
        .get(files.url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!listing.contains(NEWER), "{listing}");
    let file = http
        .get(files.url(&format!("/{NEWER}")))
        .send()
        .await
        .unwrap();
    assert_eq!(file.status(), 404);
}

#[tokio::test]
async fn copy_skips_the_entry_and_pushes_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = newer_store(dir.path());
    let registry = Arc::new(PushRegistry::default());
    let server = start(push_router(registry.clone())).await;

    let options = CopyOptions {
        to: server.host(),
        plain_http: true,
    };
    let recorder = Recorder::default();
    let report = copy(&store, &client(), &options, &recorder).await.unwrap();
    assert_eq!(report.skipped, vec![NEWER.to_string()]);
    assert_eq!(report.pushed.len(), 2);
    let text = recorder.text();
    assert!(
        text.contains(&format!("{NEWER}: of kind \"bundle\"")),
        "{text}"
    );
    assert!(text.contains(REFUSAL), "{text}");
    let manifests = registry.manifests.lock().unwrap();
    assert!(manifests
        .keys()
        .all(|(repository, _)| !repository.contains("bundle")));
}
