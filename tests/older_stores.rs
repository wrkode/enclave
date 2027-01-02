//! Stores and archives written by earlier releases, kept under `tests/fixtures/stores/<version>`
//! and made by `hack/store-fixture.sh`, still work: they are listed, checked, served,
//! extracted, changed and loaded the way a store written by this release is.
//! docs/compatibility.md says why.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::start;
use enclave::serve;
use enclave::store::Store;
use serde_json::Value;

const REGISTRY: &str = "127.0.0.1:5077";

struct Fixture {
    version: String,
    dir: PathBuf,
}

impl Fixture {
    fn archive(&self) -> PathBuf {
        self.dir.join("store.tar.zst")
    }

    fn key(&self) -> PathBuf {
        self.dir.join("cosign.pub")
    }

    // A copy of the fixture's store, so that no test changes the fixture.
    fn store(&self, into: &Path) -> PathBuf {
        let store = into.join(format!("store-{}", self.version));
        copy_dir(&self.dir.join("store"), &store);
        store
    }
}

fn fixtures() -> Vec<Fixture> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/stores");
    let mut fixtures: Vec<Fixture> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("store").is_dir())
        .map(|dir| Fixture {
            version: dir.file_name().unwrap().to_string_lossy().into_owned(),
            dir,
        })
        .collect();
    fixtures.sort_by(|a, b| a.version.cmp(&b.version));
    assert!(fixtures.len() >= 3, "the store fixtures are missing");
    fixtures
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn enclave(store: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_enclave"))
        .arg("--store")
        .arg(store)
        .args(args)
        .env_remove("ENCLAVE_STORE")
        .env_remove("ENCLAVE_POLICY")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "enclave {args:?} failed on {}: {}",
        store.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn listing(store: &Path) -> Vec<Value> {
    let output = enclave(store, &["list", "-o", "json"]);
    serde_json::from_slice::<Value>(&output.stdout)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn row<'a>(listing: &'a [Value], name: &str) -> &'a Value {
    listing
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("{name} is not listed: {listing:?}"))
}

fn digests(store: &Path) -> BTreeMap<String, String> {
    Store::open_existing(store)
        .unwrap()
        .entries()
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.descriptor.digest.to_string()))
        .collect()
}

fn assert_sound(store: &Path) {
    let report = stdout(&enclave(store, &["verify"]));
    assert!(
        report.contains(" 0 unreferenced blob(s), 0 problem(s)"),
        "{}: {report}",
        store.display()
    );
}

#[test]
fn stores_are_listed_with_what_they_hold() {
    let dir = tempfile::tempdir().unwrap();
    for fixture in fixtures() {
        let store = fixture.store(dir.path());
        let listing = listing(&store);
        let multi = row(&listing, &format!("{REGISTRY}/fixture/multi:1.0"));
        assert_eq!(multi["kind"], "image", "{}", fixture.version);
        assert_eq!(multi["platforms"], serde_json::json!(["linux/arm64"]));
        assert_eq!(multi["referrers"], 1);
        let app = row(&listing, &format!("{REGISTRY}/fixture/app:1.0"));
        assert_eq!(app["kind"], "image");
        let app_digest = app["digest"].as_str().unwrap();
        let sig = format!(
            "{REGISTRY}/fixture/app:{}.sig",
            app_digest.replace(':', "-")
        );
        assert_eq!(row(&listing, &sig)["kind"], "signature");
        let referrer = listing
            .iter()
            .find(|row| row["kind"] == "referrer")
            .unwrap();
        assert_eq!(referrer["subject"], multi["digest"]);
        assert_eq!(row(&listing, "registry-chart:1.0.0")["kind"], "chart");
        assert_eq!(row(&listing, "classic-chart:2.0.0")["kind"], "chart");
        assert_eq!(row(&listing, "hello.txt")["kind"], "file");
        assert_eq!(listing.len(), 7, "{}: {listing:?}", fixture.version);
    }
}

#[test]
fn stores_verify_and_satisfy_a_policy() {
    let dir = tempfile::tempdir().unwrap();
    for fixture in fixtures() {
        let store = fixture.store(dir.path());
        assert_sound(&store);

        let policy = dir.path().join(format!("policy-{}.yaml", fixture.version));
        fs::write(
            &policy,
            format!(
                "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: VerificationPolicy\nspec:\n  images:\n    - match: \"{REGISTRY}/fixture/*\"\n      keys: [{}]\n",
                fixture.key().display()
            ),
        )
        .unwrap();
        let report = stdout(&enclave(
            &store,
            &["verify", "--policy", policy.to_str().unwrap()],
        ));
        // The index is signed with a bundle referrer, the single image under its `.sig` tag.
        for image in ["multi", "app"] {
            assert!(
                report.contains(&format!(
                    "verified {REGISTRY}/fixture/{image}:1.0: signed with the key"
                )),
                "{}: {report}",
                fixture.version
            );
        }
    }
}

#[tokio::test]
async fn stores_are_served() {
    let dir = tempfile::tempdir().unwrap();
    let http = reqwest::Client::new();
    for fixture in fixtures() {
        let root = fixture.store(dir.path());
        let store = Store::open_existing(&root).unwrap();
        let entries = digests(&root);
        let multi = &entries[&format!("{REGISTRY}/fixture/multi:1.0")];
        let app = &entries[&format!("{REGISTRY}/fixture/app:1.0")];

        let registry = start(serve::registry::router(store.clone())).await;
        let get = |path: String| {
            let request = http
                .get(registry.url(&path))
                .header(
                    "accept",
                    "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
                )
                .send();
            async move { request.await.unwrap() }
        };
        let index = get("/v2/fixture/multi/manifests/1.0".to_string()).await;
        assert_eq!(index.status(), 200, "{}", fixture.version);
        assert_eq!(index.headers()["docker-content-digest"], multi.as_str());
        let index: Value = serde_json::from_slice(&index.bytes().await.unwrap()).unwrap();
        let mut kept = 0;
        for child in index["manifests"].as_array().unwrap() {
            let arch = child["platform"]["architecture"].as_str().unwrap();
            let digest = child["digest"].as_str().unwrap();
            let status = get(format!("/v2/fixture/multi/manifests/{digest}"))
                .await
                .status();
            // Only the platform the image was added with is in the store.
            if arch == "arm64" {
                assert_eq!(status, 200);
                kept += 1;
            } else {
                assert_eq!(status, 404);
            }
        }
        assert_eq!(kept, 1);
        let referrers = get(format!("/v2/fixture/multi/referrers/{multi}"))
            .await
            .bytes()
            .await
            .unwrap();
        let referrers: Value = serde_json::from_slice(&referrers).unwrap();
        assert_eq!(referrers["manifests"].as_array().unwrap().len(), 1);
        let sig = format!("/v2/fixture/app/manifests/{}.sig", app.replace(':', "-"));
        assert_eq!(get(sig).await.status(), 200);
        for path in [
            "/v2/fixture/app/manifests/1.0",
            "/v2/registry-chart/manifests/1.0.0",
            "/v2/classic-chart/manifests/2.0.0",
            "/v2/files/hello.txt/manifests/latest",
        ] {
            assert_eq!(get(path.to_string()).await.status(), 200, "{path}");
        }

        let files = start(serve::files::router(store)).await;
        let text = |path: &str| {
            let request = http.get(files.url(path)).send();
            async move {
                let response = request.await.unwrap();
                assert_eq!(response.status(), 200);
                response.text().await.unwrap()
            }
        };
        let index = text("/index.yaml").await;
        assert!(index.contains("classic-chart"), "{index}");
        assert!(index.contains("registry-chart"), "{index}");
        assert_eq!(
            text("/hello.txt").await,
            format!("hello from enclave {}\n", fixture.version)
        );
        let chart = http
            .get(files.url("/classic-chart-2.0.0.tgz"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(&chart[..2], &[0x1f, 0x8b], "a chart is a gzip archive");
    }
}

#[test]
fn files_charts_and_images_are_extracted() {
    let dir = tempfile::tempdir().unwrap();
    for fixture in fixtures() {
        let store = fixture.store(dir.path());
        let out = dir.path().join(format!("out-{}", fixture.version));
        let out_str = out.to_str().unwrap();
        enclave(&store, &["extract", "hello.txt", "-o", out_str]);
        assert_eq!(
            fs::read_to_string(out.join("hello.txt")).unwrap(),
            format!("hello from enclave {}\n", fixture.version)
        );
        enclave(&store, &["extract", "registry-chart:1.0.0", "-o", out_str]);
        let chart = fs::read(out.join("registry-chart-1.0.0.tgz")).unwrap();
        assert_eq!(&chart[..2], &[0x1f, 0x8b]);

        let rootfs = out.join("rootfs");
        enclave(
            &store,
            &[
                "extract",
                &format!("{REGISTRY}/fixture/multi:1.0"),
                "-o",
                rootfs.to_str().unwrap(),
            ],
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("arm64.txt")).unwrap(),
            "arm64\n"
        );
    }
}

#[test]
fn stores_can_be_changed() {
    let dir = tempfile::tempdir().unwrap();
    let more = dir.path().join("more.txt");
    fs::write(&more, b"more\n").unwrap();
    for fixture in fixtures() {
        let store = fixture.store(dir.path());
        enclave(&store, &["add", "file", more.to_str().unwrap()]);
        let removed = stdout(&enclave(
            &store,
            &["remove", &format!("{REGISTRY}/fixture/app:1.0")],
        ));
        assert!(
            removed.contains(".sig"),
            "the signature goes with the image: {removed}"
        );
        assert_sound(&store);
        let listing = listing(&store);
        row(&listing, "more.txt");
        assert!(listing
            .iter()
            .all(|row| !row["name"].as_str().unwrap().contains("fixture/app")));
        assert_eq!(listing.len(), 6, "{}: {listing:?}", fixture.version);
    }
}

#[test]
fn archives_load_into_a_new_store_and_into_the_same_one() {
    let dir = tempfile::tempdir().unwrap();
    for fixture in fixtures() {
        let archive = fixture.archive();
        let archive = archive.to_str().unwrap();
        let original = fixture.dir.join("store");

        let fresh = dir.path().join(format!("fresh-{}", fixture.version));
        let loaded = stdout(&enclave(&fresh, &["load", archive]));
        assert!(loaded.contains("loaded 7 item(s)"), "{loaded}");
        assert_sound(&fresh);
        assert_eq!(digests(&fresh), digests(&original), "{}", fixture.version);

        let same = fixture.store(dir.path());
        let loaded = stdout(&enclave(&same, &["load", archive]));
        assert!(loaded.contains(": 0 blob(s) added"), "{loaded}");
        assert_sound(&same);
        assert_eq!(digests(&same), digests(&original));
    }
}
