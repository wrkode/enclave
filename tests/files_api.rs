//! The file server seen over HTTP.

mod common;

use common::*;
use enclave::file::{add_file, FileOptions};
use enclave::serve;
use reqwest::StatusCode;

struct Setup {
    dir: tempfile::TempDir,
    server: Server,
    content: Vec<u8>,
    http: reqwest::Client,
}

async fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let content = filler(31, 10_000);
    std::fs::write(dir.path().join("tool+v1.bin"), &content).unwrap();
    let store = new_store(dir.path(), "store");
    add_file(
        &store,
        &client(),
        dir.path().join("tool+v1.bin").to_str().unwrap(),
        &FileOptions::default(),
    )
    .await
    .unwrap();
    put_chart(&store, &demo_chart("1.2.3"));
    put_image(&store, "registry.example.test/team/demo:1.0", 32);
    let server = start(serve::files::router(store)).await;
    Setup {
        dir,
        server,
        content,
        http: reqwest::Client::new(),
    }
}

#[tokio::test]
async fn the_index_lists_files_and_charts_but_not_images() {
    let s = setup().await;
    let listing = s
        .http
        .get(s.server.url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let names: Vec<&str> = listing
        .lines()
        .map(|line| line.split('\t').next().unwrap())
        .collect();
    assert_eq!(names, vec!["demo-1.2.3.tgz", "tool+v1.bin"]);
    assert!(listing.contains(&format!("\t{}\tsha256:", s.content.len())));
}

#[tokio::test]
async fn a_file_is_served_by_name_with_ranges() {
    let s = setup().await;
    for path in ["/tool+v1.bin", "/tool%2Bv1.bin"] {
        let response = s.http.get(s.server.url(path)).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            s.content.as_slice()
        );
    }
    let partial = s
        .http
        .get(s.server.url("/tool+v1.bin"))
        .header("Range", "bytes=10-19")
        .send()
        .await
        .unwrap();
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.bytes().await.unwrap().as_ref(), &s.content[10..20]);

    let head = s
        .http
        .head(s.server.url("/tool+v1.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        head.headers()["content-length"].to_str().unwrap(),
        s.content.len().to_string()
    );
}

#[tokio::test]
async fn a_chart_is_served_as_a_tgz_and_listed_in_a_helm_index() {
    let s = setup().await;
    let chart = s
        .http
        .get(s.server.url("/demo-1.2.3.tgz"))
        .send()
        .await
        .unwrap();
    assert_eq!(chart.status(), StatusCode::OK);
    let bytes = chart.bytes().await.unwrap();
    assert_eq!(bytes.as_ref(), demo_chart("1.2.3").as_slice());

    let index = s
        .http
        .get(s.server.url("/index.yaml"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let index: serde_json::Value = enclave::yaml::from_str(&index).unwrap();
    let entry = &index["entries"]["demo"][0];
    assert_eq!(index["apiVersion"], "v1");
    assert_eq!(entry["version"], "1.2.3");
    assert_eq!(entry["urls"][0], "demo-1.2.3.tgz");
    assert_eq!(entry["digest"], enclave::digest::Digest::of(&bytes).hex());
}

#[tokio::test]
async fn nothing_outside_the_catalog_can_be_requested() {
    let s = setup().await;
    std::fs::write(s.dir.path().join("secret.txt"), b"outside the store").unwrap();
    for path in [
        "/../secret.txt",
        "/..%2fsecret.txt",
        "/%2e%2e/secret.txt",
        "/%2e%2e%2fsecret.txt",
        "/..",
        "/index.json",
        "/oci-layout",
        "/blobs/sha256",
        "/./index.json",
        "//index.json",
        "/tool+v1.bin/../index.json",
        "/tool+v1.bin%00",
        "/%zz",
        "/nothing-here",
    ] {
        let (status, body) = raw_request(s.server.addr, "GET", path).await;
        assert!(status == 400 || status == 404, "{path} answered {status}");
        assert!(!body.contains("outside the store"), "{path}");
        assert!(
            !body.contains("imageLayoutVersion") && !body.contains("schemaVersion"),
            "{path}"
        );
    }
}

#[tokio::test]
async fn writes_are_refused() {
    let s = setup().await;
    for method in [
        reqwest::Method::PUT,
        reqwest::Method::POST,
        reqwest::Method::DELETE,
    ] {
        let response = s
            .http
            .request(method.clone(), s.server.url("/tool+v1.bin"))
            .body("replacement")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
    }
    let still = s
        .http
        .get(s.server.url("/tool+v1.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(still.bytes().await.unwrap().as_ref(), s.content.as_slice());
}
