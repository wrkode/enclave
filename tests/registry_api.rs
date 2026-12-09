//! The registry server seen over HTTP, with a plain HTTP client standing in for a container runtime.

mod common;

use common::*;
use enclave::digest::Digest;
use enclave::oci::{MEDIA_HELM_CONFIG, MEDIA_OCI_INDEX, MEDIA_OCI_MANIFEST};
use enclave::serve;
use enclave::store::Store;
use reqwest::{Method, StatusCode};

struct Setup {
    _dir: tempfile::TempDir,
    store: Store,
    server: Server,
    image: ImageFixture,
    http: reqwest::Client,
}

async fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let image = put_image(&store, "docker.io/library/busybox:1.36", 21);
    put_image(&store, "registry.k8s.io/pause:3.10", 22);
    put_chart(&store, &demo_chart("1.2.3"));
    let server = start(serve::registry::router(store.clone())).await;
    Setup {
        _dir: dir,
        store,
        server,
        image,
        http: reqwest::Client::new(),
    }
}

fn header(response: &reqwest::Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

async fn error_code(response: reqwest::Response) -> String {
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    body["errors"][0]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[tokio::test]
async fn the_base_endpoint_announces_the_api() {
    let s = setup().await;
    let response = s.http.get(s.server.url("/v2/")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, "docker-distribution-api-version"),
        "registry/2.0"
    );
}

#[tokio::test]
async fn an_image_is_served_under_its_path_without_the_registry_host() {
    let s = setup().await;
    for path in [
        "/v2/library/busybox/manifests/1.36",
        "/v2/library/busybox/manifests/1.36?ns=docker.io",
        "/v2/docker.io/library/busybox/manifests/1.36",
    ] {
        let response = s.http.get(s.server.url(path)).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(header(&response, "content-type"), MEDIA_OCI_INDEX);
        assert_eq!(
            header(&response, "docker-content-digest"),
            s.image.index.digest.as_str()
        );
        let body = response.bytes().await.unwrap();
        assert_eq!(Digest::of(&body), s.image.index.digest);
    }
    let pause = s
        .http
        .get(s.server.url("/v2/pause/manifests/3.10"))
        .send()
        .await
        .unwrap();
    assert_eq!(pause.status(), StatusCode::OK);
}

#[tokio::test]
async fn manifests_are_served_by_digest_within_their_repository_only() {
    let s = setup().await;
    let by_digest = format!("/v2/library/busybox/manifests/{}", s.image.amd64.digest);
    let response = s.http.get(s.server.url(&by_digest)).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, "content-type"), MEDIA_OCI_MANIFEST);
    assert_eq!(
        Digest::of(&response.bytes().await.unwrap()),
        s.image.amd64.digest
    );

    let elsewhere = format!("/v2/pause/manifests/{}", s.image.amd64.digest);
    let response = s.http.get(s.server.url(&elsewhere)).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(error_code(response).await, "MANIFEST_UNKNOWN");
}

#[tokio::test]
async fn head_returns_the_headers_without_a_body() {
    let s = setup().await;
    let response = s
        .http
        .head(s.server.url("/v2/library/busybox/manifests/1.36"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, "content-length"),
        s.image.index.size.to_string()
    );
    assert_eq!(
        header(&response, "docker-content-digest"),
        s.image.index.digest.as_str()
    );
    assert!(response.bytes().await.unwrap().is_empty());

    let layer = Digest::of(&filler(21, LAYER_LEN));
    let response = s
        .http
        .head(s.server.url(&format!("/v2/library/busybox/blobs/{layer}")))
        .send()
        .await
        .unwrap();
    assert_eq!(header(&response, "content-length"), LAYER_LEN.to_string());
    assert_eq!(header(&response, "accept-ranges"), "bytes");
}

#[tokio::test]
async fn blobs_support_byte_ranges() {
    let s = setup().await;
    let content = filler(21, LAYER_LEN);
    let url = s.server.url(&format!(
        "/v2/library/busybox/blobs/{}",
        Digest::of(&content)
    ));

    let whole = s.http.get(&url).send().await.unwrap();
    assert_eq!(whole.status(), StatusCode::OK);
    assert_eq!(whole.bytes().await.unwrap().as_ref(), content.as_slice());

    let cases: [(&str, std::ops::Range<usize>); 3] = [
        ("bytes=100-199", 100..200),
        ("bytes=199990-", 199_990..LAYER_LEN),
        ("bytes=-16", LAYER_LEN - 16..LAYER_LEN),
    ];
    for (range, expected) in cases {
        let response = s
            .http
            .get(&url)
            .header("Range", range)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(
            header(&response, "content-range"),
            format!("bytes {}-{}/{LAYER_LEN}", expected.start, expected.end - 1)
        );
        assert_eq!(
            header(&response, "content-length"),
            expected.len().to_string()
        );
        assert_eq!(response.bytes().await.unwrap().as_ref(), &content[expected]);
    }

    let beyond = s
        .http
        .get(&url)
        .header("Range", "bytes=200000-")
        .send()
        .await
        .unwrap();
    assert_eq!(beyond.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        header(&beyond, "content-range"),
        format!("bytes */{LAYER_LEN}")
    );
}

#[tokio::test]
async fn tags_and_catalog_list_what_the_store_holds() {
    let s = setup().await;
    put_image(&s.store, "docker.io/library/busybox:1.37", 23);

    let tags: serde_json::Value = serde_json::from_slice(
        &s.http
            .get(s.server.url("/v2/library/busybox/tags/list"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        tags,
        serde_json::json!({"name": "library/busybox", "tags": ["1.36", "1.37"]})
    );

    let catalog: serde_json::Value = serde_json::from_slice(
        &s.http
            .get(s.server.url("/v2/_catalog"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        catalog,
        serde_json::json!({"repositories": ["demo", "library/busybox", "pause"]})
    );
}

#[tokio::test]
async fn a_chart_is_served_as_an_oci_artifact_under_its_name() {
    let s = setup().await;
    let response = s
        .http
        .get(s.server.url("/v2/demo/manifests/1.2.3"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, "content-type"), MEDIA_OCI_MANIFEST);
    let manifest: serde_json::Value =
        serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(manifest["config"]["mediaType"], MEDIA_HELM_CONFIG);

    let layer = manifest["layers"][0]["digest"].as_str().unwrap();
    let blob = s
        .http
        .get(s.server.url(&format!("/v2/demo/blobs/{layer}")))
        .send()
        .await
        .unwrap();
    assert_eq!(
        blob.bytes().await.unwrap().as_ref(),
        demo_chart("1.2.3").as_slice()
    );
}

#[tokio::test]
async fn every_write_method_is_refused_and_changes_nothing() {
    let s = setup().await;
    let index_before = s.store.index_bytes().unwrap();
    let blobs_before = blob_names(&s.store);
    let digest = &s.image.index.digest;
    let attempts = [
        (
            Method::POST,
            "/v2/library/busybox/blobs/uploads/".to_string(),
        ),
        (
            Method::PATCH,
            "/v2/library/busybox/blobs/uploads/some-session".to_string(),
        ),
        (
            Method::PUT,
            "/v2/library/busybox/blobs/uploads/some-session?digest=sha256:00".to_string(),
        ),
        (Method::PUT, "/v2/library/busybox/manifests/9.9".to_string()),
        (
            Method::PUT,
            "/v2/new/repository/manifests/latest".to_string(),
        ),
        (
            Method::DELETE,
            "/v2/library/busybox/manifests/1.36".to_string(),
        ),
        (
            Method::DELETE,
            format!("/v2/library/busybox/manifests/{digest}"),
        ),
        (
            Method::DELETE,
            format!("/v2/library/busybox/blobs/{digest}"),
        ),
        (Method::POST, "/v2/".to_string()),
    ];
    for (method, path) in attempts {
        let response = s
            .http
            .request(method.clone(), s.server.url(&path))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path}"
        );
        assert_eq!(header(&response, "allow"), "GET, HEAD");
        assert_eq!(error_code(response).await, "UNSUPPORTED", "{method} {path}");
    }
    assert_eq!(s.store.index_bytes().unwrap(), index_before);
    assert_eq!(blob_names(&s.store), blobs_before);
}

#[tokio::test]
async fn unknown_names_tags_and_blobs_get_the_matching_error_code() {
    let s = setup().await;
    let absent = Digest::of(b"absent");
    let cases = [
        (
            "/v2/nobody/home/manifests/latest".to_string(),
            404,
            "NAME_UNKNOWN",
        ),
        ("/v2/nobody/home/tags/list".to_string(), 404, "NAME_UNKNOWN"),
        (
            "/v2/library/busybox/manifests/9.9".to_string(),
            404,
            "MANIFEST_UNKNOWN",
        ),
        (
            format!("/v2/library/busybox/manifests/{absent}"),
            404,
            "MANIFEST_UNKNOWN",
        ),
        (
            format!("/v2/library/busybox/blobs/{absent}"),
            404,
            "BLOB_UNKNOWN",
        ),
        (
            format!("/v2/nobody/home/blobs/{absent}"),
            404,
            "NAME_UNKNOWN",
        ),
        (
            "/v2/library/busybox/blobs/sha256:nothex".to_string(),
            400,
            "DIGEST_INVALID",
        ),
    ];
    for (path, status, code) in cases {
        let response = s.http.get(s.server.url(&path)).send().await.unwrap();
        assert_eq!(response.status().as_u16(), status, "{path}");
        assert_eq!(error_code(response).await, code, "{path}");
    }
}

#[tokio::test]
async fn blob_paths_cannot_reach_outside_the_blob_directory() {
    let s = setup().await;
    for path in [
        "/v2/library/busybox/blobs/../../index.json",
        "/v2/library/busybox/blobs/sha256:../../../index.json",
        "/v2/library/busybox/blobs/..%2f..%2findex.json",
        "/v2/library/busybox/manifests/..%2f..%2findex.json",
        "/v2/../index.json",
        "/index.json",
        "/blobs/sha256/",
    ] {
        let (status, body) = raw_request(s.server.addr, "GET", path).await;
        assert!(status == 400 || status == 404, "{path} answered {status}");
        assert!(
            !body.contains("imageLayoutVersion") && !body.contains("schemaVersion"),
            "{path}"
        );
    }
}
