//! Fixtures shared by the integration tests: stores built in memory, local servers,
//! and a minimal writable registry to push to.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, Response, StatusCode};
use axum::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use enclave::credentials::Credentials;
use enclave::digest::Digest;
use enclave::oci::{
    Descriptor, Document, Index, Manifest, Platform, ANN_CHART_NAME, ANN_SUBJECT, MEDIA_OCI_INDEX,
    MEDIA_OCI_MANIFEST,
};
use enclave::registry_client::RegistryClient;
use enclave::report::Reporter;
use enclave::store::{Kind, Store};

pub const LAYER_LEN: usize = 200_000;

/// Deterministic filler, so fixtures have stable digests without a random-number crate.
pub fn filler(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

pub fn new_store(dir: &Path, name: &str) -> Store {
    Store::open(dir.join(name)).unwrap()
}

pub fn client() -> RegistryClient {
    RegistryClient::new(Credentials::anonymous()).unwrap()
}

pub fn blob(store: &Store, bytes: &[u8], media_type: &str) -> Descriptor {
    let (digest, size) = store.put_bytes(bytes, None).unwrap();
    Descriptor::new(media_type, digest, size)
}

fn platform_manifest(store: &Store, seed: u64, platform: &str) -> Descriptor {
    let platform = Platform::parse(platform).unwrap();
    let config = serde_json::json!({
        "architecture": platform.architecture,
        "os": platform.os,
        "rootfs": { "type": "layers", "diff_ids": [] }
    });
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: None,
        config: blob(
            store,
            config.to_string().as_bytes(),
            "application/vnd.oci.image.config.v1+json",
        ),
        layers: vec![
            // The first layer is the same on every platform, the second is not.
            blob(
                store,
                &filler(seed, LAYER_LEN),
                "application/vnd.oci.image.layer.v1.tar+gzip",
            ),
            blob(
                store,
                &filler(
                    seed + platform.architecture.bytes().map(u64::from).sum::<u64>(),
                    LAYER_LEN / 2,
                ),
                "application/vnd.oci.image.layer.v1.tar+gzip",
            ),
        ],
        subject: None,
        annotations: BTreeMap::new(),
    };
    let mut descriptor = blob(
        store,
        &serde_json::to_vec(&manifest).unwrap(),
        MEDIA_OCI_MANIFEST,
    );
    descriptor.platform = Some(platform);
    descriptor
}

pub struct ImageFixture {
    pub name: String,
    pub index: Descriptor,
    pub amd64: Descriptor,
    pub arm64: Descriptor,
}

/// Stores a two-platform image under `name` and returns the descriptors it is made of.
pub fn put_image(store: &Store, name: &str, seed: u64) -> ImageFixture {
    let amd64 = platform_manifest(store, seed, "linux/amd64");
    let arm64 = platform_manifest(store, seed, "linux/arm64");
    let index = Index {
        manifests: vec![amd64.clone(), arm64.clone()],
        ..Index::empty()
    };
    let index = blob(store, &serde_json::to_vec(&index).unwrap(), MEDIA_OCI_INDEX);
    store.put_entry(name, Kind::Image, index.clone()).unwrap();
    ImageFixture {
        name: name.to_string(),
        index,
        amd64,
        arm64,
    }
}

pub struct AttestedFixture {
    pub image: ImageFixture,
    pub amd64_attestation: Descriptor,
    pub arm64_attestation: Descriptor,
}

// Shaped like the build attestations image builders publish next to each platform manifest.
fn attestation_manifest(store: &Store, subject: &Descriptor) -> Descriptor {
    let config = serde_json::json!({
        "architecture": "unknown",
        "os": "unknown",
        "config": { "Labels": { "describes": subject.digest.to_string() } }
    });
    let statement = format!("{{\"subject\":[{{\"digest\":\"{}\"}}]}}", subject.digest);
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: None,
        config: blob(
            store,
            config.to_string().as_bytes(),
            "application/vnd.oci.image.config.v1+json",
        ),
        layers: vec![blob(
            store,
            statement.as_bytes(),
            "application/vnd.in-toto+json",
        )],
        subject: None,
        annotations: BTreeMap::new(),
    };
    let mut descriptor = blob(
        store,
        &serde_json::to_vec(&manifest).unwrap(),
        MEDIA_OCI_MANIFEST,
    );
    descriptor.platform = Some(Platform::parse("unknown/unknown").unwrap());
    descriptor.annotations.insert(
        "vnd.docker.reference.type".to_string(),
        "attestation-manifest".to_string(),
    );
    descriptor.annotations.insert(
        "vnd.docker.reference.digest".to_string(),
        subject.digest.to_string(),
    );
    descriptor
}

/// Stores a two-platform image whose index also lists one attestation manifest per platform.
pub fn put_attested_image(store: &Store, name: &str, seed: u64) -> AttestedFixture {
    let amd64 = platform_manifest(store, seed, "linux/amd64");
    let arm64 = platform_manifest(store, seed, "linux/arm64");
    let amd64_attestation = attestation_manifest(store, &amd64);
    let arm64_attestation = attestation_manifest(store, &arm64);
    let index = Index {
        manifests: vec![
            amd64.clone(),
            arm64.clone(),
            amd64_attestation.clone(),
            arm64_attestation.clone(),
        ],
        ..Index::empty()
    };
    let index = blob(store, &serde_json::to_vec(&index).unwrap(), MEDIA_OCI_INDEX);
    store.put_entry(name, Kind::Image, index.clone()).unwrap();
    AttestedFixture {
        image: ImageFixture {
            name: name.to_string(),
            index,
            amd64,
            arm64,
        },
        amd64_attestation,
        arm64_attestation,
    }
}

/// File names of a manifest blob and of the config and layers it lists.
pub fn manifest_blobs(store: &Store, manifest: &Descriptor) -> BTreeSet<String> {
    let mut names = BTreeSet::from([manifest.digest.hex().to_string()]);
    if let Document::Manifest(document) = store.read_document(&manifest.digest).unwrap() {
        names.insert(document.config.digest.hex().to_string());
        names.extend(document.layers.iter().map(|l| l.digest.hex().to_string()));
    }
    names
}

pub const BUNDLE_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub const SBOM_TYPE: &str = "application/vnd.example.sbom.v1+json";

/// Stores an artifact whose manifest names `subject`, the way a signature made by a recent
/// signing tool is attached to an image, and returns its descriptor.
pub fn put_referrer(
    store: &Store,
    repository: &str,
    subject: &Descriptor,
    artifact_type: &str,
    payload: &[u8],
) -> Descriptor {
    let mut layer = blob(store, payload, artifact_type);
    layer.annotations.insert(
        "org.opencontainers.image.title".to_string(),
        "payload.json".to_string(),
    );
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: Some(artifact_type.to_string()),
        config: blob(store, b"{}", "application/vnd.oci.empty.v1+json"),
        layers: vec![layer],
        subject: Some(Descriptor::new(
            &subject.media_type,
            subject.digest.clone(),
            subject.size,
        )),
        annotations: BTreeMap::from([(
            "dev.sigstore.bundle.content".to_string(),
            "dsse-envelope".to_string(),
        )]),
    };
    let mut descriptor = blob(
        store,
        &serde_json::to_vec(&manifest).unwrap(),
        MEDIA_OCI_MANIFEST,
    );
    descriptor.artifact_type = Some(artifact_type.to_string());
    descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), subject.digest.to_string());
    let name = format!("{repository}@{}", descriptor.digest);
    store
        .put_entry(&name, Kind::Referrer, descriptor.clone())
        .unwrap();
    descriptor
}

/// Stores a manifest for an artifact that names no subject, the way the parts of a referrer
/// that is an index are stored, and returns its descriptor.
pub fn put_artifact(store: &Store, artifact_type: &str, payload: &[u8]) -> Descriptor {
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: Some(artifact_type.to_string()),
        config: blob(store, b"{}", "application/vnd.oci.empty.v1+json"),
        layers: vec![blob(store, payload, artifact_type)],
        subject: None,
        annotations: BTreeMap::new(),
    };
    blob(
        store,
        &serde_json::to_vec(&manifest).unwrap(),
        MEDIA_OCI_MANIFEST,
    )
}

/// Stores a referrer of `subject` that is an index listing `children`, and returns its
/// descriptor.
pub fn put_index_referrer(
    store: &Store,
    repository: &str,
    subject: &Descriptor,
    artifact_type: &str,
    children: Vec<Descriptor>,
) -> Descriptor {
    let index = Index {
        artifact_type: Some(artifact_type.to_string()),
        manifests: children,
        subject: Some(Descriptor::new(
            &subject.media_type,
            subject.digest.clone(),
            subject.size,
        )),
        annotations: BTreeMap::from([("org.example.kind".to_string(), "per-platform".to_string())]),
        ..Index::empty()
    };
    let mut descriptor = blob(store, &serde_json::to_vec(&index).unwrap(), MEDIA_OCI_INDEX);
    descriptor.artifact_type = Some(artifact_type.to_string());
    descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), subject.digest.to_string());
    let name = format!("{repository}@{}", descriptor.digest);
    store
        .put_entry(&name, Kind::Referrer, descriptor.clone())
        .unwrap();
    descriptor
}

/// Stores a referrer of a stored chart, filed with the chart the way enclave files the
/// referrers it fetches for one, and returns its descriptor.
pub fn put_chart_referrer(
    store: &Store,
    repository: &str,
    chart: &enclave::store::Entry,
    artifact_type: &str,
    payload: &[u8],
) -> Descriptor {
    let mut descriptor = put_referrer(store, repository, &chart.descriptor, artifact_type, payload);
    descriptor.annotations.insert(
        ANN_CHART_NAME.to_string(),
        chart.chart().unwrap().to_string(),
    );
    let name = format!("{repository}@{}", descriptor.digest);
    store
        .put_entry(&name, Kind::Referrer, descriptor.clone())
        .unwrap();
    descriptor
}

/// The digests of the stored referrer entries, for comparing two stores.
pub fn referrer_digests(store: &Store) -> BTreeSet<String> {
    store
        .entries()
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == Kind::Referrer)
        .map(|e| e.descriptor.digest.to_string())
        .collect()
}

/// Stores a signature artifact for `subject` under the tag a verifier would look for.
pub fn put_signature(store: &Store, repository: &str, subject: &Digest) -> Descriptor {
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: None,
        config: blob(
            store,
            b"{\"architecture\":\"\",\"os\":\"\"}",
            "application/vnd.oci.image.config.v1+json",
        ),
        layers: vec![blob(
            store,
            format!("{{\"critical\":{{\"image\":{{\"docker-manifest-digest\":\"{subject}\"}}}}}}")
                .as_bytes(),
            "application/vnd.dev.cosign.simplesigning.v1+json",
        )],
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
    let name = format!("{repository}:sha256-{}.sig", subject.hex());
    store
        .put_entry(&name, Kind::Signature, descriptor.clone())
        .unwrap();
    descriptor
}

/// Packages files into a gzip-compressed tar, the way a chart archive is laid out.
pub fn package_chart(files: &[(&str, &str)]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(gz);
    for (path, body) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        builder
            .append_data(&mut header, path, body.as_bytes())
            .unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

pub fn demo_chart(version: &str) -> Vec<u8> {
    let chart_yaml = format!(
        "apiVersion: v2\nname: demo\ndescription: A chart for tests\ntype: application\nversion: {version}\nappVersion: \"1.0\"\n"
    );
    package_chart(&[
        ("demo/Chart.yaml", chart_yaml.as_str()),
        ("demo/values.yaml", "replicas: 1\n"),
        (
            "demo/templates/configmap.yaml",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-demo\ndata:\n  replicas: \"{{ .Values.replicas }}\"\n",
        ),
    ])
}

pub fn put_chart(store: &Store, archive: &[u8]) -> enclave::store::Entry {
    let (digest, size) = store.put_bytes(archive, None).unwrap();
    enclave::chart::store_archive(store, &digest, size)
        .unwrap()
        .0
}

pub fn blob_names(store: &Store) -> BTreeSet<String> {
    std::fs::read_dir(store.root().join("blobs/sha256"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// Name and digest of every entry, for comparing two stores.
pub fn entry_digests(store: &Store) -> BTreeMap<String, String> {
    store
        .entries()
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.descriptor.digest.to_string()))
        .collect()
}

pub fn assert_verified(store: &Store) {
    let report = store.verify().unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

/// A server on an ephemeral loopback port that stops when dropped.
pub struct Server {
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    pub fn host(&self) -> String {
        self.addr.to_string()
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn start(router: Router) -> Server {
    let listener = enclave::serve::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = enclave::serve::run(listener, router, std::future::pending()).await;
    });
    Server { addr, task }
}

/// Sends a request line exactly as written, which an HTTP client library would normalise.
pub async fn raw_request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    (status, body)
}

/// Collects progress lines so tests can assert on what was reported.
#[derive(Default)]
pub struct Recorder {
    pub lines: Mutex<Vec<String>>,
}

impl Recorder {
    pub fn text(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }
}

impl Reporter for Recorder {
    fn info(&self, message: &str) {
        self.lines.lock().unwrap().push(format!("info: {message}"));
    }

    fn warn(&self, message: &str) {
        self.lines
            .lock()
            .unwrap()
            .push(format!("warning: {message}"));
    }
}

/// Repository and reference (tag or digest).
pub type ManifestKey = (String, String);
/// Media type and body.
pub type StoredManifest = (String, Vec<u8>);

/// A writable in-memory registry, just enough of the push side of the API to copy into.
#[derive(Default)]
pub struct PushRegistry {
    pub blobs: Mutex<HashMap<String, Vec<u8>>>,
    pub manifests: Mutex<HashMap<ManifestKey, StoredManifest>>,
    /// When set, every API call must carry this bearer token, obtained from `/token`.
    pub token: Option<String>,
    pub token_requests: AtomicUsize,
    pub token_scopes: Mutex<Vec<String>>,
    /// When set, the registry lists referrers itself and acknowledges a pushed subject.
    /// Otherwise `/referrers/` answers 404, as a registry that predates the API does.
    pub referrers_api: bool,
}

pub fn push_router(state: Arc<PushRegistry>) -> Router {
    Router::new().fallback(push_handle).with_state(state)
}

fn reply(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn query_value(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| {
            value
                .replace("%3A", ":")
                .replace("%2F", "/")
                .replace("%2C", ",")
        })
    })
}

async fn push_handle(State(state): State<Arc<PushRegistry>>, request: Request) -> Response<Body> {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or("").to_string();
    // Read up front: a borrow of the request must not be held across the body read below.
    let (host, content_type, authorization) = {
        let header = |name: &str| {
            request
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        (
            header("host").unwrap_or_default(),
            header("content-type").unwrap_or_default(),
            header("authorization"),
        )
    };

    if path == "/token" {
        state.token_requests.fetch_add(1, Ordering::SeqCst);
        if let Some(scope) = query_value(&query, "scope") {
            state.token_scopes.lock().unwrap().push(scope);
        }
        let token = state.token.clone().unwrap_or_default();
        return Response::new(Body::from(format!("{{\"token\":\"{token}\"}}")));
    }
    if let Some(token) = &state.token {
        if authorization != Some(format!("Bearer {token}")) {
            let mut response = reply(StatusCode::UNAUTHORIZED);
            let challenge =
                format!("Bearer realm=\"http://{host}/token\",service=\"push-fixture\"");
            response
                .headers_mut()
                .insert("www-authenticate", challenge.parse().unwrap());
            return response;
        }
    }

    let Some(rest) = path.strip_prefix("/v2/") else {
        return reply(StatusCode::OK);
    };
    if let Some((name, _session)) = rest.rsplit_once("/blobs/uploads/") {
        if method == Method::POST {
            let mut response = reply(StatusCode::ACCEPTED);
            let location = format!("/v2/{name}/blobs/uploads/session?state=opaque");
            response
                .headers_mut()
                .insert("location", location.parse().unwrap());
            return response;
        }
        if method == Method::PUT {
            let claimed = query_value(&query, "digest").unwrap_or_default();
            let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                .await
                .unwrap();
            if Digest::of(&body).as_str() != claimed {
                return reply(StatusCode::BAD_REQUEST);
            }
            state.blobs.lock().unwrap().insert(claimed, body.to_vec());
            return reply(StatusCode::CREATED);
        }
        return reply(StatusCode::METHOD_NOT_ALLOWED);
    }
    if let Some((_name, digest)) = rest.rsplit_once("/blobs/") {
        return match state.blobs.lock().unwrap().get(digest) {
            Some(bytes) if method == Method::GET => Response::new(Body::from(bytes.clone())),
            Some(_) => reply(StatusCode::OK),
            None => reply(StatusCode::NOT_FOUND),
        };
    }
    if let Some((name, subject)) = rest.rsplit_once("/referrers/") {
        if !state.referrers_api {
            return reply(StatusCode::NOT_FOUND);
        }
        let mut listed = Vec::new();
        for ((repository, reference), (media_type, bytes)) in state.manifests.lock().unwrap().iter()
        {
            let document: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            let by_digest = reference.starts_with("sha256:");
            if repository == name && by_digest && document["subject"]["digest"] == subject {
                listed.push(serde_json::json!({
                    "mediaType": media_type,
                    "digest": reference,
                    "size": bytes.len(),
                    "artifactType": document["artifactType"],
                    "annotations": document["annotations"],
                }));
            }
        }
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_OCI_INDEX,
            "manifests": listed,
        });
        let mut response = Response::new(Body::from(index.to_string()));
        response
            .headers_mut()
            .insert("content-type", MEDIA_OCI_INDEX.parse().unwrap());
        return response;
    }
    if let Some((name, reference)) = rest.rsplit_once("/manifests/") {
        let (name, reference) = (name.to_string(), reference.to_string());
        if method == Method::PUT {
            let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec();
            let digest = Digest::of(&body).to_string();
            let mut manifests = state.manifests.lock().unwrap();
            // Like a real registry, refuse an index whose platform manifests were not pushed first.
            let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let children = document["manifests"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let complete = children.iter().all(|child| {
                let child = child["digest"].as_str().unwrap_or_default().to_string();
                manifests.contains_key(&(name.clone(), child))
            });
            if !complete {
                return reply(StatusCode::BAD_REQUEST);
            }
            manifests.insert((name.clone(), digest), (content_type.clone(), body.clone()));
            manifests.insert((name, reference), (content_type, body));
            let mut response = reply(StatusCode::CREATED);
            if let (true, Some(subject)) =
                (state.referrers_api, document["subject"]["digest"].as_str())
            {
                response
                    .headers_mut()
                    .insert("oci-subject", subject.parse().unwrap());
            }
            return response;
        }
        return match state.manifests.lock().unwrap().get(&(name, reference)) {
            Some((media_type, bytes)) => {
                let mut response = Response::new(Body::from(bytes.clone()));
                response
                    .headers_mut()
                    .insert("content-type", media_type.parse().unwrap());
                response.headers_mut().insert(
                    "docker-content-digest",
                    Digest::of(bytes).as_str().parse().unwrap(),
                );
                response
            }
            None => reply(StatusCode::NOT_FOUND),
        };
    }
    reply(StatusCode::NOT_FOUND)
}

/// A P-256 signing key, with its public half written the way `cosign generate-key-pair`
/// writes it.
pub struct Key {
    pub pair: ring::signature::EcdsaKeyPair,
    pub pem: String,
}

pub fn key() -> Key {
    use base64::Engine;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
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

/// Signs `subject` the way cosign did before bundles: a payload naming it, and its signature
/// in an annotation, stored as a signature entry `name`. With `chart`, the entry is filed
/// with that chart.
pub fn sign_as(
    store: &Store,
    key: &Key,
    subject: &Digest,
    repository: &str,
    name: &str,
    chart: Option<&str>,
) -> Descriptor {
    use base64::Engine;
    use ring::rand::SystemRandom;
    let payload = format!(
        "{{\"critical\":{{\"identity\":{{\"docker-reference\":\"{repository}\"}},\"image\":{{\"docker-manifest-digest\":\"{subject}\"}},\"type\":\"cosign container image signature\"}},\"optional\":null}}"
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
    if let Some(chart) = chart {
        descriptor
            .annotations
            .insert(ANN_CHART_NAME.to_string(), chart.to_string());
    }
    store
        .put_entry(name, Kind::Signature, descriptor.clone())
        .unwrap();
    descriptor
}
