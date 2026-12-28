//! The registry server over TLS, with clients that trust only the certificate they were given.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use common::*;
use enclave::serve::{self, TlsFiles};
use reqwest::StatusCode;

struct Cert {
    pem: String,
    key: String,
}

fn new_cert() -> Cert {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    Cert {
        pem: generated.cert.pem(),
        key: generated.signing_key.serialize_pem(),
    }
}

fn write(dir: &Path, cert: &Cert) -> TlsFiles {
    let files = TlsFiles::new(dir.join("tls.crt"), dir.join("tls.key"));
    std::fs::write(&files.cert, &cert.pem).unwrap();
    std::fs::write(&files.key, &cert.key).unwrap();
    files
}

// A new client for each request, so no connection is reused across a certificate change.
fn trusting(cert: &Cert) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(cert.pem.as_bytes()).unwrap())
        .build()
        .unwrap()
}

async fn start_tls(dir: &Path, files: TlsFiles, reload_every: Duration) -> SocketAddr {
    let store = new_store(dir, "store");
    put_image(&store, "docker.io/library/busybox:1.36", 31);
    let listener = serve::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve::run_tls(
        listener,
        serve::registry::router(store),
        files,
        reload_every,
        std::future::pending(),
    ));
    addr
}

#[tokio::test]
async fn the_registry_is_served_over_tls() {
    let dir = tempfile::tempdir().unwrap();
    let cert = new_cert();
    let files = write(dir.path(), &cert);
    let addr = start_tls(dir.path(), files, Duration::from_secs(3600)).await;

    let base = format!("https://localhost:{}/v2/", addr.port());
    let response = trusting(&cert).get(&base).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let tags = trusting(&cert)
        .get(format!("{base}library/busybox/tags/list?ns=docker.io"))
        .send()
        .await
        .unwrap();
    assert_eq!(tags.status(), StatusCode::OK);

    let plain = reqwest::get(format!("http://localhost:{}/v2/", addr.port())).await;
    assert!(plain.map(|r| r.status() != StatusCode::OK).unwrap_or(true));
    let stranger = trusting(&new_cert()).get(&base).send().await;
    assert!(stranger.is_err());
}

#[tokio::test]
async fn a_replaced_certificate_is_served_without_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let first = new_cert();
    let files = write(dir.path(), &first);
    let addr = start_tls(dir.path(), files, Duration::from_millis(100)).await;
    let base = format!("https://localhost:{}/v2/", addr.port());
    assert!(trusting(&first).get(&base).send().await.is_ok());

    let second = new_cert();
    write(dir.path(), &second);
    let mut served = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if trusting(&second).get(&base).send().await.is_ok() {
            served = true;
            break;
        }
    }
    assert!(served, "the second certificate was never served");
    assert!(trusting(&first).get(&base).send().await.is_err());
}

#[tokio::test]
async fn a_broken_certificate_keeps_the_one_served() {
    let dir = tempfile::tempdir().unwrap();
    let cert = new_cert();
    let files = write(dir.path(), &cert);
    let addr = start_tls(dir.path(), files.clone(), Duration::from_millis(50)).await;
    let base = format!("https://localhost:{}/v2/", addr.port());
    assert!(trusting(&cert).get(&base).send().await.is_ok());

    std::fs::write(&files.key, "not a key").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let response = trusting(&cert).get(&base).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_missing_key_stops_the_server_from_starting() {
    let dir = tempfile::tempdir().unwrap();
    let mut files = write(dir.path(), &new_cert());
    files.key = dir.path().join("missing.key");
    let store = new_store(dir.path(), "store");
    let listener = serve::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let result = serve::run_tls(
        listener,
        serve::registry::router(store),
        files,
        Duration::from_secs(60),
        std::future::pending(),
    )
    .await;
    assert!(result.unwrap_err().to_string().contains("missing.key"));
}

struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

// A certificate authority for client certificates, able to sign certificates and CRLs.
fn authority(name: &str) -> Authority {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let key = rcgen::KeyPair::generate().unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    Authority {
        issuer: rcgen::Issuer::new(params, key),
        pem,
    }
}

// A client certificate and its key, in the one PEM file a client is given.
fn client_identity(ca: &Authority, serial: u64) -> String {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("node-{serial}"));
    params.serial_number = Some(serial.into());
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    format!("{}{}", cert.pem(), key.serialize_pem())
}

fn revocation_list(ca: &Authority, revoked: &[u64]) -> String {
    rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(2100, 1, 1),
        crl_number: rcgen::SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|serial| rcgen::RevokedCertParams {
                serial_number: (*serial).into(),
                revocation_time: rcgen::date_time_ymd(2021, 1, 1),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&ca.issuer)
    .unwrap()
    .pem()
    .unwrap()
}

fn presenting(server: &Cert, identity: Option<&str>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(server.pem.as_bytes()).unwrap());
    if let Some(identity) = identity {
        builder = builder.identity(reqwest::Identity::from_pem(identity.as_bytes()).unwrap());
    }
    builder.build().unwrap()
}

// A refused client fails the handshake or the first read, depending on the TLS version.
async fn let_in(client: reqwest::Client, url: &str) -> bool {
    matches!(client.get(url).send().await, Ok(r) if r.status() == StatusCode::OK)
}

#[tokio::test]
async fn with_a_client_ca_only_its_clients_are_let_in() {
    let dir = tempfile::tempdir().unwrap();
    let server = new_cert();
    let site = authority("site clients");
    let mut files = write(dir.path(), &server);
    files.client_ca = Some(dir.path().join("clients.pem"));
    std::fs::write(files.client_ca.as_ref().unwrap(), &site.pem).unwrap();
    let addr = start_tls(dir.path(), files, Duration::from_secs(3600)).await;
    let base = format!("https://localhost:{}/v2/", addr.port());

    assert!(let_in(presenting(&server, Some(&client_identity(&site, 1))), &base).await);
    assert!(!let_in(presenting(&server, None), &base).await);
    let stranger = authority("someone else");
    assert!(
        !let_in(
            presenting(&server, Some(&client_identity(&stranger, 1))),
            &base
        )
        .await
    );
}

#[tokio::test]
async fn a_revoked_client_is_refused_once_the_list_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = new_cert();
    let site = authority("site clients");
    let mut files = write(dir.path(), &server);
    let crl = dir.path().join("clients.crl");
    files.client_ca = Some(dir.path().join("clients.pem"));
    files.client_crl = Some(crl.clone());
    std::fs::write(files.client_ca.as_ref().unwrap(), &site.pem).unwrap();
    std::fs::write(&crl, revocation_list(&site, &[])).unwrap();
    let addr = start_tls(dir.path(), files, Duration::from_millis(100)).await;
    let base = format!("https://localhost:{}/v2/", addr.port());
    let (lost, kept) = (client_identity(&site, 7), client_identity(&site, 8));
    assert!(let_in(presenting(&server, Some(&lost)), &base).await);

    std::fs::write(&crl, revocation_list(&site, &[7])).unwrap();
    let mut refused = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !let_in(presenting(&server, Some(&lost)), &base).await {
            refused = true;
            break;
        }
    }
    assert!(refused, "the revoked client was still let in");
    assert!(let_in(presenting(&server, Some(&kept)), &base).await);
}

#[tokio::test]
async fn an_unreadable_client_ca_stops_the_server_from_starting() {
    let dir = tempfile::tempdir().unwrap();
    let mut files = write(dir.path(), &new_cert());
    let ca = dir.path().join("clients.pem");
    std::fs::write(&ca, "no certificate here").unwrap();
    files.client_ca = Some(ca);
    let listener = serve::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    // A server that starts anyway would serve until stopped, so it gets a few seconds.
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        serve::run_tls(
            listener,
            serve::registry::router(new_store(dir.path(), "store")),
            files,
            Duration::from_secs(60),
            std::future::pending(),
        ),
    )
    .await
    .expect("the server started despite an unreadable client CA");
    let error = result.unwrap_err().to_string();
    assert!(error.contains("clients.pem"), "{error}");
}
