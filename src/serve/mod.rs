//! The two read-only HTTP servers, an OCI registry and a plain file server, in plain HTTP or TLS.

pub mod files;
pub mod range;
pub mod registry;

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG};
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::net::TcpListener;
use tokio_util::io::ReaderStream;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::store::Store;
use range::Range;

const READ_BUFFER: usize = 64 * 1024;

pub async fn bind(addr: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(addr)
        .await
        .map_err(|e| Error::io(format!("cannot listen on {addr}"), e))
}

/// Serves `router` until `shutdown` completes.
pub async fn run(
    listener: TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| Error::io("serving", e))
}

/// A PEM certificate chain and its private key, and optionally the authorities whose client
/// certificates are let in.
#[derive(Clone, Debug)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// When set, only clients presenting a certificate issued by one of these PEM
    /// certificates complete the TLS handshake.
    pub client_ca: Option<PathBuf>,
    /// PEM certificate revocation lists for the client certificates.
    pub client_crl: Option<PathBuf>,
}

impl TlsFiles {
    pub fn new(cert: PathBuf, key: PathBuf) -> Self {
        TlsFiles {
            cert,
            key,
            client_ca: None,
            client_crl: None,
        }
    }
}

/// How often the certificate and key are read again, so a renewed certificate is served
/// without a restart.
pub const TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(60);

/// Serves `router` over TLS until `shutdown` completes, reading `tls` again every `reload_every`.
pub async fn run_tls(
    listener: TcpListener,
    router: Router,
    tls: TlsFiles,
    reload_every: Duration,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let config = RustlsConfig::from_config(Arc::new(server_config(&tls)?));
    let listener = listener
        .into_std()
        .map_err(|e| Error::io("preparing the listener", e))?;
    let server = axum_server::from_tcp_rustls(listener, config.clone())
        .map_err(|e| Error::io("preparing the listener", e))?;
    let handle = Handle::new();
    let stopper = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        stopper.graceful_shutdown(None);
    });
    let reloader = tokio::spawn(reload(config, tls, reload_every));
    let served = server
        .handle(handle)
        .serve(router.into_make_service())
        .await;
    reloader.abort();
    served.map_err(|e| Error::io("serving", e))
}

fn tls_error(path: &Path, what: &str) -> Error {
    Error::Other(format!("cannot read {what} from {}", path.display()))
}

fn pem_items<T: PemObject>(path: &Path, what: &str) -> Result<Vec<T>> {
    let items = T::pem_file_iter(path)
        .map_err(|e| Error::Other(format!("cannot read {}: {e}", path.display())))?
        .collect::<std::result::Result<Vec<T>, _>>()
        .map_err(|_| tls_error(path, what))?;
    if items.is_empty() {
        return Err(tls_error(path, what));
    }
    Ok(items)
}

/// The TLS configuration the files describe. With a client CA, the handshake requires a
/// client certificate that chains to it, is meant for client authentication when it says
/// what it is meant for, and is not revoked by the CRLs given.
pub fn server_config(tls: &TlsFiles) -> Result<ServerConfig> {
    let chain: Vec<CertificateDer<'static>> = pem_items(&tls.cert, "a certificate")?;
    let key =
        PrivateKeyDer::from_pem_file(&tls.key).map_err(|_| tls_error(&tls.key, "a private key"))?;
    // The ring provider keeps the binary static. rustls now marks it deprecated because it
    // offers no post-quantum key exchange, which the servers did not offer before either.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Other(format!("TLS setup: {e}")))?;
    let builder = match &tls.client_ca {
        None => builder.with_no_client_auth(),
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            for cert in pem_items::<CertificateDer<'static>>(ca, "a client CA certificate")? {
                roots
                    .add(cert)
                    .map_err(|e| Error::Other(format!("{}: {e}", ca.display())))?;
            }
            let crls: Vec<CertificateRevocationListDer<'static>> = match &tls.client_crl {
                Some(crl) => pem_items(crl, "a certificate revocation list")?,
                None => Vec::new(),
            };
            // A client is checked against the CRLs of its own issuer; one whose issuer has no
            // list in the file is not refused for that alone.
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .with_crls(crls)
                .only_check_end_entity_revocation()
                .allow_unknown_revocation_status()
                .build()
                .map_err(|e| Error::Other(format!("client certificate setup: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut config = builder.with_single_cert(chain, key).map_err(|e| {
        Error::Other(format!(
            "TLS certificate {} and key {}: {e}",
            tls.cert.display(),
            tls.key.display()
        ))
    })?;
    // What the TLS library of the server offers by default.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

// Files that fail to read keep the configuration already served: a renewal caught half
// written is read again at the next tick.
async fn reload(config: RustlsConfig, tls: TlsFiles, every: Duration) {
    let mut ticker = tokio::time::interval(every);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let read = {
            let tls = tls.clone();
            tokio::task::spawn_blocking(move || server_config(&tls)).await
        };
        match read {
            Ok(Ok(fresh)) => config.reload_from_config(Arc::new(fresh)),
            Ok(Err(e)) => eprintln!("warning: {e}; keeping the current TLS configuration"),
            Err(e) => eprintln!("warning: reading the TLS files was interrupted: {e}"),
        }
    }
}

/// Completes on Ctrl-C, or on SIGTERM where there is one.
pub async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = interrupt => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => interrupt.await,
        }
    }
    #[cfg(not(unix))]
    interrupt.await;
}

pub(crate) fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

pub(crate) fn text(status: StatusCode, content_type: &'static str, body: String) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn set(headers: &mut HeaderMap, name: axum::http::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

/// Answers with a manifest that exists only in memory, such as a generated referrers listing.
pub(crate) fn manifest_response(
    bytes: Vec<u8>,
    content_type: &str,
    method: &Method,
) -> Response<Body> {
    let digest = Digest::of(&bytes);
    let length = bytes.len();
    let mut response = Response::new(if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(bytes)
    });
    let headers = response.headers_mut();
    set(headers, CONTENT_TYPE, content_type);
    set(headers, CONTENT_LENGTH, &length.to_string());
    set(headers, ETAG, &format!("\"{digest}\""));
    if let Ok(value) = HeaderValue::from_str(digest.as_str()) {
        headers.insert("docker-content-digest", value);
    }
    response
}

/// Writes one line per request to standard error when request logging is on.
pub(crate) fn log_request(enabled: bool, method: &Method, target: &str, response: &Response<Body>) {
    if enabled {
        eprintln!("{method} {target} {}", response.status().as_u16());
    }
}

/// Streams a blob, honouring a single `Range` and answering `HEAD` with headers alone.
pub(crate) async fn blob_response(
    store: &Store,
    digest: &Digest,
    content_type: &str,
    method: &Method,
    request_headers: &HeaderMap,
    digest_header: bool,
) -> Response<Body> {
    let Ok(mut file) = tokio::fs::File::open(store.blob_path(digest)).await else {
        return empty(StatusCode::NOT_FOUND);
    };
    let Ok(metadata) = file.metadata().await else {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let size = metadata.len();
    let requested = request_headers
        .get(axum::http::header::RANGE)
        .and_then(|value| value.to_str().ok());

    let mut response = Response::new(Body::empty());
    let headers = response.headers_mut();
    set(headers, ACCEPT_RANGES, "bytes");
    set(headers, CONTENT_TYPE, content_type);
    set(headers, ETAG, &format!("\"{digest}\""));
    if digest_header {
        if let Ok(value) = HeaderValue::from_str(digest.as_str()) {
            headers.insert("docker-content-digest", value);
        }
    }

    let (start, length) = match range::resolve(requested, size) {
        Range::Full => (0, size),
        Range::Partial { start, end } => {
            set(
                headers,
                CONTENT_RANGE,
                &format!("bytes {start}-{end}/{size}"),
            );
            *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            (start, end - start + 1)
        }
        Range::Unsatisfiable => {
            set(headers, CONTENT_RANGE, &format!("bytes */{size}"));
            *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            return response;
        }
    };
    set(response.headers_mut(), CONTENT_LENGTH, &length.to_string());
    if method == Method::HEAD {
        return response;
    }
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    }
    *response.body_mut() =
        Body::from_stream(ReaderStream::with_capacity(file.take(length), READ_BUFFER));
    response
}

/// Decodes `%XX` escapes in a URL path segment; `None` when the result is not valid UTF-8.
pub(crate) fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = input.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Reads one parameter from a raw query string.
pub(crate) fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (key == name).then(|| percent_decode(value))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_escapes_are_decoded() {
        assert_eq!(percent_decode("a%2Bb").as_deref(), Some("a+b"));
        assert_eq!(percent_decode("%2e%2e%2f").as_deref(), Some("../"));
        assert_eq!(percent_decode("plain").as_deref(), Some("plain"));
        assert_eq!(percent_decode("bad%2"), None);
        assert_eq!(percent_decode("bad%zz"), None);
        assert_eq!(percent_decode("%ff"), None);
    }

    #[test]
    fn query_parameters_are_found_by_name() {
        assert_eq!(
            query_param(Some("n=5&ns=docker.io"), "ns").as_deref(),
            Some("docker.io")
        );
        assert_eq!(
            query_param(Some("last=a%2Fb"), "last").as_deref(),
            Some("a/b")
        );
        assert_eq!(query_param(Some("n=5"), "ns"), None);
        assert_eq!(query_param(None, "ns"), None);
    }
}
