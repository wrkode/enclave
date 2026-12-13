//! The two read-only HTTP servers, an OCI registry and a plain file server, in plain HTTP or TLS.

pub mod files;
pub mod range;
pub mod registry;

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG};
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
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

/// A PEM certificate chain and its private key.
#[derive(Clone, Debug)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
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
    let config = RustlsConfig::from_pem_file(&tls.cert, &tls.key)
        .await
        .map_err(|e| Error::io(tls_context(&tls), e))?;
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

fn tls_context(tls: &TlsFiles) -> String {
    format!(
        "reading the TLS certificate {} and key {}",
        tls.cert.display(),
        tls.key.display()
    )
}

// A file that fails to read keeps the certificate already served: a renewal caught half
// written is read again at the next tick.
async fn reload(config: RustlsConfig, tls: TlsFiles, every: Duration) {
    let mut ticker = tokio::time::interval(every);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if let Err(e) = config.reload_from_pem_file(&tls.cert, &tls.key).await {
            eprintln!(
                "warning: {}, keeping the current one: {e}",
                tls_context(&tls)
            );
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
