//! The error type shared by every module.

use std::path::Path;

use crate::digest::Digest;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid reference {input:?}: {reason}")]
    InvalidReference { input: String, reason: String },

    #[error("invalid digest {0:?}: expected sha256:<64 lowercase hex characters>")]
    InvalidDigest(String),

    #[error("invalid platform {0:?}: expected os/arch or os/arch/variant")]
    InvalidPlatform(String),

    #[error("invalid name {name:?}: {reason}")]
    InvalidName { name: String, reason: String },

    #[error("digest mismatch for {what}: expected {expected}, got {actual}")]
    DigestMismatch {
        what: String,
        expected: Digest,
        actual: Digest,
    },

    #[error("size mismatch for {digest}: expected {expected} bytes, got {actual}")]
    SizeMismatch {
        digest: Digest,
        expected: u64,
        actual: u64,
    },

    #[error("blob {0} is not in the store")]
    BlobNotFound(Digest),

    #[error("{0} is not in the store")]
    NotFound(String),

    #[error("{0}")]
    Ambiguous(String),

    #[error("{name} is of kind {kind:?}, which this release of enclave does not know. {remedy}")]
    UnknownKind {
        name: String,
        kind: String,
        remedy: &'static str,
    },

    #[error("invalid store at {path}: {reason}")]
    InvalidStore { path: String, reason: String },

    #[error("invalid JSON in {context}: {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("invalid YAML in {context}: {source}")]
    Yaml {
        context: String,
        #[source]
        source: crate::yaml::YamlError,
    },

    #[error("request to {url} failed: {}", with_causes(.source))]
    Http {
        url: String,
        #[source]
        source: reqwest::Error,
    },

    #[error("{url} returned HTTP {status}{detail}")]
    Status {
        url: String,
        status: u16,
        detail: String,
    },

    #[error("authentication with {registry} failed: {reason}")]
    Auth { registry: String, reason: String },

    #[error("invalid URL {url:?}: {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("not supported: {0}")]
    Unsupported(String),

    #[error("invalid archive: {0}")]
    Archive(String),

    #[error("invalid content manifest: {0}")]
    ContentManifest(String),

    #[error("invalid chart: {0}")]
    Chart(String),

    #[error("invalid manifest {what}: {reason}")]
    InvalidManifest { what: String, reason: String },

    #[error("{name} does not verify: {reason}")]
    NotVerified { name: String, reason: String },

    #[error("{count} item(s) failed: {summary}")]
    Partial { count: usize, summary: String },

    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Error::Io {
            context: context.into(),
            source,
        }
    }

    /// An I/O error whose context is the path it happened on.
    pub fn path(path: &Path, source: std::io::Error) -> Self {
        Error::io(path.display().to_string(), source)
    }

    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Error::Json {
            context: context.into(),
            source,
        }
    }

    pub fn yaml(context: impl Into<String>, source: crate::yaml::YamlError) -> Self {
        Error::Yaml {
            context: context.into(),
            source,
        }
    }

    /// Drops the URL reqwest embeds in its own message, which may carry userinfo.
    pub fn http(url: &str, source: reqwest::Error) -> Self {
        Error::Http {
            url: redact_url(url),
            source: source.without_url(),
        }
    }
}

// The HTTP client reports only "error sending request"; the reason, such as a certificate
// that is not trusted, is further down the chain of causes.
fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        let detail = inner.to_string();
        if !text.contains(&detail) {
            text.push_str(": ");
            text.push_str(&detail);
        }
        cause = inner.source();
    }
    text
}

/// Removes `user:password@` and the query string so a URL is safe to print.
pub fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let host = authority.rsplit('@').next().unwrap_or(authority);
    format!("{scheme}://{host}{path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("{message}")]
    struct Layer {
        message: &'static str,
        #[source]
        cause: Option<Box<Layer>>,
    }

    #[test]
    fn causes_are_appended_once_each() {
        let layered = Layer {
            message: "error sending request",
            cause: Some(Box::new(Layer {
                message: "connection failed",
                cause: Some(Box::new(Layer {
                    message: "connection failed",
                    cause: Some(Box::new(Layer {
                        message: "invalid peer certificate",
                        cause: None,
                    })),
                })),
            })),
        };
        assert_eq!(
            with_causes(&layered),
            "error sending request: connection failed: invalid peer certificate"
        );
    }

    #[test]
    fn redact_url_strips_userinfo_and_query() {
        assert_eq!(
            redact_url("https://user:secret@example.test/charts/index.yaml?token=abc"),
            "https://example.test/charts/index.yaml"
        );
        assert_eq!(redact_url("https://example.test"), "https://example.test");
        assert_eq!(redact_url("not a url"), "not a url");
    }
}
