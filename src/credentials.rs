//! Registry credentials read from the `auths` section of a Docker client configuration.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;

use base64::Engine as _;
use serde::Deserialize;

use crate::error::{Error, Result};
use crate::reference::normalize_registry;

#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

// Hand-written so a credential can never reach a log line through `{:?}`.
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(<redacted>)")
    }
}

#[derive(Clone, Debug, Default)]
pub struct Credentials {
    by_registry: HashMap<String, Credential>,
}

#[derive(Deserialize)]
struct DockerConfig {
    #[serde(default)]
    auths: HashMap<String, AuthEntry>,
}

#[derive(Deserialize)]
struct AuthEntry {
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

impl Credentials {
    pub fn anonymous() -> Self {
        Credentials::default()
    }

    /// Reads `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`; a missing file means anonymous.
    pub fn from_default_location() -> Result<Self> {
        let dir = match std::env::var_os("DOCKER_CONFIG") {
            Some(dir) => PathBuf::from(dir),
            None => match std::env::var_os("HOME") {
                Some(home) => PathBuf::from(home).join(".docker"),
                None => return Ok(Credentials::anonymous()),
            },
        };
        let path = dir.join("config.json");
        match std::fs::read(&path) {
            Ok(bytes) => Credentials::from_docker_config(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Credentials::anonymous()),
            Err(e) => Err(Error::path(&path, e)),
        }
    }

    /// Entries without inline credentials, such as those delegated to a credential helper, are skipped.
    pub fn from_docker_config(bytes: &[u8]) -> Result<Self> {
        // The parse error is not passed on: it can quote part of the file.
        let config: DockerConfig = serde_json::from_slice(bytes).map_err(|_| {
            Error::Other("the Docker client configuration is not valid JSON".to_string())
        })?;
        let mut by_registry = HashMap::new();
        for (key, entry) in config.auths {
            let credential = match (entry.username, entry.password, entry.auth) {
                (Some(username), Some(password), _) => Some(Credential { username, password }),
                (_, _, Some(auth)) => decode_auth(&auth),
                _ => None,
            };
            if let Some(credential) = credential {
                by_registry.insert(registry_of_key(&key), credential);
            }
        }
        Ok(Credentials { by_registry })
    }

    pub fn for_registry(&self, registry: &str) -> Option<&Credential> {
        self.by_registry.get(&normalize_registry(registry))
    }
}

fn decode_auth(auth: &str) -> Option<Credential> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(auth.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (username, password) = text.split_once(':')?;
    if username.is_empty() {
        return None;
    }
    Some(Credential {
        username: username.to_string(),
        password: password.to_string(),
    })
}

// Keys are either bare hosts or URLs such as `https://index.docker.io/v1/`.
fn registry_of_key(key: &str) -> String {
    let without_scheme = key.split_once("://").map_or(key, |(_, rest)| rest);
    let host = without_scheme.split('/').next().unwrap_or(without_scheme);
    normalize_registry(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(text: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    #[test]
    fn auth_field_is_decoded_per_registry() {
        let config = format!(
            r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}},"https://index.docker.io/v1/":{{"auth":"{}"}}}}}}"#,
            encode("alice:s3cret:with:colons"),
            encode("bob:hunter2")
        );
        let credentials = Credentials::from_docker_config(config.as_bytes()).unwrap();
        let ghcr = credentials.for_registry("ghcr.io").unwrap();
        assert_eq!(ghcr.username, "alice");
        assert_eq!(ghcr.password, "s3cret:with:colons");
        assert_eq!(
            credentials.for_registry("docker.io").unwrap().username,
            "bob"
        );
        assert_eq!(
            credentials
                .for_registry("registry-1.docker.io")
                .unwrap()
                .username,
            "bob"
        );
        assert!(credentials.for_registry("quay.io").is_none());
    }

    #[test]
    fn entries_delegated_to_a_helper_are_skipped() {
        let config = br#"{"auths":{"ghcr.io":{}},"credsStore":"desktop"}"#;
        let credentials = Credentials::from_docker_config(config).unwrap();
        assert!(credentials.for_registry("ghcr.io").is_none());
    }

    #[test]
    fn debug_output_never_contains_the_secret() {
        let config = format!(
            r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}}}}}}"#,
            encode("alice:s3cret")
        );
        let credentials = Credentials::from_docker_config(config.as_bytes()).unwrap();
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("s3cret"), "{debug}");
        assert!(!debug.contains("alice"), "{debug}");
    }

    #[test]
    fn a_malformed_file_is_an_error_that_quotes_nothing() {
        let err = Credentials::from_docker_config(b"{\"auths\": \"s3cret").unwrap_err();
        assert!(!err.to_string().contains("s3cret"));
    }
}
