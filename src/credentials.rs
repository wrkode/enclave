//! Registry credentials from a Docker client configuration: the `auths` section, a default
//! credential helper (`credsStore`) and helpers for single registries (`credHelpers`).

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;

use crate::error::{Error, Result};
use crate::reference::normalize_registry;

// How long a helper may take, for example while it asks a keychain to unlock.
const HELPER_TIMEOUT: Duration = Duration::from_secs(60);
// The user name a helper gives for an identity token instead of a password.
const TOKEN_USERNAME: &str = "<token>";
// The address Docker stores Docker Hub credentials under.
const DOCKER_HUB_SERVER: &str = "https://index.docker.io/v1/";

type HelperAnswers = HashMap<String, std::result::Result<Option<Credential>, String>>;

#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// A user name and password, sent to the registry's token endpoint or as basic
    /// authentication.
    Password { username: String, password: String },
    /// An OAuth2 refresh token, exchanged at the registry's token endpoint for an access token.
    IdentityToken(String),
}

// Hand-written so a credential can never reach a log line through `{:?}`.
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(<redacted>)")
    }
}

#[derive(Clone, Debug, Default)]
pub struct Credentials {
    // From `auths`, by registry.
    by_registry: HashMap<String, Credential>,
    // From `credHelpers`: the helper named for each registry.
    helpers: HashMap<String, String>,
    // From `credsStore`: the helper for every other registry.
    default_helper: Option<String>,
    // Where helper programs are looked for; `PATH` when unset.
    search_path: Option<OsString>,
    // What each registry's helper answered, so that it is asked once per run.
    answers: Arc<tokio::sync::Mutex<HelperAnswers>>,
}

#[derive(Deserialize)]
struct DockerConfig {
    #[serde(default)]
    auths: HashMap<String, AuthEntry>,
    #[serde(default, rename = "credsStore")]
    creds_store: Option<String>,
    #[serde(default, rename = "credHelpers")]
    cred_helpers: HashMap<String, String>,
}

#[derive(Deserialize)]
struct AuthEntry {
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    identitytoken: Option<String>,
}

#[derive(Deserialize)]
struct HelperAnswer {
    #[serde(rename = "Username", default)]
    username: String,
    #[serde(rename = "Secret", default)]
    secret: String,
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

    /// Reads the credentials written into the configuration and the helpers it names. Helpers
    /// are not run here, only when a registry asks for credentials.
    pub fn from_docker_config(bytes: &[u8]) -> Result<Self> {
        // The parse error is not passed on: it can quote part of the file.
        let config: DockerConfig = serde_json::from_slice(bytes).map_err(|_| {
            Error::Other("the Docker client configuration is not valid JSON".to_string())
        })?;
        let mut by_registry = HashMap::new();
        for (key, entry) in config.auths {
            let credential = match entry {
                AuthEntry {
                    identitytoken: Some(token),
                    ..
                } if !token.is_empty() => Some(Credential::IdentityToken(token)),
                AuthEntry {
                    username: Some(username),
                    password: Some(password),
                    ..
                } => Some(Credential::Password { username, password }),
                AuthEntry {
                    auth: Some(auth), ..
                } => decode_auth(&auth),
                _ => None,
            };
            if let Some(credential) = credential {
                by_registry.insert(registry_of_key(&key), credential);
            }
        }
        let helpers = config
            .cred_helpers
            .into_iter()
            .filter(|(_, helper)| !helper.is_empty())
            .map(|(key, helper)| (registry_of_key(&key), helper))
            .collect();
        Ok(Credentials {
            by_registry,
            helpers,
            default_helper: config.creds_store.filter(|helper| !helper.is_empty()),
            ..Credentials::default()
        })
    }

    /// Looks for helper programs in `path`, given in the form of `PATH`, instead of in `PATH`.
    pub fn with_search_path(mut self, path: impl Into<OsString>) -> Self {
        self.search_path = Some(path.into());
        self
    }

    /// The helpers the configuration names whose program, `docker-credential-<name>`, cannot be
    /// found. Registries they answer for use their `auths` entry, or no credentials.
    pub fn missing_helpers(&self) -> Vec<String> {
        let mut names: Vec<&String> = self
            .helpers
            .values()
            .chain(self.default_helper.as_ref())
            .collect();
        names.sort();
        names.dedup();
        names
            .into_iter()
            .filter(|name| self.helper_program(name).is_none())
            .cloned()
            .collect()
    }

    /// The credential for `registry`. A helper named for the registry, or else the default
    /// helper, is asked first, once per run; when it has none, the `auths` entry is used.
    pub async fn lookup(&self, registry: &str) -> Result<Option<Credential>> {
        let registry = normalize_registry(registry);
        let helper = self.helpers.get(&registry).or(self.default_helper.as_ref());
        if let Some(helper) = helper {
            let mut answers = self.answers.lock().await;
            let answer = match answers.get(&registry) {
                Some(answer) => answer.clone(),
                None => {
                    let answer = self.ask_helper(helper, &registry).await;
                    answers.insert(registry.clone(), answer.clone());
                    answer
                }
            };
            match answer {
                Ok(Some(credential)) => return Ok(Some(credential)),
                Ok(None) => {}
                Err(reason) => return Err(Error::Auth { registry, reason }),
            }
        }
        Ok(self.by_registry.get(&registry).cloned())
    }

    fn helper_program(&self, name: &str) -> Option<PathBuf> {
        // A name is the end of a program name, never a path.
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }
        let program = format!("docker-credential-{name}");
        let path = self
            .search_path
            .clone()
            .or_else(|| std::env::var_os("PATH"))?;
        std::env::split_paths(&path)
            .map(|dir| dir.join(&program))
            .find(|candidate| candidate.is_file())
    }

    // Runs `docker-credential-<name> get` with the registry's address on standard input, as
    // the Docker client does. A helper that cannot be found has no credentials.
    async fn ask_helper(
        &self,
        name: &str,
        registry: &str,
    ) -> std::result::Result<Option<Credential>, String> {
        let Some(program) = self.helper_program(name) else {
            return Ok(None);
        };
        let shown = format!("docker-credential-{name}");
        let server = if registry == "docker.io" {
            DOCKER_HUB_SERVER
        } else {
            registry
        };
        let mut child = tokio::process::Command::new(&program)
            .arg("get")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("cannot run {shown}: {e}"))?;
        // A helper may finish without reading its input, for example when it has nothing for
        // any registry; its exit status and output still say what it meant.
        if let Some(mut stdin) = child.stdin.take() {
            match stdin.write_all(server.as_bytes()).await {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                    return Err(format!("cannot write to {shown}: {e}"));
                }
                _ => {}
            }
        }
        let output = tokio::time::timeout(HELPER_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| {
                format!(
                    "{shown} did not answer within {} seconds",
                    HELPER_TIMEOUT.as_secs()
                )
            })?
            .map_err(|e| format!("cannot run {shown}: {e}"))?;

        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stdout).to_string()
                + &String::from_utf8_lossy(&output.stderr);
            if message.contains("credentials not found") {
                return Ok(None);
            }
            // Only the first line of what the helper said, which is its own error message.
            let first = message.lines().map(str::trim).find(|l| !l.is_empty());
            let detail: String = first.unwrap_or("no message").chars().take(200).collect();
            return Err(format!("{shown} failed: {detail}"));
        }
        // The parse error is not passed on: it can quote the secret.
        let answer: HelperAnswer = serde_json::from_slice(&output.stdout)
            .map_err(|_| format!("{shown} answered with something that is not a credential"))?;
        Ok(match (answer.username.as_str(), answer.secret) {
            (_, secret) if secret.is_empty() => None,
            (TOKEN_USERNAME, secret) => Some(Credential::IdentityToken(secret)),
            ("", _) => None,
            (username, secret) => Some(Credential::Password {
                username: username.to_string(),
                password: secret,
            }),
        })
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
    Some(Credential::Password {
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

    fn password(username: &str, password: &str) -> Credential {
        Credential::Password {
            username: username.to_string(),
            password: password.to_string(),
        }
    }

    #[tokio::test]
    async fn auth_field_is_decoded_per_registry() {
        let config = format!(
            r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}},"https://index.docker.io/v1/":{{"auth":"{}"}}}}}}"#,
            encode("alice:s3cret:with:colons"),
            encode("bob:hunter2")
        );
        let credentials = Credentials::from_docker_config(config.as_bytes()).unwrap();
        assert_eq!(
            credentials.lookup("ghcr.io").await.unwrap(),
            Some(password("alice", "s3cret:with:colons"))
        );
        assert_eq!(
            credentials.lookup("docker.io").await.unwrap(),
            Some(password("bob", "hunter2"))
        );
        assert_eq!(
            credentials.lookup("registry-1.docker.io").await.unwrap(),
            Some(password("bob", "hunter2"))
        );
        assert_eq!(credentials.lookup("quay.io").await.unwrap(), None);
    }

    #[tokio::test]
    async fn an_identity_token_wins_over_the_auth_field() {
        let config = format!(
            r#"{{"auths":{{"registry.example.test":{{"auth":"{}","identitytoken":"refresh-me"}}}}}}"#,
            encode("00000000-0000-0000-0000-000000000000:")
        );
        let credentials = Credentials::from_docker_config(config.as_bytes()).unwrap();
        assert_eq!(
            credentials.lookup("registry.example.test").await.unwrap(),
            Some(Credential::IdentityToken("refresh-me".to_string()))
        );
    }

    #[tokio::test]
    async fn a_helper_that_is_not_installed_leaves_the_auths_entry() {
        let config = format!(
            r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}},"quay.io":{{}}}},"credsStore":"absent-helper"}}"#,
            encode("alice:s3cret")
        );
        let credentials = Credentials::from_docker_config(config.as_bytes())
            .unwrap()
            .with_search_path("/nonexistent");
        assert_eq!(credentials.missing_helpers(), ["absent-helper"]);
        assert_eq!(
            credentials.lookup("ghcr.io").await.unwrap(),
            Some(password("alice", "s3cret"))
        );
        assert_eq!(credentials.lookup("quay.io").await.unwrap(), None);
    }

    #[test]
    fn helper_names_are_never_paths() {
        let config = br#"{"credHelpers":{"ghcr.io":"../../bin/sh"},"credsStore":"a/b"}"#;
        let credentials = Credentials::from_docker_config(config)
            .unwrap()
            .with_search_path("/bin:/usr/bin");
        assert_eq!(credentials.missing_helpers(), ["../../bin/sh", "a/b"]);
    }

    #[test]
    fn debug_output_never_contains_the_secret() {
        let config = format!(
            r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}},"quay.io":{{"identitytoken":"t0ken"}}}}}}"#,
            encode("alice:s3cret")
        );
        let credentials = Credentials::from_docker_config(config.as_bytes()).unwrap();
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("s3cret"), "{debug}");
        assert!(!debug.contains("alice"), "{debug}");
        assert!(!debug.contains("t0ken"), "{debug}");
    }

    #[test]
    fn a_malformed_file_is_an_error_that_quotes_nothing() {
        let err = Credentials::from_docker_config(b"{\"auths\": \"s3cret").unwrap_err();
        assert!(!err.to_string().contains("s3cret"));
    }

    #[cfg(unix)]
    mod helpers {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        // Each test here holds this for as long as it runs. A process started while another
        // test's script is still open for writing inherits that descriptor until it execs, and
        // running the script in that moment fails with "Text file busy". Tests that write and
        // run scripts therefore take turns.
        static SCRIPTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        // Writes `docker-credential-<name>` as a shell script into `dir`.
        fn helper(dir: &std::path::Path, name: &str, script: &str) {
            let path = dir.join(format!("docker-credential-{name}"));
            std::fs::write(&path, format!("#!/bin/sh\n{script}")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn with_helpers(dir: &std::path::Path, config: &str) -> Credentials {
            Credentials::from_docker_config(config.as_bytes())
                .unwrap()
                .with_search_path(dir)
        }

        #[tokio::test]
        async fn the_registry_helper_comes_before_the_default_and_auths() {
            let _scripts = SCRIPTS.lock().await;
            let dir = tempfile::tempdir().unwrap();
            // Answers with the address it was given, so the test sees what it was asked.
            helper(
                dir.path(),
                "echo",
                r#"read -r server; printf '{"Username":"for %s","Secret":"from-echo"}' "$server""#,
            );
            helper(
                dir.path(),
                "store",
                r#"printf '{"Username":"carol","Secret":"from-store"}'"#,
            );
            let config = format!(
                r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}}}},"credsStore":"store","credHelpers":{{"ghcr.io":"echo","https://index.docker.io/v1/":"echo"}}}}"#,
                encode("alice:from-auths")
            );
            let credentials = with_helpers(dir.path(), &config);
            assert!(credentials.missing_helpers().is_empty());
            assert_eq!(
                credentials.lookup("ghcr.io").await.unwrap(),
                Some(password("for ghcr.io", "from-echo"))
            );
            assert_eq!(
                credentials.lookup("docker.io").await.unwrap(),
                Some(password("for https://index.docker.io/v1/", "from-echo"))
            );
            assert_eq!(
                credentials.lookup("quay.io").await.unwrap(),
                Some(password("carol", "from-store"))
            );
        }

        #[tokio::test]
        async fn a_token_user_name_means_an_identity_token() {
            let _scripts = SCRIPTS.lock().await;
            let dir = tempfile::tempdir().unwrap();
            helper(
                dir.path(),
                "token",
                r#"printf '{"ServerURL":"x","Username":"<token>","Secret":"refresh-me"}'"#,
            );
            let credentials = with_helpers(dir.path(), r#"{"credsStore":"token"}"#);
            assert_eq!(
                credentials.lookup("registry.example.test").await.unwrap(),
                Some(Credential::IdentityToken("refresh-me".to_string()))
            );
        }

        #[tokio::test]
        async fn not_found_falls_back_to_auths_and_the_helper_is_asked_once() {
            let _scripts = SCRIPTS.lock().await;
            let dir = tempfile::tempdir().unwrap();
            let calls = dir.path().join("calls");
            helper(
                dir.path(),
                "empty",
                &format!(
                    "echo call >> '{}'\necho 'credentials not found in native keychain'\nexit 1",
                    calls.display()
                ),
            );
            let config = format!(
                r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}}}},"credsStore":"empty"}}"#,
                encode("alice:s3cret")
            );
            let credentials = with_helpers(dir.path(), &config);
            for _ in 0..3 {
                assert_eq!(
                    credentials.lookup("ghcr.io").await.unwrap(),
                    Some(password("alice", "s3cret"))
                );
            }
            assert_eq!(std::fs::read_to_string(&calls).unwrap(), "call\n");
        }

        #[tokio::test]
        async fn a_failing_helper_is_an_error_naming_it() {
            let _scripts = SCRIPTS.lock().await;
            let dir = tempfile::tempdir().unwrap();
            helper(
                dir.path(),
                "broken",
                "echo 'keychain is locked' >&2\nexit 3",
            );
            let credentials = with_helpers(dir.path(), r#"{"credsStore":"broken"}"#);
            let message = credentials.lookup("ghcr.io").await.unwrap_err().to_string();
            assert!(
                message.contains("docker-credential-broken failed"),
                "{message}"
            );
            assert!(message.contains("keychain is locked"), "{message}");
        }

        #[tokio::test]
        async fn an_unreadable_answer_is_not_quoted() {
            let _scripts = SCRIPTS.lock().await;
            let dir = tempfile::tempdir().unwrap();
            helper(dir.path(), "garbled", "printf 'Secret: s3cret'");
            let credentials = with_helpers(dir.path(), r#"{"credsStore":"garbled"}"#);
            let message = credentials.lookup("ghcr.io").await.unwrap_err().to_string();
            assert!(!message.contains("s3cret"), "{message}");
        }
    }
}
