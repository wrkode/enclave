//! A registry that wants a bearer token from its token endpoint, which hands one out for a
//! password from a credential helper or for an identity token.

mod common;

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use base64::Engine as _;

use common::*;
use enclave::credentials::Credentials;
use enclave::image::{add_image, ImageOptions};
use enclave::reference::Reference;
use enclave::registry_client::RegistryClient;
use enclave::report::Silent;
use enclave::serve;

const ACCESS_TOKEN: &str = "access-granted";
const IMAGE: &str = "example.test/team/private:1.0";

#[derive(Default)]
struct TokenLog {
    // How each token request authenticated: "basic <user>:<password>", "refresh <token>" or
    // "anonymous".
    requests: Mutex<Vec<String>>,
}

fn reply(status: StatusCode, body: &str) -> Response {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    response
}

fn form_value(body: &str, key: &str) -> Option<String> {
    body.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| value.replace("%3A", ":").replace("%2F", "/"))
    })
}

// Hands out the access token for alice's password or for the identity token `refresh-me`;
// everything else under `/v2/` needs that access token.
async fn guard(State(log): State<Arc<TokenLog>>, request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let authorization = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string);

    if request.uri().path() == "/token" {
        let seen = if request.method() == Method::POST {
            let body = axum::body::to_bytes(request.into_body(), 64 * 1024)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert_eq!(
                form_value(&body, "grant_type").as_deref(),
                Some("refresh_token")
            );
            assert!(
                form_value(&body, "scope").unwrap().ends_with(":pull"),
                "{body}"
            );
            format!(
                "refresh {}",
                form_value(&body, "refresh_token").unwrap_or_default()
            )
        } else {
            match authorization
                .as_deref()
                .and_then(|a| a.strip_prefix("Basic "))
            {
                Some(encoded) => {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(encoded)
                        .unwrap();
                    format!("basic {}", String::from_utf8(decoded).unwrap())
                }
                None => "anonymous".to_string(),
            }
        };
        log.requests.lock().unwrap().push(seen.clone());
        return match seen.as_str() {
            "basic alice:s3cret" => {
                reply(StatusCode::OK, &format!("{{\"token\":\"{ACCESS_TOKEN}\"}}"))
            }
            "refresh refresh-me" => reply(
                StatusCode::OK,
                &format!("{{\"access_token\":\"{ACCESS_TOKEN}\"}}"),
            ),
            _ => reply(StatusCode::UNAUTHORIZED, "{}"),
        };
    }
    if authorization.as_deref() != Some(&format!("Bearer {ACCESS_TOKEN}")) {
        let mut response = reply(StatusCode::UNAUTHORIZED, "");
        let challenge = format!("Bearer realm=\"http://{host}/token\",service=\"fixture\"");
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge.parse().unwrap());
        return response;
    }
    next.run(request).await
}

struct Fixture {
    _dir: tempfile::TempDir,
    dir: std::path::PathBuf,
    server: Server,
    log: Arc<TokenLog>,
}

async fn private_registry() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, IMAGE, 101);
    let log = Arc::new(TokenLog::default());
    let router =
        serve::registry::router(source).layer(middleware::from_fn_with_state(log.clone(), guard));
    Fixture {
        dir: dir.path().to_path_buf(),
        _dir: dir,
        server: start(router).await,
        log,
    }
}

async fn pull(fixture: &Fixture, credentials: Credentials) -> enclave::error::Result<()> {
    let target = new_store(&fixture.dir, "target");
    let reference =
        Reference::parse(&format!("{}/team/private:1.0", fixture.server.host())).unwrap();
    let options = ImageOptions {
        plain_http: true,
        signatures: false,
        ..ImageOptions::default()
    };
    let client = RegistryClient::new(credentials).unwrap();
    add_image(&target, &client, &reference, &options, &Silent).await?;
    assert_verified(&target);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_password_from_a_credential_helper_gets_the_token() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = private_registry().await;
    let bin = fixture.dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let helper = bin.join("docker-credential-fixture");
    std::fs::write(
        &helper,
        "#!/bin/sh\nprintf '{\"Username\":\"alice\",\"Secret\":\"s3cret\"}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let config = format!(
        r#"{{"credHelpers":{{"{}":"fixture"}}}}"#,
        fixture.server.host()
    );
    let credentials = Credentials::from_docker_config(config.as_bytes())
        .unwrap()
        .with_search_path(&bin);

    pull(&fixture, credentials).await.unwrap();

    let requests = fixture.log.requests.lock().unwrap().clone();
    assert!(!requests.is_empty());
    assert!(
        requests.iter().all(|r| r == "basic alice:s3cret"),
        "{requests:?}"
    );
}

#[tokio::test]
async fn an_identity_token_is_exchanged_for_an_access_token() {
    let fixture = private_registry().await;
    let config = format!(
        r#"{{"auths":{{"{}":{{"identitytoken":"refresh-me"}}}}}}"#,
        fixture.server.host()
    );
    let credentials = Credentials::from_docker_config(config.as_bytes()).unwrap();

    pull(&fixture, credentials).await.unwrap();

    let requests = fixture.log.requests.lock().unwrap().clone();
    assert!(!requests.is_empty());
    assert!(
        requests.iter().all(|r| r == "refresh refresh-me"),
        "{requests:?}"
    );
}

#[tokio::test]
async fn without_credentials_the_registry_refuses() {
    let fixture = private_registry().await;

    let err = pull(&fixture, Credentials::anonymous()).await.unwrap_err();

    assert!(err.to_string().contains("HTTP 401"), "{err}");
    assert_eq!(*fixture.log.requests.lock().unwrap(), ["anonymous"]);
}
