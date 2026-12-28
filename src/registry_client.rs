//! A client for the OCI distribution API: manifests, blobs, tags, uploads and token authentication.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use reqwest::header::{
    HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LINK,
    LOCATION, RANGE, WWW_AUTHENTICATE,
};
use reqwest::{RequestBuilder, Response, StatusCode, Url};
use serde::Deserialize;

use crate::credentials::{Credential, Credentials};
use crate::digest::Digest;
use crate::error::{redact_url, Error, Result};
use crate::oci::{
    is_manifest_media_type, Descriptor, Document, Index, ACCEPT_MANIFESTS, MAX_MANIFEST_BYTES,
    MEDIA_OCI_INDEX,
};
use crate::reference::{api_host, Reference};
use crate::store::{AsyncBlobWriter, Store};

/// How many blobs are downloaded at once unless the client is told otherwise.
pub const DEFAULT_PARALLEL_DOWNLOADS: usize = 4;

const DIGEST_HEADER: &str = "Docker-Content-Digest";
const SUBJECT_HEADER: &str = "OCI-Subject";
const MAX_TAG_PAGES: usize = 100;
const MAX_ERROR_DETAIL: usize = 300;
// How many times a blob download is tried when the connection fails or the server answers
// with a temporary error, counting from the last attempt that made progress.
const BLOB_ATTEMPTS: u32 = 4;
const RETRY_DELAY: Duration = Duration::from_millis(500);

/// Where a blob download comes from: a registry, through its authentication, or a plain URL.
enum Source<'a> {
    Registry(&'a Remote),
    Url(Url),
}

/// One repository on one registry, and whether to reach it without TLS.
#[derive(Clone, Debug)]
pub struct Remote {
    pub registry: String,
    pub repository: String,
    pub plain_http: bool,
}

impl Remote {
    pub fn new(reference: &Reference, plain_http: bool) -> Self {
        Remote {
            registry: reference.registry.clone(),
            repository: reference.repository.clone(),
            plain_http,
        }
    }

    fn base(&self) -> String {
        let scheme = if self.plain_http { "http" } else { "https" };
        format!(
            "{scheme}://{}/v2/{}",
            api_host(&self.registry),
            self.repository
        )
    }
}

#[derive(Clone, Debug)]
pub struct FetchedManifest {
    pub bytes: Vec<u8>,
    pub media_type: String,
    pub digest: Digest,
}

impl FetchedManifest {
    pub fn descriptor(&self) -> Descriptor {
        Descriptor::new(
            &self.media_type,
            self.digest.clone(),
            self.bytes.len() as u64,
        )
    }
}

pub struct RegistryClient {
    http: reqwest::Client,
    credentials: Credentials,
    // Authorization header values, keyed by registry, repository and requested actions.
    authorizations: Mutex<HashMap<String, HeaderValue>>,
    // Repositories whose registry answered that it has no referrers API.
    without_referrers_api: Mutex<HashSet<String>>,
    // Bounds how many blob downloads run at once, across every caller of this client.
    downloads: tokio::sync::Semaphore,
    parallel_downloads: usize,
}

impl RegistryClient {
    pub fn new(credentials: Credentials) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("enclave/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| Error::Other(format!("cannot set up the HTTP client: {e}")))?;
        Ok(RegistryClient {
            http,
            credentials,
            authorizations: Mutex::new(HashMap::new()),
            without_referrers_api: Mutex::new(HashSet::new()),
            downloads: tokio::sync::Semaphore::new(DEFAULT_PARALLEL_DOWNLOADS),
            parallel_downloads: DEFAULT_PARALLEL_DOWNLOADS,
        })
    }

    /// Sets how many blobs are downloaded at once; 1 downloads one after the other.
    pub fn with_parallel_downloads(mut self, count: usize) -> Self {
        self.parallel_downloads = count.max(1);
        self.downloads = tokio::sync::Semaphore::new(self.parallel_downloads);
        self
    }

    /// How many blobs are downloaded at once.
    pub fn parallel_downloads(&self) -> usize {
        self.parallel_downloads
    }

    fn cached_authorization(&self, key: &str) -> Option<HeaderValue> {
        self.authorizations
            .lock()
            .ok()
            .and_then(|cache| cache.get(key).cloned())
    }

    // Sends once, and once more with credentials when the registry answers with a challenge.
    async fn send(
        &self,
        remote: &Remote,
        actions: &str,
        url: &str,
        build: impl Fn() -> Result<RequestBuilder>,
    ) -> Result<Response> {
        let key = format!("{}/{}?{actions}", remote.registry, remote.repository);
        let mut request = build()?;
        if let Some(value) = self.cached_authorization(&key) {
            request = request.header(AUTHORIZATION, value);
        }
        let response = request.send().await.map_err(|e| Error::http(url, e))?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }

        let challenges: Vec<Challenge> = response
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(Challenge::parse)
            .collect();
        drop(response);
        let value = self.authorize(remote, actions, &challenges).await?;
        if let Ok(mut cache) = self.authorizations.lock() {
            cache.insert(key, value.clone());
        }
        build()?
            .header(AUTHORIZATION, value)
            .send()
            .await
            .map_err(|e| Error::http(url, e))
    }

    async fn authorize(
        &self,
        remote: &Remote,
        actions: &str,
        challenges: &[Challenge],
    ) -> Result<HeaderValue> {
        let auth_error = |reason: String| Error::Auth {
            registry: remote.registry.clone(),
            reason,
        };
        let credential = self.credentials.lookup(&remote.registry).await?;

        if let Some(bearer) = challenges.iter().find(|c| c.scheme == "bearer") {
            let realm = bearer
                .params
                .get("realm")
                .ok_or_else(|| auth_error("the challenge names no token endpoint".to_string()))?;
            let mut url = Url::parse(realm)
                .map_err(|_| auth_error("the token endpoint is not a valid URL".to_string()))?;
            // Credentials must not travel in clear text unless the registry itself does.
            let allowed = url.scheme() == "https" || (url.scheme() == "http" && remote.plain_http);
            if !allowed {
                return Err(auth_error("the token endpoint is not HTTPS".to_string()));
            }
            let service = bearer.params.get("service");
            let scope = format!("repository:{}:{actions}", remote.repository);
            let shown = redact_url(url.as_str());
            let request = match &credential {
                // The OAuth2 refresh-token grant, as the Docker client sends it.
                Some(Credential::IdentityToken(token)) => {
                    let mut form = vec![
                        ("grant_type", "refresh_token"),
                        ("refresh_token", token.as_str()),
                        ("scope", scope.as_str()),
                        ("client_id", "enclave"),
                    ];
                    if let Some(service) = service {
                        form.push(("service", service.as_str()));
                    }
                    self.http.post(url).form(&form)
                }
                _ => {
                    {
                        let mut query = url.query_pairs_mut();
                        if let Some(service) = service {
                            query.append_pair("service", service);
                        }
                        query.append_pair("scope", &scope);
                    }
                    let request = self.http.get(url);
                    match &credential {
                        Some(Credential::Password { username, password }) => {
                            request.basic_auth(username, Some(password))
                        }
                        _ => request,
                    }
                }
            };
            let response = request.send().await.map_err(|e| Error::http(&shown, e))?;
            if !response.status().is_success() {
                return Err(auth_error(format!(
                    "the token endpoint answered HTTP {}",
                    response.status().as_u16()
                )));
            }
            #[derive(Deserialize)]
            struct TokenResponse {
                token: Option<String>,
                access_token: Option<String>,
            }
            let body = read_limited(response, MAX_MANIFEST_BYTES, &shown).await?;
            let token = serde_json::from_slice::<TokenResponse>(&body)
                .ok()
                .and_then(|t| t.access_token.or(t.token))
                .ok_or_else(|| auth_error("the token endpoint returned no token".to_string()))?;
            return sensitive_header(&format!("Bearer {token}"))
                .ok_or_else(|| auth_error("the token is not a valid header value".to_string()));
        }

        if challenges.iter().any(|c| c.scheme == "basic") {
            let (username, password) =
                match credential {
                    Some(Credential::Password { username, password }) => (username, password),
                    Some(Credential::IdentityToken(_)) => return Err(auth_error(
                        "it asks for a password and only an identity token is configured for it"
                            .to_string(),
                    )),
                    None => {
                        return Err(auth_error(
                            "it asks for credentials and none are configured for it".to_string(),
                        ))
                    }
                };
            let pair = format!("{username}:{password}");
            let encoded = base64::engine::general_purpose::STANDARD.encode(pair);
            return sensitive_header(&format!("Basic {encoded}")).ok_or_else(|| {
                auth_error("the credentials are not a valid header value".to_string())
            });
        }

        Err(auth_error(
            "it answered 401 without a challenge this client understands".to_string(),
        ))
    }

    /// Fetches a manifest by tag or digest and verifies its digest. `None` means it does not exist.
    pub async fn manifest(
        &self,
        remote: &Remote,
        identifier: &str,
    ) -> Result<Option<FetchedManifest>> {
        let url = format!("{}/manifests/{identifier}", remote.base());
        let response = self
            .send(remote, "pull", &url, || {
                Ok(self.http.get(&url).header(ACCEPT, ACCEPT_MANIFESTS))
            })
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(status_error(&url, response).await);
        }

        let content_type = header_text(&response, CONTENT_TYPE.as_str())
            .map(|v| v.split(';').next().unwrap_or("").trim().to_string());
        let header_digest = header_text(&response, DIGEST_HEADER);
        let bytes = read_limited(response, MAX_MANIFEST_BYTES, &url).await?;
        let digest = Digest::of(&bytes);

        // A digest in the request is authoritative; otherwise the registry's own claim is checked.
        let expected = match Digest::parse(identifier) {
            Ok(requested) => Some(requested),
            Err(_) => header_digest.and_then(|d| Digest::parse(&d).ok()),
        };
        if let Some(expected) = expected {
            if expected != digest {
                return Err(Error::DigestMismatch {
                    what: format!("manifest {identifier}"),
                    expected,
                    actual: digest,
                });
            }
        }

        let media_type = match content_type {
            Some(media_type) if is_manifest_media_type(&media_type) => media_type,
            _ => Document::parse(&bytes, &url)?.media_type().to_string(),
        };
        Ok(Some(FetchedManifest {
            bytes,
            media_type,
            digest,
        }))
    }

    /// Asks the referrers API what refers to `subject`. `None` means the registry has no
    /// such API, in which case the listing lives under a tag instead.
    pub async fn referrers(
        &self,
        remote: &Remote,
        subject: &Digest,
    ) -> Result<Option<Vec<Descriptor>>> {
        let key = format!("{}/{}", remote.registry, remote.repository);
        let known_absent = self
            .without_referrers_api
            .lock()
            .is_ok_and(|absent| absent.contains(&key));
        if known_absent {
            return Ok(None);
        }

        let mut listed = Vec::new();
        let mut url = format!("{}/referrers/{subject}", remote.base());
        for _ in 0..MAX_TAG_PAGES {
            let response = self
                .send(remote, "pull", &url, || {
                    Ok(self.http.get(&url).header(ACCEPT, MEDIA_OCI_INDEX))
                })
                .await?;
            let status = response.status();
            let next = header_text(&response, LINK.as_str())
                .and_then(|link| next_link(&link))
                .and_then(|next| Url::parse(&url).ok()?.join(&next).ok());
            // A registry that predates the API answers 404, or another client error for a
            // path it does not know. Refusals and server errors are real failures.
            let refused = matches!(
                status,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
            );
            let page = if status.is_success() {
                let body = read_limited(response, MAX_MANIFEST_BYTES, &url).await?;
                serde_json::from_slice::<Index>(&body).ok()
            } else if status.is_client_error() && !refused {
                None
            } else {
                return Err(status_error(&url, response).await);
            };
            let Some(page) = page else {
                if let Ok(mut absent) = self.without_referrers_api.lock() {
                    absent.insert(key);
                }
                return Ok(None);
            };
            listed.extend(page.manifests);
            match next {
                Some(next) => url = next.to_string(),
                None => break,
            }
        }
        Ok(Some(listed))
    }

    /// Lists every tag of a repository, following pagination links.
    pub async fn tags(&self, remote: &Remote) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct TagList {
            tags: Option<Vec<String>>,
        }
        let mut tags = Vec::new();
        let mut url = format!("{}/tags/list?n=1000", remote.base());
        for _ in 0..MAX_TAG_PAGES {
            let response = self
                .send(remote, "pull", &url, || Ok(self.http.get(&url)))
                .await?;
            if !response.status().is_success() {
                return Err(status_error(&url, response).await);
            }
            let next = header_text(&response, LINK.as_str())
                .and_then(|link| next_link(&link))
                .and_then(|next| Url::parse(&url).ok()?.join(&next).ok());
            let body = read_limited(response, MAX_MANIFEST_BYTES, &url).await?;
            let page: TagList = serde_json::from_slice(&body).map_err(|e| Error::json(&url, e))?;
            tags.extend(page.tags.unwrap_or_default());
            match next {
                Some(next) => url = next.to_string(),
                None => break,
            }
        }
        Ok(tags)
    }

    /// Streams a blob into the store, verifying digest and size. Returns false when it was
    /// already there. An interrupted download is resumed, in this run or a later one.
    pub async fn pull_blob(
        &self,
        remote: &Remote,
        descriptor: &Descriptor,
        store: &Store,
    ) -> Result<bool> {
        if store.has_blob(&descriptor.digest) {
            return Ok(false);
        }
        let _permit = self
            .downloads
            .acquire()
            .await
            .map_err(|e| Error::Other(format!("downloads were stopped: {e}")))?;
        let url = format!("{}/blobs/{}", remote.base(), descriptor.digest);
        self.fetch_blob(
            &Source::Registry(remote),
            &url,
            store,
            &descriptor.digest,
            Some(descriptor.size),
        )
        .await?;
        Ok(true)
    }

    /// Downloads a blob whose digest is known into the store, resuming from the bytes an
    /// earlier attempt left. A connection that fails, or a temporary error from the server,
    /// is retried from where it stopped. Resumed bytes that turn out not to belong to the
    /// blob are discarded and the blob is downloaded once more from the start.
    async fn fetch_blob(
        &self,
        source: &Source<'_>,
        url: &str,
        store: &Store,
        digest: &Digest,
        size: Option<u64>,
    ) -> Result<(Digest, u64)> {
        let mut writer = store.resumable_blob_writer(digest).await?;
        let mut resumed = writer.written() > 0;
        let mut failures = 0;
        loop {
            let before = writer.written();
            if let Err(e) = self.fetch_rest(source, url, &mut writer, size).await {
                if writer.written() > before {
                    failures = 0;
                }
                failures += 1;
                if !is_temporary(&e) || failures >= BLOB_ATTEMPTS {
                    return Err(e);
                }
                tokio::time::sleep(RETRY_DELAY * failures).await;
                continue;
            }
            match writer.commit(Some(digest), size).await {
                Err(Error::DigestMismatch { .. } | Error::SizeMismatch { .. }) if resumed => {
                    resumed = false;
                    writer = store.resumable_blob_writer(digest).await?;
                }
                result => return result,
            }
        }
    }

    // Asks for the bytes after those the writer has and appends them. From a server that
    // ignores the range and sends the whole blob, the bytes already kept are skipped, so a
    // connection that fails again loses nothing; the digest check at the end confirms they
    // matched. A server that sends a different range is asked once more for the whole blob.
    async fn fetch_rest(
        &self,
        source: &Source<'_>,
        url: &str,
        writer: &mut AsyncBlobWriter,
        size: Option<u64>,
    ) -> Result<()> {
        if size.is_some_and(|size| writer.written() > size) {
            writer.restart().await?;
        }
        loop {
            let offset = writer.written();
            if size == Some(offset) && offset > 0 {
                return Ok(());
            }
            let build = || {
                let request = match source {
                    Source::Registry(_) => self.http.get(url),
                    Source::Url(parsed) => self.http.get(parsed.clone()),
                };
                Ok(if offset > 0 {
                    request.header(RANGE, format!("bytes={offset}-"))
                } else {
                    request
                })
            };
            let mut response = match source {
                Source::Registry(remote) => self.send(remote, "pull", url, build).await?,
                Source::Url(_) => build()?.send().await.map_err(|e| Error::http(url, e))?,
            };
            let status = response.status();
            if offset > 0 && status == StatusCode::RANGE_NOT_SATISFIABLE {
                // More bytes were kept than the blob has.
                writer.restart().await?;
                continue;
            }
            if !status.is_success() {
                return Err(status_error(url, response).await);
            }
            let mut skip = 0u64;
            if offset > 0 && status != StatusCode::PARTIAL_CONTENT {
                skip = offset;
            } else if offset > 0 && range_start(&response) != Some(offset) {
                writer.restart().await?;
                continue;
            }
            while let Some(chunk) = response.chunk().await.map_err(|e| Error::http(url, e))? {
                let skipped = skip.min(chunk.len() as u64);
                skip -= skipped;
                writer.write(&chunk[skipped as usize..]).await?;
                if let Some(size) = size.filter(|size| writer.written() > *size) {
                    writer.restart().await?;
                    return Err(Error::Status {
                        url: redact_url(url),
                        status: status.as_u16(),
                        detail: format!(": it sent more than the {size} bytes expected"),
                    });
                }
            }
            return Ok(());
        }
    }

    /// Pulls several blobs at once, up to the client's limit, each digest once. Returns how
    /// many were fetched and how many were already there, a repeated digest counting as
    /// already there. The first failure stops the rest; what they had downloaded is kept
    /// for the next attempt.
    pub async fn pull_blobs<'a>(
        &self,
        remote: &Remote,
        descriptors: impl IntoIterator<Item = &'a Descriptor>,
        store: &Store,
    ) -> Result<(usize, usize)> {
        let mut seen = HashSet::new();
        let mut repeated = 0;
        let mut unique = Vec::new();
        for descriptor in descriptors {
            if seen.insert(&descriptor.digest) {
                unique.push(descriptor);
            } else {
                repeated += 1;
            }
        }
        let pulled = futures_util::future::try_join_all(
            unique
                .into_iter()
                .map(|descriptor| self.pull_blob(remote, descriptor, store)),
        )
        .await?;
        let fetched = pulled.iter().filter(|&&fetched| fetched).count();
        Ok((fetched, pulled.len() - fetched + repeated))
    }

    pub async fn blob_exists(&self, remote: &Remote, digest: &Digest) -> Result<bool> {
        let url = format!("{}/blobs/{digest}", remote.base());
        let response = self
            .send(remote, "pull,push", &url, || Ok(self.http.head(&url)))
            .await?;
        match response.status() {
            status if status.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            _ => Err(status_error(&url, response).await),
        }
    }

    /// Uploads a blob in one request unless the registry already has it. Returns whether it uploaded.
    pub async fn push_blob(
        &self,
        remote: &Remote,
        digest: &Digest,
        size: u64,
        path: &Path,
    ) -> Result<bool> {
        if self.blob_exists(remote, digest).await? {
            return Ok(false);
        }
        let start = format!("{}/blobs/uploads/", remote.base());
        let response = self
            .send(remote, "pull,push", &start, || {
                Ok(self.http.post(&start).header(CONTENT_LENGTH, 0))
            })
            .await?;
        if response.status() != StatusCode::ACCEPTED {
            return Err(status_error(&start, response).await);
        }
        let location = header_text(&response, LOCATION.as_str()).ok_or_else(|| Error::Status {
            url: redact_url(&start),
            status: response.status().as_u16(),
            detail: ": the registry did not say where to upload".to_string(),
        })?;
        let mut upload = Url::parse(&start)
            .and_then(|base| base.join(&location))
            .map_err(|e| Error::InvalidUrl {
                url: redact_url(&location),
                reason: e.to_string(),
            })?;
        upload
            .query_pairs_mut()
            .append_pair("digest", digest.as_str());
        let shown = redact_url(upload.as_str());

        let response = self
            .send(remote, "pull,push", &shown, || {
                let file = std::fs::File::open(path).map_err(|e| Error::path(path, e))?;
                Ok(self
                    .http
                    .put(upload.clone())
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header(CONTENT_LENGTH, size)
                    .body(tokio::fs::File::from_std(file)))
            })
            .await?;
        if !response.status().is_success() {
            return Err(status_error(&shown, response).await);
        }
        Ok(true)
    }

    /// Pushes a manifest. Returns true when the registry acknowledged the manifest's subject,
    /// which means it lists referrers itself and needs no fallback tag.
    pub async fn push_manifest(
        &self,
        remote: &Remote,
        identifier: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<bool> {
        let url = format!("{}/manifests/{identifier}", remote.base());
        let response = self
            .send(remote, "pull,push", &url, || {
                Ok(self
                    .http
                    .put(&url)
                    .header(CONTENT_TYPE, media_type)
                    .body(bytes.to_vec()))
            })
            .await?;
        if !response.status().is_success() {
            return Err(status_error(&url, response).await);
        }
        Ok(response.headers().contains_key(SUBJECT_HEADER))
    }

    /// Downloads a small document such as a chart repository index into memory.
    pub async fn get_bytes(&self, url: &str, plain_http: bool, limit: u64) -> Result<Vec<u8>> {
        let parsed = checked_url(url, plain_http)?;
        let shown = redact_url(url);
        let response = self
            .http
            .get(parsed)
            .send()
            .await
            .map_err(|e| Error::http(&shown, e))?;
        if !response.status().is_success() {
            return Err(status_error(&shown, response).await);
        }
        read_limited(response, limit, &shown).await
    }

    /// Streams any URL into the store as a blob. When the digest is known, it is checked and
    /// an interrupted download is resumed as for [`RegistryClient::pull_blob`].
    pub async fn download(
        &self,
        url: &str,
        plain_http: bool,
        store: &Store,
        expected: Option<&Digest>,
    ) -> Result<(Digest, u64)> {
        let parsed = checked_url(url, plain_http)?;
        let shown = redact_url(url);
        if let Some(expected) = expected {
            return self
                .fetch_blob(&Source::Url(parsed), &shown, store, expected, None)
                .await;
        }
        let mut response = self
            .http
            .get(parsed)
            .send()
            .await
            .map_err(|e| Error::http(&shown, e))?;
        if !response.status().is_success() {
            return Err(status_error(&shown, response).await);
        }
        let mut writer = store.async_blob_writer().await?;
        while let Some(chunk) = response.chunk().await.map_err(|e| Error::http(&shown, e))? {
            writer.write(&chunk).await?;
        }
        writer.commit(expected, None).await
    }
}

/// Parses a URL and refuses plain HTTP unless the caller opted in.
pub fn checked_url(url: &str, plain_http: bool) -> Result<Url> {
    let invalid = |reason: &str| Error::InvalidUrl {
        url: redact_url(url),
        reason: reason.to_string(),
    };
    let parsed = Url::parse(url).map_err(|_| invalid("not a valid URL"))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if plain_http => Ok(parsed),
        "http" => Err(invalid("plain HTTP is only used with --plain-http")),
        _ => Err(invalid("only https and http URLs are supported")),
    }
}

// Whether trying again may succeed: the connection failed, or the server answered with an
// error that says it is temporary.
fn is_temporary(error: &Error) -> bool {
    match error {
        Error::Http { .. } => true,
        Error::Status { status, .. } => matches!(status, 408 | 429 | 500..=599),
        _ => false,
    }
}

// The first byte position of a `Content-Range: bytes first-last/size` answer.
fn range_start(response: &Response) -> Option<u64> {
    header_text(response, CONTENT_RANGE.as_str())?
        .trim()
        .strip_prefix("bytes ")?
        .split('-')
        .next()?
        .trim()
        .parse()
        .ok()
}

fn sensitive_header(value: &str) -> Option<HeaderValue> {
    let mut header = HeaderValue::from_str(value).ok()?;
    header.set_sensitive(true);
    Some(header)
}

fn header_text(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

async fn read_limited(mut response: Response, limit: u64, url: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| Error::http(url, e))? {
        if (bytes.len() + chunk.len()) as u64 > limit {
            return Err(Error::Status {
                url: redact_url(url),
                status: response.status().as_u16(),
                detail: format!(": the response is larger than {limit} bytes"),
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn status_error(url: &str, response: Response) -> Error {
    let status = response.status().as_u16();
    let body = read_limited(response, 64 * 1024, url)
        .await
        .unwrap_or_default();
    let text: String = String::from_utf8_lossy(&body)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_ERROR_DETAIL)
        .collect();
    Error::Status {
        url: redact_url(url),
        status,
        detail: if text.is_empty() {
            String::new()
        } else {
            format!(": {text}")
        },
    }
}

// Extracts the target of `<...>; rel="next"` from a Link header.
fn next_link(header: &str) -> Option<String> {
    header.split(',').find_map(|part| {
        let (target, params) = part.split_once(';')?;
        if !params.contains("rel=\"next\"") && !params.contains("rel=next") {
            return None;
        }
        let target = target.trim();
        Some(target.strip_prefix('<')?.strip_suffix('>')?.to_string())
    })
}

/// One `WWW-Authenticate` challenge: a lowercased scheme and its parameters.
#[derive(Debug, PartialEq, Eq)]
struct Challenge {
    scheme: String,
    params: HashMap<String, String>,
}

impl Challenge {
    fn parse(header: &str) -> Option<Self> {
        let header = header.trim();
        let (scheme, rest) = match header.split_once(' ') {
            Some((scheme, rest)) => (scheme, rest),
            None => (header, ""),
        };
        if scheme.is_empty() {
            return None;
        }
        let mut params = HashMap::new();
        let mut chars = rest.chars().peekable();
        loop {
            while chars.peek().is_some_and(|c| *c == ',' || c.is_whitespace()) {
                chars.next();
            }
            let mut key = String::new();
            while let Some(c) = chars.peek().copied() {
                if c == '=' || c == ',' {
                    break;
                }
                key.push(c);
                chars.next();
            }
            if key.is_empty() {
                break;
            }
            let mut value = String::new();
            if chars.peek() == Some(&'=') {
                chars.next();
                if chars.peek() == Some(&'"') {
                    chars.next();
                    // Quoted values may contain commas, as in a scope listing several actions.
                    while let Some(c) = chars.next() {
                        match c {
                            '"' => break,
                            '\\' => value.extend(chars.next()),
                            other => value.push(other),
                        }
                    }
                } else {
                    while let Some(c) = chars.peek().copied() {
                        if c == ',' {
                            break;
                        }
                        value.push(c);
                        chars.next();
                    }
                }
            }
            params.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
        }
        Some(Challenge {
            scheme: scheme.to_ascii_lowercase(),
            params,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_challenge_keeps_commas_inside_quotes() {
        let challenge = Challenge::parse(
            r#"Bearer realm="https://auth.example.test/token",service="registry.example.test",scope="repository:library/busybox:pull,push""#,
        )
        .unwrap();
        assert_eq!(challenge.scheme, "bearer");
        assert_eq!(challenge.params["realm"], "https://auth.example.test/token");
        assert_eq!(challenge.params["service"], "registry.example.test");
        assert_eq!(
            challenge.params["scope"],
            "repository:library/busybox:pull,push"
        );
    }

    #[test]
    fn basic_challenge_and_unquoted_values_parse() {
        let challenge = Challenge::parse(r#"Basic realm="Registry", charset=UTF-8"#).unwrap();
        assert_eq!(challenge.scheme, "basic");
        assert_eq!(challenge.params["realm"], "Registry");
        assert_eq!(challenge.params["charset"], "UTF-8");
        assert_eq!(Challenge::parse("Negotiate").unwrap().scheme, "negotiate");
        assert!(Challenge::parse("").is_none());
    }

    #[test]
    fn next_link_is_found_among_several() {
        assert_eq!(
            next_link(r#"</v2/a/tags/list?n=2&last=b>; rel="next""#).as_deref(),
            Some("/v2/a/tags/list?n=2&last=b")
        );
        assert_eq!(
            next_link(r#"<https://x.test/1>; rel="prev", <https://x.test/3>; rel="next""#)
                .as_deref(),
            Some("https://x.test/3")
        );
        assert_eq!(next_link(r#"<https://x.test/1>; rel="prev""#), None);
    }

    #[test]
    fn plain_http_urls_need_an_explicit_opt_in() {
        assert!(checked_url("https://example.test/a", false).is_ok());
        assert!(checked_url("http://example.test/a", true).is_ok());
        assert!(checked_url("http://example.test/a", false).is_err());
        assert!(checked_url("file:///etc/passwd", true).is_err());
        assert!(checked_url("not a url", true).is_err());
    }

    #[test]
    fn docker_hub_is_reached_through_its_api_host() {
        let reference = Reference::parse("busybox:1.36").unwrap();
        let remote = Remote::new(&reference, false);
        assert_eq!(
            remote.base(),
            "https://registry-1.docker.io/v2/library/busybox"
        );
        let local = Remote::new(&Reference::parse("localhost:5000/a/b").unwrap(), true);
        assert_eq!(local.base(), "http://localhost:5000/v2/a/b");
    }
}
