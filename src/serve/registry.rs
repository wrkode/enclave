//! A read-only implementation of the OCI distribution API over the store.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{ALLOW, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, Response, StatusCode};
use axum::Router;

use super::{
    blob_response, empty, log_request, manifest_response, percent_decode, query_param, text,
};
use crate::digest::Digest;
use crate::error::Result;
use crate::oci::{Descriptor, Document, MEDIA_OCI_INDEX};
use crate::reference::{is_valid_component, is_valid_repository, normalize_registry, Reference};
use crate::referrers;
use crate::store::{Entry, Kind, Store};

const JSON: &str = "application/json";
const API_VERSION_HEADER: &str = "docker-distribution-api-version";
const FILTERS_APPLIED_HEADER: &str = "oci-filters-applied";
const FILES_NAMESPACE: &str = "files";
const FILE_TAG: &str = "latest";

/// How one store entry appears to registry clients.
#[derive(Clone, Debug)]
pub struct Served {
    /// The registry the image originally came from; charts and files have none.
    pub host: Option<String>,
    pub repository: String,
    pub tag: Option<String>,
    pub entry: Entry,
}

/// Maps an entry to a repository and tag: images drop their registry host, charts and their
/// signatures and referrers are served under the chart name, files under `files/<name>:latest`.
pub fn served(entry: &Entry) -> Option<Served> {
    let (host, repository, tag) = match entry.kind {
        Kind::Referrer if entry.chart().is_some() => (None, entry.chart()?.to_string(), None),
        // A chart's signature is filed as `<chart>:sha256-<hex>.sig`.
        Kind::Signature if entry.chart().is_some() => {
            let (_, tag) = entry.name.split_once(':')?;
            (None, entry.chart()?.to_string(), Some(tag.to_string()))
        }
        Kind::Image | Kind::Signature | Kind::Referrer => {
            let reference = Reference::parse(&entry.name).ok()?;
            (
                Some(reference.registry),
                reference.repository,
                reference.tag,
            )
        }
        Kind::Chart => {
            let (name, tag) = entry.name.split_once(':')?;
            (None, name.to_string(), Some(tag.to_string()))
        }
        // What a kind this release does not know should be served as is not known either.
        Kind::Unknown => return None,
        Kind::File => {
            let name = entry.name.to_ascii_lowercase();
            if !is_valid_component(&name) {
                return None;
            }
            (
                None,
                format!("{FILES_NAMESPACE}/{name}"),
                Some(FILE_TAG.to_string()),
            )
        }
    };
    is_valid_repository(&repository).then(|| Served {
        host,
        repository,
        tag,
        entry: entry.clone(),
    })
}

pub fn served_entries(store: &Store) -> Result<Vec<Served>> {
    Ok(store.entries()?.iter().filter_map(served).collect())
}

struct RegistryState {
    store: Store,
    log_requests: bool,
}

pub fn router(store: Store) -> Router {
    router_with(store, false)
}

/// The same router, optionally writing a line per request to standard error.
pub fn router_with(store: Store, log_requests: bool) -> Router {
    Router::new()
        .fallback(handle)
        .with_state(Arc::new(RegistryState {
            store,
            log_requests,
        }))
}

enum Route<'a> {
    Base,
    Catalog,
    Tags(&'a str),
    Manifest(&'a str, &'a str),
    Blob(&'a str, &'a str),
    Referrers(&'a str, &'a str),
    Unknown,
}

// Repository names contain slashes, so the path is split on its last API keyword.
fn route(path: &str) -> Route<'_> {
    let Some(rest) = path.strip_prefix("/v2") else {
        return Route::Unknown;
    };
    match rest {
        "" | "/" => return Route::Base,
        "/_catalog" => return Route::Catalog,
        _ => {}
    }
    let Some(rest) = rest.strip_prefix('/') else {
        return Route::Unknown;
    };
    if let Some(name) = rest.strip_suffix("/tags/list") {
        return Route::Tags(name);
    }
    if let Some((name, reference)) = rest.rsplit_once("/manifests/") {
        return Route::Manifest(name, reference);
    }
    if let Some((name, digest)) = rest.rsplit_once("/blobs/") {
        return Route::Blob(name, digest);
    }
    if let Some((name, digest)) = rest.rsplit_once("/referrers/") {
        return Route::Referrers(name, digest);
    }
    Route::Unknown
}

fn error(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let body = serde_json::json!({
        "errors": [{ "code": code, "message": message, "detail": null }]
    });
    let mut response = text(status, JSON, body.to_string());
    add_api_version(&mut response);
    response
}

fn add_api_version(response: &mut Response<Body>) {
    response
        .headers_mut()
        .insert(API_VERSION_HEADER, HeaderValue::from_static("registry/2.0"));
}

fn json(value: serde_json::Value) -> Response<Body> {
    let mut response = text(StatusCode::OK, JSON, value.to_string());
    add_api_version(&mut response);
    response
}

fn name_unknown() -> Response<Body> {
    error(
        StatusCode::NOT_FOUND,
        "NAME_UNKNOWN",
        "repository name not known to registry",
    )
}

fn internal(e: crate::Error) -> Response<Body> {
    error(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", &e.to_string())
}

async fn handle(State(state): State<Arc<RegistryState>>, request: Request) -> Response<Body> {
    let method = request.method().clone();
    let target = request.uri().to_string();
    let response = respond(&state, request).await;
    log_request(state.log_requests, &method, &target, &response);
    response
}

async fn respond(state: &RegistryState, request: Request) -> Response<Body> {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let parsed = route(&path);
    if matches!(parsed, Route::Unknown) {
        return error(StatusCode::NOT_FOUND, "NOT_FOUND", "no such endpoint");
    }
    // The store is never modified over HTTP: pushes, uploads and deletes all end here.
    if method != Method::GET && method != Method::HEAD {
        let mut response = error(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "this registry is read-only",
        );
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }

    let query = request.uri().query();
    let entries = match served_entries(&state.store) {
        Ok(entries) => entries,
        Err(e) => return internal(e),
    };
    let mut response = match parsed {
        Route::Base => json(serde_json::json!({})),
        Route::Catalog => {
            let repositories: BTreeSet<&str> =
                entries.iter().map(|s| s.repository.as_str()).collect();
            json(serde_json::json!({ "repositories": repositories }))
        }
        Route::Tags(name) => {
            let matching = candidates(&entries, name, query);
            if matching.is_empty() {
                return name_unknown();
            }
            let tags: BTreeSet<&str> = matching.iter().filter_map(|s| s.tag.as_deref()).collect();
            json(serde_json::json!({ "name": name, "tags": page(tags, query) }))
        }
        Route::Manifest(name, reference) => {
            let matching = candidates(&entries, name, query);
            if matching.is_empty() {
                return name_unknown();
            }
            if let Some(descriptor) = find_manifest(&state.store, &matching, reference) {
                blob_response(
                    &state.store,
                    &descriptor.digest,
                    &descriptor.media_type,
                    &method,
                    request.headers(),
                    true,
                )
                .await
            } else if let Some(listing) = referrers_listing(&state.store, &matching, reference) {
                manifest_response(listing, MEDIA_OCI_INDEX, &method)
            } else {
                error(
                    StatusCode::NOT_FOUND,
                    "MANIFEST_UNKNOWN",
                    "manifest unknown",
                )
            }
        }
        Route::Referrers(name, digest) => {
            let matching = candidates(&entries, name, query);
            if matching.is_empty() {
                return name_unknown();
            }
            let Ok(subject) = Digest::parse(digest) else {
                return error(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "invalid digest");
            };
            let wanted = query_param(query, "artifactType");
            let stored = matching.iter().map(|s| &s.entry);
            // A subject nothing refers to gets an empty listing, not an error.
            let listing = referrers::listing(&state.store, stored, &subject, wanted.as_deref())
                .and_then(|index| referrers::listing_bytes(&index));
            match listing {
                Ok(bytes) => {
                    let mut response = manifest_response(bytes, MEDIA_OCI_INDEX, &method);
                    if wanted.is_some() {
                        response.headers_mut().insert(
                            FILTERS_APPLIED_HEADER,
                            HeaderValue::from_static("artifactType"),
                        );
                    }
                    response
                }
                Err(e) => internal(e),
            }
        }
        Route::Blob(name, digest) => {
            if candidates(&entries, name, query).is_empty() {
                return name_unknown();
            }
            let Ok(digest) = Digest::parse(digest) else {
                return error(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "invalid digest");
            };
            if !state.store.has_blob(&digest) {
                return error(
                    StatusCode::NOT_FOUND,
                    "BLOB_UNKNOWN",
                    "blob unknown to registry",
                );
            }
            blob_response(
                &state.store,
                &digest,
                "application/octet-stream",
                &method,
                request.headers(),
                true,
            )
            .await
        }
        Route::Unknown => empty(StatusCode::NOT_FOUND),
    };
    add_api_version(&mut response);
    if response.status() == StatusCode::NOT_FOUND && !response.headers().contains_key(CONTENT_TYPE)
    {
        return error(
            StatusCode::NOT_FOUND,
            "BLOB_UNKNOWN",
            "blob unknown to registry",
        );
    }
    response
}

/// The entries a request for `name` may refer to. A name matches with or without the
/// original registry host, and a mirror's `ns` parameter narrows it to that registry.
fn candidates<'a>(entries: &'a [Served], name: &str, query: Option<&str>) -> Vec<&'a Served> {
    let matching: Vec<&Served> = entries
        .iter()
        .filter(|s| {
            s.repository == name
                || s.host.as_deref().is_some_and(|host| {
                    name.strip_prefix(host).and_then(|r| r.strip_prefix('/'))
                        == Some(s.repository.as_str())
                })
        })
        .collect();
    let Some(namespace) = query_param(query, "ns").map(|ns| normalize_registry(&ns)) else {
        return matching;
    };
    let narrowed: Vec<&Served> = matching
        .iter()
        .copied()
        .filter(|s| s.host.as_deref() == Some(namespace.as_str()))
        .collect();
    if narrowed.is_empty() {
        matching
    } else {
        narrowed
    }
}

// Clients that predate the referrers API read the listing from the tag `sha256-<hex>`, and
// may then ask for it again by its digest. Both are generated from the stored referrers.
fn referrers_listing(store: &Store, candidates: &[&Served], reference: &str) -> Option<Vec<u8>> {
    let generate = |subject: &Digest| {
        let stored = candidates.iter().map(|s| &s.entry);
        let index = referrers::listing(store, stored, subject, None).ok()?;
        (!index.manifests.is_empty())
            .then(|| referrers::listing_bytes(&index).ok())
            .flatten()
    };
    if let Some(subject) = referrers::subject_of_fallback_tag(reference) {
        return generate(&subject);
    }
    let wanted = Digest::parse(reference).ok()?;
    let subjects: BTreeSet<Digest> = candidates
        .iter()
        .filter(|s| s.entry.kind == Kind::Referrer)
        .filter_map(|s| Digest::parse(s.entry.subject()?).ok())
        .collect();
    subjects
        .iter()
        .filter_map(generate)
        .find(|bytes| Digest::of(bytes) == wanted)
}

// A digest is only served when it belongs to the repository asked for: the entry itself,
// or a platform manifest inside its index.
fn find_manifest(store: &Store, candidates: &[&Served], reference: &str) -> Option<Descriptor> {
    let Ok(digest) = Digest::parse(reference) else {
        let reference = percent_decode(reference)?;
        return candidates
            .iter()
            .find(|s| s.tag.as_deref() == Some(reference.as_str()))
            .map(|s| s.entry.descriptor.clone());
    };
    for served in candidates {
        if served.entry.descriptor.digest == digest {
            return Some(served.entry.descriptor.clone());
        }
    }
    for served in candidates {
        let Ok(Document::Index(index)) = store.read_document(&served.entry.descriptor.digest)
        else {
            continue;
        };
        let child = index
            .manifests
            .into_iter()
            .find(|child| child.digest == digest && store.has_blob(&child.digest));
        if child.is_some() {
            return child;
        }
    }
    None
}

// Applies the `n` and `last` pagination parameters of the tag listing.
fn page<'a>(tags: BTreeSet<&'a str>, query: Option<&str>) -> Vec<&'a str> {
    let last = query_param(query, "last");
    let limit = query_param(query, "n").and_then(|n| n.parse::<usize>().ok());
    tags.into_iter()
        .filter(|tag| last.as_deref().is_none_or(|last| *tag > last))
        .take(limit.unwrap_or(usize::MAX))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::make_entry;

    fn entry(name: &str, kind: Kind) -> Entry {
        let descriptor = Descriptor::new(
            "application/vnd.oci.image.manifest.v1+json",
            Digest::of(name.as_bytes()),
            2,
        );
        make_entry(name, kind, descriptor).unwrap()
    }

    fn all(names: &[(&str, Kind)]) -> Vec<Served> {
        names
            .iter()
            .filter_map(|(n, k)| served(&entry(n, *k)))
            .collect()
    }

    #[test]
    fn images_are_served_without_their_registry_host() {
        let s = served(&entry("docker.io/library/busybox:1.36", Kind::Image)).unwrap();
        assert_eq!(s.repository, "library/busybox");
        assert_eq!(s.tag.as_deref(), Some("1.36"));
        assert_eq!(s.host.as_deref(), Some("docker.io"));
    }

    #[test]
    fn charts_and_files_get_repository_names() {
        let chart = served(&entry("demo:1.2.3_build", Kind::Chart)).unwrap();
        assert_eq!(
            (chart.repository.as_str(), chart.tag.as_deref()),
            ("demo", Some("1.2.3_build"))
        );
        let file = served(&entry("Tool.BIN", Kind::File)).unwrap();
        assert_eq!(
            (file.repository.as_str(), file.tag.as_deref()),
            ("files/tool.bin", Some("latest"))
        );
        assert!(served(&entry("k0s+build", Kind::File)).is_none());
    }

    #[test]
    fn paths_split_on_the_last_api_keyword() {
        assert!(matches!(route("/v2/"), Route::Base));
        assert!(matches!(route("/v2"), Route::Base));
        assert!(matches!(route("/v2/_catalog"), Route::Catalog));
        assert!(matches!(route("/v2/a/b/tags/list"), Route::Tags("a/b")));
        assert!(matches!(
            route("/v2/a/b/manifests/1.0"),
            Route::Manifest("a/b", "1.0")
        ));
        assert!(matches!(
            route("/v2/a/blobs/b/blobs/sha256:x"),
            Route::Blob("a/blobs/b", "sha256:x")
        ));
        assert!(matches!(
            route("/v2/a/blobs/uploads/"),
            Route::Blob("a", "uploads/")
        ));
        assert!(matches!(
            route("/v2/a/b/referrers/sha256:x"),
            Route::Referrers("a/b", "sha256:x")
        ));
        assert!(matches!(route("/v1/search"), Route::Unknown));
        assert!(matches!(route("/v2x"), Route::Unknown));
        assert!(matches!(route("/v2/a/b"), Route::Unknown));
    }

    #[test]
    fn a_name_matches_with_or_without_the_original_host() {
        let entries = all(&[
            ("docker.io/library/busybox:1.36", Kind::Image),
            ("registry.k8s.io/pause:3.10", Kind::Image),
        ]);
        assert_eq!(candidates(&entries, "library/busybox", None).len(), 1);
        assert_eq!(
            candidates(&entries, "docker.io/library/busybox", None).len(),
            1
        );
        assert_eq!(candidates(&entries, "pause", None).len(), 1);
        assert!(candidates(&entries, "busybox", None).is_empty());
        assert!(candidates(&entries, "quay.io/library/busybox", None).is_empty());
    }

    #[test]
    fn the_mirror_namespace_separates_registries_with_the_same_path() {
        let entries = all(&[
            ("ghcr.io/org/app:1", Kind::Image),
            ("quay.io/org/app:2", Kind::Image),
        ]);
        assert_eq!(candidates(&entries, "org/app", None).len(), 2);
        let quay = candidates(&entries, "org/app", Some("ns=quay.io"));
        assert_eq!(quay.len(), 1);
        assert_eq!(quay[0].tag.as_deref(), Some("2"));
        assert_eq!(
            candidates(&entries, "org/app", Some("ns=other.test")).len(),
            2
        );

        let hub = all(&[("docker.io/library/busybox:1.36", Kind::Image)]);
        assert_eq!(
            candidates(&hub, "library/busybox", Some("ns=index.docker.io")).len(),
            1
        );
    }

    #[test]
    fn tag_listing_pages_with_n_and_last() {
        let tags: BTreeSet<&str> = ["1.0", "1.1", "2.0"].into_iter().collect();
        assert_eq!(page(tags.clone(), None), vec!["1.0", "1.1", "2.0"]);
        assert_eq!(page(tags.clone(), Some("n=2")), vec!["1.0", "1.1"]);
        assert_eq!(page(tags, Some("n=5&last=1.0")), vec!["1.1", "2.0"]);
    }
}
