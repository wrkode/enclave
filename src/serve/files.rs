//! A plain HTTP file server for stored files and charts, which also works as a Helm repository.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::ALLOW;
use axum::http::{HeaderValue, Method, Response, StatusCode};
use axum::Router;

use super::{blob_response, log_request, percent_decode, text};
use crate::chart;
use crate::error::{Error, Result};
use crate::extract::{payload, Payload};
use crate::oci::ANN_CHART_NAME;
use crate::store::{Kind, Store};

const HELM_INDEX: &str = "index.yaml";
const PLAIN: &str = "text/plain; charset=utf-8";

struct FilesState {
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
        .with_state(Arc::new(FilesState {
            store,
            log_requests,
        }))
}

/// Everything the server offers, keyed by the file name it is requested with.
// Requests are answered by looking the name up here, never by building a path from it.
pub fn catalog(store: &Store) -> Result<BTreeMap<String, Payload>> {
    let mut catalog = BTreeMap::new();
    for entry in store.entries()? {
        if !matches!(entry.kind, Kind::File | Kind::Chart) {
            continue;
        }
        // An entry with an unusable name is left out rather than failing every request.
        if let Ok(payload) = payload(store, &entry) {
            catalog.insert(payload.file_name.clone(), payload);
        }
    }
    Ok(catalog)
}

/// Builds a Helm repository index over the stored charts, with URLs relative to the server root.
pub fn helm_index(store: &Store) -> Result<String> {
    let mut entries: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for entry in store.entries()? {
        if entry.kind != Kind::Chart {
            continue;
        }
        let (Ok(payload), Ok(mut metadata)) = (
            payload(store, &entry),
            chart::stored_metadata(store, &entry),
        ) else {
            continue;
        };
        let Some(fields) = metadata.as_object_mut() else {
            continue;
        };
        fields.insert("urls".to_string(), serde_json::json!([payload.file_name]));
        fields.insert("digest".to_string(), payload.content.digest.hex().into());
        let name = entry
            .annotation(ANN_CHART_NAME)
            .unwrap_or_default()
            .to_string();
        entries.entry(name).or_default().push(metadata);
    }
    let index = serde_json::json!({ "apiVersion": "v1", "entries": entries });
    serde_yaml_ng::to_string(&index).map_err(|e| Error::yaml(HELM_INDEX, e))
}

fn not_found() -> Response<Body> {
    text(StatusCode::NOT_FOUND, PLAIN, "not found\n".to_string())
}

async fn handle(State(state): State<Arc<FilesState>>, request: Request) -> Response<Body> {
    let method = request.method().clone();
    let target = request.uri().to_string();
    let response = respond(&state, request).await;
    log_request(state.log_requests, &method, &target, &response);
    response
}

async fn respond(state: &FilesState, request: Request) -> Response<Body> {
    let method = request.method();
    if method != Method::GET && method != Method::HEAD {
        let mut response = text(
            StatusCode::METHOD_NOT_ALLOWED,
            PLAIN,
            "this server is read-only\n".to_string(),
        );
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    let Some(name) = request
        .uri()
        .path()
        .strip_prefix('/')
        .and_then(percent_decode)
    else {
        return not_found();
    };
    let catalog = match catalog(&state.store) {
        Ok(catalog) => catalog,
        Err(e) => return text(StatusCode::INTERNAL_SERVER_ERROR, PLAIN, format!("{e}\n")),
    };

    if name.is_empty() {
        let listing: String = catalog
            .iter()
            .map(|(name, p)| format!("{name}\t{}\t{}\n", p.content.size, p.content.digest))
            .collect();
        return text(StatusCode::OK, PLAIN, listing);
    }
    if let Some(found) = catalog.get(&name) {
        return blob_response(
            &state.store,
            &found.content.digest,
            found.content_type,
            method,
            request.headers(),
            false,
        )
        .await;
    }
    if name == HELM_INDEX {
        return match helm_index(&state.store) {
            Ok(index) => text(StatusCode::OK, "application/yaml", index),
            Err(e) => text(StatusCode::INTERNAL_SERVER_ERROR, PLAIN, format!("{e}\n")),
        };
    }
    not_found()
}
