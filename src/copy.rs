//! Pushing the store's content to another registry.

use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document};
use crate::reference::Reference;
use crate::registry_client::{RegistryClient, Remote};
use crate::report::Reporter;
use crate::serve::registry::{served, Served};
use crate::store::{Entry, Store};

#[derive(Clone, Debug)]
pub struct CopyOptions {
    /// Where to push: `host[:port]` optionally followed by a repository prefix.
    pub to: String,
    pub plain_http: bool,
}

#[derive(Debug, Default)]
pub struct CopyReport {
    pub pushed: Vec<String>,
    pub skipped: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub blobs_uploaded: usize,
    pub blobs_present: usize,
}

/// Splits `host[:port]/prefix` into a registry host and an optional repository prefix.
pub fn parse_destination(to: &str) -> Result<(String, Option<String>)> {
    let to = to.trim_end_matches('/');
    let (host, prefix) = match to.split_once('/') {
        Some((host, prefix)) => (host, Some(prefix)),
        None => (to, None),
    };
    // Parsing a full reference applies the same host and repository rules as everywhere else.
    let probe = Reference::parse(&format!("{host}/{}", prefix.unwrap_or("probe")))?;
    if probe.registry != host.to_ascii_lowercase() && probe.api_host() != host {
        return Err(Error::InvalidReference {
            input: to.to_string(),
            reason: "the destination must start with a registry host".to_string(),
        });
    }
    Ok((probe.registry, prefix.map(str::to_string)))
}

/// Pushes every entry under the repository name the local registry serves it with.
/// An entry that cannot be pushed is recorded in the report and the rest still go.
pub async fn copy(
    store: &Store,
    client: &RegistryClient,
    options: &CopyOptions,
    out: &dyn Reporter,
) -> Result<CopyReport> {
    let (registry, prefix) = parse_destination(&options.to)?;
    let mut report = CopyReport::default();
    for entry in store.entries()? {
        let Some(Served {
            repository, tag, ..
        }) = served(&entry)
        else {
            out.warn(&format!(
                "{}: its name cannot be a repository, skipped",
                entry.name
            ));
            report.skipped.push(entry.name);
            continue;
        };
        let remote = Remote {
            registry: registry.clone(),
            repository: match &prefix {
                Some(prefix) => format!("{prefix}/{repository}"),
                None => repository,
            },
            plain_http: options.plain_http,
        };
        let identifier = tag.unwrap_or_else(|| entry.descriptor.digest.to_string());
        let target = format!("{}/{}:{identifier}", remote.registry, remote.repository);
        match push_entry(store, client, &remote, &entry, &identifier, &mut report).await {
            Ok(()) => {
                out.info(&format!("{} -> {target}", entry.name));
                report.pushed.push(target);
            }
            Err(e) => {
                let reason = explain(&entry, &e);
                out.warn(&format!("{}: {reason}", entry.name));
                report.failed.push((entry.name, reason));
            }
        }
    }
    Ok(report)
}

// Registries check that an index's platforms are all present, which a filtered image cannot satisfy.
fn explain(entry: &Entry, error: &Error) -> String {
    match error {
        Error::Status { status: 400, .. } if entry.kept_platforms().is_some() => format!(
            "the destination refuses an image index with platforms missing, and this image was added with a platform filter; add it without --platform to copy it ({error})"
        ),
        _ => error.to_string(),
    }
}

async fn push_entry(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    entry: &Entry,
    identifier: &str,
    report: &mut CopyReport,
) -> Result<()> {
    let top = store.read_small_blob(&entry.descriptor.digest)?;
    if let Document::Index(index) = Document::parse(&top, &entry.name)? {
        // Platform manifests go first; a registry rejects an index that points at nothing.
        for child in index.manifests.iter().filter(|c| store.has_blob(&c.digest)) {
            let bytes = store.read_small_blob(&child.digest)?;
            push_manifest(
                store,
                client,
                remote,
                child,
                &bytes,
                child.digest.as_str(),
                report,
            )
            .await?;
        }
        return client
            .push_manifest(remote, identifier, &entry.descriptor.media_type, &top)
            .await;
    }
    push_manifest(
        store,
        client,
        remote,
        &entry.descriptor,
        &top,
        identifier,
        report,
    )
    .await
}

async fn push_manifest(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    descriptor: &Descriptor,
    bytes: &[u8],
    identifier: &str,
    report: &mut CopyReport,
) -> Result<()> {
    if let Document::Manifest(manifest) = Document::parse(bytes, descriptor.digest.as_str())? {
        for blob in std::iter::once(&manifest.config).chain(&manifest.layers) {
            if blob.is_foreign() && !store.has_blob(&blob.digest) {
                continue;
            }
            let path = store.blob_path(&blob.digest);
            if client
                .push_blob(remote, &blob.digest, blob.size, &path)
                .await?
            {
                report.blobs_uploaded += 1;
            } else {
                report.blobs_present += 1;
            }
        }
    }
    client
        .push_manifest(remote, identifier, &descriptor.media_type, bytes)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_split_into_host_and_prefix() {
        assert_eq!(
            parse_destination("registry.site.test:5000/mirror/edge").unwrap(),
            (
                "registry.site.test:5000".to_string(),
                Some("mirror/edge".to_string())
            )
        );
        assert_eq!(
            parse_destination("localhost:5000").unwrap(),
            ("localhost:5000".to_string(), None)
        );
        assert_eq!(
            parse_destination("localhost:5000/").unwrap(),
            ("localhost:5000".to_string(), None)
        );
    }

    #[test]
    fn destinations_without_a_host_or_with_a_bad_prefix_are_rejected() {
        assert!(parse_destination("justaname/prefix").is_err());
        assert!(parse_destination("registry.site.test/Upper").is_err());
        assert!(parse_destination("").is_err());
    }
}
