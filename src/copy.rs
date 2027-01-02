//! Pushing the store's content to another registry.

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document, Index, MEDIA_OCI_INDEX};
use crate::reference::Reference;
use crate::referrers;
use crate::registry_client::{RegistryClient, Remote};
use crate::report::Reporter;
use crate::serve::registry::{served, Served};
use crate::store::{Entry, Kind, Store};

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
    // A referrer goes after everything else, so its subject is there before it arrives.
    let mut entries = store.entries()?;
    entries.sort_by_key(|entry| entry.kind == Kind::Referrer);
    for entry in entries {
        if entry.kind == Kind::Unknown {
            out.warn(&format!(
                "{}: of kind {:?}, which this release of enclave does not know, skipped",
                entry.name,
                entry.kind_name()
            ));
            report.skipped.push(entry.name);
            continue;
        }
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
        let separator = if tag.is_some() { ':' } else { '@' };
        let identifier = tag.unwrap_or_else(|| entry.descriptor.digest.to_string());
        let target = format!(
            "{}/{}{separator}{identifier}",
            remote.registry, remote.repository
        );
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
    }
    let acknowledged = push_manifest(
        store,
        client,
        remote,
        &entry.descriptor,
        &top,
        identifier,
        report,
    )
    .await?;
    if entry.kind == Kind::Referrer && !acknowledged {
        list_under_fallback_tag(store, client, remote, entry).await?;
    }
    Ok(())
}

// A registry that does not acknowledge the subject has no referrers API. Clients then look
// for the listing under the tag `sha256-<hex of the subject>`, so the referrer is added there.
async fn list_under_fallback_tag(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    entry: &Entry,
) -> Result<()> {
    let Some(subject) = entry.subject().and_then(|s| Digest::parse(s).ok()) else {
        return Ok(());
    };
    let tag = referrers::fallback_tag(&subject);
    let mut index = match client.manifest(remote, &tag).await? {
        None => Index::empty(),
        Some(existing) => match Document::parse(&existing.bytes, &tag)? {
            Document::Index(index) => index,
            Document::Manifest(_) => {
                return Err(Error::Unsupported(format!(
                    "the destination has a tag {tag} that is not a referrers listing"
                )))
            }
        },
    };
    if index
        .manifests
        .iter()
        .any(|m| m.digest == entry.descriptor.digest)
    {
        return Ok(());
    }
    index.manifests.push(referrers::descriptor(store, entry)?);
    let bytes = referrers::listing_bytes(&index)?;
    client
        .push_manifest(remote, &tag, MEDIA_OCI_INDEX, &bytes)
        .await?;
    Ok(())
}

async fn push_manifest(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    descriptor: &Descriptor,
    bytes: &[u8],
    identifier: &str,
    report: &mut CopyReport,
) -> Result<bool> {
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
