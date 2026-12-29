//! OCI referrers: artifacts such as signatures that point at a manifest through `subject`.

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document, Index, Manifest, ANN_SUBJECT};
use crate::registry_client::{RegistryClient, Remote};
use crate::report::Reporter;
use crate::store::{make_entry, Entry, Kind, Store};

/// What fetching referrers found: their entries, for the caller to record, how many of those
/// the store does not hold yet, and how many blobs it moved.
#[derive(Debug, Default)]
pub struct Fetched {
    pub entries: Vec<Entry>,
    pub added: usize,
    pub blobs_fetched: usize,
    pub blobs_reused: usize,
}

/// The tag a registry without the referrers API keeps the listing for `subject` under.
pub fn fallback_tag(subject: &Digest) -> String {
    format!("sha256-{}", subject.hex())
}

/// The subject a fallback tag stands for, when the tag has that form.
pub fn subject_of_fallback_tag(tag: &str) -> Option<Digest> {
    Digest::from_hex(tag.strip_prefix("sha256-")?).ok()
}

/// The name a referrer is filed under: its repository and its own digest.
pub fn entry_name(remote: &Remote, referrer: &Digest) -> String {
    format!("{}/{}@{referrer}", remote.registry, remote.repository)
}

/// The descriptor a referrers listing carries for a stored referrer.
pub fn descriptor(store: &Store, entry: &Entry) -> Result<Descriptor> {
    let mut descriptor = Descriptor::new(
        &entry.descriptor.media_type,
        entry.descriptor.digest.clone(),
        entry.descriptor.size,
    );
    let document = store.read_document(&entry.descriptor.digest)?;
    descriptor.artifact_type = artifact_type(&document);
    descriptor.annotations = match document {
        Document::Manifest(manifest) => manifest.annotations,
        Document::Index(index) => index.annotations,
    };
    Ok(descriptor)
}

// The artifact type a listing gives a referrer: a manifest's own, or its config media type
// when it names none; an index's own, which it may not have.
fn artifact_type(document: &Document) -> Option<String> {
    match document {
        Document::Manifest(manifest) => manifest
            .artifact_type
            .clone()
            .or_else(|| Some(manifest.config.media_type.clone())),
        Document::Index(index) => index.artifact_type.clone(),
    }
}

/// The listing of stored referrers of `subject` among `entries`, ordered by digest so the
/// same content always gives the same bytes.
pub fn listing<'a>(
    store: &Store,
    entries: impl IntoIterator<Item = &'a Entry>,
    subject: &Digest,
    artifact_type: Option<&str>,
) -> Result<Index> {
    let mut manifests = Vec::new();
    for entry in entries {
        if entry.kind != Kind::Referrer || entry.subject() != Some(subject.as_str()) {
            continue;
        }
        let descriptor = descriptor(store, entry)?;
        if artifact_type.is_none_or(|wanted| descriptor.artifact_type.as_deref() == Some(wanted)) {
            manifests.push(descriptor);
        }
    }
    manifests.sort_by(|a, b| a.digest.cmp(&b.digest));
    manifests.dedup_by(|a, b| a.digest == b.digest);
    Ok(Index {
        manifests,
        ..Index::empty()
    })
}

pub fn listing_bytes(index: &Index) -> Result<Vec<u8>> {
    serde_json::to_vec(index).map_err(|e| Error::json("referrers listing", e))
}

// The referrers API first; a registry without it keeps the same listing under a tag.
async fn discover(
    client: &RegistryClient,
    remote: &Remote,
    subject: &Digest,
) -> Result<Vec<Descriptor>> {
    if let Some(listed) = client.referrers(remote, subject).await? {
        return Ok(listed);
    }
    let tag = fallback_tag(subject);
    Ok(match client.manifest(remote, &tag).await? {
        Some(fetched) => match Document::parse(&fetched.bytes, &tag)? {
            Document::Index(index) => index.manifests,
            Document::Manifest(_) => Vec::new(),
        },
        None => Vec::new(),
    })
}

async fn store_referrer(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    subject: &Digest,
    listed: &Descriptor,
    fetched: &mut Fetched,
) -> Result<()> {
    let what = listed.digest.as_str();
    let (bytes, media_type) = if store.has_blob(&listed.digest) {
        (
            store.read_small_blob(&listed.digest)?,
            listed.media_type.clone(),
        )
    } else {
        let manifest = client
            .manifest(remote, what)
            .await?
            .ok_or_else(|| Error::NotFound(format!("referrer {what}")))?;
        (manifest.bytes, manifest.media_type)
    };
    let document = Document::parse(&bytes, what)?;
    // A listing is only a claim; the referrer itself must name the subject.
    let named = match &document {
        Document::Manifest(manifest) => manifest.subject.as_ref(),
        Document::Index(index) => index.subject.as_ref(),
    };
    if named.map(|s| &s.digest) != Some(subject) {
        return Err(Error::InvalidManifest {
            what: what.to_string(),
            reason: format!(
                "it is listed as a referrer of {subject} but does not name it as its subject"
            ),
        });
    }
    // An index goes in after its manifests, and each manifest after its blobs.
    let mut children = Vec::new();
    match &document {
        Document::Manifest(manifest) => {
            pull_blobs(store, client, remote, manifest, fetched).await?
        }
        Document::Index(index) => {
            for child in &index.manifests {
                let (bytes, manifest) = child_manifest(store, client, remote, what, child).await?;
                pull_blobs(store, client, remote, &manifest, fetched).await?;
                children.push((child, bytes));
            }
        }
    }
    for (child, bytes) in children {
        store.put_bytes(&bytes, Some(&child.digest))?;
    }
    let (digest, size) = store.put_bytes(&bytes, Some(&listed.digest))?;

    let mut descriptor = Descriptor::new(&media_type, digest, size);
    descriptor.artifact_type = artifact_type(&document);
    descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), subject.to_string());
    let name = entry_name(remote, &listed.digest);
    if store.find(&name)?.is_none() {
        fetched.added += 1;
    }
    fetched
        .entries
        .push(make_entry(&name, Kind::Referrer, descriptor)?);
    Ok(())
}

// The config and layers of a referrer's manifest, except those hosted elsewhere.
async fn pull_blobs(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    manifest: &Manifest,
    fetched: &mut Fetched,
) -> Result<()> {
    let blobs = std::iter::once(&manifest.config)
        .chain(&manifest.layers)
        .filter(|blob| !blob.is_foreign());
    let (pulled, reused) = client.pull_blobs(remote, blobs, store).await?;
    fetched.blobs_fetched += pulled;
    fetched.blobs_reused += reused;
    Ok(())
}

// A manifest listed in a referrer that is an index. Like an image index, it holds manifests
// and not further indexes.
async fn child_manifest(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    referrer: &str,
    child: &Descriptor,
) -> Result<(Vec<u8>, Manifest)> {
    let bytes = if store.has_blob(&child.digest) {
        store.read_small_blob(&child.digest)?
    } else {
        let fetched = client
            .manifest(remote, child.digest.as_str())
            .await?
            .ok_or_else(|| {
                Error::NotFound(format!("manifest {} of referrer {referrer}", child.digest))
            })?;
        fetched.bytes
    };
    match Document::parse(&bytes, child.digest.as_str())? {
        Document::Manifest(manifest) => Ok((bytes, manifest)),
        Document::Index(_) => Err(Error::Unsupported(format!(
            "referrer {referrer} lists an index, {}, where a manifest is expected",
            child.digest
        ))),
    }
}

/// Fetches the referrers of each subject, one level deep: referrers of referrers are not
/// followed. A referrer that is an index comes with the manifests it lists. Their blobs are stored; their entries are returned for the caller to record. A
/// subject whose referrers cannot be read is reported and skipped.
pub async fn fetch_referrers(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    subjects: &[Digest],
    out: &dyn Reporter,
) -> Fetched {
    let mut fetched = Fetched::default();
    for subject in subjects {
        let listed = match discover(client, remote, subject).await {
            Ok(listed) => listed,
            Err(e) => {
                out.warn(&format!("could not list the referrers of {subject}: {e}"));
                continue;
            }
        };
        for referrer in &listed {
            if let Err(e) =
                store_referrer(store, client, remote, subject, referrer, &mut fetched).await
            {
                out.warn(&format!(
                    "could not store referrer {} of {subject}: {e}",
                    referrer.digest
                ));
            }
        }
    }
    fetched
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{Manifest, MEDIA_OCI_EMPTY, MEDIA_OCI_MANIFEST};
    use std::collections::BTreeMap;

    const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

    fn referrer(
        store: &Store,
        subject: &Digest,
        artifact_type: Option<&str>,
        payload: &[u8],
    ) -> Entry {
        let blob = |bytes: &[u8], media_type: &str| {
            let (digest, size) = store.put_bytes(bytes, None).unwrap();
            Descriptor::new(media_type, digest, size)
        };
        let manifest = Manifest {
            schema_version: 2,
            media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
            artifact_type: artifact_type.map(str::to_string),
            config: blob(b"{}", MEDIA_OCI_EMPTY),
            layers: vec![blob(payload, BUNDLE)],
            subject: Some(Descriptor::new(MEDIA_OCI_MANIFEST, subject.clone(), 1)),
            annotations: BTreeMap::from([("note".to_string(), "kept".to_string())]),
        };
        let mut descriptor = blob(&serde_json::to_vec(&manifest).unwrap(), MEDIA_OCI_MANIFEST);
        descriptor
            .annotations
            .insert(ANN_SUBJECT.to_string(), subject.to_string());
        let name = format!("example.test/app@{}", descriptor.digest);
        store.put_entry(&name, Kind::Referrer, descriptor).unwrap()
    }

    #[test]
    fn the_fallback_tag_is_the_digest_with_a_hyphen() {
        let subject = Digest::of(b"image");
        let tag = fallback_tag(&subject);
        assert_eq!(tag, format!("sha256-{}", subject.hex()));
        assert!(crate::reference::is_valid_tag(&tag));
        assert_eq!(subject_of_fallback_tag(&tag), Some(subject.clone()));
        assert_eq!(subject_of_fallback_tag(&format!("{tag}.sig")), None);
        assert_eq!(subject_of_fallback_tag("latest"), None);
        assert_eq!(subject_of_fallback_tag("sha256-abc"), None);
    }

    #[test]
    fn a_listing_holds_the_referrers_of_one_subject_with_type_and_annotations() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let subject = Digest::of(b"image");
        let typed = referrer(&store, &subject, Some(BUNDLE), b"one");
        let untyped = referrer(&store, &subject, None, b"two");
        referrer(
            &store,
            &Digest::of(b"another image"),
            Some(BUNDLE),
            b"three",
        );
        let entries = store.entries().unwrap();

        let all = listing(&store, &entries, &subject, None).unwrap();
        assert_eq!(all.manifests.len(), 2);
        assert!(all
            .manifests
            .windows(2)
            .all(|pair| pair[0].digest < pair[1].digest));
        let of = |entry: &Entry| {
            all.manifests
                .iter()
                .find(|m| m.digest == entry.descriptor.digest)
                .unwrap()
        };
        assert_eq!(of(&typed).artifact_type.as_deref(), Some(BUNDLE));
        assert_eq!(of(&typed).annotations["note"], "kept");
        assert!(!of(&typed).annotations.contains_key(ANN_SUBJECT));
        // Without an artifact type of its own, a referrer is listed under its config media type.
        assert_eq!(of(&untyped).artifact_type.as_deref(), Some(MEDIA_OCI_EMPTY));

        let filtered = listing(&store, &entries, &subject, Some(BUNDLE)).unwrap();
        assert_eq!(filtered.manifests.len(), 1);
        let none = listing(&store, &entries, &Digest::of(b"unsigned"), None).unwrap();
        assert_eq!(
            String::from_utf8(listing_bytes(&none).unwrap()).unwrap(),
            r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#
        );
    }
}
