//! Adding container images: resolving a reference, fetching what it needs, recording it in the store.

use std::sync::Arc;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document, Manifest, Platform, ANN_PLATFORMS, ANN_SUBJECT};
use crate::reference::Reference;
use crate::referrers::fetch_referrers;
use crate::registry_client::{FetchedManifest, RegistryClient, Remote};
use crate::report::{Labelled, Reporter};
use crate::store::{make_entry, Entry, Kind, Store};
use crate::verify::Policy;

#[derive(Clone, Debug)]
pub struct ImageOptions {
    /// Platforms to keep from a multi-platform image; empty keeps all of them.
    pub platforms: Vec<Platform>,
    pub signatures: bool,
    pub plain_http: bool,
    /// Leave an image alone when the store already holds it completely.
    pub skip_if_present: bool,
    /// When set, an image is recorded only if its signatures satisfy this policy.
    pub policy: Option<Arc<Policy>>,
}

impl Default for ImageOptions {
    fn default() -> Self {
        ImageOptions {
            platforms: Vec::new(),
            signatures: true,
            plain_http: false,
            skip_if_present: false,
            policy: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ImageOutcome {
    pub name: String,
    pub digest: Digest,
    pub fetched: usize,
    pub reused: usize,
    /// True when a signature was stored; for an image that was already present, a new one.
    pub signature: bool,
    /// How many referrers of the image and of its kept platforms were stored. For an image
    /// that was already present, only those the store did not hold before.
    pub referrers: usize,
    /// True when the store already held the image completely, so none of it was fetched
    /// again. Signatures and referrers published since may still have been added.
    pub already_present: bool,
    /// How the image satisfied the verification policy, when there is one.
    pub verified: Option<String>,
}

#[derive(Default)]
struct Counters {
    fetched: usize,
    reused: usize,
}

/// The name a cosign signature for `digest` is published under, next to the image.
pub fn signature_tag(digest: &Digest) -> String {
    format!("sha256-{}.sig", digest.hex())
}

/// True when the store holds `reference` with at least the requested platforms, intact.
pub fn is_present(store: &Store, reference: &Reference, platforms: &[Platform]) -> Result<bool> {
    let Some(entry) = store.find(&reference.canonical())? else {
        return Ok(false);
    };
    Ok(covers(&entry, platforms) && store.closure(&entry).is_complete())
}

// An unfiltered entry covers any request; a filtered one only the platforms it kept.
fn covers(entry: &Entry, requested: &[Platform]) -> bool {
    match entry.kept_platforms() {
        None => true,
        Some(kept) => {
            !requested.is_empty() && requested.iter().all(|r| kept.iter().any(|k| k == r))
        }
    }
}

pub async fn add_image(
    store: &Store,
    client: &RegistryClient,
    reference: &Reference,
    options: &ImageOptions,
    out: &dyn Reporter,
) -> Result<ImageOutcome> {
    let name = reference.canonical();
    let _claim = store.claim_name(&name).await;
    let labelled = Labelled::new(&name, out);
    let out = &labelled;
    let remote = Remote::new(reference, options.plain_http);
    if options.policy.is_some() && !options.signatures {
        return Err(Error::Other(
            "a verification policy needs the image's signatures, so they cannot be skipped"
                .to_string(),
        ));
    }
    if options.skip_if_present && is_present(store, reference, &options.platforms)? {
        let entry = store
            .find(&name)?
            .ok_or_else(|| Error::NotFound(name.clone()))?;
        let mut outcome = ImageOutcome {
            name: name.clone(),
            digest: entry.descriptor.digest.clone(),
            fetched: 0,
            reused: 0,
            signature: false,
            referrers: 0,
            already_present: true,
            verified: None,
        };
        if options.signatures {
            refresh_signatures(store, client, &remote, &entry, &mut outcome, out).await?;
        }
        // An image stored before the policy applied is held to it too; it stays stored, and
        // the failure is reported.
        if let Some(policy) = &options.policy {
            let verified = policy.check(store, &name, &outcome.digest, &store.entries()?)?;
            out.info(&format!("verified: {}", verified.0));
            outcome.verified = Some(verified.0);
        }
        return Ok(outcome);
    }

    let top = client
        .manifest(&remote, &reference.identifier())
        .await?
        .ok_or_else(|| Error::NotFound(format!("{name} (the registry has no such image)")))?;
    out.info(&format!("resolved to {}", top.digest));

    let mut counters = Counters::default();
    let filtered = pull_tree(
        store,
        client,
        &remote,
        &top,
        &options.platforms,
        &mut counters,
        out,
    )
    .await?;
    store.put_bytes(&top.bytes, Some(&top.digest))?;

    let mut descriptor = top.descriptor();
    if filtered {
        if let Some(kept) = merged_filter(store, &name, &top.digest, &options.platforms)? {
            descriptor
                .annotations
                .insert(ANN_PLATFORMS.to_string(), kept);
        }
    }
    let image = make_entry(&name, Kind::Image, descriptor)?;

    // Signatures and referrers are fetched before anything is recorded, so that the image,
    // and what is about it, go into the index together, and only if the policy is satisfied.
    let mut about = Vec::new();
    let mut signature = false;
    let mut referrers = 0;
    if options.signatures {
        if let Some(entry) =
            add_signature(store, client, &remote, &top.digest, &mut counters, out).await
        {
            signature = true;
            about.push(entry);
            out.info("signature stored");
        }
        let subjects = subjects(&top, &options.platforms)?;
        let fetched = fetch_referrers(store, client, &remote, &subjects, out).await;
        counters.fetched += fetched.blobs_fetched;
        counters.reused += fetched.blobs_reused;
        referrers = fetched.entries.len();
        about.extend(fetched.entries);
        if referrers > 0 {
            out.info(&format!("{referrers} referrer(s) stored"));
        }
    }
    let mut verified = None;
    if let Some(policy) = &options.policy {
        let mut known = store.entries()?;
        known.extend(about.iter().cloned());
        let passed = policy.check(store, &name, &top.digest, &known)?;
        out.info(&format!("verified: {}", passed.0));
        verified = Some(passed.0);
    }
    let mut entries = vec![image];
    entries.extend(about);
    store.put_entries(entries)?;
    // A tag that moved leaves the signatures and referrers of its old digest without a subject.
    store.prune_orphans()?;

    Ok(ImageOutcome {
        name,
        digest: top.digest,
        fetched: counters.fetched,
        reused: counters.reused,
        signature,
        referrers,
        already_present: false,
        verified,
    })
}

// For an image the store already holds: looks for a signature and referrers published since
// it was added. Only these small manifests and their blobs are fetched, and what is already
// stored is not fetched again. A registry that cannot be reached is reported once and the
// image stays as it is.
async fn refresh_signatures(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    entry: &Entry,
    outcome: &mut ImageOutcome,
    out: &dyn Reporter,
) -> Result<()> {
    let top = &entry.descriptor.digest;
    let subjects = stored_subjects(store, entry)?;
    let mut counters = Counters::default();

    // The first request tells whether the registry can be reached at all; when it cannot,
    // the referrers are not asked about either.
    let found = match client.manifest(remote, &signature_tag(top)).await {
        Ok(found) => found,
        Err(e) => {
            out.warn(&format!(
                "could not look for new signatures or referrers: {e}"
            ));
            return Ok(());
        }
    };
    let mut entries = Vec::new();
    if let Some(fetched) = found {
        let before = store
            .find(&signature_name(remote, top))?
            .map(|e| e.descriptor.digest);
        let name = signature_name(remote, top);
        let stored = store_signature(store, client, remote, top, &fetched, &mut counters, out)
            .await
            .and_then(|descriptor| make_entry(&name, Kind::Signature, descriptor));
        match stored {
            Ok(entry) => {
                if before.as_ref() != Some(&entry.descriptor.digest) {
                    outcome.signature = true;
                    out.info("new signature stored");
                }
                entries.push(entry);
            }
            Err(e) => out.warn(&format!("could not store the signature of {top}: {e}")),
        }
    }

    let fetched = fetch_referrers(store, client, remote, &subjects, out).await;
    counters.fetched += fetched.blobs_fetched;
    counters.reused += fetched.blobs_reused;
    entries.extend(fetched.entries);
    store.put_entries(entries)?;
    outcome.referrers = fetched.added;
    if fetched.added > 0 {
        out.info(&format!("{} new referrer(s) stored", fetched.added));
    }
    outcome.fetched = counters.fetched;
    outcome.reused = counters.reused;
    Ok(())
}

// What referrers are looked up for on a stored image: the image as a whole and each platform
// manifest the store holds for it.
fn stored_subjects(store: &Store, entry: &Entry) -> Result<Vec<Digest>> {
    let top = &entry.descriptor.digest;
    let mut subjects = vec![top.clone()];
    if let Document::Index(index) = store.read_document(top)? {
        subjects.extend(
            index
                .manifests
                .iter()
                .filter(|child| child.concrete_platform().is_some())
                .filter(|child| store.has_blob(&child.digest))
                .map(|child| child.digest.clone()),
        );
    }
    Ok(subjects)
}

// What referrers are looked up for: the image as a whole and each platform manifest this
// run keeps. Entries without a platform, such as attestations, are not asked about.
fn subjects(top: &FetchedManifest, platforms: &[Platform]) -> Result<Vec<Digest>> {
    let mut subjects = vec![top.digest.clone()];
    if let Document::Index(index) = Document::parse(&top.bytes, top.digest.as_str())? {
        let filter = (!platforms.is_empty()).then_some(platforms);
        subjects.extend(
            index
                .kept(filter)
                .into_iter()
                .filter(|child| child.concrete_platform().is_some())
                .map(|child| child.digest.clone()),
        );
    }
    Ok(subjects)
}

// Adding another platform of the same image widens what is kept instead of narrowing it.
fn merged_filter(
    store: &Store,
    name: &str,
    digest: &Digest,
    requested: &[Platform],
) -> Result<Option<String>> {
    let mut kept: Vec<String> = requested.iter().map(Platform::to_string).collect();
    if let Some(existing) = store.find(name)? {
        if existing.descriptor.digest == *digest {
            match existing.kept_platforms() {
                None if store.closure(&existing).is_complete() => return Ok(None),
                None => {}
                Some(platforms) => {
                    for platform in platforms {
                        let platform = platform.to_string();
                        if !kept.contains(&platform) {
                            kept.push(platform);
                        }
                    }
                }
            }
        }
    }
    kept.sort();
    Ok(Some(kept.join(",")))
}

/// Fetches everything below `top`. Returns true when a platform filter left part of an index out.
async fn pull_tree(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    top: &FetchedManifest,
    platforms: &[Platform],
    counters: &mut Counters,
    out: &dyn Reporter,
) -> Result<bool> {
    match Document::parse(&top.bytes, top.digest.as_str())? {
        Document::Manifest(manifest) => {
            let had_config = store.has_blob(&manifest.config.digest);
            pull_blob(store, client, remote, &manifest.config, counters).await?;
            if !platforms.is_empty() {
                // The platform is only known from the config, so a mismatch is found after fetching it.
                if let Err(e) = check_single_platform(store, &manifest, platforms) {
                    if !had_config {
                        store.discard_blob(&manifest.config.digest)?;
                    }
                    return Err(e);
                }
            }
            pull_layers(store, client, remote, &manifest, counters, out).await?;
            Ok(false)
        }
        Document::Index(index) => {
            let filter = (!platforms.is_empty()).then_some(platforms);
            let selected = index.kept(filter);
            // Entries without a platform are always kept, so they do not count as a match.
            let matched = selected.iter().any(|c| c.concrete_platform().is_some());
            if !matched && !platforms.is_empty() {
                let available: Vec<String> = index
                    .manifests
                    .iter()
                    .filter_map(|c| c.concrete_platform())
                    .map(Platform::to_string)
                    .collect();
                return Err(Error::Other(format!(
                    "none of the requested platforms is published; available: {}",
                    available.join(", ")
                )));
            }
            // The platform manifests first, then all their blobs at once, then each manifest:
            // a manifest goes in only after everything it refers to.
            let mut children = Vec::new();
            for child in &selected {
                children.push(child_manifest(store, client, remote, child, out).await?);
            }
            let blobs: Vec<&Descriptor> = children
                .iter()
                .flat_map(|(_, _, manifest)| registry_blobs(manifest, out))
                .collect();
            pull_blobs(store, client, remote, blobs, counters).await?;
            for (child, bytes, _) in &children {
                store.put_bytes(bytes, Some(&child.digest))?;
            }
            Ok(selected.len() < index.manifests.len())
        }
    }
}

// Reads a platform manifest from the store or the registry, checking its size.
async fn child_manifest<'a>(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    child: &'a Descriptor,
    out: &dyn Reporter,
) -> Result<(&'a Descriptor, Vec<u8>, Manifest)> {
    let bytes = if store.has_blob(&child.digest) {
        store.read_small_blob(&child.digest)?
    } else {
        let fetched = client
            .manifest(remote, child.digest.as_str())
            .await?
            .ok_or_else(|| Error::NotFound(format!("manifest {}", child.digest)))?;
        if fetched.bytes.len() as u64 != child.size {
            return Err(Error::SizeMismatch {
                digest: child.digest.clone(),
                expected: child.size,
                actual: fetched.bytes.len() as u64,
            });
        }
        fetched.bytes
    };
    match Document::parse(&bytes, child.digest.as_str())? {
        Document::Manifest(manifest) => {
            if let Some(platform) = child.platform.as_ref().filter(|p| !p.is_unknown()) {
                out.info(&platform.to_string());
            }
            Ok((child, bytes, manifest))
        }
        Document::Index(_) => Err(Error::Unsupported(format!(
            "{} is an image index inside an image index",
            child.digest
        ))),
    }
}

// The config and layers of a manifest that the registry holds. A layer hosted elsewhere is
// reported and left out.
fn registry_blobs<'a>(
    manifest: &'a Manifest,
    out: &dyn Reporter,
) -> impl Iterator<Item = &'a Descriptor> {
    for layer in manifest.layers.iter().filter(|l| l.is_foreign()) {
        out.warn(&format!(
            "layer {} is hosted outside the registry and was not stored",
            layer.digest
        ));
    }
    std::iter::once(&manifest.config).chain(manifest.layers.iter().filter(|l| !l.is_foreign()))
}

async fn pull_layers(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    manifest: &Manifest,
    counters: &mut Counters,
    out: &dyn Reporter,
) -> Result<()> {
    let layers: Vec<&Descriptor> = registry_blobs(manifest, out).skip(1).collect();
    pull_blobs(store, client, remote, layers, counters).await
}

async fn pull_blob(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    descriptor: &Descriptor,
    counters: &mut Counters,
) -> Result<()> {
    if client.pull_blob(remote, descriptor, store).await? {
        counters.fetched += 1;
    } else {
        counters.reused += 1;
    }
    Ok(())
}

async fn pull_blobs(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    descriptors: Vec<&Descriptor>,
    counters: &mut Counters,
) -> Result<()> {
    let (fetched, reused) = client.pull_blobs(remote, descriptors, store).await?;
    counters.fetched += fetched;
    counters.reused += reused;
    Ok(())
}

fn check_single_platform(store: &Store, manifest: &Manifest, platforms: &[Platform]) -> Result<()> {
    match store.config_platform(&manifest.config) {
        Some(actual) if !platforms.iter().any(|f| f.selects(&actual)) => Err(Error::Other(
            format!("the image is published for {actual} only, which is not a requested platform"),
        )),
        _ => Ok(()),
    }
}

// Stores the blobs of the signature published under the signature tag and returns its entry,
// for the caller to record. A missing or unreadable signature never fails the image; it is
// reported and skipped.
async fn add_signature(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    subject: &Digest,
    counters: &mut Counters,
    out: &dyn Reporter,
) -> Option<Entry> {
    let tag = signature_tag(subject);
    let result = match client.manifest(remote, &tag).await {
        Ok(None) => return None,
        Ok(Some(fetched)) => {
            store_signature(store, client, remote, subject, &fetched, counters, out)
                .await
                .and_then(|descriptor| {
                    make_entry(
                        &signature_name(remote, subject),
                        Kind::Signature,
                        descriptor,
                    )
                })
        }
        Err(e) => Err(e),
    };
    result
        .map_err(|e| out.warn(&format!("could not store the signature of {subject}: {e}")))
        .ok()
}

/// Stores the cosign signature `fetched`, published under the `.sig` tag of `subject`, as an
/// entry named `name`. The blobs it needs are pulled from `remote` unless already stored.
pub(crate) async fn store_signature_as(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    subject: &Digest,
    fetched: &FetchedManifest,
    name: &str,
    out: &dyn Reporter,
) -> Result<Entry> {
    let mut counters = Counters::default();
    let descriptor =
        store_signature(store, client, remote, subject, fetched, &mut counters, out).await?;
    make_entry(name, Kind::Signature, descriptor)
}

// Pulls what the signature needs and stores it; returns its descriptor, naming its subject.
async fn store_signature(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    subject: &Digest,
    fetched: &FetchedManifest,
    counters: &mut Counters,
    out: &dyn Reporter,
) -> Result<Descriptor> {
    let tag = signature_tag(subject);
    let Document::Manifest(manifest) = Document::parse(&fetched.bytes, &tag)? else {
        return Err(Error::Unsupported(
            "a signature that is an index".to_string(),
        ));
    };
    let blobs: Vec<&Descriptor> = registry_blobs(&manifest, out).collect();
    pull_blobs(store, client, remote, blobs, counters).await?;
    store.put_bytes(&fetched.bytes, Some(&fetched.digest))?;

    let mut descriptor = fetched.descriptor();
    descriptor
        .annotations
        .insert(ANN_SUBJECT.to_string(), subject.to_string());
    Ok(descriptor)
}

fn signature_name(remote: &Remote, subject: &Digest) -> String {
    format!(
        "{}/{}:{}",
        remote.registry,
        remote.repository,
        signature_tag(subject)
    )
}
