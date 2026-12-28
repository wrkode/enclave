//! Adding container images: resolving a reference, fetching what it needs, recording it in the store.

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document, Manifest, Platform, ANN_PLATFORMS, ANN_SUBJECT};
use crate::reference::Reference;
use crate::referrers::add_referrers;
use crate::registry_client::{FetchedManifest, RegistryClient, Remote};
use crate::report::{Labelled, Reporter};
use crate::store::{Entry, Kind, Store};

#[derive(Clone, Debug)]
pub struct ImageOptions {
    /// Platforms to keep from a multi-platform image; empty keeps all of them.
    pub platforms: Vec<Platform>,
    pub signatures: bool,
    pub plain_http: bool,
    /// Leave an image alone when the store already holds it completely.
    pub skip_if_present: bool,
}

impl Default for ImageOptions {
    fn default() -> Self {
        ImageOptions {
            platforms: Vec::new(),
            signatures: true,
            plain_http: false,
            skip_if_present: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ImageOutcome {
    pub name: String,
    pub digest: Digest,
    pub fetched: usize,
    pub reused: usize,
    pub signature: bool,
    /// How many referrers of the image and of its kept platforms were stored.
    pub referrers: usize,
    /// True when nothing was requested from the network.
    pub already_present: bool,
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
    if options.skip_if_present && is_present(store, reference, &options.platforms)? {
        let digest = store
            .find(&name)?
            .map(|e| e.descriptor.digest)
            .ok_or_else(|| Error::NotFound(name.clone()))?;
        return Ok(ImageOutcome {
            name,
            digest,
            fetched: 0,
            reused: 0,
            signature: false,
            referrers: 0,
            already_present: true,
        });
    }

    let remote = Remote::new(reference, options.plain_http);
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
    store.put_entry(&name, Kind::Image, descriptor)?;

    let mut signature = false;
    let mut referrers = 0;
    if options.signatures {
        signature = add_signature(store, client, &remote, &top.digest, &mut counters, out).await;
        let subjects = subjects(&top, &options.platforms)?;
        let fetched = add_referrers(store, client, &remote, &subjects, out).await;
        counters.fetched += fetched.blobs_fetched;
        counters.reused += fetched.blobs_reused;
        referrers = fetched.referrers;
        if referrers > 0 {
            out.info(&format!("{referrers} referrer(s) stored"));
        }
    }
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
    })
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

// A missing or unreadable signature never fails the image; it is reported and skipped.
async fn add_signature(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    subject: &Digest,
    counters: &mut Counters,
    out: &dyn Reporter,
) -> bool {
    let tag = signature_tag(subject);
    let result: Result<bool> = async {
        let Some(fetched) = client.manifest(remote, &tag).await? else {
            return Ok(false);
        };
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
        let name = format!("{}/{}:{tag}", remote.registry, remote.repository);
        store.put_entry(&name, Kind::Signature, descriptor)?;
        Ok(true)
    }
    .await;
    match result {
        Ok(true) => {
            out.info("signature stored");
            true
        }
        Ok(false) => false,
        Err(e) => {
            out.warn(&format!("could not store the signature of {subject}: {e}"));
            false
        }
    }
}
