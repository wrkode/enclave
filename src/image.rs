//! Adding container images: resolving a reference, fetching what it needs, recording it in the store.

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document, Manifest, Platform, ANN_PLATFORMS, ANN_SUBJECT};
use crate::reference::Reference;
use crate::registry_client::{FetchedManifest, RegistryClient, Remote};
use crate::report::Reporter;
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
            already_present: true,
        });
    }

    let remote = Remote::new(reference, options.plain_http);
    let top = client
        .manifest(&remote, &reference.identifier())
        .await?
        .ok_or_else(|| Error::NotFound(format!("{name} (the registry has no such image)")))?;
    out.info(&format!("{name}: resolved to {}", top.digest));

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

    let signature = if options.signatures {
        add_signature(store, client, &remote, &top.digest, &mut counters, out).await
    } else {
        false
    };

    Ok(ImageOutcome {
        name,
        digest: top.digest,
        fetched: counters.fetched,
        reused: counters.reused,
        signature,
        already_present: false,
    })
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
            let selected: Vec<&Descriptor> = index
                .manifests
                .iter()
                .filter(|child| {
                    platforms.is_empty()
                        || child
                            .platform
                            .as_ref()
                            .is_some_and(|p| platforms.iter().any(|f| f.selects(p)))
                })
                .collect();
            if selected.is_empty() && !platforms.is_empty() {
                let available: Vec<String> = index
                    .manifests
                    .iter()
                    .filter_map(|c| c.platform.as_ref())
                    .filter(|p| !p.is_unknown())
                    .map(Platform::to_string)
                    .collect();
                return Err(Error::Other(format!(
                    "none of the requested platforms is published; available: {}",
                    available.join(", ")
                )));
            }
            for child in &selected {
                pull_child(store, client, remote, child, counters, out).await?;
            }
            Ok(selected.len() < index.manifests.len())
        }
    }
}

async fn pull_child(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    child: &Descriptor,
    counters: &mut Counters,
    out: &dyn Reporter,
) -> Result<()> {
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
                out.info(&format!("  {platform}"));
            }
            pull_blob(store, client, remote, &manifest.config, counters).await?;
            pull_layers(store, client, remote, &manifest, counters, out).await?;
        }
        Document::Index(_) => {
            return Err(Error::Unsupported(format!(
                "{} is an image index inside an image index",
                child.digest
            )))
        }
    }
    // The manifest goes in last, so its presence implies its blobs are there.
    store.put_bytes(&bytes, Some(&child.digest))?;
    Ok(())
}

async fn pull_layers(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    manifest: &Manifest,
    counters: &mut Counters,
    out: &dyn Reporter,
) -> Result<()> {
    for layer in &manifest.layers {
        if layer.is_foreign() {
            out.warn(&format!(
                "layer {} is hosted outside the registry and was not stored",
                layer.digest
            ));
            continue;
        }
        pull_blob(store, client, remote, layer, counters).await?;
    }
    Ok(())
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
        pull_blob(store, client, remote, &manifest.config, counters).await?;
        pull_layers(store, client, remote, &manifest, counters, out).await?;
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
            out.info("  signature stored");
            true
        }
        Ok(false) => false,
        Err(e) => {
            out.warn(&format!("could not store the signature of {subject}: {e}"));
            false
        }
    }
}
