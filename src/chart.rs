//! Helm charts: fetching them from classic and OCI repositories, storing them as OCI
//! artifacts, and finding the images they deploy.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::digest::Digest;
use crate::error::{redact_url, Error, Result};
use crate::image::{add_image, signature_tag, store_signature_as, ImageOptions};
use crate::oci::{
    Descriptor, Document, Manifest, ANN_CHART_NAME, ANN_CHART_VERSION, ANN_TITLE, ANN_VERSION,
    MEDIA_HELM_CHART, MEDIA_HELM_CONFIG, MEDIA_OCI_MANIFEST,
};
use crate::reference::{is_valid_component, is_valid_tag, Reference};
use crate::referrers::fetch_referrers;
use crate::registry_client::{RegistryClient, Remote};
use crate::report::{Labelled, Reporter};
use crate::store::{make_entry, Entry, Kind, Store};
use crate::verify::Policy;

const OCI_SCHEME: &str = "oci://";
const IMAGES_ANNOTATION: &str = "helm.sh/images";
const MAX_CHART_YAML_BYTES: u64 = 1024 * 1024;
const MAX_REPO_INDEX_BYTES: u64 = 256 * 1024 * 1024;
const HELM_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct ChartOptions {
    /// A classic repository URL, or `oci://host/path` for a registry.
    pub repo: String,
    pub version: Option<String>,
    /// Look for signatures and other referrers of a chart from an OCI repository.
    pub referrers: bool,
    /// When set and it has rules for charts, a chart is recorded only if its signatures
    /// satisfy this policy.
    pub policy: Option<Arc<Policy>>,
    pub add_images: bool,
    /// How the images found by `add_images` are fetched.
    pub image: ImageOptions,
    pub plain_http: bool,
    pub skip_if_present: bool,
    /// The program run as `helm template` to render the chart.
    pub helm: PathBuf,
}

impl ChartOptions {
    pub fn new(repo: &str) -> Self {
        ChartOptions {
            repo: repo.to_string(),
            version: None,
            referrers: true,
            policy: None,
            add_images: false,
            image: ImageOptions {
                skip_if_present: true,
                ..ImageOptions::default()
            },
            plain_http: false,
            skip_if_present: false,
            helm: PathBuf::from("helm"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChartOutcome {
    /// The name the chart is filed under, `<chart>:<version tag>`.
    pub name: String,
    pub digest: Digest,
    pub already_present: bool,
    /// Whether a cosign signature under the chart's `.sig` tag was stored. For a chart that
    /// was already present, only one the store did not hold before.
    pub signature: bool,
    /// How many referrers of the chart were stored. For a chart that was already present,
    /// only those the store did not hold before.
    pub referrers: usize,
    /// How the chart satisfied the verification policy, when it has rules for charts.
    pub verified: Option<String>,
    pub images: Vec<String>,
    pub image_failures: Vec<(String, String)>,
}

/// The parts of `Chart.yaml` this tool uses, with the whole document as JSON.
#[derive(Clone, Debug)]
pub struct ChartMetadata {
    pub name: String,
    pub version: String,
    pub document: serde_json::Value,
}

/// OCI tags cannot contain `+`, so chart versions are stored with `_` in its place.
pub fn version_tag(version: &str) -> String {
    version.replace('+', "_")
}

pub fn entry_name(name: &str, version: &str) -> String {
    format!("{name}:{}", version_tag(version))
}

/// Reads `<chart>/Chart.yaml` out of a packaged chart.
pub fn read_metadata(archive: impl Read) -> Result<ChartMetadata> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let entries = tar
        .entries()
        .map_err(|e| Error::Chart(format!("not a gzip-compressed tar archive: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::Chart(format!("unreadable archive: {e}")))?;
        let is_chart_yaml = {
            let path = entry
                .path()
                .map_err(|e| Error::Chart(format!("unreadable archive: {e}")))?;
            let mut parts = path.components();
            let top_level = parts.next().is_some();
            top_level
                && parts.next().is_some_and(|c| c.as_os_str() == "Chart.yaml")
                && parts.next().is_none()
        };
        if !is_chart_yaml {
            continue;
        }
        let mut text = Vec::new();
        entry
            .take(MAX_CHART_YAML_BYTES)
            .read_to_end(&mut text)
            .map_err(|e| Error::Chart(format!("unreadable Chart.yaml: {e}")))?;
        let document: serde_json::Value =
            crate::yaml::from_slice(&text).map_err(|e| Error::yaml("Chart.yaml", e))?;
        let field = |key: &str| {
            document
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| Error::Chart(format!("Chart.yaml has no {key}")))
        };
        return Ok(ChartMetadata {
            name: field("name")?,
            version: field("version")?,
            document,
        });
    }
    Err(Error::Chart("the archive has no Chart.yaml".to_string()))
}

fn check_names(metadata: &ChartMetadata) -> Result<()> {
    if !is_valid_component(&metadata.name) {
        return Err(Error::Chart(format!(
            "chart name {:?} cannot be used as a repository name",
            metadata.name
        )));
    }
    if !is_valid_tag(&version_tag(&metadata.version)) {
        return Err(Error::Chart(format!(
            "chart version {:?} cannot be used as a tag",
            metadata.version
        )));
    }
    Ok(())
}

fn chart_entry(metadata: &ChartMetadata, mut descriptor: Descriptor) -> Result<Entry> {
    descriptor
        .annotations
        .insert(ANN_CHART_NAME.to_string(), metadata.name.clone());
    descriptor
        .annotations
        .insert(ANN_CHART_VERSION.to_string(), metadata.version.clone());
    make_entry(
        &entry_name(&metadata.name, &metadata.version),
        Kind::Chart,
        descriptor,
    )
}

/// Wraps a packaged chart already in the store into an OCI artifact with Helm's media types.
pub fn store_archive(store: &Store, archive: &Digest, size: u64) -> Result<(Entry, ChartMetadata)> {
    let metadata = read_metadata(store.open_blob(archive)?)?;
    check_names(&metadata)?;

    let config =
        serde_json::to_vec(&metadata.document).map_err(|e| Error::json("chart config", e))?;
    let (config_digest, config_size) = store.put_bytes(&config, None)?;
    let mut annotations = BTreeMap::new();
    annotations.insert(ANN_TITLE.to_string(), metadata.name.clone());
    annotations.insert(ANN_VERSION.to_string(), metadata.version.clone());
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: None,
        config: Descriptor::new(MEDIA_HELM_CONFIG, config_digest, config_size),
        layers: vec![Descriptor::new(MEDIA_HELM_CHART, archive.clone(), size)],
        subject: None,
        annotations,
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|e| Error::json("chart manifest", e))?;
    let (digest, manifest_size) = store.put_bytes(&bytes, None)?;
    let entry = chart_entry(
        &metadata,
        Descriptor::new(MEDIA_OCI_MANIFEST, digest, manifest_size),
    )?;
    store.put_entries(vec![entry.clone()])?;
    Ok((entry, metadata))
}

/// The layer holding the packaged chart of a stored chart entry.
pub fn content_layer(store: &Store, entry: &Entry) -> Result<Descriptor> {
    let not_a_chart = |reason: &str| Error::InvalidManifest {
        what: entry.name.clone(),
        reason: reason.to_string(),
    };
    match store.read_document(&entry.descriptor.digest)? {
        Document::Manifest(manifest) => manifest
            .layers
            .into_iter()
            .find(|layer| layer.media_type == MEDIA_HELM_CHART)
            .ok_or_else(|| not_a_chart("it has no chart layer")),
        Document::Index(_) => Err(not_a_chart("a chart cannot be an index")),
    }
}

/// The `Chart.yaml` document of a stored chart, read from its config blob.
pub fn stored_metadata(store: &Store, entry: &Entry) -> Result<serde_json::Value> {
    match store.read_document(&entry.descriptor.digest)? {
        Document::Manifest(manifest) => {
            let bytes = store.read_small_blob(&manifest.config.digest)?;
            serde_json::from_slice(&bytes).map_err(|e| Error::json(&entry.name, e))
        }
        Document::Index(_) => Err(Error::InvalidManifest {
            what: entry.name.clone(),
            reason: "a chart cannot be an index".to_string(),
        }),
    }
}

/// Chooses a chart version: the requested one, or else the highest stable release.
pub fn pick_version<'a>(available: &[&'a str], wanted: Option<&str>) -> Option<&'a str> {
    let bare = |v: &'a str| v.strip_prefix('v').unwrap_or(v);
    if let Some(wanted) = wanted {
        let wanted = wanted.strip_prefix('v').unwrap_or(wanted);
        return available.iter().copied().find(|v| bare(v) == wanted);
    }
    let parsed: Vec<(semver::Version, &'a str)> = available
        .iter()
        .filter_map(|v| semver::Version::parse(bare(v)).ok().map(|p| (p, *v)))
        .collect();
    let stable = parsed
        .iter()
        .filter(|(p, _)| p.pre.is_empty())
        .max_by(|a, b| a.0.cmp(&b.0));
    stable
        .or_else(|| parsed.iter().max_by(|a, b| a.0.cmp(&b.0)))
        .map(|(_, v)| *v)
}

pub async fn add_chart(
    store: &Store,
    client: &RegistryClient,
    name: &str,
    options: &ChartOptions,
    out: &dyn Reporter,
) -> Result<ChartOutcome> {
    let stored = match &options.version {
        Some(version) if options.skip_if_present => store
            .find(&entry_name(name, version))?
            .filter(|entry| entry.kind == Kind::Chart && store.closure(entry).is_complete()),
        _ => None,
    };
    let already_present = stored.is_some();
    let remote = oci_remote(name, options)?;
    let policy = options.policy.as_deref().filter(|p| p.covers_charts());
    if policy.is_some() && remote.is_some() && !options.referrers {
        return Err(Error::Other(
            "a verification policy for charts needs the chart's signatures, so they cannot be skipped"
                .to_string(),
        ));
    }
    let mut verified = None;
    let (entry, about) = match (stored, &remote) {
        (Some(entry), Some(remote)) if options.referrers => {
            let about = chart_signatures(store, client, remote, &entry, out).await?;
            store.put_entries(about.entries.clone())?;
            if about.new_signature {
                out.info(&format!("{}: new signature stored", entry.name));
            }
            if about.added_referrers > 0 {
                out.info(&format!(
                    "{}: {} new referrer(s) stored",
                    entry.name, about.added_referrers
                ));
            }
            (entry, about)
        }
        (Some(entry), _) => (entry, AboutChart::default()),
        (None, Some(remote)) => {
            let (entry, about, passed) =
                fetch_oci(store, client, remote, options, policy, out).await?;
            verified = passed;
            (entry, about)
        }
        (None, None) => {
            // A chart from a classic repository has no signatures, so the policy decides on
            // its name before anything is fetched.
            if let Some(policy) = policy {
                verified = policy.check_unsigned_chart(name)?;
            }
            (
                fetch_classic(store, client, name, options).await?,
                AboutChart::default(),
            )
        }
    };
    if !already_present {
        out.info(&format!(
            "{}: stored as {}",
            entry.name, entry.descriptor.digest
        ));
        // A version published again under the same tag leaves the referrers of the chart
        // it replaced without a subject.
        store.prune_orphans()?;
    } else if let Some(policy) = policy {
        // A chart stored before the policy applied is held to it too; it stays stored, and
        // the failure is reported.
        let entries = store.entries()?;
        verified = policy.check_chart(store, &entry.name, &entry.descriptor.digest, &entries)?;
    }
    if let Some(passed) = &verified {
        out.info(&format!("{}: verified: {}", entry.name, passed.0));
    }

    let mut outcome = ChartOutcome {
        name: entry.name.clone(),
        digest: entry.descriptor.digest.clone(),
        already_present,
        signature: if already_present {
            about.new_signature
        } else {
            about.signature
        },
        referrers: if already_present {
            about.added_referrers
        } else {
            about.referrers
        },
        verified: verified.map(|v| v.0),
        images: Vec::new(),
        image_failures: Vec::new(),
    };
    if options.add_images {
        for image in discover_images(store, &entry, &options.helm, out).await? {
            let added = match Reference::parse(&image) {
                Ok(reference) => add_image(store, client, &reference, &options.image, out).await,
                Err(e) => Err(e),
            };
            match added {
                Ok(added) => outcome.images.push(added.name),
                Err(e) => {
                    out.warn(&format!("{image}: {e}"));
                    outcome.image_failures.push((image, e.to_string()));
                }
            }
        }
    }
    Ok(outcome)
}

#[derive(Deserialize)]
struct RepoIndex {
    #[serde(default)]
    entries: HashMap<String, Option<Vec<RepoVersion>>>,
}

#[derive(Deserialize)]
struct RepoVersion {
    #[serde(deserialize_with = "scalar_as_string")]
    version: String,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    digest: Option<String>,
}

// An unquoted version such as `1.0` is a YAML number, which would otherwise fail the whole index.
fn scalar_as_string<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Scalar {
        Text(String),
        Integer(i64),
        Float(f64),
    }
    Ok(match Scalar::deserialize(deserializer)? {
        Scalar::Text(text) => text,
        Scalar::Integer(number) => number.to_string(),
        // Debug formatting keeps the decimal point of `1.0`.
        Scalar::Float(number) => format!("{number:?}"),
    })
}

async fn fetch_classic(
    store: &Store,
    client: &RegistryClient,
    name: &str,
    options: &ChartOptions,
) -> Result<Entry> {
    let invalid = |reason: String| Error::InvalidUrl {
        url: redact_url(&options.repo),
        reason,
    };
    // Without the trailing slash, joining would replace the last path segment.
    let base = if options.repo.ends_with('/') {
        options.repo.clone()
    } else {
        format!("{}/", options.repo)
    };
    let base = reqwest::Url::parse(&base).map_err(|e| invalid(e.to_string()))?;
    let index_url = base
        .join("index.yaml")
        .map_err(|e| invalid(e.to_string()))?;

    let bytes = client
        .get_bytes(index_url.as_str(), options.plain_http, MAX_REPO_INDEX_BYTES)
        .await?;
    let shown = redact_url(index_url.as_str());
    let index: RepoIndex = crate::yaml::from_slice(&bytes).map_err(|e| Error::yaml(&shown, e))?;
    let versions = index
        .entries
        .get(name)
        .and_then(|v| v.as_ref())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| Error::NotFound(format!("chart {name} in {shown}")))?;

    let available: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
    let picked = pick_version(&available, options.version.as_deref()).ok_or_else(|| {
        Error::NotFound(format!(
            "chart {name} version {} in {shown}",
            options.version.as_deref().unwrap_or("(any)")
        ))
    })?;
    let chosen = versions
        .iter()
        .find(|v| v.version == picked)
        .ok_or_else(|| Error::NotFound(format!("chart {name} {picked}")))?;
    let location = chosen
        .urls
        .first()
        .ok_or_else(|| Error::Chart(format!("{name} {picked} has no download URL")))?;
    let url = base.join(location).map_err(|e| invalid(e.to_string()))?;
    let expected = chosen
        .digest
        .as_deref()
        .map(|d| d.strip_prefix("sha256:").unwrap_or(d))
        .and_then(|hex| Digest::from_hex(hex).ok());

    let (digest, size) = client
        .download(url.as_str(), options.plain_http, store, expected.as_ref())
        .await?;
    let (entry, metadata) = store_archive(store, &digest, size)?;
    if metadata.name != name {
        store.remove(&entry.name)?;
        return Err(Error::Chart(format!(
            "the repository lists {name} but the archive contains {}",
            metadata.name
        )));
    }
    Ok(entry)
}

// The repository a chart is pulled from, when the repository URL is `oci://host/path`.
fn oci_remote(name: &str, options: &ChartOptions) -> Result<Option<Remote>> {
    let Some(location) = options.repo.strip_prefix(OCI_SCHEME) else {
        return Ok(None);
    };
    let location = location.trim_end_matches('/');
    let reference = Reference::parse(&format!("{location}/{name}"))?;
    Ok(Some(Remote::new(&reference, options.plain_http)))
}

// What was found about a chart from a registry.
#[derive(Default)]
struct AboutChart {
    /// The signature under the `.sig` tag and the referrers, ready to be recorded.
    entries: Vec<Entry>,
    /// Whether there is a signature under the `.sig` tag.
    signature: bool,
    /// Whether that signature is one the store did not hold before.
    new_signature: bool,
    referrers: usize,
    /// Referrers the store did not hold before.
    added_referrers: usize,
}

// The cosign signature under the chart's `.sig` tag and the chart's referrers, filed with
// the chart so that they are served, copied and removed with it. A registry that cannot be
// reached is reported once, and nothing is found.
async fn chart_signatures(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    chart: &Entry,
    out: &dyn Reporter,
) -> Result<AboutChart> {
    let labelled = Labelled::new(&chart.name, out);
    let out = &labelled;
    let subject = &chart.descriptor.digest;
    let name = chart.chart().unwrap_or_default();
    let mut about = AboutChart::default();

    // The first request tells whether the registry can be reached at all; when it cannot,
    // the referrers are not asked about either.
    let tag = signature_tag(subject);
    let found = match client.manifest(remote, &tag).await {
        Ok(found) => found,
        Err(e) => {
            out.warn(&format!(
                "could not look for new signatures or referrers: {e}"
            ));
            return Ok(about);
        }
    };
    if let Some(fetched) = found {
        let entry_name = format!("{name}:{tag}");
        let before = store.find(&entry_name)?.map(|e| e.descriptor.digest);
        match store_signature_as(store, client, remote, subject, &fetched, &entry_name, out).await {
            Ok(entry) => {
                about.signature = true;
                about.new_signature = before.as_ref() != Some(&entry.descriptor.digest);
                about.entries.push(entry);
            }
            Err(e) => out.warn(&format!("could not store the signature of {subject}: {e}")),
        }
    }

    let fetched = fetch_referrers(store, client, remote, std::slice::from_ref(subject), out).await;
    about.referrers = fetched.entries.len();
    about.added_referrers = fetched.added;
    about.entries.extend(fetched.entries);
    for entry in &mut about.entries {
        entry
            .descriptor
            .annotations
            .insert(ANN_CHART_NAME.to_string(), name.to_string());
    }
    Ok(about)
}

// Fetches a chart from a registry with its signatures and referrers, and records them together,
// only if the policy, when there is one, is satisfied.
async fn fetch_oci(
    store: &Store,
    client: &RegistryClient,
    remote: &Remote,
    options: &ChartOptions,
    policy: Option<&Policy>,
    out: &dyn Reporter,
) -> Result<(Entry, AboutChart, Option<crate::verify::Verified>)> {
    let shown = format!("{}/{}", remote.registry, remote.repository);

    let version = match &options.version {
        Some(version) => version.clone(),
        None => {
            // Tags hold `_` where the version has `+`.
            let tags: Vec<String> = client
                .tags(remote)
                .await?
                .iter()
                .map(|tag| tag.replace('_', "+"))
                .collect();
            let available: Vec<&str> = tags.iter().map(String::as_str).collect();
            pick_version(&available, None)
                .ok_or_else(|| Error::NotFound(format!("a released version of {shown}")))?
                .to_string()
        }
    };
    let tag = version_tag(&version);
    let fetched = client
        .manifest(remote, &tag)
        .await?
        .ok_or_else(|| Error::NotFound(format!("{shown}:{tag}")))?;
    let manifest = match Document::parse(&fetched.bytes, &shown)? {
        Document::Manifest(manifest) if manifest.config.media_type == MEDIA_HELM_CONFIG => manifest,
        _ => return Err(Error::Chart(format!("{shown}:{tag} is not a Helm chart"))),
    };
    let chart_layer = manifest
        .layers
        .iter()
        .find(|layer| layer.media_type == MEDIA_HELM_CHART)
        .ok_or_else(|| Error::Chart(format!("{shown}:{tag} has no chart layer")))?;
    client
        .pull_blobs(
            remote,
            std::iter::once(&manifest.config).chain(&manifest.layers),
            store,
        )
        .await?;
    store.put_bytes(&fetched.bytes, Some(&fetched.digest))?;

    // The manifest is kept byte for byte, so the chart keeps the digest it has upstream and
    // its referrers still name it.
    let metadata = read_metadata(store.open_blob(&chart_layer.digest)?)?;
    check_names(&metadata)?;
    let entry = chart_entry(&metadata, fetched.descriptor())?;
    let about = if options.referrers {
        chart_signatures(store, client, remote, &entry, out).await?
    } else {
        AboutChart::default()
    };
    if about.signature {
        out.info(&format!("{}: signature stored", entry.name));
    }
    if about.referrers > 0 {
        out.info(&format!(
            "{}: {} referrer(s) stored",
            entry.name, about.referrers
        ));
    }
    let mut verified = None;
    if let Some(policy) = policy {
        let mut known = store.entries()?;
        known.extend(about.entries.iter().cloned());
        verified = policy.check_chart(store, &entry.name, &entry.descriptor.digest, &known)?;
    }
    let mut entries = vec![entry.clone()];
    entries.extend(about.entries.iter().cloned());
    store.put_entries(entries)?;
    Ok((entry, about, verified))
}

/// Collects every `image:` value in rendered manifests or in a `helm.sh/images` annotation.
pub fn images_in_text(text: &str) -> BTreeSet<String> {
    let mut images = BTreeSet::new();
    for line in text.lines() {
        let mut line = line.trim();
        while let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim_start();
        }
        let Some(value) = line.strip_prefix("image:") else {
            continue;
        };
        let value = value.split(" #").next().unwrap_or(value).trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(value);
        if !value.is_empty() && Reference::parse(value).is_ok() {
            images.insert(value.to_string());
        }
    }
    images
}

fn annotation_images(metadata: &serde_json::Value) -> BTreeSet<String> {
    metadata
        .get("annotations")
        .and_then(|a| a.get(IMAGES_ANNOTATION))
        .and_then(|v| v.as_str())
        .map(images_in_text)
        .unwrap_or_default()
}

enum Rendering {
    Rendered(String),
    HelmMissing,
    Failed(String),
}

async fn render(helm: &Path, chart: &Path) -> Rendering {
    let child = tokio::process::Command::new(helm)
        .arg("template")
        .arg("enclave")
        .arg(chart)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let child = match child {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Rendering::HelmMissing,
        Err(e) => return Rendering::Failed(e.to_string()),
    };
    match tokio::time::timeout(HELM_TIMEOUT, child.wait_with_output()).await {
        Err(_) => Rendering::Failed("helm template did not finish in time".to_string()),
        Ok(Err(e)) => Rendering::Failed(e.to_string()),
        Ok(Ok(output)) if output.status.success() => {
            Rendering::Rendered(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(Ok(output)) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Rendering::Failed(
                stderr
                    .lines()
                    .next()
                    .unwrap_or("helm template failed")
                    .to_string(),
            )
        }
    }
}

/// Lists the images a stored chart needs: its annotation, plus a default-values render when helm is available.
pub async fn discover_images(
    store: &Store,
    entry: &Entry,
    helm: &Path,
    out: &dyn Reporter,
) -> Result<Vec<String>> {
    let mut images = annotation_images(&stored_metadata(store, entry)?);
    let from_annotation = images.len();
    let archive = store.blob_path(&content_layer(store, entry)?.digest);
    match render(helm, &archive).await {
        Rendering::Rendered(manifests) => {
            images.extend(images_in_text(&manifests));
            out.info(&format!(
                "{}: {} image(s) found from the {IMAGES_ANNOTATION} annotation and helm template with default values",
                entry.name,
                images.len()
            ));
        }
        Rendering::HelmMissing => out.warn(&format!(
            "{}: helm is not on PATH, so only the {IMAGES_ANNOTATION} annotation was used ({from_annotation} image(s)); images set only in templates are not included",
            entry.name
        )),
        Rendering::Failed(reason) => out.warn(&format!(
            "{}: helm template failed, so only the {IMAGES_ANNOTATION} annotation was used ({from_annotation} image(s)): {reason}",
            entry.name
        )),
    }
    Ok(images.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, chart_yaml: &str) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(gz);
        for (path, body) in [
            (format!("{name}/values.yaml"), "replicas: 1\n"),
            (format!("{name}/Chart.yaml"), chart_yaml),
            (
                format!("{name}/charts/sub/Chart.yaml"),
                "name: sub\nversion: 9.9.9\n",
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body.as_bytes())
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn metadata_comes_from_the_top_level_chart_yaml() {
        let archive = package(
            "demo",
            "apiVersion: v2\nname: demo\nversion: 1.2.3+build.4\n",
        );
        let metadata = read_metadata(archive.as_slice()).unwrap();
        assert_eq!(metadata.name, "demo");
        assert_eq!(metadata.version, "1.2.3+build.4");
        assert_eq!(metadata.document["apiVersion"], "v2");
    }

    #[test]
    fn archives_without_usable_metadata_are_rejected() {
        assert!(read_metadata(&b"not gzip"[..]).is_err());
        let nameless = package("demo", "version: 1.0.0\n");
        assert!(matches!(
            read_metadata(nameless.as_slice()),
            Err(Error::Chart(_))
        ));
    }

    #[test]
    fn a_stored_chart_uses_the_helm_media_types() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let archive = package(
            "demo",
            "apiVersion: v2\nname: demo\nversion: 1.2.3+build.4\n",
        );
        let (digest, size) = store.put_bytes(&archive, None).unwrap();
        let (entry, _) = store_archive(&store, &digest, size).unwrap();

        assert_eq!(entry.name, "demo:1.2.3_build.4");
        assert_eq!(entry.kind, Kind::Chart);
        assert_eq!(entry.annotation(ANN_CHART_VERSION), Some("1.2.3+build.4"));
        let Document::Manifest(manifest) = store.read_document(&entry.descriptor.digest).unwrap()
        else {
            panic!("expected a manifest");
        };
        assert_eq!(manifest.config.media_type, MEDIA_HELM_CONFIG);
        assert_eq!(manifest.layers[0].media_type, MEDIA_HELM_CHART);
        assert_eq!(manifest.layers[0].digest, digest);
        assert_eq!(stored_metadata(&store, &entry).unwrap()["name"], "demo");
        assert!(store.verify().unwrap().problems.is_empty());
    }

    #[test]
    fn storing_the_same_chart_twice_gives_the_same_digest() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let archive = package("demo", "name: demo\nversion: 1.0.0\n");
        let (digest, size) = store.put_bytes(&archive, None).unwrap();
        let (first, _) = store_archive(&store, &digest, size).unwrap();
        let (second, _) = store_archive(&store, &digest, size).unwrap();
        assert_eq!(first.descriptor.digest, second.descriptor.digest);
        assert_eq!(store.entries().unwrap().len(), 1);
    }

    #[test]
    fn chart_names_that_cannot_be_repositories_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let archive = package("x", "name: ../escape\nversion: 1.0.0\n");
        let (digest, size) = store.put_bytes(&archive, None).unwrap();
        assert!(matches!(
            store_archive(&store, &digest, size),
            Err(Error::Chart(_))
        ));
    }

    #[test]
    fn latest_version_is_the_highest_stable_release() {
        let available = ["1.2.0", "1.10.0", "1.9.9", "2.0.0-rc.1", "not-a-version"];
        assert_eq!(pick_version(&available, None), Some("1.10.0"));
        assert_eq!(
            pick_version(&["2.0.0-rc.1", "2.0.0-rc.2"], None),
            Some("2.0.0-rc.2")
        );
        assert_eq!(pick_version(&["v1.0.0", "v1.1.0"], None), Some("v1.1.0"));
        assert_eq!(pick_version(&[], None), None);
    }

    #[test]
    fn a_requested_version_matches_with_or_without_a_v_prefix() {
        let available = ["v1.0.0", "1.1.0"];
        assert_eq!(pick_version(&available, Some("1.0.0")), Some("v1.0.0"));
        assert_eq!(pick_version(&available, Some("v1.1.0")), Some("1.1.0"));
        assert_eq!(pick_version(&available, Some("3.0.0")), None);
    }

    #[test]
    fn image_lines_are_collected_from_rendered_manifests() {
        let rendered = r#"
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      initContainers:
        - image: "docker.io/library/busybox:1.36"
          name: init
      containers:
        - name: app
          image: ghcr.io/org/app:v1.2.3 # pinned
        - name: sidecar
          image: 'quay.io/org/sidecar@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        - name: duplicate
          image: ghcr.io/org/app:v1.2.3
---
image:
  repository: not/collected
imagePullPolicy: Always
  image: {{ .Values.unrendered }}
  image: ""
"#;
        let images: Vec<String> = images_in_text(rendered).into_iter().collect();
        assert_eq!(
            images,
            vec![
                "docker.io/library/busybox:1.36",
                "ghcr.io/org/app:v1.2.3",
                "quay.io/org/sidecar@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ]
        );
    }

    #[test]
    fn the_images_annotation_is_read_from_chart_metadata() {
        let metadata = serde_json::json!({
            "name": "demo",
            "annotations": {
                "helm.sh/images": "- name: app\n  image: ghcr.io/org/app:v1\n- name: db\n  image: docker.io/library/postgres:16\n"
            }
        });
        let images: Vec<String> = annotation_images(&metadata).into_iter().collect();
        assert_eq!(
            images,
            vec!["docker.io/library/postgres:16", "ghcr.io/org/app:v1"]
        );
        assert!(annotation_images(&serde_json::json!({"name": "demo"})).is_empty());
    }

    #[test]
    fn repository_indexes_tolerate_numeric_versions_and_empty_entries() {
        let index: RepoIndex = crate::yaml::from_str(
            "apiVersion: v1\nentries:\n  demo:\n    - version: 1.0\n      urls: [demo-1.0.tgz]\n    - version: 2\n  empty:\n",
        )
        .unwrap();
        let demo = index.entries["demo"].as_ref().unwrap();
        assert_eq!(demo[0].version, "1.0");
        assert_eq!(demo[1].version, "2");
        assert!(index.entries["empty"].is_none());
    }

    #[test]
    fn repository_indexes_with_anchors_are_read() {
        let index: RepoIndex = crate::yaml::from_str(
            "apiVersion: v1\nentries:\n  demo:\n    - &v1 {version: 1.0.0, urls: [demo-1.0.0.tgz], digest: abc}\n  alias:\n    - *v1\n",
        )
        .unwrap();
        let alias = index.entries["alias"].as_ref().unwrap();
        assert_eq!(alias[0].version, "1.0.0");
        assert_eq!(alias[0].urls, ["demo-1.0.0.tgz"]);
    }

    #[test]
    fn large_repository_indexes_are_read() {
        // 500 charts of 100 versions, about 15 MiB: more events than the YAML parser
        // allows a document by default.
        let mut text = String::from("apiVersion: v1\nentries:\n");
        for chart in 0..500 {
            text.push_str(&format!("  chart{chart}:\n"));
            for version in 0..100 {
                text.push_str(&format!(
                    "  - apiVersion: v2\n    name: chart{chart}\n    version: 1.{version}.0\n    appVersion: \"{version}\"\n    created: \"2024-01-01T00:00:00Z\"\n    description: A chart in a large index\n    digest: {:064x}\n    keywords: [one, two]\n    maintainers:\n    - name: someone\n    urls:\n    - https://charts.example.test/chart{chart}-1.{version}.0.tgz\n",
                    chart * 100 + version
                ));
            }
        }
        assert!(text.len() > 10 * 1024 * 1024);
        let index: RepoIndex = crate::yaml::from_slice(text.as_bytes()).unwrap();
        assert_eq!(index.entries.len(), 500);
        let versions = index.entries["chart499"].as_ref().unwrap();
        assert_eq!(versions.len(), 100);
        assert_eq!(versions[99].version, "1.99.0");
    }
}
