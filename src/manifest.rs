//! The declarative content manifest read by `enclave sync`.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures_util::future::BoxFuture;
use futures_util::stream::{self, StreamExt};
use serde::Deserialize;

use crate::chart::{add_chart, ChartOptions};
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::file::{add_file, FileOptions};
use crate::image::{add_image, ImageOptions};
use crate::oci::Platform;
use crate::reference::Reference;
use crate::registry_client::RegistryClient;
use crate::report::Reporter;
use crate::store::Store;
use crate::verify::Policy;

pub const API_VERSION: &str = "enclave.wrkode.dev/v1alpha1";
pub const KIND: &str = "ContentManifest";

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContentManifest {
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub metadata: Metadata,
    #[serde(default)]
    pub spec: Spec,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    #[serde(default)]
    pub images: Vec<ImageSpec>,
    #[serde(default)]
    pub charts: Vec<ChartSpec>,
    #[serde(default)]
    pub files: Vec<FileSpec>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImageSpec {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default = "enabled")]
    pub signatures: bool,
    #[serde(default)]
    pub plain_http: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChartSpec {
    pub name: String,
    pub repo: String,
    #[serde(default)]
    pub version: Option<String>,
    /// Signatures and other referrers of the chart and of the images `addImages` finds.
    #[serde(default = "enabled")]
    pub signatures: bool,
    #[serde(default)]
    pub add_images: bool,
    /// Platforms kept for the images `addImages` finds.
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub plain_http: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileSpec {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub plain_http: bool,
}

fn enabled() -> bool {
    true
}

fn parse_platforms(platforms: &[String]) -> Result<Vec<Platform>> {
    platforms.iter().map(|p| Platform::parse(p)).collect()
}

impl ContentManifest {
    pub fn parse(text: &str) -> Result<Self> {
        let manifest: ContentManifest =
            crate::yaml::from_str(text).map_err(|e| Error::yaml("content manifest", e))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::path(path, e))?;
        ContentManifest::parse(&text)
    }

    // Everything is checked before anything is fetched, so a typo fails the run at once.
    fn validate(&self) -> Result<()> {
        if self.api_version != API_VERSION {
            return Err(Error::ContentManifest(format!(
                "apiVersion must be {API_VERSION}, found {}",
                self.api_version
            )));
        }
        if self.kind != KIND {
            return Err(Error::ContentManifest(format!(
                "kind must be {KIND}, found {}",
                self.kind
            )));
        }
        for image in &self.spec.images {
            Reference::parse(&image.reference)?;
            parse_platforms(&image.platforms)?;
        }
        for chart in &self.spec.charts {
            if chart.name.is_empty() || chart.repo.is_empty() {
                return Err(Error::ContentManifest(
                    "a chart needs both name and repo".to_string(),
                ));
            }
            parse_platforms(&chart.platforms)?;
        }
        for file in &self.spec.files {
            if file.path.is_some() == file.url.is_some() {
                return Err(Error::ContentManifest(
                    "a file needs exactly one of path and url".to_string(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct SyncReport {
    pub added: Vec<String>,
    pub present: Vec<String>,
    pub failed: Vec<(String, String)>,
}

impl SyncReport {
    fn record(&mut self, label: &str, already_present: bool) {
        if already_present {
            self.present.push(label.to_string());
        } else {
            self.added.push(label.to_string());
        }
    }
}

impl SyncReport {
    /// Every item the sync stored or found already stored.
    pub fn named(&self) -> BTreeSet<String> {
        self.added.iter().chain(&self.present).cloned().collect()
    }
}

/// Brings the store up to what the manifest lists. Items already stored are not fetched again,
/// and one failing item does not stop the others. Up to as many items as the client downloads
/// blobs at once are added together; the report lists them in the manifest's order. With a
/// policy, an image or chart whose signatures do not satisfy it is reported as failed.
pub async fn sync(
    store: &Store,
    client: &RegistryClient,
    manifest: &ContentManifest,
    base_dir: &Path,
    helm: &Path,
    policy: Option<Arc<Policy>>,
    out: &dyn Reporter,
) -> Result<SyncReport> {
    // What each name held before the sync, for telling a re-read local file that did not change.
    let before: HashMap<String, Digest> = store
        .entries()?
        .into_iter()
        .map(|e| (e.name, e.descriptor.digest))
        .collect();
    let before = &before;

    let mut items: Vec<BoxFuture<'_, SyncReport>> = Vec::new();

    for image in &manifest.spec.images {
        let options = ImageOptions {
            platforms: parse_platforms(&image.platforms)?,
            signatures: image.signatures,
            plain_http: image.plain_http,
            skip_if_present: true,
            policy: policy.clone(),
        };
        let reference = Reference::parse(&image.reference)?;
        items.push(Box::pin(async move {
            let mut report = SyncReport::default();
            match add_image(store, client, &reference, &options, out).await {
                Ok(outcome) => report.record(&outcome.name, outcome.already_present),
                Err(e) => report.failed.push((image.reference.clone(), e.to_string())),
            }
            report
        }));
    }

    for chart in &manifest.spec.charts {
        let mut options = ChartOptions::new(&chart.repo);
        options.version = chart.version.clone();
        options.referrers = chart.signatures;
        options.add_images = chart.add_images;
        options.plain_http = chart.plain_http;
        options.skip_if_present = true;
        options.helm = helm.to_path_buf();
        options.image.platforms = parse_platforms(&chart.platforms)?;
        options.image.signatures = chart.signatures;
        options.image.plain_http = chart.plain_http;
        options.image.policy = policy.clone();
        options.policy = policy.clone();
        items.push(Box::pin(async move {
            let mut report = SyncReport::default();
            match add_chart(store, client, &chart.name, &options, out).await {
                Ok(outcome) => {
                    report.record(&outcome.name, outcome.already_present);
                    report.added.extend(outcome.images);
                    report.failed.extend(outcome.image_failures);
                }
                Err(e) => report.failed.push((chart.name.clone(), e.to_string())),
            }
            report
        }));
    }

    for file in &manifest.spec.files {
        let source = match (&file.path, &file.url) {
            (Some(path), _) => resolve_path(base_dir, path).display().to_string(),
            (None, Some(url)) => url.clone(),
            (None, None) => continue,
        };
        let options = FileOptions {
            name: file.name.clone(),
            plain_http: file.plain_http,
            skip_if_present: true,
        };
        items.push(Box::pin(async move {
            let mut report = SyncReport::default();
            match add_file(store, client, &source, &options).await {
                Ok(outcome) => {
                    // A local file is re-read every time; it counts as present when its digest
                    // did not move.
                    let unchanged = outcome.already_present
                        || before.get(&outcome.name) == Some(&outcome.digest);
                    report.record(&outcome.name, unchanged);
                }
                Err(e) => {
                    let label = file.name.clone().or(file.path.clone()).unwrap_or_default();
                    report.failed.push((label, e.to_string()));
                }
            }
            report
        }));
    }

    // `buffered` starts the items in order and yields their reports in that order.
    let parts: Vec<SyncReport> = stream::iter(items)
        .buffered(client.parallel_downloads())
        .collect()
        .await;
    let mut report = SyncReport::default();
    for part in parts {
        report.added.extend(part.added);
        report.present.extend(part.present);
        report.failed.extend(part.failed);
    }
    Ok(report)
}

// Relative paths are read from where the manifest is, so a manifest can travel with its files.
fn resolve_path(base_dir: &Path, path: &str) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
apiVersion: enclave.wrkode.dev/v1alpha1
kind: ContentManifest
metadata:
  name: site-a
spec:
  images:
    - ref: registry.k8s.io/pause:3.10
      platforms: [linux/amd64, linux/arm64]
    - ref: busybox:1.36
      signatures: false
  charts:
    - name: demo
      repo: https://charts.example.test
      version: 1.2.3
      addImages: true
    - name: other
      repo: oci://registry.example.test/charts
      signatures: false
  files:
    - path: ./bin/tool
      name: tool
    - url: https://example.test/dl/rootfs.squashfs
"#;

    #[test]
    fn a_full_manifest_parses() {
        let manifest = ContentManifest::parse(FULL).unwrap();
        assert_eq!(manifest.metadata.name.as_deref(), Some("site-a"));
        assert_eq!(manifest.spec.images.len(), 2);
        assert_eq!(
            manifest.spec.images[0].platforms,
            vec!["linux/amd64", "linux/arm64"]
        );
        assert!(manifest.spec.images[0].signatures);
        assert!(!manifest.spec.images[1].signatures);
        assert!(manifest.spec.charts[0].add_images);
        assert!(manifest.spec.charts[0].signatures);
        assert!(!manifest.spec.charts[1].signatures);
        assert_eq!(manifest.spec.charts[1].version, None);
        assert_eq!(manifest.spec.files[0].name.as_deref(), Some("tool"));
        assert!(manifest.spec.files[1].url.is_some());
    }

    #[test]
    fn an_empty_spec_is_valid() {
        let text = "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\n";
        assert!(ContentManifest::parse(text).unwrap().spec.images.is_empty());
    }

    fn with_spec(spec: &str) -> Result<ContentManifest> {
        ContentManifest::parse(&format!(
            "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\nspec:\n{spec}"
        ))
    }

    #[test]
    fn wrong_api_version_or_kind_is_rejected() {
        let wrong_version = "apiVersion: enclave.wrkode.dev/v9\nkind: ContentManifest\n";
        assert!(matches!(
            ContentManifest::parse(wrong_version),
            Err(Error::ContentManifest(_))
        ));
        let wrong_kind = "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: Deployment\n";
        assert!(matches!(
            ContentManifest::parse(wrong_kind),
            Err(Error::ContentManifest(_))
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(
            with_spec("  images:\n    - ref: busybox\n      platfroms: [linux/amd64]\n").is_err()
        );
        assert!(with_spec("  pictures: []\n").is_err());
    }

    #[test]
    fn invalid_items_are_rejected_before_anything_runs() {
        assert!(with_spec("  images:\n    - ref: Not/Valid\n").is_err());
        assert!(with_spec("  images:\n    - ref: busybox\n      platforms: [linux]\n").is_err());
        assert!(with_spec("  files:\n    - name: neither\n").is_err());
        assert!(with_spec("  files:\n    - path: a\n      url: https://example.test/a\n").is_err());
        assert!(with_spec("  charts:\n    - name: demo\n").is_err());
    }

    #[test]
    fn anchors_share_values_between_items() {
        let manifest = with_spec(
            "  images:\n    - ref: busybox:1.36\n      platforms: &edge [linux/amd64, linux/arm64]\n    - ref: registry.k8s.io/pause:3.10\n      platforms: *edge\n",
        )
        .unwrap();
        assert_eq!(
            manifest.spec.images[1].platforms,
            ["linux/amd64", "linux/arm64"]
        );
    }

    #[test]
    fn a_manifest_is_one_document() {
        let two = "apiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\n---\napiVersion: enclave.wrkode.dev/v1alpha1\nkind: ContentManifest\n";
        assert!(matches!(
            ContentManifest::parse(two),
            Err(Error::Yaml { .. })
        ));
        assert!(matches!(
            ContentManifest::parse(""),
            Err(Error::Yaml { .. })
        ));
    }

    #[test]
    fn repeated_fields_are_rejected() {
        assert!(with_spec("  images:\n    - ref: busybox\n      ref: alpine\n").is_err());
    }

    #[test]
    fn relative_file_paths_are_read_from_the_manifest_directory() {
        assert_eq!(
            resolve_path(Path::new("/srv/site"), "bin/tool"),
            PathBuf::from("/srv/site/bin/tool")
        );
        assert_eq!(
            resolve_path(Path::new("/srv/site"), "/opt/tool"),
            PathBuf::from("/opt/tool")
        );
    }
}
