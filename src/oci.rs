//! The parts of the OCI image and Docker v2 manifest formats this tool reads and writes.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::digest::Digest;
use crate::error::{Error, Result};

pub const MEDIA_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MEDIA_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MEDIA_DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const MEDIA_DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub const MEDIA_OCI_EMPTY: &str = "application/vnd.oci.empty.v1+json";
pub const MEDIA_HELM_CONFIG: &str = "application/vnd.cncf.helm.config.v1+json";
pub const MEDIA_HELM_CHART: &str = "application/vnd.cncf.helm.chart.content.v1.tar+gzip";
pub const MEDIA_FILE_LAYER: &str = "application/vnd.wrkode.enclave.file.layer.v1";
pub const ARTIFACT_FILE: &str = "application/vnd.wrkode.enclave.file.v1";

/// Every manifest type the client asks a registry for, in one `Accept` value.
pub const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

pub const ANN_REF_NAME: &str = "org.opencontainers.image.ref.name";
pub const ANN_TITLE: &str = "org.opencontainers.image.title";
pub const ANN_VERSION: &str = "org.opencontainers.image.version";
pub const ANN_KIND: &str = "dev.wrkode.enclave.kind";
pub const ANN_PLATFORMS: &str = "dev.wrkode.enclave.platforms";
pub const ANN_SUBJECT: &str = "dev.wrkode.enclave.subject";
pub const ANN_CHART_NAME: &str = "dev.wrkode.enclave.chart.name";
pub const ANN_CHART_VERSION: &str = "dev.wrkode.enclave.chart.version";

/// Upper bound for anything parsed as JSON, so a hostile size field cannot exhaust memory.
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub architecture: String,
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl Platform {
    /// Parses `os/arch` or `os/arch/variant`.
    pub fn parse(input: &str) -> Result<Self> {
        let parts: Vec<&str> = input.split('/').collect();
        let valid = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        };
        if !(2..=3).contains(&parts.len()) || !parts.iter().all(|part| valid(part)) {
            return Err(Error::InvalidPlatform(input.to_string()));
        }
        Ok(Platform {
            os: parts[0].to_string(),
            architecture: oci_architecture(parts[1]).to_string(),
            variant: parts.get(2).map(|v| v.to_string()),
        })
    }

    // arm64 images are published both with and without the v8 variant, meaning the same thing.
    fn effective_variant(&self) -> Option<&str> {
        match (self.architecture.as_str(), self.variant.as_deref()) {
            ("arm64", Some("v8")) => None,
            (_, variant) => variant,
        }
    }

    /// True when `self`, used as a filter, selects `candidate`. A filter without a
    /// variant selects every variant.
    pub fn selects(&self, candidate: &Platform) -> bool {
        self.os == candidate.os
            && self.architecture == candidate.architecture
            && match self.effective_variant() {
                None => true,
                Some(variant) => candidate.effective_variant() == Some(variant),
            }
    }

    /// Attestation manifests in an index carry this placeholder instead of a real platform.
    pub fn is_unknown(&self) -> bool {
        self.os == "unknown" && self.architecture == "unknown"
    }
}

// People type what `uname -m` prints; images are published under the OCI names.
fn oci_architecture(name: &str) -> &str {
    match name {
        "x86_64" | "x86-64" => "amd64",
        "aarch64" => "arm64",
        "i386" => "386",
        other => other,
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(f, "/{variant}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    pub media_type: String,
    pub digest: Digest,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub urls: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub annotations: BTreeMap<String, String>,
}

impl Descriptor {
    pub fn new(media_type: &str, digest: Digest, size: u64) -> Self {
        Descriptor {
            media_type: media_type.to_string(),
            digest,
            size,
            platform: None,
            artifact_type: None,
            urls: Vec::new(),
            annotations: BTreeMap::new(),
        }
    }

    /// The platform an index entry is for; `None` when it names none or the `unknown/unknown`
    /// placeholder.
    pub fn concrete_platform(&self) -> Option<&Platform> {
        self.platform.as_ref().filter(|p| !p.is_unknown())
    }

    /// Layers a registry does not hold itself; they are fetched from `urls` by the runtime.
    pub fn is_foreign(&self) -> bool {
        !self.urls.is_empty()
            && (self.media_type.contains("foreign") || self.media_type.contains("nondistributable"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub config: Descriptor,
    #[serde(default, deserialize_with = "null_as_default")]
    pub layers: Vec<Descriptor>,
    /// The manifest this one is about, which makes it a referrer of that manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Descriptor>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Index {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub manifests: Vec<Descriptor>,
    /// The manifest this index is about, which makes it a referrer of that manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Descriptor>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub annotations: BTreeMap<String, String>,
}

impl Index {
    pub fn empty() -> Self {
        Index {
            schema_version: 2,
            media_type: Some(MEDIA_OCI_INDEX.to_string()),
            artifact_type: None,
            manifests: Vec::new(),
            subject: None,
            annotations: BTreeMap::new(),
        }
    }
}

impl Index {
    /// The entries a platform filter keeps; `None` keeps everything.
    // Only entries for a platform the filter does not select are dropped. Entries without a
    // platform, such as build attestations, are all kept: clients fetch every one of them.
    pub fn kept(&self, filter: Option<&[Platform]>) -> Vec<&Descriptor> {
        let Some(filter) = filter else {
            return self.manifests.iter().collect();
        };
        self.manifests
            .iter()
            .filter(|child| match child.concrete_platform() {
                Some(platform) => filter.iter().any(|f| f.selects(platform)),
                None => true,
            })
            .collect()
    }
}

// One document is parsed, read and dropped at a time, so boxing the larger variant gains nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum Document {
    Manifest(Manifest),
    Index(Index),
}

impl Document {
    /// Tells an index from a single manifest by shape, since `mediaType` is optional in OCI.
    pub fn parse(bytes: &[u8], what: &str) -> Result<Self> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|e| Error::json(what, e))?;
        let invalid = |reason: &str| Error::InvalidManifest {
            what: what.to_string(),
            reason: reason.to_string(),
        };
        match value.get("schemaVersion").and_then(|v| v.as_u64()) {
            Some(2) => {}
            Some(1) => {
                return Err(Error::Unsupported(format!(
                    "{what} is a Docker schema 1 manifest"
                )))
            }
            _ => return Err(invalid("schemaVersion is not 2")),
        }
        if value.get("manifests").is_some() {
            let index = serde_json::from_value(value).map_err(|e| Error::json(what, e))?;
            Ok(Document::Index(index))
        } else if value.get("config").is_some() {
            let manifest = serde_json::from_value(value).map_err(|e| Error::json(what, e))?;
            Ok(Document::Manifest(manifest))
        } else {
            Err(invalid("neither an image manifest nor an index"))
        }
    }

    /// The media type to serve the document with when no descriptor recorded one.
    pub fn media_type(&self) -> &str {
        match self {
            Document::Manifest(m) => m.media_type.as_deref().unwrap_or(MEDIA_OCI_MANIFEST),
            Document::Index(i) => i.media_type.as_deref().unwrap_or(MEDIA_OCI_INDEX),
        }
    }
}

pub fn is_manifest_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        MEDIA_OCI_MANIFEST | MEDIA_OCI_INDEX | MEDIA_DOCKER_MANIFEST | MEDIA_DOCKER_LIST
    )
}

// Some registries emit `"annotations": null`, which `#[serde(default)]` alone rejects.
fn null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(s: &str) -> Platform {
        Platform::parse(s).unwrap()
    }

    #[test]
    fn platform_parses_two_and_three_part_forms() {
        let p = platform("linux/arm/v7");
        assert_eq!((p.os.as_str(), p.architecture.as_str()), ("linux", "arm"));
        assert_eq!(p.variant.as_deref(), Some("v7"));
        assert_eq!(p.to_string(), "linux/arm/v7");
        assert_eq!(platform("linux/amd64").variant, None);
    }

    #[test]
    fn machine_names_are_read_as_their_oci_architecture() {
        assert_eq!(platform("linux/x86_64"), platform("linux/amd64"));
        assert_eq!(platform("linux/aarch64"), platform("linux/arm64"));
        assert_eq!(platform("linux/i386"), platform("linux/386"));
        assert_eq!(platform("linux/aarch64/v8").to_string(), "linux/arm64/v8");
        assert_eq!(platform("linux/riscv64").architecture, "riscv64");
    }

    // Nothing is chosen from the machine the tool runs on: both spellings of both
    // architectures give the same filter on either of them.
    #[test]
    fn a_filter_selects_the_same_entries_on_any_host() {
        for (typed, published) in [
            ("linux/amd64", "linux/amd64"),
            ("linux/x86_64", "linux/amd64"),
            ("linux/arm64", "linux/arm64/v8"),
            ("linux/aarch64", "linux/arm64"),
        ] {
            assert!(platform(typed).selects(&platform(published)), "{typed}");
        }
        assert!(!platform("linux/x86_64").selects(&platform("linux/arm64")));
        assert!(!platform("linux/aarch64").selects(&platform("linux/amd64")));
    }

    #[test]
    fn platform_rejects_malformed_input() {
        for bad in ["", "linux", "linux/", "/amd64", "a/b/c/d", "linux/am d64"] {
            assert!(Platform::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn filter_without_variant_selects_every_variant() {
        assert!(platform("linux/arm").selects(&platform("linux/arm/v7")));
        assert!(!platform("linux/arm/v6").selects(&platform("linux/arm/v7")));
        assert!(!platform("linux/amd64").selects(&platform("linux/arm64")));
        assert!(!platform("windows/amd64").selects(&platform("linux/amd64")));
    }

    #[test]
    fn arm64_v8_and_plain_arm64_select_each_other() {
        assert!(platform("linux/arm64/v8").selects(&platform("linux/arm64")));
        assert!(platform("linux/arm64").selects(&platform("linux/arm64/v8")));
    }

    fn child(content: &str, os_arch: Option<&str>) -> Descriptor {
        let mut child = Descriptor::new(MEDIA_OCI_MANIFEST, Digest::of(content.as_bytes()), 1);
        child.platform = os_arch.map(platform);
        child
    }

    #[test]
    fn a_filter_drops_only_entries_for_platforms_it_does_not_select() {
        let amd = child("amd", Some("linux/amd64"));
        let arm = child("arm", Some("linux/arm64"));
        let amd_attestation = child("amd-att", Some("unknown/unknown"));
        let arm_attestation = child("arm-att", Some("unknown/unknown"));
        let no_platform = child("other", None);
        let index = Index {
            manifests: vec![
                amd.clone(),
                arm.clone(),
                amd_attestation.clone(),
                arm_attestation.clone(),
                no_platform.clone(),
            ],
            ..Index::empty()
        };

        assert_eq!(index.kept(None).len(), 5);
        let filter = [platform("linux/arm64")];
        assert_eq!(
            index.kept(Some(&filter)),
            vec![&arm, &amd_attestation, &arm_attestation, &no_platform]
        );
        let nothing = [platform("linux/riscv64")];
        assert!(index
            .kept(Some(&nothing))
            .iter()
            .all(|entry| entry.concrete_platform().is_none()));
    }

    #[test]
    fn the_unknown_placeholder_is_not_a_concrete_platform() {
        assert!(child("a", Some("linux/amd64"))
            .concrete_platform()
            .is_some());
        assert!(child("b", Some("unknown/unknown"))
            .concrete_platform()
            .is_none());
        assert!(child("c", None).concrete_platform().is_none());
    }

    #[test]
    fn document_is_classified_by_shape() {
        let digest = Digest::of(b"x");
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"mediaType":"a/b","digest":"{digest}","size":1}},"layers":null}}"#
        );
        match Document::parse(manifest.as_bytes(), "test").unwrap() {
            Document::Manifest(m) => assert!(m.layers.is_empty()),
            Document::Index(_) => panic!("expected a manifest"),
        }
        let index = r#"{"schemaVersion":2,"manifests":[],"annotations":null}"#;
        let parsed = Document::parse(index.as_bytes(), "test").unwrap();
        assert_eq!(parsed.media_type(), MEDIA_OCI_INDEX);
    }

    #[test]
    fn schema_one_manifests_are_unsupported() {
        let err = Document::parse(br#"{"schemaVersion":1,"fsLayers":[]}"#, "test").unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)));
    }

    #[test]
    fn descriptors_with_invalid_digests_do_not_parse() {
        let bad = r#"{"schemaVersion":2,"manifests":[{"mediaType":"a/b","digest":"sha256:../x","size":1}]}"#;
        assert!(Document::parse(bad.as_bytes(), "test").is_err());
    }
}
