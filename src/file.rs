//! Arbitrary files stored as single-layer OCI artifacts.

use std::collections::BTreeMap;
use std::path::Path;

use crate::digest::Digest;
use crate::error::{redact_url, Error, Result};
use crate::oci::{
    Descriptor, Manifest, ANN_TITLE, ARTIFACT_FILE, MEDIA_FILE_LAYER, MEDIA_OCI_EMPTY,
    MEDIA_OCI_MANIFEST,
};
use crate::registry_client::RegistryClient;
use crate::store::{Entry, Kind, Store};

const MAX_FILE_NAME_LEN: usize = 255;

#[derive(Clone, Debug, Default)]
pub struct FileOptions {
    pub name: Option<String>,
    pub plain_http: bool,
    /// Do not download a URL again when a file of that name is already stored.
    pub skip_if_present: bool,
}

#[derive(Clone, Debug)]
pub struct FileOutcome {
    pub name: String,
    pub digest: Digest,
    pub size: u64,
    pub already_present: bool,
}

/// File names become paths on extraction and URLs when served, so only one flat component is allowed.
pub fn validate_file_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_FILE_NAME_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(b));
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidName {
            name: name.to_string(),
            reason: "use letters, digits and . _ + -, starting with a letter or digit".to_string(),
        })
    }
}

fn is_url(source: &str) -> bool {
    source.starts_with("http://") || source.starts_with("https://")
}

fn default_name(source: &str) -> Option<String> {
    let path = if is_url(source) {
        source.split(['?', '#']).next().unwrap_or(source)
    } else {
        source
    };
    let last = path.trim_end_matches('/').rsplit('/').next()?;
    (!last.is_empty()).then(|| last.to_string())
}

pub async fn add_file(
    store: &Store,
    client: &RegistryClient,
    source: &str,
    options: &FileOptions,
) -> Result<FileOutcome> {
    let name = match &options.name {
        Some(name) => name.clone(),
        None => default_name(source).ok_or_else(|| Error::InvalidName {
            name: redact_url(source),
            reason: "no file name can be derived from it, pass --name".to_string(),
        })?,
    };
    validate_file_name(&name)?;
    let _claim = store.claim_name(&name).await;

    if is_url(source) {
        if options.skip_if_present {
            if let Some(entry) = store.find(&name)? {
                if entry.kind == Kind::File && store.closure(&entry).is_complete() {
                    let size = store.closure(&entry).size();
                    return Ok(FileOutcome {
                        name,
                        digest: entry.descriptor.digest,
                        size,
                        already_present: true,
                    });
                }
            }
        }
        let (digest, size) = client
            .download(source, options.plain_http, store, None)
            .await?;
        return record(store, &name, digest, size);
    }

    let path = Path::new(source).to_path_buf();
    let copy_into = store.clone();
    let (digest, size) = tokio::task::spawn_blocking(move || -> Result<(Digest, u64)> {
        let mut input = std::fs::File::open(&path).map_err(|e| Error::path(&path, e))?;
        let mut writer = copy_into.blob_writer()?;
        std::io::copy(&mut input, &mut writer).map_err(|e| Error::path(&path, e))?;
        writer.commit(None, None)
    })
    .await
    .map_err(|e| Error::Other(format!("copying the file was interrupted: {e}")))??;
    record(store, &name, digest, size)
}

/// Wraps a blob already in the store into a file artifact and records it under `name`.
pub fn record(store: &Store, name: &str, digest: Digest, size: u64) -> Result<FileOutcome> {
    validate_file_name(name)?;
    let (empty_digest, empty_size) = store.put_bytes(b"{}", None)?;
    let mut layer = Descriptor::new(MEDIA_FILE_LAYER, digest, size);
    layer
        .annotations
        .insert(ANN_TITLE.to_string(), name.to_string());
    let manifest = Manifest {
        schema_version: 2,
        media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
        artifact_type: Some(ARTIFACT_FILE.to_string()),
        config: Descriptor::new(MEDIA_OCI_EMPTY, empty_digest, empty_size),
        layers: vec![layer],
        subject: None,
        annotations: BTreeMap::new(),
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|e| Error::json("file manifest", e))?;
    let (manifest_digest, manifest_size) = store.put_bytes(&bytes, None)?;
    let mut descriptor =
        Descriptor::new(MEDIA_OCI_MANIFEST, manifest_digest.clone(), manifest_size);
    descriptor.artifact_type = Some(ARTIFACT_FILE.to_string());
    store.put_entry(name, Kind::File, descriptor)?;
    Ok(FileOutcome {
        name: name.to_string(),
        digest: manifest_digest,
        size,
        already_present: false,
    })
}

/// The layer that holds a stored file's content.
pub fn content_layer(store: &Store, entry: &Entry) -> Result<Descriptor> {
    match store.read_document(&entry.descriptor.digest)? {
        crate::oci::Document::Manifest(manifest) => manifest
            .layers
            .into_iter()
            .find(|layer| layer.media_type == MEDIA_FILE_LAYER)
            .ok_or_else(|| Error::InvalidManifest {
                what: entry.name.clone(),
                reason: "it has no file layer".to_string(),
            }),
        crate::oci::Document::Index(_) => Err(Error::InvalidManifest {
            what: entry.name.clone(),
            reason: "a file cannot be an index".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_a_single_flat_component() {
        for good in ["a", "rootfs.squashfs", "k0s-v1.31.2+k0s.0-amd64", "A_b.TXT"] {
            assert!(validate_file_name(good).is_ok(), "{good:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "../a",
            "a\\b",
            "a b",
            "a\0b",
            "-rf",
            &"a".repeat(256),
        ] {
            assert!(validate_file_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn default_name_is_the_last_path_segment() {
        assert_eq!(default_name("/tmp/dir/app.bin").as_deref(), Some("app.bin"));
        assert_eq!(default_name("app.bin").as_deref(), Some("app.bin"));
        assert_eq!(
            default_name("https://example.test/dl/tool.tar.gz?sig=abc#frag").as_deref(),
            Some("tool.tar.gz")
        );
        assert_eq!(
            default_name("https://example.test/dl/").as_deref(),
            Some("dl")
        );
    }

    #[test]
    fn recording_a_blob_produces_a_file_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (digest, size) = store.put_bytes(b"payload", None).unwrap();
        let outcome = record(&store, "tool.bin", digest.clone(), size).unwrap();
        let entry = store.find("tool.bin").unwrap().unwrap();
        assert_eq!(entry.kind, Kind::File);
        assert_eq!(entry.descriptor.digest, outcome.digest);
        let layer = content_layer(&store, &entry).unwrap();
        assert_eq!(layer.digest, digest);
        assert_eq!(layer.annotations[ANN_TITLE], "tool.bin");
        assert!(store.verify().unwrap().problems.is_empty());
        assert!(record(&store, "../escape", digest, size).is_err());
    }
}
