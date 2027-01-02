//! Writing stored files and charts back to disk, and locating their content for the file server.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::chart;
use crate::digest::Hasher;
use crate::error::{Error, Result};
use crate::file::{self, validate_file_name};
use crate::oci::{Descriptor, ANN_CHART_NAME, ANN_CHART_VERSION};
use crate::store::{Entry, Kind, Store};

/// The downloadable content of an entry: the blob holding it and the file name it goes by.
#[derive(Clone, Debug)]
pub struct Payload {
    pub file_name: String,
    pub content: Descriptor,
    pub content_type: &'static str,
}

/// Charts are named `<name>-<version>.tgz`, the way `helm package` names them.
pub fn chart_file_name(entry: &Entry) -> Result<String> {
    let annotation = |key: &str| {
        entry.annotation(key).ok_or_else(|| Error::InvalidManifest {
            what: entry.name.clone(),
            reason: format!("the {key} annotation is missing"),
        })
    };
    let name = format!(
        "{}-{}.tgz",
        annotation(ANN_CHART_NAME)?,
        annotation(ANN_CHART_VERSION)?
    );
    validate_file_name(&name)?;
    Ok(name)
}

/// Returns what a file or chart entry serves; other kinds have no single file to offer.
// Names are validated here as well as on entry, because a loaded archive supplies its own index.
pub fn payload(store: &Store, entry: &Entry) -> Result<Payload> {
    match entry.kind {
        Kind::File => {
            validate_file_name(&entry.name)?;
            Ok(Payload {
                file_name: entry.name.clone(),
                content: file::content_layer(store, entry)?,
                content_type: "application/octet-stream",
            })
        }
        Kind::Chart => Ok(Payload {
            file_name: chart_file_name(entry)?,
            content: chart::content_layer(store, entry)?,
            content_type: "application/gzip",
        }),
        Kind::Unknown => Err(Error::UnknownKind {
            name: entry.name.clone(),
            kind: entry.kind_name().to_string(),
            remedy: "Extract it with the release that added that kind, or a later one.",
        }),
        Kind::Image | Kind::Signature | Kind::Referrer => Err(Error::Unsupported(format!(
            "{} is of kind {}; only files and charts can be written out as a file",
            entry.name,
            entry.kind.as_str()
        ))),
    }
}

/// Writes a stored file or chart into `out_dir`, checking its digest on the way out.
pub fn extract(store: &Store, name: &str, out_dir: &Path) -> Result<PathBuf> {
    let entry = store.resolve(name)?;
    let payload = payload(store, &entry)?;
    fs::create_dir_all(out_dir).map_err(|e| Error::path(out_dir, e))?;
    let dest = out_dir.join(&payload.file_name);
    let partial = out_dir.join(format!(".{}.partial", payload.file_name));

    let result = copy_verified(store, &payload.content, &partial)
        .and_then(|()| fs::rename(&partial, &dest).map_err(|e| Error::path(&dest, e)));
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result.map(|()| dest)
}

fn copy_verified(store: &Store, content: &Descriptor, dest: &Path) -> Result<()> {
    let mut input = store.open_blob(&content.digest)?;
    let mut output = fs::File::create(dest).map_err(|e| Error::path(dest, e))?;
    let mut hasher = Hasher::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let n = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::io(format!("blob {}", content.digest), e)),
        };
        hasher.update(&buffer[..n]);
        output
            .write_all(&buffer[..n])
            .map_err(|e| Error::path(dest, e))?;
    }
    output.sync_all().map_err(|e| Error::path(dest, e))?;
    let (actual, _) = hasher.finish();
    if actual != content.digest {
        return Err(Error::DigestMismatch {
            what: "stored blob".to_string(),
            expected: content.digest.clone(),
            actual,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{ANN_KIND, ANN_REF_NAME};

    #[test]
    fn a_file_is_written_back_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("store")).unwrap();
        let (digest, size) = store.put_bytes(b"payload", None).unwrap();
        file::record(&store, "tool.bin", digest, size).unwrap();

        let out = dir.path().join("out");
        let written = extract(&store, "tool.bin", &out).unwrap();
        assert_eq!(written, out.join("tool.bin"));
        assert_eq!(fs::read(&written).unwrap(), b"payload");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
    }

    #[test]
    fn a_corrupted_blob_is_not_written_out() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("store")).unwrap();
        let (digest, size) = store.put_bytes(b"payload", None).unwrap();
        file::record(&store, "tool.bin", digest.clone(), size).unwrap();
        fs::write(store.blob_path(&digest), b"tampered").unwrap();

        let out = dir.path().join("out");
        assert!(matches!(
            extract(&store, "tool.bin", &out),
            Err(Error::DigestMismatch { .. })
        ));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    // An index.json written by hand can name a file anything, so the name is checked on the way out.
    #[test]
    fn a_traversing_name_in_the_index_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("store")).unwrap();
        let (digest, size) = store.put_bytes(b"payload", None).unwrap();
        file::record(&store, "tool.bin", digest, size).unwrap();

        let index_path = store.root().join("index.json");
        let mut index: serde_json::Value =
            serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
        index["manifests"][0]["annotations"][ANN_REF_NAME] = "sub/../../escape".into();
        assert_eq!(index["manifests"][0]["annotations"][ANN_KIND], "file");
        fs::write(&index_path, serde_json::to_vec(&index).unwrap()).unwrap();

        let out = dir.path().join("out");
        assert!(matches!(
            extract(&store, "sub/../../escape", &out),
            Err(Error::InvalidName { .. })
        ));
        assert!(!dir.path().join("escape").exists());
    }
}
