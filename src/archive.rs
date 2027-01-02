//! Moving a whole store as one file: a tar stream of the image layout, compressed with zstd.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::store::{check_layout_bytes, entries_of, parse_index, Entry, Kind, Store};
use crate::verify::Policy;

const LAYOUT_FILE: &str = "oci-layout";
const INDEX_FILE: &str = "index.json";
const BLOB_PREFIX: &str = "blobs/sha256/";
const LAYOUT_BYTES: &[u8] = b"{\"imageLayoutVersion\":\"1.0.0\"}\n";
const ZSTD_LEVEL: i32 = 3;
const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct SaveReport {
    pub entries: usize,
    pub blobs: usize,
    pub bytes: u64,
}

#[derive(Debug, Default)]
pub struct LoadReport {
    pub entries: usize,
    pub blobs_added: usize,
    pub blobs_present: usize,
}

fn archive_error(e: io::Error) -> Error {
    Error::Archive(e.to_string())
}

/// Writes every entry and the blobs they need to `out`. An incomplete store is not archived.
pub fn save(store: &Store, out: &Path) -> Result<SaveReport> {
    let reachable = store.reachable()?;
    if let Some(problem) = reachable.problems.first() {
        return Err(Error::Archive(format!(
            "the store is incomplete ({problem}); run `enclave verify`"
        )));
    }
    let index = store.index_bytes()?;
    let mut report = SaveReport {
        entries: store.entries()?.len(),
        ..SaveReport::default()
    };

    let mut partial = out.as_os_str().to_owned();
    partial.push(".partial");
    let partial = Path::new(&partial);
    let result = (|| -> Result<()> {
        let file = File::create(partial).map_err(|e| Error::path(partial, e))?;
        let encoder = zstd::stream::write::Encoder::new(BufWriter::new(file), ZSTD_LEVEL)
            .map_err(archive_error)?;
        let mut tar = tar::Builder::new(encoder);
        append(
            &mut tar,
            LAYOUT_FILE,
            LAYOUT_BYTES.len() as u64,
            LAYOUT_BYTES,
        )?;
        append(&mut tar, INDEX_FILE, index.len() as u64, index.as_slice())?;
        for (digest, size) in &reachable.blobs {
            let blob = store.open_blob(digest)?;
            append(
                &mut tar,
                &format!("{BLOB_PREFIX}{}", digest.hex()),
                *size,
                blob,
            )?;
            report.blobs += 1;
            report.bytes += size;
        }
        let encoder = tar.into_inner().map_err(archive_error)?;
        let mut writer = encoder.finish().map_err(archive_error)?;
        writer.flush().map_err(archive_error)?;
        writer.get_ref().sync_all().map_err(archive_error)?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            fs::rename(partial, out).map_err(|e| Error::path(out, e))?;
            Ok(report)
        }
        Err(e) => {
            let _ = fs::remove_file(partial);
            Err(e)
        }
    }
}

// Fixed metadata keeps the archive of an unchanged store byte-identical between runs.
fn append<W: Write>(
    tar: &mut tar::Builder<W>,
    path: &str,
    size: u64,
    data: impl Read,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(size);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    tar.append_data(&mut header, path, data)
        .map_err(archive_error)
}

/// What one archive member is allowed to be.
#[derive(Debug, PartialEq, Eq)]
enum Member {
    Layout,
    Index,
    Blob(Digest),
    Directory,
}

// The archive is an allow-list: a member is one of the layout's own paths or the load fails,
// so no path from the archive is ever joined onto the store directory.
fn classify(path: &[u8], entry_type: tar::EntryType) -> Result<Member> {
    let refuse = |reason: &str| {
        Error::Archive(format!(
            "refusing member {:?}: {reason}",
            String::from_utf8_lossy(path)
        ))
    };
    let path = std::str::from_utf8(path).map_err(|_| refuse("its name is not UTF-8"))?;
    let path = path.strip_prefix("./").unwrap_or(path);
    if path.starts_with('/') || path.contains('\\') {
        return Err(refuse("absolute paths are not allowed"));
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed
        .split('/')
        .any(|part| part == ".." || part == "." || part.is_empty())
    {
        return Err(refuse("path traversal is not allowed"));
    }
    if entry_type.is_dir() {
        return match trimmed {
            "blobs" | "blobs/sha256" => Ok(Member::Directory),
            _ => Err(refuse("unexpected directory")),
        };
    }
    if !matches!(
        entry_type,
        tar::EntryType::Regular | tar::EntryType::Continuous
    ) {
        return Err(refuse("only regular files are allowed"));
    }
    match path {
        LAYOUT_FILE => Ok(Member::Layout),
        INDEX_FILE => Ok(Member::Index),
        _ => match path.strip_prefix(BLOB_PREFIX).map(Digest::from_hex) {
            Some(Ok(digest)) => Ok(Member::Blob(digest)),
            _ => Err(refuse("not part of an image layout")),
        },
    }
}

fn read_capped(reader: impl Read, limit: u64, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(archive_error)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Archive(format!(
            "{what} is larger than {limit} bytes"
        )));
    }
    Ok(bytes)
}

pub fn load(store: &Store, archive: &Path) -> Result<LoadReport> {
    load_with_policy(store, archive, None)
}

/// Like [`load`], and with a policy, the archive is refused unless every image and chart in it
/// satisfies the policy.
pub fn load_with_policy(
    store: &Store,
    archive: &Path,
    policy: Option<&Policy>,
) -> Result<LoadReport> {
    let file = File::open(archive).map_err(|e| Error::path(archive, e))?;
    load_from_with_policy(store, BufReader::new(file), policy)
}

/// Merges an archive into `store`. Blobs are verified as they are written, and the index is
/// only updated once every incoming entry is complete.
pub fn load_from(store: &Store, reader: impl Read) -> Result<LoadReport> {
    load_from_with_policy(store, reader, None)
}

// The blobs of a refused archive stay in the store, unreferenced, until garbage is next
// collected; the index never names anything that did not satisfy the policy.
fn load_from_with_policy(
    store: &Store,
    reader: impl Read,
    policy: Option<&Policy>,
) -> Result<LoadReport> {
    let decoder = zstd::stream::read::Decoder::new(reader).map_err(archive_error)?;
    let mut tar = tar::Archive::new(decoder);
    let mut report = LoadReport::default();
    let mut layout_seen = false;
    let mut index_bytes = None;
    let mut seen = BTreeSet::new();

    for entry in tar.entries().map_err(archive_error)? {
        let mut entry = entry.map_err(archive_error)?;
        let member = classify(&entry.path_bytes(), entry.header().entry_type())?;
        match member {
            Member::Directory => {}
            Member::Layout => {
                let bytes = read_capped(&mut entry, 4096, LAYOUT_FILE)?;
                check_layout_bytes(&bytes).map_err(Error::Archive)?;
                layout_seen = true;
            }
            Member::Index => {
                let bytes = read_capped(&mut entry, MAX_INDEX_BYTES, INDEX_FILE)?;
                // `save` writes the index before the blobs, so an archive from a newer
                // release is refused before any of its blobs are written.
                for entry in entries_of(parse_index(&bytes)?) {
                    entry.check_known(
                        "A newer release saved it; load this archive with that release or a later one.",
                    )?;
                }
                index_bytes = Some(bytes);
            }
            Member::Blob(digest) => {
                if !seen.insert(digest.clone()) {
                    continue;
                }
                if store.has_blob(&digest) {
                    report.blobs_present += 1;
                    continue;
                }
                let mut writer = store.blob_writer()?;
                io::copy(&mut entry, &mut writer).map_err(archive_error)?;
                writer.commit(Some(&digest), None)?;
                report.blobs_added += 1;
            }
        }
    }

    if !layout_seen {
        return Err(Error::Archive("it has no oci-layout file".to_string()));
    }
    let index_bytes =
        index_bytes.ok_or_else(|| Error::Archive("it has no index.json".to_string()))?;
    let incoming: Vec<Entry> = entries_of(parse_index(&index_bytes)?);
    for entry in &incoming {
        if let Some(problem) = store.closure(entry).problems.first() {
            return Err(Error::Archive(format!("it is incomplete: {problem}")));
        }
    }
    if let Some(policy) = policy {
        let mut known = store.entries()?;
        known.extend(incoming.iter().cloned());
        let refused: Vec<String> = incoming
            .iter()
            .filter_map(|e| {
                let (name, digest) = (&e.name, &e.descriptor.digest);
                let checked = match e.kind {
                    Kind::Image => policy.check(store, name, digest, &known).map(Some),
                    Kind::Chart => policy.check_chart(store, name, digest, &known),
                    _ => return None,
                };
                checked.err().map(|error| error.to_string())
            })
            .collect();
        if !refused.is_empty() {
            return Err(Error::Other(format!(
                "the archive was not loaded, because {} item(s) do not satisfy the policy: {}",
                refused.len(),
                refused.join("; ")
            )));
        }
    }
    report.entries = incoming.len();
    store.put_entries(incoming)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file;
    use tar::EntryType;

    const HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn store_with_file(dir: &Path, name: &str, content: &[u8]) -> Store {
        let store = Store::open(dir).unwrap();
        let (digest, size) = store.put_bytes(content, None).unwrap();
        file::record(&store, name, digest, size).unwrap();
        store
    }

    // Writes the member name straight into the header, past the checks tar::Builder applies.
    fn raw_archive(members: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, entry_type, data) in members {
            let mut header = tar::Header::new_ustar();
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_entry_type(*entry_type);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            if *entry_type == EntryType::Symlink {
                header.set_link_name("/etc/passwd").unwrap();
            }
            header.set_cksum();
            tar.append(&header, *data).unwrap();
        }
        zstd::stream::encode_all(tar.into_inner().unwrap().as_slice(), 0).unwrap()
    }

    #[test]
    fn layout_paths_are_the_only_members_accepted() {
        let regular = EntryType::Regular;
        assert_eq!(classify(b"oci-layout", regular).unwrap(), Member::Layout);
        assert_eq!(classify(b"./index.json", regular).unwrap(), Member::Index);
        assert_eq!(
            classify(format!("blobs/sha256/{HEX}").as_bytes(), regular).unwrap(),
            Member::Blob(Digest::from_hex(HEX).unwrap())
        );
        assert_eq!(
            classify(b"blobs/sha256/", EntryType::Directory).unwrap(),
            Member::Directory
        );
    }

    #[test]
    fn traversing_absolute_and_foreign_members_are_refused() {
        let regular = EntryType::Regular;
        for bad in [
            "../index.json".to_string(),
            "/etc/passwd".to_string(),
            "blobs/../../escape".to_string(),
            format!("blobs/sha256/../{HEX}"),
            format!("blobs/sha256/{HEX}/extra"),
            format!("blobs/sha512/{HEX}"),
            "blobs/sha256/short".to_string(),
            format!("blobs/sha256/{}", HEX.to_uppercase()),
            "blobs//sha256".to_string(),
            "tmp/anything".to_string(),
            "notes.txt".to_string(),
            "blobs\\sha256\\x".to_string(),
        ] {
            assert!(
                classify(bad.as_bytes(), regular).is_err(),
                "{bad:?} should be refused"
            );
        }
        assert!(classify(b"\xff\xfe", regular).is_err());
    }

    #[test]
    fn links_and_special_files_are_refused() {
        for entry_type in [
            EntryType::Symlink,
            EntryType::Link,
            EntryType::Char,
            EntryType::Block,
            EntryType::Fifo,
        ] {
            assert!(
                classify(b"index.json", entry_type).is_err(),
                "{entry_type:?}"
            );
        }
        assert!(classify(b"etc", EntryType::Directory).is_err());
    }

    #[test]
    fn a_saved_store_loads_into_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let source = store_with_file(&dir.path().join("a"), "one.bin", b"first");
        let archive = dir.path().join("site.tar.zst");
        let saved = save(&source, &archive).unwrap();
        assert_eq!(saved.entries, 1);
        assert_eq!(saved.blobs, 3);
        assert!(!dir.path().join("site.tar.zst.partial").exists());

        let target = Store::open(dir.path().join("b")).unwrap();
        let loaded = load(&target, &archive).unwrap();
        assert_eq!(
            (loaded.entries, loaded.blobs_added, loaded.blobs_present),
            (1, 3, 0)
        );
        assert!(target.verify().unwrap().problems.is_empty());
        assert_eq!(
            target.find("one.bin").unwrap().unwrap().descriptor.digest,
            source.find("one.bin").unwrap().unwrap().descriptor.digest
        );
    }

    #[test]
    fn loading_merges_with_what_the_store_already_holds() {
        let dir = tempfile::tempdir().unwrap();
        let source = store_with_file(&dir.path().join("a"), "one.bin", b"first");
        let archive = dir.path().join("site.tar.zst");
        save(&source, &archive).unwrap();

        let target = store_with_file(&dir.path().join("b"), "two.bin", b"second");
        let loaded = load(&target, &archive).unwrap();
        // The empty config blob is shared by both file artifacts.
        assert_eq!((loaded.blobs_added, loaded.blobs_present), (2, 1));
        let names: Vec<String> = target
            .entries()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["one.bin", "two.bin"]);
        assert!(target.verify().unwrap().problems.is_empty());

        let again = load(&target, &archive).unwrap();
        assert_eq!((again.blobs_added, again.blobs_present), (0, 3));
        assert_eq!(target.entries().unwrap().len(), 2);
    }

    #[test]
    fn saving_twice_gives_identical_archives() {
        let dir = tempfile::tempdir().unwrap();
        let source = store_with_file(&dir.path().join("a"), "one.bin", b"first");
        save(&source, &dir.path().join("1.tar.zst")).unwrap();
        save(&source, &dir.path().join("2.tar.zst")).unwrap();
        assert_eq!(
            fs::read(dir.path().join("1.tar.zst")).unwrap(),
            fs::read(dir.path().join("2.tar.zst")).unwrap()
        );
    }

    #[test]
    fn an_incomplete_store_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let source = store_with_file(&dir.path().join("a"), "one.bin", b"first");
        fs::remove_file(source.blob_path(&Digest::of(b"first"))).unwrap();
        let archive = dir.path().join("site.tar.zst");
        assert!(matches!(save(&source, &archive), Err(Error::Archive(_))));
        assert!(!archive.exists());
    }

    #[test]
    fn an_archive_with_a_traversing_member_writes_nothing_outside_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let target = Store::open(dir.path().join("store")).unwrap();
        for name in [
            "../escape",
            "/tmp/escape-absolute",
            "blobs/sha256/../../../escape",
        ] {
            let archive = raw_archive(&[
                ("oci-layout", EntryType::Regular, LAYOUT_BYTES),
                (name, EntryType::Regular, b"owned"),
            ]);
            let err = load_from(&target, archive.as_slice()).unwrap_err();
            assert!(matches!(err, Error::Archive(_)), "{name}: {err}");
        }
        assert!(!dir.path().join("escape").exists());
        assert!(target.entries().unwrap().is_empty());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_archive_with_a_symlink_member_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = Store::open(dir.path().join("store")).unwrap();
        let archive = raw_archive(&[("index.json", EntryType::Symlink, b"")]);
        assert!(matches!(
            load_from(&target, archive.as_slice()),
            Err(Error::Archive(_))
        ));
        assert!(target
            .root()
            .join("index.json")
            .symlink_metadata()
            .unwrap()
            .is_file());
    }

    #[test]
    fn a_blob_that_does_not_match_its_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = Store::open(dir.path().join("store")).unwrap();
        let name = format!("blobs/sha256/{HEX}");
        let archive = raw_archive(&[
            ("oci-layout", EntryType::Regular, LAYOUT_BYTES),
            (name.as_str(), EntryType::Regular, b"not the empty string"),
        ]);
        assert!(matches!(
            load_from(&target, archive.as_slice()),
            Err(Error::DigestMismatch { .. })
        ));
        assert!(!target.has_blob(&Digest::from_hex(HEX).unwrap()));
    }

    #[test]
    fn an_index_that_refers_to_absent_blobs_is_not_merged() {
        let dir = tempfile::tempdir().unwrap();
        let source = store_with_file(&dir.path().join("a"), "one.bin", b"first");
        let index = source.index_bytes().unwrap();
        let archive = raw_archive(&[
            ("oci-layout", EntryType::Regular, LAYOUT_BYTES),
            ("index.json", EntryType::Regular, index.as_slice()),
        ]);
        let target = Store::open(dir.path().join("b")).unwrap();
        let err = load_from(&target, archive.as_slice()).unwrap_err();
        assert!(matches!(err, Error::Archive(_)), "{err}");
        assert!(target.entries().unwrap().is_empty());
    }

    #[test]
    fn an_archive_without_a_layout_or_index_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = Store::open(dir.path().join("store")).unwrap();
        let no_index = raw_archive(&[("oci-layout", EntryType::Regular, LAYOUT_BYTES)]);
        assert!(load_from(&target, no_index.as_slice()).is_err());
        let no_layout = raw_archive(&[("index.json", EntryType::Regular, b"{}")]);
        assert!(load_from(&target, no_layout.as_slice()).is_err());
        assert!(load_from(&target, &b"not zstd at all"[..]).is_err());
    }
}
