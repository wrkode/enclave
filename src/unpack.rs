//! Unpacking a stored image into a directory: its layers applied in order, the way a container
//! runtime builds the filesystem a container starts from.

use std::path::Path;

use crate::error::{Error, Result};
use crate::oci::{Descriptor, Document, Manifest, Platform};
use crate::store::{Entry, Kind, Store};

/// What unpacking an image did.
#[derive(Debug, Default)]
pub struct Unpacked {
    /// The platform that was unpacked, when the image says.
    pub platform: Option<Platform>,
    pub layers: usize,
    /// Device files and named pipes, which only a privileged process can create.
    pub skipped: Vec<String>,
}

/// Unpacks `entry`, an image, into `out_dir`, which must be empty or not exist yet. With
/// several platforms stored, `platform` says which one. On failure, `out_dir` is left empty.
pub fn unpack(
    store: &Store,
    entry: &Entry,
    platform: Option<&Platform>,
    out_dir: &Path,
) -> Result<Unpacked> {
    if entry.kind != Kind::Image {
        return Err(Error::Unsupported(format!(
            "{} is of kind {}; only images can be unpacked",
            entry.name,
            entry.kind.as_str()
        )));
    }
    let (manifest, platform) = select(store, entry, platform)?;
    for layer in &manifest.layers {
        if !store.has_blob(&layer.digest) {
            let reason = if layer.is_foreign() {
                " (it is hosted outside the registry and was not stored)"
            } else {
                ""
            };
            return Err(Error::Other(format!(
                "layer {} of {} is not in the store{reason}",
                layer.digest, entry.name
            )));
        }
    }
    let mut unpacked = imp::unpack_layers(store, &manifest.layers, out_dir)?;
    unpacked.platform = platform;
    Ok(unpacked)
}

// The image manifest to unpack: the entry itself, or the platform of an index that the store
// holds and the request names.
fn select(
    store: &Store,
    entry: &Entry,
    requested: Option<&Platform>,
) -> Result<(Manifest, Option<Platform>)> {
    let top = &entry.descriptor.digest;
    match store.read_document(top)? {
        Document::Manifest(manifest) => {
            let actual = store.config_platform(&manifest.config);
            if let (Some(requested), Some(actual)) = (requested, &actual) {
                if !requested.selects(actual) {
                    return Err(Error::Other(format!(
                        "{} is stored for {actual} only, not {requested}",
                        entry.name
                    )));
                }
            }
            Ok((manifest, actual))
        }
        Document::Index(index) => {
            let stored: Vec<&Descriptor> = index
                .manifests
                .iter()
                .filter(|child| child.concrete_platform().is_some())
                .filter(|child| store.has_blob(&child.digest))
                .collect();
            let list = || {
                stored
                    .iter()
                    .filter_map(|child| child.concrete_platform())
                    .map(Platform::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let chosen = match requested {
                Some(requested) => stored
                    .iter()
                    .find(|child| {
                        child
                            .concrete_platform()
                            .is_some_and(|p| requested.selects(p))
                    })
                    .ok_or_else(|| {
                        Error::Other(format!(
                            "{} is not stored for {requested}; stored: {}",
                            entry.name,
                            list()
                        ))
                    })?,
                None => match stored.as_slice() {
                    [only] => only,
                    [] => {
                        return Err(Error::Other(format!(
                            "{} has no platform manifest in the store",
                            entry.name
                        )))
                    }
                    _ => {
                        return Err(Error::Other(format!(
                            "{} is stored for several platforms; choose one with --platform: {}",
                            entry.name,
                            list()
                        )))
                    }
                },
            };
            match store.read_document(&chosen.digest)? {
                Document::Manifest(manifest) => Ok((manifest, chosen.platform.clone())),
                Document::Index(_) => Err(Error::Unsupported(format!(
                    "{} is an image index inside an image index",
                    chosen.digest
                ))),
            }
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::*;

    pub fn unpack_layers(_: &Store, _: &[Descriptor], _: &Path) -> Result<Unpacked> {
        Err(Error::Unsupported(
            "unpacking images needs a Unix file system".to_string(),
        ))
    }
}

#[cfg(unix)]
mod imp {
    use std::collections::{BTreeMap, HashSet, VecDeque};
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Read};
    use std::os::unix::fs::{lchown, DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Component, Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use tar::EntryType;

    use super::Unpacked;
    use crate::digest::Hasher;
    use crate::error::{Error, Result};
    use crate::oci::Descriptor;
    use crate::store::Store;

    const WHITEOUT_PREFIX: &str = ".wh.";
    const OPAQUE: &str = ".wh..wh..opq";
    // As many symbolic links as one path may pass through, as on Linux.
    const MAX_LINKS: usize = 40;

    pub fn unpack_layers(store: &Store, layers: &[Descriptor], out_dir: &Path) -> Result<Unpacked> {
        let created = prepare(out_dir)?;
        let result = (|| {
            let mut state = State::new(out_dir);
            for layer in layers {
                apply_layer(store, layer, &mut state)?;
            }
            state.finish()?;
            Ok(Unpacked {
                platform: None,
                layers: layers.len(),
                skipped: state.skipped,
            })
        })();
        if result.is_err() {
            clean(out_dir, created);
        }
        result
    }

    // The directory must be empty, so whiteouts never remove anything that was there before.
    // Returns true when it was created here.
    fn prepare(out_dir: &Path) -> Result<bool> {
        match fs::read_dir(out_dir) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Err(Error::Other(format!(
                        "{} is not empty; an image is unpacked into an empty or new directory",
                        out_dir.display()
                    )));
                }
                Ok(false)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(out_dir).map_err(|e| Error::path(out_dir, e))?;
                Ok(true)
            }
            Err(e) => Err(Error::path(out_dir, e)),
        }
    }

    // Takes away what a failed unpack wrote. Directories made read-only by the image get
    // their owner's write permission back first, so their contents can be removed.
    fn clean(out_dir: &Path, created: bool) {
        fn writable(dir: &Path) {
            if let Ok(meta) = fs::symlink_metadata(dir) {
                if meta.is_dir() {
                    let mode = meta.permissions().mode() | 0o700;
                    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
                    if let Ok(entries) = fs::read_dir(dir) {
                        for entry in entries.flatten() {
                            writable(&entry.path());
                        }
                    }
                }
            }
        }
        writable(out_dir);
        if created {
            let _ = fs::remove_dir_all(out_dir);
        } else if let Ok(entries) = fs::read_dir(out_dir) {
            for entry in entries.flatten() {
                let _ = remove_any(&entry.path());
            }
        }
    }

    struct State {
        root: PathBuf,
        // Modes for directories, applied at the end so that a read-only directory can still
        // receive the files that follow it.
        dir_modes: BTreeMap<PathBuf, u32>,
        // Ownership is applied while the process is allowed to, which means as root.
        owners: bool,
        skipped: Vec<String>,
    }

    impl State {
        fn new(root: &Path) -> Self {
            State {
                root: root.to_path_buf(),
                dir_modes: BTreeMap::new(),
                owners: true,
                skipped: Vec::new(),
            }
        }

        fn chown(&mut self, path: &Path, uid: u64, gid: u64) {
            if !self.owners {
                return;
            }
            let (Ok(uid), Ok(gid)) = (u32::try_from(uid), u32::try_from(gid)) else {
                return;
            };
            if lchown(path, Some(uid), Some(gid)).is_err() {
                self.owners = false;
            }
        }

        // Without ownership applied, setuid and setgid would apply to the wrong owner.
        fn mode(&self, mode: u32) -> u32 {
            if self.owners {
                mode & 0o7777
            } else {
                mode & 0o1777
            }
        }

        // Deepest first, so a directory is made read-only only after everything inside it.
        fn finish(&mut self) -> Result<()> {
            let mut dirs: Vec<(&PathBuf, &u32)> = self.dir_modes.iter().collect();
            dirs.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
            for (path, mode) in dirs {
                match fs::symlink_metadata(path) {
                    Ok(meta) if meta.is_dir() => {
                        fs::set_permissions(path, fs::Permissions::from_mode(*mode))
                            .map_err(|e| Error::path(path, e))?;
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }

    // Reads a layer blob, hashing every byte taken from the file.
    struct Hashing<'a> {
        file: &'a mut File,
        hasher: &'a mut Hasher,
    }

    impl Read for Hashing<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.file.read(buf)?;
            self.hasher.update(&buf[..n]);
            Ok(n)
        }
    }

    fn apply_layer(store: &Store, layer: &Descriptor, state: &mut State) -> Result<()> {
        let what = format!("layer {}", layer.digest);
        let mut file = store.open_blob(&layer.digest)?;
        let mut hasher = Hasher::new();
        {
            let mut input = BufReader::new(Hashing {
                file: &mut file,
                hasher: &mut hasher,
            });
            // The compression is read from the first bytes, which is what runtimes do too.
            let magic = input.fill_buf().map_err(|e| Error::io(&what, e))?;
            let reader: Box<dyn Read + '_> = if magic.starts_with(&[0x1f, 0x8b]) {
                Box::new(flate2::read::MultiGzDecoder::new(input))
            } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
                Box::new(
                    zstd::stream::read::Decoder::with_buffer(input)
                        .map_err(|e| Error::io(&what, e))?,
                )
            } else {
                Box::new(input)
            };
            apply_tar(reader, state, &what)?;
        }
        // The rest of the blob, such as padding after the end of the archive, is hashed too.
        io::copy(
            &mut Hashing {
                file: &mut file,
                hasher: &mut hasher,
            },
            &mut io::sink(),
        )
        .map_err(|e| Error::io(&what, e))?;
        let (actual, _) = hasher.finish();
        if actual != layer.digest {
            return Err(Error::DigestMismatch {
                what,
                expected: layer.digest.clone(),
                actual,
            });
        }
        Ok(())
    }

    fn apply_tar(reader: impl Read, state: &mut State, what: &str) -> Result<()> {
        let invalid = |reason: String| Error::InvalidManifest {
            what: what.to_string(),
            reason,
        };
        let mut archive = tar::Archive::new(reader);
        // What this layer has written so far, which an opaque directory keeps.
        let mut written: HashSet<PathBuf> = HashSet::new();
        let entries = archive.entries().map_err(|e| Error::io(what, e))?;
        for entry in entries {
            let mut entry = entry.map_err(|e| Error::io(what, e))?;
            let raw = entry.path().map_err(|e| Error::io(what, e))?.into_owned();
            let parts = relative(&raw).map_err(invalid)?;
            let Some((name, parents)) = parts.split_last() else {
                // The root directory itself.
                continue;
            };
            let parent =
                resolve_dir(&state.root, parents, true).map_err(|e| path_error(what, &raw, e))?;
            let name_text = name.to_string_lossy();

            if name_text == OPAQUE {
                for child in fs::read_dir(&parent).map_err(|e| Error::path(&parent, e))? {
                    let child = child.map_err(|e| Error::path(&parent, e))?.path();
                    if !written.contains(&child) {
                        remove_any(&child).map_err(|e| Error::path(&child, e))?;
                    }
                }
                continue;
            }
            if let Some(hidden) = name_text.strip_prefix(WHITEOUT_PREFIX) {
                let target = parent.join(hidden);
                if fs::symlink_metadata(&target).is_ok() {
                    remove_any(&target).map_err(|e| Error::path(&target, e))?;
                }
                continue;
            }

            let path = parent.join(name);
            let header = entry.header();
            let mode = header.mode().map_err(|e| Error::io(what, e))?;
            let uid = header.uid().unwrap_or(0);
            let gid = header.gid().unwrap_or(0);
            let mtime = header.mtime().unwrap_or(0);
            let kind = header.entry_type();
            match kind {
                EntryType::Directory => {
                    match fs::symlink_metadata(&path) {
                        Ok(meta) if meta.is_dir() => {}
                        Ok(_) => {
                            remove_any(&path).map_err(|e| Error::path(&path, e))?;
                            make_dir(&path)?;
                        }
                        Err(_) => make_dir(&path)?,
                    }
                    state.chown(&path, uid, gid);
                    state.dir_modes.insert(path.clone(), state.mode(mode));
                }
                EntryType::Regular | EntryType::Continuous => {
                    replace(&path)?;
                    let mut output = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&path)
                        .map_err(|e| Error::path(&path, e))?;
                    io::copy(&mut entry, &mut output).map_err(|e| Error::io(what, e))?;
                    let _ =
                        output.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime));
                    drop(output);
                    state.chown(&path, uid, gid);
                    fs::set_permissions(&path, fs::Permissions::from_mode(state.mode(mode)))
                        .map_err(|e| Error::path(&path, e))?;
                }
                EntryType::Symlink => {
                    let target = entry
                        .link_name()
                        .map_err(|e| Error::io(what, e))?
                        .ok_or_else(|| {
                            invalid(format!("{} is a link without a target", raw.display()))
                        })?;
                    replace(&path)?;
                    std::os::unix::fs::symlink(&target, &path)
                        .map_err(|e| Error::path(&path, e))?;
                    state.chown(&path, uid, gid);
                }
                EntryType::Link => {
                    let target = entry
                        .link_name()
                        .map_err(|e| Error::io(what, e))?
                        .ok_or_else(|| {
                            invalid(format!("{} is a link without a target", raw.display()))
                        })?;
                    let target_parts = relative(&target).map_err(invalid)?;
                    let Some((target_name, target_parents)) = target_parts.split_last() else {
                        return Err(invalid(format!(
                            "{} is a hard link to the root",
                            raw.display()
                        )));
                    };
                    let target_dir = resolve_dir(&state.root, target_parents, false)
                        .map_err(|e| path_error(what, &target, e))?;
                    let source = target_dir.join(target_name);
                    match fs::symlink_metadata(&source) {
                        Ok(meta) if !meta.is_dir() => {}
                        _ => {
                            return Err(invalid(format!(
                                "{} is a hard link to {}, which is not a file in the image",
                                raw.display(),
                                target.display()
                            )))
                        }
                    }
                    if source != path {
                        replace(&path)?;
                        fs::hard_link(&source, &path).map_err(|e| Error::path(&path, e))?;
                    }
                }
                EntryType::Char | EntryType::Block | EntryType::Fifo => {
                    state.skipped.push(format!("/{}", parts_display(&parts)));
                    continue;
                }
                // Metadata such as extended headers is read by the tar library itself.
                _ => continue,
            }
            written.insert(path);
        }
        Ok(())
    }

    fn make_dir(path: &Path) -> Result<()> {
        fs::DirBuilder::new()
            .mode(0o755)
            .create(path)
            .map_err(|e| Error::path(path, e))
    }

    // Clears the way for a new file, link or directory, without following a link already there.
    fn replace(path: &Path) -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(_) => remove_any(path).map_err(|e| Error::path(path, e)),
            Err(_) => Ok(()),
        }
    }

    fn remove_any(path: &Path) -> io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if meta.is_dir() {
            fs::remove_dir_all(path)
        } else {
            fs::remove_file(path)
        }
    }

    fn parts_display(parts: &[OsString]) -> String {
        parts
            .iter()
            .map(|p| p.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }

    fn path_error(what: &str, path: &Path, e: io::Error) -> Error {
        Error::io(format!("{what}: {}", path.display()), e)
    }

    // The components of a path inside a layer, which is relative to the image's root however
    // it is written. A path that climbs out with `..` is refused.
    fn relative(path: &Path) -> std::result::Result<Vec<OsString>, String> {
        let mut parts = Vec::new();
        for component in path.components() {
            match component {
                Component::Normal(part) => parts.push(part.to_os_string()),
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(format!(
                        "the path {} leaves the image's root",
                        path.display()
                    ))
                }
            }
        }
        Ok(parts)
    }

    // The directory that `parts` names under `root`, following symbolic links the way the
    // image would see them: an absolute target starts again from `root`, and `..` never goes
    // above it. Nothing outside `root` is read or written. Missing directories are created
    // when `create` is set.
    fn resolve_dir(root: &Path, parts: &[OsString], create: bool) -> io::Result<PathBuf> {
        let mut pending: VecDeque<OsString> = parts.iter().cloned().collect();
        let mut current: Vec<OsString> = Vec::new();
        let mut links = 0;
        while let Some(part) = pending.pop_front() {
            if part == OsStr::new("..") {
                current.pop();
                continue;
            }
            if part.is_empty() || part == OsStr::new(".") {
                continue;
            }
            let candidate: PathBuf = std::iter::once(root.as_os_str())
                .chain(current.iter().map(OsString::as_os_str))
                .chain(std::iter::once(part.as_os_str()))
                .collect();
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(io::Error::other("too many levels of symbolic links"));
                    }
                    let target = fs::read_link(&candidate)?;
                    if target.has_root() {
                        current.clear();
                    }
                    let mut expanded: Vec<OsString> = target
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(p) => Some(p.to_os_string()),
                            Component::ParentDir => Some(OsString::from("..")),
                            _ => None,
                        })
                        .collect();
                    expanded.extend(pending);
                    pending = expanded.into();
                }
                Ok(meta) if meta.is_dir() => current.push(part),
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "{} is not a directory",
                        candidate.display()
                    )))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                    fs::DirBuilder::new().mode(0o755).create(&candidate)?;
                    current.push(part);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(std::iter::once(root.as_os_str())
            .chain(current.iter().map(OsString::as_os_str))
            .collect())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    use super::*;
    use crate::oci::{Index, MEDIA_OCI_INDEX, MEDIA_OCI_MANIFEST};

    enum Item<'a> {
        Dir(&'a str, u32),
        File(&'a str, &'a [u8], u32),
        Symlink(&'a str, &'a str),
        Hardlink(&'a str, &'a str),
        Fifo(&'a str),
    }

    // Headers are filled in byte by byte, so a test can also write what a careful archiver
    // would refuse, such as a path with `..`.
    fn layer(items: &[Item]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for item in items {
            let mut header = tar::Header::new_gnu();
            let (name, kind, link, data, mode): (&str, tar::EntryType, &str, &[u8], u32) =
                match item {
                    Item::Dir(name, mode) => (name, tar::EntryType::Directory, "", b"", *mode),
                    Item::File(name, data, mode) => {
                        (name, tar::EntryType::Regular, "", data, *mode)
                    }
                    Item::Symlink(name, to) => (name, tar::EntryType::Symlink, to, b"", 0o777),
                    Item::Hardlink(name, to) => (name, tar::EntryType::Link, to, b"", 0o644),
                    Item::Fifo(name) => (name, tar::EntryType::Fifo, "", b"", 0o644),
                };
            let gnu = header.as_gnu_mut().unwrap();
            gnu.name[..name.len()].copy_from_slice(name.as_bytes());
            gnu.linkname[..link.len()].copy_from_slice(link.as_bytes());
            header.set_entry_type(kind);
            header.set_mode(mode);
            header.set_size(data.len() as u64);
            header.set_mtime(1_700_000_000);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();
            builder.append(&header, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn zstd(bytes: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(bytes, 0).unwrap()
    }

    fn put(store: &Store, bytes: &[u8], media_type: &str) -> Descriptor {
        let (digest, size) = store.put_bytes(bytes, None).unwrap();
        Descriptor::new(media_type, digest, size)
    }

    fn manifest(store: &Store, platform: &str, layers: &[Vec<u8>]) -> Descriptor {
        let platform = Platform::parse(platform).unwrap();
        let config = serde_json::json!({
            "architecture": platform.architecture,
            "os": platform.os,
            "rootfs": { "type": "layers", "diff_ids": [] }
        });
        let manifest = Manifest {
            schema_version: 2,
            media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
            artifact_type: None,
            config: put(
                store,
                config.to_string().as_bytes(),
                "application/vnd.oci.image.config.v1+json",
            ),
            layers: layers
                .iter()
                .map(|bytes| put(store, bytes, "application/vnd.oci.image.layer.v1.tar"))
                .collect(),
            subject: None,
            annotations: BTreeMap::new(),
        };
        let mut descriptor = put(
            store,
            &serde_json::to_vec(&manifest).unwrap(),
            MEDIA_OCI_MANIFEST,
        );
        descriptor.platform = Some(platform);
        descriptor
    }

    fn image(store: &Store, layers: &[Vec<u8>]) -> Entry {
        let descriptor = manifest(store, "linux/amd64", layers);
        store
            .put_entry("registry.example.test/demo:1.0", Kind::Image, descriptor)
            .unwrap()
    }

    fn setup() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("store")).unwrap();
        (dir, store)
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn listing(root: &Path) -> Vec<String> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                out.push(path.strip_prefix(root).unwrap().display().to_string());
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    walk(root, &path, out);
                }
            }
        }
        let mut out = Vec::new();
        if root.exists() {
            walk(root, root, &mut out);
        }
        out.sort();
        out
    }

    // A read-only directory left by a test would stop the temporary directory from going away.
    fn writable(path: &Path) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn layers_apply_in_order_with_whiteouts_links_and_modes() {
        let (dir, store) = setup();
        let first = gzip(&layer(&[
            Item::Dir("etc/", 0o755),
            Item::File("etc/config", b"one", 0o644),
            Item::File("etc/stale", b"x", 0o644),
            Item::Symlink("etc/link", "config"),
            Item::Dir("opt/", 0o755),
            Item::File("opt/old", b"old", 0o644),
            // No entry for bin itself: its directory is made on the way.
            Item::File("bin/tool", b"#!/bin/sh\n", 0o755),
            Item::Dir("locked/", 0o555),
            Item::File("locked/first", b"1", 0o444),
        ]));
        let second = zstd(&layer(&[
            Item::File("etc/config", b"two", 0o600),
            Item::File("etc/.wh.stale", b"", 0o644),
            Item::File("opt/before", b"kept", 0o644),
            Item::File("opt/.wh..wh..opq", b"", 0o644),
            Item::File("opt/after", b"kept", 0o644),
            Item::Hardlink("bin/tool2", "bin/tool"),
            Item::File("locked/second", b"2", 0o444),
        ]));
        let third = layer(&[Item::File("./etc/link", b"no longer a link", 0o644)]);
        let entry = image(&store, &[first, second, third]);

        let root = dir.path().join("rootfs");
        let unpacked = unpack(&store, &entry, None, &root).unwrap();
        assert_eq!(unpacked.layers, 3);
        assert_eq!(
            unpacked.platform,
            Some(Platform::parse("linux/amd64").unwrap())
        );
        assert!(unpacked.skipped.is_empty());

        assert_eq!(
            listing(&root),
            [
                "bin",
                "bin/tool",
                "bin/tool2",
                "etc",
                "etc/config",
                "etc/link",
                "locked",
                "locked/first",
                "locked/second",
                "opt",
                "opt/after",
                "opt/before",
            ]
        );
        assert_eq!(fs::read(root.join("etc/config")).unwrap(), b"two");
        assert_eq!(mode(&root.join("etc/config")), 0o600);
        assert_eq!(mode(&root.join("bin/tool")), 0o755);
        let tool = fs::metadata(root.join("bin/tool")).unwrap();
        assert_eq!(
            fs::metadata(root.join("bin/tool2")).unwrap().ino(),
            tool.ino()
        );
        assert_eq!(
            fs::read(root.join("etc/link")).unwrap(),
            b"no longer a link"
        );
        assert!(!fs::symlink_metadata(root.join("etc/link"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(mode(&root.join("locked")), 0o555);
        assert_eq!(fs::read(root.join("locked/second")).unwrap(), b"2");
        assert_eq!(
            tool.modified().unwrap(),
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000)
        );
        writable(&root.join("locked"));
    }

    #[test]
    fn symbolic_links_never_lead_outside_the_directory() {
        let (dir, store) = setup();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("passwd"), b"keep").unwrap();
        let outside_passwd = outside.join("passwd").display().to_string();
        let first = layer(&[
            Item::Symlink("climb", "../../../outside"),
            Item::Symlink("absolute", "/"),
            Item::Dir("etc/", 0o755),
            Item::Symlink("etc/passwd", &outside_passwd),
        ]);
        let second = layer(&[
            Item::File("climb/through-climb", b"a", 0o644),
            Item::File("absolute/through-absolute", b"b", 0o644),
            Item::File("etc/passwd", b"replaced", 0o644),
        ]);
        let entry = image(&store, &[first, second]);

        let root = dir.path().join("rootfs");
        unpack(&store, &entry, None, &root).unwrap();
        assert_eq!(listing(&outside), ["passwd"]);
        assert_eq!(fs::read(outside.join("passwd")).unwrap(), b"keep");
        // Inside the image, `..` stops at its root and `/` is its root.
        assert_eq!(fs::read(root.join("outside/through-climb")).unwrap(), b"a");
        assert_eq!(fs::read(root.join("through-absolute")).unwrap(), b"b");
        assert_eq!(fs::read(root.join("etc/passwd")).unwrap(), b"replaced");
    }

    #[test]
    fn a_path_that_climbs_out_is_refused_and_nothing_is_left() {
        for item in [
            Item::File("../escaped", b"x", 0o644),
            Item::File("etc/../../escaped", b"x", 0o644),
            Item::Hardlink("etc/link", "../escaped"),
        ] {
            let (dir, store) = setup();
            let entry = image(
                &store,
                &[layer(&[Item::File("etc/fine", b"fine", 0o644), item])],
            );
            let root = dir.path().join("rootfs");
            fs::create_dir(&root).unwrap();
            let error = unpack(&store, &entry, None, &root).unwrap_err();
            assert!(matches!(error, Error::InvalidManifest { .. }), "{error}");
            assert!(listing(&root).is_empty(), "{:?}", listing(&root));
            assert!(!dir.path().join("escaped").exists());
        }
    }

    #[test]
    fn a_directory_that_is_not_empty_is_refused() {
        let (dir, store) = setup();
        let entry = image(&store, &[layer(&[Item::File("etc/a", b"a", 0o644)])]);
        let root = dir.path().join("rootfs");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("mine"), b"mine").unwrap();
        let error = unpack(&store, &entry, None, &root).unwrap_err();
        assert!(error.to_string().contains("is not empty"), "{error}");
        assert_eq!(listing(&root), ["mine"]);
    }

    #[test]
    fn a_corrupted_layer_leaves_no_directory_behind() {
        let (dir, store) = setup();
        let bytes = layer(&[Item::File("etc/a", b"a", 0o644)]);
        let entry = image(&store, std::slice::from_ref(&bytes));
        let digest = crate::digest::Digest::of(&bytes);
        let mut tampered = bytes.clone();
        tampered.extend_from_slice(&[0u8; 512]);
        fs::write(store.blob_path(&digest), tampered).unwrap();

        let root = dir.path().join("rootfs");
        let error = unpack(&store, &entry, None, &root).unwrap_err();
        assert!(matches!(error, Error::DigestMismatch { .. }), "{error}");
        assert!(!root.exists());
    }

    #[test]
    fn a_device_file_is_skipped_and_reported() {
        let (dir, store) = setup();
        let entry = image(
            &store,
            &[layer(&[
                Item::Fifo("run/pipe"),
                Item::File("etc/a", b"a", 0o644),
            ])],
        );
        let root = dir.path().join("rootfs");
        let unpacked = unpack(&store, &entry, None, &root).unwrap();
        assert_eq!(unpacked.skipped, ["/run/pipe"]);
        assert!(!root.join("run/pipe").exists());
        assert!(root.join("etc/a").exists());
    }

    #[test]
    fn the_platform_is_chosen_among_those_stored() {
        let (dir, store) = setup();
        let amd64 = manifest(
            &store,
            "linux/amd64",
            &[layer(&[Item::File("arch", b"amd64", 0o644)])],
        );
        let arm64 = manifest(
            &store,
            "linux/arm64/v8",
            &[layer(&[Item::File("arch", b"arm64", 0o644)])],
        );
        let index = Index {
            manifests: vec![amd64.clone(), arm64],
            ..Index::empty()
        };
        let index = put(
            &store,
            &serde_json::to_vec(&index).unwrap(),
            MEDIA_OCI_INDEX,
        );
        let entry = store
            .put_entry("registry.example.test/demo:1.0", Kind::Image, index)
            .unwrap();

        let root = dir.path().join("none");
        let error = unpack(&store, &entry, None, &root).unwrap_err().to_string();
        assert!(error.contains("--platform"), "{error}");
        assert!(error.contains("linux/amd64, linux/arm64/v8"), "{error}");
        assert!(!root.exists());

        let arm = Platform::parse("linux/arm64").unwrap();
        let root = dir.path().join("arm64");
        let unpacked = unpack(&store, &entry, Some(&arm), &root).unwrap();
        assert_eq!(fs::read(root.join("arch")).unwrap(), b"arm64");
        assert_eq!(unpacked.platform.unwrap().to_string(), "linux/arm64/v8");

        let riscv = Platform::parse("linux/riscv64").unwrap();
        let error = unpack(&store, &entry, Some(&riscv), &dir.path().join("riscv"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("not stored for linux/riscv64"), "{error}");

        // With one platform left in the store, it is the one unpacked.
        store.discard_blob(&amd64.digest).unwrap();
        let root = dir.path().join("only");
        unpack(&store, &entry, None, &root).unwrap();
        assert_eq!(fs::read(root.join("arch")).unwrap(), b"arm64");
    }

    #[test]
    fn a_single_platform_image_must_match_the_platform_asked_for() {
        let (dir, store) = setup();
        let entry = image(&store, &[layer(&[Item::File("a", b"a", 0o644)])]);
        let arm = Platform::parse("linux/arm64").unwrap();
        let error = unpack(&store, &entry, Some(&arm), &dir.path().join("rootfs"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("stored for linux/amd64 only"), "{error}");
    }

    #[test]
    fn only_images_are_unpacked() {
        let (dir, store) = setup();
        let (digest, size) = store.put_bytes(b"payload", None).unwrap();
        crate::file::record(&store, "tool.bin", digest, size).unwrap();
        let entry = store.resolve("tool.bin").unwrap();
        let error = unpack(&store, &entry, None, &dir.path().join("out")).unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)), "{error}");
    }
}
