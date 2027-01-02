//! The on-disk content store: an OCI image layout with one `index.json` entry per stored item.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use tokio::io::AsyncWriteExt;

use crate::digest::{Digest, Hasher};
use crate::error::{Error, Result};
use crate::oci::{
    Descriptor, Document, Index, Platform, ANN_CHART_NAME, ANN_KIND, ANN_PLATFORMS, ANN_REF_NAME,
    ANN_SUBJECT, MAX_MANIFEST_BYTES,
};
use crate::reference::Reference;

const LAYOUT_FILE: &str = "oci-layout";
const INDEX_FILE: &str = "index.json";
const LAYOUT_VERSION: &str = "1.0.0";
const TMP_DIR: &str = "tmp";
const LOCK_FILE: &str = "enclave.lock";
const PARTIAL_DIR: &str = "partial";
const MAX_REF_NAME_LEN: usize = 512;
const MAX_INDEX_DEPTH: usize = 4;

/// What an index entry holds; recorded in the entry's `dev.wrkode.enclave.kind` annotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Image,
    Chart,
    File,
    Signature,
    Referrer,
    /// A kind a newer release of enclave records, which this release does not know. Such an
    /// entry is read but never served, extracted or copied, and the store is not changed while
    /// it holds one, because this release cannot tell which content the entry needs.
    Unknown,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Image => "image",
            Kind::Chart => "chart",
            Kind::File => "file",
            Kind::Signature => "signature",
            Kind::Referrer => "referrer",
            Kind::Unknown => "unknown",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "image" => Some(Kind::Image),
            "chart" => Some(Kind::Chart),
            "file" => Some(Kind::File),
            "signature" => Some(Kind::Signature),
            "referrer" => Some(Kind::Referrer),
            _ => None,
        }
    }
}

/// One top-level item of the store.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    pub descriptor: Descriptor,
}

impl Entry {
    // Entries written by other tools have no kind annotation and are treated as images. A kind
    // annotation this release does not know comes from a newer release of enclave.
    fn from_descriptor(descriptor: Descriptor) -> Self {
        let name = descriptor
            .annotations
            .get(ANN_REF_NAME)
            .cloned()
            .unwrap_or_else(|| descriptor.digest.to_string());
        let kind = descriptor
            .annotations
            .get(ANN_KIND)
            .map_or(Kind::Image, |k| Kind::parse(k).unwrap_or(Kind::Unknown));
        Entry {
            name,
            kind,
            descriptor,
        }
    }

    /// The kind as recorded in the entry, which for an unknown kind is the newer release's name
    /// for it.
    pub fn kind_name(&self) -> &str {
        match self.kind {
            Kind::Unknown => self.annotation(ANN_KIND).unwrap_or("unknown"),
            kind => kind.as_str(),
        }
    }

    /// Refuses an entry of a kind this release does not know; `remedy` says what to do instead.
    pub fn check_known(&self, remedy: &'static str) -> Result<()> {
        if self.kind == Kind::Unknown {
            return Err(Error::UnknownKind {
                name: self.name.clone(),
                kind: self.kind_name().to_string(),
                remedy,
            });
        }
        Ok(())
    }

    pub fn annotation(&self, key: &str) -> Option<&str> {
        self.descriptor.annotations.get(key).map(String::as_str)
    }

    /// The digest a signature or referrer entry is about.
    pub fn subject(&self) -> Option<&str> {
        self.annotation(ANN_SUBJECT)
    }

    /// The registry and repository an image, signature or referrer entry belongs to.
    pub fn repository(&self) -> Option<String> {
        match self.kind {
            Kind::Image | Kind::Signature | Kind::Referrer => Reference::parse(&self.name)
                .ok()
                .map(|r| format!("{}/{}", r.registry, r.repository)),
            Kind::Chart | Kind::File | Kind::Unknown => None,
        }
    }

    /// The name of a chart entry, or of the chart a signature or referrer entry is about.
    pub fn chart(&self) -> Option<&str> {
        match self.kind {
            Kind::Chart => self.name.split(':').next(),
            Kind::Signature | Kind::Referrer => self.annotation(ANN_CHART_NAME),
            Kind::Image | Kind::File | Kind::Unknown => None,
        }
    }

    // What a signature or referrer belongs with, and what an image or chart holds them for.
    fn owner(&self) -> Option<Owner> {
        match self.chart() {
            Some(chart) => Some(Owner::Chart(chart.to_string())),
            None => self.repository().map(Owner::Repository),
        }
    }

    /// The platform filter the image was added with, or `None` when every platform is kept.
    pub fn kept_platforms(&self) -> Option<Vec<Platform>> {
        let value = self.annotation(ANN_PLATFORMS)?;
        Some(
            value
                .split(',')
                .filter_map(|p| Platform::parse(p.trim()).ok())
                .collect(),
        )
    }
}

// Signatures and referrers of an image belong with its repository; those of a chart belong
// with the chart's name, under which the chart and they are served.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Repository(String),
    Chart(String),
}

/// Every blob an entry needs, and what is wrong with it if anything.
#[derive(Debug, Default)]
pub struct Closure {
    pub blobs: BTreeMap<Digest, u64>,
    pub problems: Vec<String>,
}

impl Closure {
    pub fn is_complete(&self) -> bool {
        self.problems.is_empty()
    }

    pub fn size(&self) -> u64 {
        self.blobs.values().sum()
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    pub name: String,
    /// The kind as recorded in the entry; see [`Entry::kind_name`].
    pub kind: String,
    pub digest: Digest,
    pub size: u64,
    pub platforms: Vec<String>,
    /// On an image or chart, how many stored referrers point at it or at one of its platforms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrers: Option<usize>,
    /// On a signature or referrer, the digest it is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
}

#[derive(Debug, Default)]
pub struct VerifyReport {
    pub entries: usize,
    pub blobs: usize,
    pub bytes: u64,
    pub unreferenced: usize,
    pub problems: Vec<String>,
}

#[derive(Debug, Default)]
pub struct GcReport {
    pub removed: usize,
    pub freed: u64,
}

#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
    // Shared by the clones of this store, so that tasks of one process take turns.
    guards: Arc<Guards>,
}

#[derive(Debug, Default)]
struct Guards {
    // Held from reading `index.json` to writing it back.
    index: Mutex<()>,
    // One lock per entry name that a task is adding or changing.
    names: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// Keeps other tasks of this process from adding or changing an entry until it is dropped.
pub type NameClaim = tokio::sync::OwnedMutexGuard<()>;

impl Store {
    /// Opens the store at `root`, creating an empty layout when there is none.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let store = Store {
            root: root.into(),
            guards: Arc::default(),
        };
        let blobs = store.blobs_dir();
        fs::create_dir_all(&blobs).map_err(|e| Error::path(&blobs, e))?;
        if store.root.join(LAYOUT_FILE).exists() {
            store.check_layout()?;
        } else {
            let layout = format!("{{\"imageLayoutVersion\":\"{LAYOUT_VERSION}\"}}\n");
            store.write_atomic(LAYOUT_FILE, layout.as_bytes())?;
        }
        if !store.root.join(INDEX_FILE).exists() {
            store.write_index(&Index::empty())?;
        }
        Ok(store)
    }

    /// Opens the store at `root` as [`Store::open`] does, after taking its write lock, so that
    /// creating a new layout cannot race another writer. `waiting` is called once if another
    /// process holds the lock, before waiting for it.
    pub fn open_locked(
        root: impl Into<PathBuf>,
        waiting: impl FnOnce(),
    ) -> Result<(Self, WriteLock)> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| Error::path(&root, e))?;
        let lock = WriteLock::acquire(&root, waiting)?;
        let store = Store::open(root)?;
        store.check_writable()?;
        Ok((store, lock))
    }

    /// Takes the write lock of an open store; `waiting` is as for [`Store::open_locked`].
    pub fn lock(&self, waiting: impl FnOnce()) -> Result<WriteLock> {
        let lock = WriteLock::acquire(&self.root, waiting)?;
        self.check_writable()?;
        Ok(lock)
    }

    /// Refuses to go on when the store holds an entry of a kind this release does not know,
    /// before a command that changes the store starts its work.
    pub fn check_writable(&self) -> Result<()> {
        check_known(&self.entries()?)
    }

    /// Takes the store's lock shared, so that a command changing the store waits until this is
    /// dropped, and this waits for one that is already running; `waiting` is as for
    /// [`Store::open_locked`]. Nothing is written: when the store has no lock file, or the
    /// lock cannot be taken, as on some read-only or network file systems, this returns `None`
    /// and the caller reads without a lock.
    pub fn read_lock(&self, waiting: impl FnOnce()) -> Option<ReadLock> {
        let file = File::open(self.root.join(LOCK_FILE)).ok()?;
        match file.try_lock_shared() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                waiting();
                file.lock_shared().ok()?;
            }
            Err(fs::TryLockError::Error(_)) => return None,
        }
        Some(ReadLock { _file: file })
    }

    /// Opens a store without writing anything, so it works from read-only media.
    pub fn open_existing(root: impl Into<PathBuf>) -> Result<Self> {
        let store = Store {
            root: root.into(),
            guards: Arc::default(),
        };
        if !store.root.join(LAYOUT_FILE).is_file() {
            return Err(store.invalid("no content store here (oci-layout is missing)"));
        }
        store.check_layout()?;
        Ok(store)
    }

    /// Waits until no other task of this process is adding or changing the entry `name`,
    /// then keeps the others waiting until the returned claim is dropped. Tasks waiting for
    /// the same name get it in the order they asked.
    pub async fn claim_name(&self, name: &str) -> NameClaim {
        let lock = self
            .guards
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(name.to_string())
            .or_default()
            .clone();
        lock.lock_owned().await
    }

    // Taken by every change of `index.json`, which is read, changed and written back whole.
    fn lock_index(&self) -> MutexGuard<'_, ()> {
        self.guards
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn invalid(&self, reason: impl Into<String>) -> Error {
        Error::InvalidStore {
            path: self.root.display().to_string(),
            reason: reason.into(),
        }
    }

    fn check_layout(&self) -> Result<()> {
        let path = self.root.join(LAYOUT_FILE);
        let bytes = fs::read(&path).map_err(|e| Error::path(&path, e))?;
        check_layout_bytes(&bytes).map_err(|reason| self.invalid(reason))
    }

    fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs").join("sha256")
    }

    pub fn blob_path(&self, digest: &Digest) -> PathBuf {
        self.blobs_dir().join(digest.hex())
    }

    pub fn has_blob(&self, digest: &Digest) -> bool {
        self.blob_path(digest).is_file()
    }

    pub fn blob_size(&self, digest: &Digest) -> Option<u64> {
        fs::metadata(self.blob_path(digest))
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
    }

    pub fn open_blob(&self, digest: &Digest) -> Result<File> {
        File::open(self.blob_path(digest)).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::BlobNotFound(digest.clone()),
            _ => Error::io(format!("blob {digest}"), e),
        })
    }

    /// Deletes a blob the caller has just written and that no manifest in the store refers to.
    pub fn discard_blob(&self, digest: &Digest) -> Result<()> {
        let path = self.blob_path(digest);
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Error::path(&path, e)),
            _ => Ok(()),
        }
    }

    /// Reads a blob that is expected to be JSON, refusing anything implausibly large.
    pub fn read_small_blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        let file = self.open_blob(digest)?;
        let mut bytes = Vec::new();
        file.take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| Error::io(format!("blob {digest}"), e))?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(Error::InvalidManifest {
                what: digest.to_string(),
                reason: format!("larger than {MAX_MANIFEST_BYTES} bytes"),
            });
        }
        Ok(bytes)
    }

    pub fn read_document(&self, digest: &Digest) -> Result<Document> {
        Document::parse(&self.read_small_blob(digest)?, digest.as_str())
    }

    fn temp_path(&self) -> Result<TempPath> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = self.root.join(TMP_DIR);
        fs::create_dir_all(&dir).map_err(|e| Error::path(&dir, e))?;
        let name = format!(
            "{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        Ok(TempPath {
            path: dir.join(name),
            armed: true,
        })
    }

    /// Starts a blob whose bytes are hashed as they are written.
    pub fn blob_writer(&self) -> Result<BlobWriter> {
        let tmp = self.temp_path()?;
        let file = File::create(&tmp.path).map_err(|e| Error::path(&tmp.path, e))?;
        Ok(BlobWriter {
            file,
            tmp,
            hasher: Hasher::new(),
            store: self.clone(),
        })
    }

    pub async fn async_blob_writer(&self) -> Result<AsyncBlobWriter> {
        let tmp = self.temp_path()?;
        let file = tokio::fs::File::create(&tmp.path)
            .await
            .map_err(|e| Error::path(&tmp.path, e))?;
        Ok(AsyncBlobWriter {
            file,
            tmp,
            hasher: Hasher::new(),
            store: self.clone(),
            written: 0,
        })
    }

    /// Starts or resumes downloading a blob whose digest is known. The bytes go to
    /// `tmp/partial/<hex>`, which outlives an interrupted download, and the bytes an earlier
    /// attempt left there are hashed again, so [`AsyncBlobWriter::written`] says where to ask
    /// the server to continue. A commit that finds the wrong digest or size deletes the file.
    /// Another writer of the same blob in this process gets an ordinary temporary file.
    pub async fn resumable_blob_writer(&self, digest: &Digest) -> Result<AsyncBlobWriter> {
        let dir = self.root.join(TMP_DIR).join(PARTIAL_DIR);
        fs::create_dir_all(&dir).map_err(|e| Error::path(&dir, e))?;
        let path = dir.join(digest.hex());
        let file = fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)
            .map_err(|e| Error::path(&path, e))?;
        if file.try_lock().is_err() {
            return self.async_blob_writer().await;
        }
        let mut hasher = Hasher::new();
        let mut written = 0u64;
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            let n = (&file)
                .read(&mut buffer)
                .map_err(|e| Error::path(&path, e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
            written += n as u64;
        }
        Ok(AsyncBlobWriter {
            file: tokio::fs::File::from_std(file),
            tmp: TempPath { path, armed: false },
            hasher,
            store: self.clone(),
            written,
        })
    }

    /// Stores a small in-memory blob such as a manifest.
    pub fn put_bytes(&self, bytes: &[u8], expected: Option<&Digest>) -> Result<(Digest, u64)> {
        let mut writer = self.blob_writer()?;
        writer
            .write_all(bytes)
            .map_err(|e| Error::io("writing blob", e))?;
        writer.commit(expected, None)
    }

    // The rename is what publishes a blob, so a crash leaves either the whole file or none.
    fn publish(
        &self,
        mut tmp: TempPath,
        digest: Digest,
        size: u64,
        expected: Option<&Digest>,
        expected_size: Option<u64>,
    ) -> Result<(Digest, u64)> {
        if let Some(expected) = expected {
            if *expected != digest {
                return Err(Error::DigestMismatch {
                    what: "blob".to_string(),
                    expected: expected.clone(),
                    actual: digest,
                });
            }
        }
        if let Some(expected_size) = expected_size {
            if expected_size != size {
                return Err(Error::SizeMismatch {
                    digest,
                    expected: expected_size,
                    actual: size,
                });
            }
        }
        let dest = self.blob_path(&digest);
        if !dest.is_file() {
            let dir = self.blobs_dir();
            fs::create_dir_all(&dir).map_err(|e| Error::path(&dir, e))?;
            fs::rename(&tmp.path, &dest).map_err(|e| Error::path(&dest, e))?;
            tmp.armed = false;
            sync_dir(&dir);
        }
        Ok((digest, size))
    }

    fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut tmp = self.temp_path()?;
        let mut file = File::create(&tmp.path).map_err(|e| Error::path(&tmp.path, e))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| Error::path(&tmp.path, e))?;
        let dest = self.root.join(name);
        fs::rename(&tmp.path, &dest).map_err(|e| Error::path(&dest, e))?;
        tmp.armed = false;
        sync_dir(&self.root);
        Ok(())
    }

    fn read_index(&self) -> Result<Index> {
        let path = self.root.join(INDEX_FILE);
        let bytes = fs::read(&path).map_err(|e| Error::path(&path, e))?;
        parse_index(&bytes)
    }

    // Every change to `index.json` passes through here, so no change is made to a store that
    // holds an entry of a kind this release does not know.
    fn write_index(&self, index: &Index) -> Result<()> {
        check_known(&entries_of(index.clone()))?;
        let mut bytes = serde_json::to_vec_pretty(index).map_err(|e| Error::json(INDEX_FILE, e))?;
        bytes.push(b'\n');
        self.write_atomic(INDEX_FILE, &bytes)
    }

    pub fn index_bytes(&self) -> Result<Vec<u8>> {
        let path = self.root.join(INDEX_FILE);
        fs::read(&path).map_err(|e| Error::path(&path, e))
    }

    pub fn entries(&self) -> Result<Vec<Entry>> {
        Ok(self
            .read_index()?
            .manifests
            .into_iter()
            .map(Entry::from_descriptor)
            .collect())
    }

    pub fn find(&self, name: &str) -> Result<Option<Entry>> {
        Ok(self.entries()?.into_iter().find(|e| e.name == name))
    }

    /// Records `descriptor` under `name`, replacing any entry that already has the name.
    pub fn put_entry(&self, name: &str, kind: Kind, descriptor: Descriptor) -> Result<Entry> {
        let entry = make_entry(name, kind, descriptor)?;
        self.put_entries(vec![entry.clone()])?;
        Ok(entry)
    }

    /// Adds several entries with a single rewrite of `index.json`.
    pub fn put_entries(&self, entries: Vec<Entry>) -> Result<()> {
        for entry in &entries {
            validate_ref_name(&entry.name)?;
            if !self.has_blob(&entry.descriptor.digest) {
                return Err(Error::BlobNotFound(entry.descriptor.digest.clone()));
            }
        }
        let names: BTreeSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        let _index = self.lock_index();
        let mut index = self.read_index()?;
        index.manifests.retain(|d| {
            d.annotations
                .get(ANN_REF_NAME)
                .is_none_or(|n| !names.contains(n.as_str()))
        });
        index
            .manifests
            .extend(entries.iter().map(|e| e.descriptor.clone()));
        index.manifests.sort_by(|a, b| {
            a.annotations
                .get(ANN_REF_NAME)
                .cmp(&b.annotations.get(ANN_REF_NAME))
        });
        self.write_index(&index)
    }

    /// Finds the entry a user means: an exact name, an image in short form or without its
    /// registry host, or a chart name.
    pub fn resolve(&self, input: &str) -> Result<Entry> {
        let entries = self.entries()?;
        if let Some(entry) = entries.iter().find(|e| e.name == input) {
            return Ok(entry.clone());
        }
        if let Ok(reference) = Reference::parse(input) {
            let canonical = reference.canonical();
            if let Some(entry) = entries.iter().find(|e| e.name == canonical) {
                return Ok(entry.clone());
            }
        }
        // Last, the forms the servers use: a chart name, or an image without its registry host.
        let matches: Vec<&Entry> = entries
            .iter()
            .filter(|e| match e.kind {
                Kind::Chart => e.name.split(':').next() == Some(input),
                Kind::Image => e
                    .name
                    .split_once('/')
                    .is_some_and(|(_, without_host)| without_host == input),
                Kind::File | Kind::Signature | Kind::Referrer | Kind::Unknown => false,
            })
            .collect();
        match matches.as_slice() {
            [] => Err(Error::NotFound(input.to_string())),
            [only] => Ok((*only).clone()),
            many => Err(Error::Ambiguous(format!(
                "{input} matches several items, name one of: {}",
                many.iter()
                    .map(|e| e.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    /// Removes an entry and any signature left without an image, then collects garbage.
    pub fn remove(&self, input: &str) -> Result<(Vec<String>, GcReport)> {
        let target = self.resolve(input)?;
        let mut removed = self.remove_entries(std::slice::from_ref(&target.name))?;
        removed.extend(self.prune_orphans()?);
        Ok((removed, self.gc()?))
    }

    /// Removes every image, chart and file not named in `keep`, and the signatures and referrers
    /// that leaves without an image, then collects garbage.
    pub fn retain(&self, keep: &BTreeSet<String>) -> Result<(Vec<String>, GcReport)> {
        let unwanted: Vec<String> = self
            .entries()?
            .into_iter()
            .filter(|e| matches!(e.kind, Kind::Image | Kind::Chart | Kind::File))
            .filter(|e| !keep.contains(&e.name))
            .map(|e| e.name)
            .collect();
        let mut removed = if unwanted.is_empty() {
            Vec::new()
        } else {
            self.remove_entries(&unwanted)?
        };
        removed.extend(self.prune_orphans()?);
        Ok((removed, self.gc()?))
    }

    fn remove_entries(&self, names: &[String]) -> Result<Vec<String>> {
        let _index = self.lock_index();
        self.remove_from_index(names)
    }

    // The caller holds the index lock.
    fn remove_from_index(&self, names: &[String]) -> Result<Vec<String>> {
        let mut index = self.read_index()?;
        index.manifests.retain(|d| {
            d.annotations
                .get(ANN_REF_NAME)
                .is_none_or(|n| !names.contains(n))
        });
        self.write_index(&index)?;
        Ok(names.to_vec())
    }

    /// The manifests of an image or chart entry that something can be about: the entry's own
    /// digest, and for an index every entry of it the store keeps.
    pub fn subjects(&self, image: &Entry) -> BTreeSet<Digest> {
        let mut subjects = BTreeSet::from([image.descriptor.digest.clone()]);
        if let Ok(Document::Index(index)) = self.read_document(&image.descriptor.digest) {
            let kept = image.kept_platforms();
            subjects.extend(
                index
                    .kept(kept.as_deref())
                    .into_iter()
                    .map(|c| c.digest.clone()),
            );
        }
        subjects
    }

    /// Removes signatures and referrers whose subject is no longer held by an image entry of
    /// the same repository, or by the chart they are about. Their blobs go with the next
    /// garbage collection.
    pub fn prune_orphans(&self) -> Result<Vec<String>> {
        let _index = self.lock_index();
        let entries = self.entries()?;
        let mut held: BTreeSet<(Owner, String)> = BTreeSet::new();
        for holder in entries
            .iter()
            .filter(|e| matches!(e.kind, Kind::Image | Kind::Chart))
        {
            let Some(owner) = holder.owner() else {
                continue;
            };
            for subject in self.subjects(holder) {
                held.insert((owner.clone(), subject.to_string()));
            }
        }
        let orphans: Vec<String> = entries
            .iter()
            .filter(|e| matches!(e.kind, Kind::Signature | Kind::Referrer))
            .filter(|e| match (e.owner(), e.subject()) {
                (Some(owner), Some(subject)) => !held.contains(&(owner, subject.to_string())),
                _ => false,
            })
            .map(|e| e.name.clone())
            .collect();
        if orphans.is_empty() {
            return Ok(orphans);
        }
        self.remove_from_index(&orphans)
    }

    /// Walks an entry's manifests and reports every blob it depends on.
    pub fn closure(&self, entry: &Entry) -> Closure {
        let mut closure = Closure::default();
        let kept = entry.kept_platforms();
        self.walk(
            &entry.descriptor,
            &entry.name,
            kept.as_deref(),
            0,
            &mut closure,
        );
        closure
    }

    fn walk(
        &self,
        descriptor: &Descriptor,
        owner: &str,
        kept: Option<&[Platform]>,
        depth: usize,
        closure: &mut Closure,
    ) {
        if closure.blobs.contains_key(&descriptor.digest) {
            return;
        }
        if let Err(problem) = self.check_blob(descriptor) {
            closure.problems.push(format!("{owner}: {problem}"));
            return;
        }
        closure
            .blobs
            .insert(descriptor.digest.clone(), descriptor.size);

        match self.read_document(&descriptor.digest) {
            Ok(Document::Manifest(manifest)) => {
                for blob in std::iter::once(&manifest.config).chain(&manifest.layers) {
                    if blob.is_foreign() && !self.has_blob(&blob.digest) {
                        continue;
                    }
                    match self.check_blob(blob) {
                        Ok(()) => {
                            closure.blobs.insert(blob.digest.clone(), blob.size);
                        }
                        Err(problem) => closure.problems.push(format!("{owner}: {problem}")),
                    }
                }
            }
            Ok(Document::Index(index)) => {
                if depth >= MAX_INDEX_DEPTH {
                    closure
                        .problems
                        .push(format!("{owner}: image indexes are nested too deeply"));
                    return;
                }
                for child in index.kept(kept) {
                    self.walk(child, owner, kept, depth + 1, closure);
                }
            }
            Err(e) => closure.problems.push(format!("{owner}: {e}")),
        }
    }

    fn check_blob(&self, descriptor: &Descriptor) -> std::result::Result<(), String> {
        match self.blob_size(&descriptor.digest) {
            None => Err(format!("blob {} is missing", descriptor.digest)),
            Some(size) if size != descriptor.size => Err(format!(
                "blob {} is {size} bytes, its descriptor says {}",
                descriptor.digest, descriptor.size
            )),
            Some(_) => Ok(()),
        }
    }

    /// The platforms an image entry can be run on, from its index or its config.
    pub fn platforms(&self, entry: &Entry) -> Vec<String> {
        let kept = entry.kept_platforms();
        match self.read_document(&entry.descriptor.digest) {
            Ok(Document::Index(index)) => index
                .kept(kept.as_deref())
                .into_iter()
                .filter_map(|child| child.concrete_platform())
                .map(Platform::to_string)
                .collect(),
            Ok(Document::Manifest(manifest)) => self
                .config_platform(&manifest.config)
                .map(|p| vec![p.to_string()])
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    /// Reads `os` and `architecture` from an image config blob, when it is one.
    pub fn config_platform(&self, config: &Descriptor) -> Option<Platform> {
        if config.size > MAX_MANIFEST_BYTES {
            return None;
        }
        let bytes = self.read_small_blob(&config.digest).ok()?;
        serde_json::from_slice::<Platform>(&bytes).ok()
    }

    pub fn list(&self) -> Result<Vec<Listing>> {
        let entries = self.entries()?;
        Ok(entries
            .iter()
            .map(|entry| Listing {
                name: entry.name.clone(),
                kind: entry.kind_name().to_string(),
                digest: entry.descriptor.digest.clone(),
                size: self.closure(entry).size(),
                platforms: match entry.kind {
                    Kind::Image => self.platforms(entry),
                    _ => Vec::new(),
                },
                referrers: matches!(entry.kind, Kind::Image | Kind::Chart)
                    .then(|| self.referrers_of(entry, &entries).len()),
                subject: entry.subject().map(str::to_string),
                artifact_type: entry.descriptor.artifact_type.clone(),
            })
            .collect())
    }

    /// The referrer entries about an image or chart entry, or one of the image's kept manifests.
    pub fn referrers_of<'a>(&self, holder: &Entry, entries: &'a [Entry]) -> Vec<&'a Entry> {
        let owner = holder.owner();
        let subjects = self.subjects(holder);
        entries
            .iter()
            .filter(|e| e.kind == Kind::Referrer && e.owner() == owner)
            .filter(|e| {
                e.subject()
                    .is_some_and(|subject| subjects.iter().any(|s| s.as_str() == subject))
            })
            .collect()
    }

    /// Every blob reachable from the index, with the problems found on the way.
    pub fn reachable(&self) -> Result<Closure> {
        let mut all = Closure::default();
        for entry in self.entries()? {
            let closure = self.closure(&entry);
            all.blobs.extend(closure.blobs);
            all.problems.extend(closure.problems);
        }
        Ok(all)
    }

    fn blob_files(&self) -> Result<Vec<(String, PathBuf, u64)>> {
        let dir = self.blobs_dir();
        let mut files = Vec::new();
        let listing = match fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(files),
            Err(e) => return Err(Error::path(&dir, e)),
        };
        for item in listing {
            let item = item.map_err(|e| Error::path(&dir, e))?;
            let meta = item.metadata().map_err(|e| Error::path(&item.path(), e))?;
            files.push((
                item.file_name().to_string_lossy().into_owned(),
                item.path(),
                meta.len(),
            ));
        }
        files.sort();
        Ok(files)
    }

    /// Deletes blobs no entry refers to, and leftovers of interrupted writes.
    pub fn gc(&self) -> Result<GcReport> {
        check_known(&self.entries()?)?;
        let reachable = self.reachable()?.blobs;
        let mut report = GcReport::default();
        for (name, path, size) in self.blob_files()? {
            let referenced = Digest::from_hex(&name).is_ok_and(|d| reachable.contains_key(&d));
            if !referenced {
                fs::remove_file(&path).map_err(|e| Error::path(&path, e))?;
                report.removed += 1;
                report.freed += size;
            }
        }
        let tmp = self.root.join(TMP_DIR);
        if tmp.is_dir() {
            fs::remove_dir_all(&tmp).map_err(|e| Error::path(&tmp, e))?;
        }
        Ok(report)
    }

    /// Re-hashes every blob and checks that every entry's references resolve.
    pub fn verify(&self) -> Result<VerifyReport> {
        let mut report = VerifyReport::default();
        let reachable = self.reachable()?;
        report.problems = reachable.problems;
        report.entries = self.entries()?.len();

        for (name, path, size) in self.blob_files()? {
            let Ok(expected) = Digest::from_hex(&name) else {
                report
                    .problems
                    .push(format!("unexpected file in blobs/sha256: {name}"));
                continue;
            };
            let actual = hash_file(&path)?;
            if actual != expected {
                report.problems.push(format!(
                    "blob {expected} is corrupt: its content hashes to {actual}"
                ));
            }
            if !reachable.blobs.contains_key(&expected) {
                report.unreferenced += 1;
            }
            report.blobs += 1;
            report.bytes += size;
        }
        Ok(report)
    }
}

/// Builds an entry, stamping the name and kind annotations onto its descriptor.
pub fn make_entry(name: &str, kind: Kind, mut descriptor: Descriptor) -> Result<Entry> {
    validate_ref_name(name)?;
    descriptor
        .annotations
        .insert(ANN_REF_NAME.to_string(), name.to_string());
    descriptor
        .annotations
        .insert(ANN_KIND.to_string(), kind.as_str().to_string());
    Ok(Entry {
        name: name.to_string(),
        kind,
        descriptor,
    })
}

pub fn parse_index(bytes: &[u8]) -> Result<Index> {
    let index: Index = serde_json::from_slice(bytes).map_err(|e| Error::json(INDEX_FILE, e))?;
    if index.schema_version != 2 {
        return Err(Error::InvalidManifest {
            what: INDEX_FILE.to_string(),
            reason: "schemaVersion is not 2".to_string(),
        });
    }
    Ok(index)
}

const STORE_REMEDY: &str =
    "A newer release wrote it; change this store with that release or a later one.";

fn check_known(entries: &[Entry]) -> Result<()> {
    entries
        .iter()
        .try_for_each(|entry| entry.check_known(STORE_REMEDY))
}

pub fn entries_of(index: Index) -> Vec<Entry> {
    index
        .manifests
        .into_iter()
        .map(Entry::from_descriptor)
        .collect()
}

pub fn check_layout_bytes(bytes: &[u8]) -> std::result::Result<(), String> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Layout {
        image_layout_version: String,
    }
    let layout: Layout =
        serde_json::from_slice(bytes).map_err(|e| format!("oci-layout is not valid: {e}"))?;
    if layout.image_layout_version != LAYOUT_VERSION {
        return Err(format!(
            "unsupported image layout version {}",
            layout.image_layout_version
        ));
    }
    Ok(())
}

/// The character set of `org.opencontainers.image.ref.name`, which keeps names printable.
pub fn validate_ref_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_REF_NAME_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:@+/".contains(b));
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidName {
            name: name.to_string(),
            reason: "use letters, digits and - . _ : @ + /, starting with a letter or digit"
                .to_string(),
        })
    }
}

pub fn hash_file(path: &Path) -> Result<Digest> {
    let mut file = File::open(path).map_err(|e| Error::path(path, e))?;
    let mut hasher = Hasher::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buffer).map_err(|e| Error::path(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher.finish().0)
}

// Makes a rename durable; a failure only weakens crash safety, so it is not an error.
fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// The store's write lock: an exclusive lock on `enclave.lock` in the store's root, held until
/// this is dropped or the process ends. Commands that change the store hold it for their whole
/// run. The file is never deleted, because a process that opened a deleted lock file and one
/// that created its replacement would each hold a lock.
#[derive(Debug)]
pub struct WriteLock {
    _file: File,
}

impl WriteLock {
    fn acquire(root: &Path, waiting: impl FnOnce()) -> Result<Self> {
        let path = root.join(LOCK_FILE);
        // Locking needs no write access to the file, only to the directory when it is created,
        // which is what every other change to the store needs too.
        let file = match File::open(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path),
            opened => opened,
        }
        .map_err(|e| Error::path(&path, e))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                waiting();
                file.lock().map_err(|e| Error::path(&path, e))?;
            }
            Err(fs::TryLockError::Error(e)) => return Err(Error::path(&path, e)),
        }
        Ok(WriteLock { _file: file })
    }
}

/// The store's lock taken shared, by a command that reads many blobs; see [`Store::read_lock`].
/// Any number can be held at once, and none while the write lock is held.
#[derive(Debug)]
pub struct ReadLock {
    _file: File,
}

/// A temporary file that is deleted unless it was renamed into place.
struct TempPath {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// A blob being written; it joins the store only when `commit` finds the digest it expects.
pub struct BlobWriter {
    file: File,
    tmp: TempPath,
    hasher: Hasher,
    store: Store,
}

impl BlobWriter {
    pub fn commit(
        self,
        expected: Option<&Digest>,
        expected_size: Option<u64>,
    ) -> Result<(Digest, u64)> {
        self.file
            .sync_all()
            .map_err(|e| Error::path(&self.tmp.path, e))?;
        let (digest, size) = self.hasher.finish();
        self.store
            .publish(self.tmp, digest, size, expected, expected_size)
    }
}

impl Write for BlobWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.file.write(buffer)?;
        self.hasher.update(&buffer[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The same as [`BlobWriter`] for bytes arriving from the network.
pub struct AsyncBlobWriter {
    file: tokio::fs::File,
    tmp: TempPath,
    hasher: Hasher,
    store: Store,
    written: u64,
}

impl AsyncBlobWriter {
    pub async fn write(&mut self, chunk: &[u8]) -> Result<()> {
        self.file
            .write_all(chunk)
            .await
            .map_err(|e| Error::path(&self.tmp.path, e))?;
        self.hasher.update(chunk);
        self.written += chunk.len() as u64;
        Ok(())
    }

    /// How many bytes the blob has so far, including any an earlier attempt left.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Discards the bytes so far, for a server that sends the whole blob again.
    pub async fn restart(&mut self) -> Result<()> {
        self.file
            .flush()
            .await
            .and(self.file.set_len(0).await)
            .map_err(|e| Error::path(&self.tmp.path, e))?;
        self.hasher = Hasher::new();
        self.written = 0;
        Ok(())
    }

    pub async fn commit(
        mut self,
        expected: Option<&Digest>,
        expected_size: Option<u64>,
    ) -> Result<(Digest, u64)> {
        // Whatever happens now, the file is either renamed into place or useless.
        self.tmp.armed = true;
        self.file
            .flush()
            .await
            .map_err(|e| Error::path(&self.tmp.path, e))?;
        self.file
            .sync_all()
            .await
            .map_err(|e| Error::path(&self.tmp.path, e))?;
        let (digest, size) = self.hasher.finish();
        self.store
            .publish(self.tmp, digest, size, expected, expected_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{Manifest, MEDIA_OCI_INDEX, MEDIA_OCI_MANIFEST};

    #[test]
    fn entries_put_from_many_threads_are_all_kept() {
        let (_dir, store) = new_store();
        let digest = blob(&store, b"{}", "application/vnd.oci.image.manifest.v1+json").digest;
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let store = store.clone();
                let digest = digest.clone();
                std::thread::spawn(move || {
                    let descriptor = Descriptor::new(MEDIA_OCI_MANIFEST, digest, 2);
                    store
                        .put_entry(&format!("item-{i}"), Kind::File, descriptor)
                        .unwrap();
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(store.entries().unwrap().len(), 16);
    }

    fn new_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("store")).unwrap();
        (dir, store)
    }

    fn blob(store: &Store, bytes: &[u8], media_type: &str) -> Descriptor {
        let (digest, size) = store.put_bytes(bytes, None).unwrap();
        Descriptor::new(media_type, digest, size)
    }

    fn manifest(store: &Store, config: &[u8], layers: &[&[u8]]) -> Descriptor {
        let manifest = Manifest {
            schema_version: 2,
            media_type: Some(MEDIA_OCI_MANIFEST.to_string()),
            artifact_type: None,
            config: blob(store, config, "application/vnd.oci.image.config.v1+json"),
            layers: layers
                .iter()
                .map(|l| blob(store, l, "application/vnd.oci.image.layer.v1.tar+gzip"))
                .collect(),
            subject: None,
            annotations: BTreeMap::new(),
        };
        blob(
            store,
            &serde_json::to_vec(&manifest).unwrap(),
            MEDIA_OCI_MANIFEST,
        )
    }

    fn tmp_files(store: &Store) -> usize {
        fs::read_dir(store.root().join(TMP_DIR))
            .map(|d| d.count())
            .unwrap_or(0)
    }

    #[test]
    fn open_creates_a_valid_empty_layout() {
        let (_dir, store) = new_store();
        let layout = fs::read_to_string(store.root().join("oci-layout")).unwrap();
        assert!(layout.contains("\"imageLayoutVersion\":\"1.0.0\""));
        assert!(store.root().join("blobs/sha256").is_dir());
        assert!(store.entries().unwrap().is_empty());
        Store::open_existing(store.root()).unwrap();
    }

    #[test]
    fn open_existing_refuses_a_directory_without_a_layout() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Store::open_existing(dir.path()),
            Err(Error::InvalidStore { .. })
        ));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn open_refuses_an_unknown_layout_version() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("oci-layout"),
            r#"{"imageLayoutVersion":"9.0.0"}"#,
        )
        .unwrap();
        assert!(Store::open(dir.path()).is_err());
    }

    #[test]
    fn blobs_are_content_addressed_and_deduplicated() {
        let (_dir, store) = new_store();
        let (first, size) = store.put_bytes(b"hello", None).unwrap();
        let (second, _) = store.put_bytes(b"hello", None).unwrap();
        assert_eq!(first, second);
        assert_eq!(size, 5);
        assert_eq!(first, Digest::of(b"hello"));
        assert_eq!(fs::read(store.blob_path(&first)).unwrap(), b"hello");
        assert_eq!(store.blob_files().unwrap().len(), 1);
        assert_eq!(tmp_files(&store), 0);
    }

    #[test]
    fn a_blob_with_the_wrong_digest_is_not_stored() {
        let (_dir, store) = new_store();
        let wrong = Digest::of(b"something else");
        let err = store.put_bytes(b"hello", Some(&wrong)).unwrap_err();
        assert!(matches!(err, Error::DigestMismatch { .. }));
        assert!(store.blob_files().unwrap().is_empty());
        assert_eq!(tmp_files(&store), 0);
    }

    #[test]
    fn a_blob_with_the_wrong_size_is_not_stored() {
        let (_dir, store) = new_store();
        let mut writer = store.blob_writer().unwrap();
        writer.write_all(b"hello").unwrap();
        let err = writer.commit(None, Some(6)).unwrap_err();
        assert!(matches!(err, Error::SizeMismatch { .. }));
        assert!(store.blob_files().unwrap().is_empty());
    }

    #[test]
    fn an_abandoned_writer_leaves_nothing_behind() {
        let (_dir, store) = new_store();
        let mut writer = store.blob_writer().unwrap();
        writer.write_all(b"partial").unwrap();
        drop(writer);
        assert!(store.blob_files().unwrap().is_empty());
        assert_eq!(tmp_files(&store), 0);
    }

    #[tokio::test]
    async fn async_writer_verifies_digest_and_size() {
        let (_dir, store) = new_store();
        let mut writer = store.async_blob_writer().await.unwrap();
        writer.write(b"hel").await.unwrap();
        writer.write(b"lo").await.unwrap();
        let expected = Digest::of(b"hello");
        let (digest, size) = writer.commit(Some(&expected), Some(5)).await.unwrap();
        assert_eq!((digest, size), (expected, 5));

        let mut writer = store.async_blob_writer().await.unwrap();
        writer.write(b"tampered").await.unwrap();
        assert!(writer.commit(Some(&Digest::of(b"x")), None).await.is_err());
        assert_eq!(tmp_files(&store), 0);
    }

    #[test]
    fn entries_carry_name_and_kind_annotations() {
        let (_dir, store) = new_store();
        let descriptor = manifest(&store, b"{}", &[b"layer"]);
        store.put_entry("app.bin", Kind::File, descriptor).unwrap();

        let raw: serde_json::Value = serde_json::from_slice(&store.index_bytes().unwrap()).unwrap();
        let annotations = &raw["manifests"][0]["annotations"];
        assert_eq!(annotations[ANN_REF_NAME], "app.bin");
        assert_eq!(annotations[ANN_KIND], "file");

        let entry = store.find("app.bin").unwrap().unwrap();
        assert_eq!(entry.kind, Kind::File);
    }

    #[test]
    fn putting_an_existing_name_replaces_the_entry() {
        let (_dir, store) = new_store();
        let first = manifest(&store, b"{}", &[b"one"]);
        let second = manifest(&store, b"{}", &[b"two"]);
        store.put_entry("thing", Kind::File, first).unwrap();
        store
            .put_entry("thing", Kind::File, second.clone())
            .unwrap();
        let entries = store.entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].descriptor.digest, second.digest);
    }

    #[test]
    fn an_entry_whose_manifest_is_absent_is_refused() {
        let (_dir, store) = new_store();
        let descriptor = Descriptor::new(MEDIA_OCI_MANIFEST, Digest::of(b"absent"), 6);
        assert!(matches!(
            store.put_entry("thing", Kind::File, descriptor),
            Err(Error::BlobNotFound(_))
        ));
    }

    #[test]
    fn unprintable_or_overlong_names_are_refused() {
        for bad in ["", "-x", "a b", "a\nb", "a\\b", "../x", &"a".repeat(600)] {
            assert!(validate_ref_name(bad).is_err(), "{bad:?}");
        }
        for good in [
            "a",
            "docker.io/library/busybox:1.36",
            "k0s-v1.31.2+k0s.0-amd64",
        ] {
            assert!(validate_ref_name(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn remove_collects_only_unshared_blobs() {
        let (_dir, store) = new_store();
        let a = manifest(&store, b"{}", &[b"shared", b"only-a"]);
        let b = manifest(&store, b"{}", &[b"shared", b"only-b"]);
        store.put_entry("a", Kind::File, a).unwrap();
        store.put_entry("b", Kind::File, b).unwrap();
        assert_eq!(store.blob_files().unwrap().len(), 6);

        let (removed, gc) = store.remove("a").unwrap();
        assert_eq!(removed, vec!["a".to_string()]);
        assert_eq!(gc.removed, 2);
        assert!(store.has_blob(&Digest::of(b"shared")));
        assert!(!store.has_blob(&Digest::of(b"only-a")));
        assert!(store.verify().unwrap().problems.is_empty());
    }

    #[test]
    fn remove_takes_the_signature_with_the_last_image_of_a_digest() {
        let (_dir, store) = new_store();
        let image = manifest(&store, b"{\"os\":\"linux\"}", &[b"layer"]);
        let mut signature = manifest(&store, b"{}", &[b"sig"]);
        signature
            .annotations
            .insert(ANN_SUBJECT.to_string(), image.digest.to_string());
        let sig_name = format!("example.test/app:sha256-{}.sig", image.digest.hex());
        store
            .put_entry("example.test/app:1", Kind::Image, image.clone())
            .unwrap();
        store
            .put_entry("example.test/app:2", Kind::Image, image)
            .unwrap();
        store
            .put_entry(&sig_name, Kind::Signature, signature)
            .unwrap();

        let (removed, _) = store.remove("example.test/app:1").unwrap();
        assert_eq!(removed.len(), 1);
        assert!(store.find(&sig_name).unwrap().is_some());

        let (removed, _) = store.remove("example.test/app:2").unwrap();
        assert_eq!(removed.len(), 2);
        assert!(store.entries().unwrap().is_empty());
        assert!(store.blob_files().unwrap().is_empty());
    }

    #[test]
    fn resolve_accepts_short_image_names_and_chart_names() {
        let (_dir, store) = new_store();
        let image = manifest(&store, b"{}", &[b"l"]);
        let chart = manifest(&store, b"{}", &[b"c"]);
        store
            .put_entry("docker.io/library/busybox:1.36", Kind::Image, image)
            .unwrap();
        store
            .put_entry("demo:1.0.0", Kind::Chart, chart.clone())
            .unwrap();

        assert_eq!(
            store.resolve("busybox:1.36").unwrap().name,
            "docker.io/library/busybox:1.36"
        );
        assert_eq!(store.resolve("demo").unwrap().name, "demo:1.0.0");
        assert_eq!(
            store.resolve("library/busybox:1.36").unwrap().name,
            "docker.io/library/busybox:1.36"
        );
        assert!(matches!(store.resolve("nope"), Err(Error::NotFound(_))));

        store.put_entry("demo:2.0.0", Kind::Chart, chart).unwrap();
        assert!(matches!(store.resolve("demo"), Err(Error::Ambiguous(_))));
    }

    #[test]
    fn verify_reports_corrupt_missing_and_unreferenced_blobs() {
        let (_dir, store) = new_store();
        let descriptor = manifest(&store, b"{}", &[b"good", b"to-corrupt", b"to-delete"]);
        store.put_entry("thing", Kind::File, descriptor).unwrap();
        store.put_bytes(b"orphan", None).unwrap();

        let clean = store.verify().unwrap();
        assert!(clean.problems.is_empty());
        assert_eq!(clean.unreferenced, 1);
        assert_eq!(clean.blobs, 6);

        fs::write(store.blob_path(&Digest::of(b"to-corrupt")), b"to-corrupX").unwrap();
        fs::remove_file(store.blob_path(&Digest::of(b"to-delete"))).unwrap();
        let report = store.verify().unwrap();
        assert_eq!(report.problems.len(), 2, "{:?}", report.problems);
        assert!(report.problems.iter().any(|p| p.contains("corrupt")));
        assert!(report.problems.iter().any(|p| p.contains("missing")));
    }

    #[test]
    fn a_filtered_index_needs_only_the_platforms_it_kept() {
        let (_dir, store) = new_store();
        let mut amd = manifest(
            &store,
            b"{\"os\":\"linux\",\"architecture\":\"amd64\"}",
            &[b"amd"],
        );
        amd.platform = Some(Platform::parse("linux/amd64").unwrap());
        let mut arm = Descriptor::new(MEDIA_OCI_MANIFEST, Digest::of(b"never fetched"), 13);
        arm.platform = Some(Platform::parse("linux/arm64").unwrap());
        let index = Index {
            manifests: vec![amd, arm],
            ..Index::empty()
        };
        let top = blob(
            &store,
            &serde_json::to_vec(&index).unwrap(),
            MEDIA_OCI_INDEX,
        );

        let complete = store
            .put_entry("example.test/app:all", Kind::Image, top.clone())
            .unwrap();
        assert!(!store.closure(&complete).is_complete());

        let mut filtered = top;
        filtered
            .annotations
            .insert(ANN_PLATFORMS.to_string(), "linux/amd64".to_string());
        let sparse = store
            .put_entry("example.test/app:amd", Kind::Image, filtered)
            .unwrap();
        assert!(store.closure(&sparse).is_complete());
        assert_eq!(store.platforms(&sparse), vec!["linux/amd64".to_string()]);
    }

    #[test]
    fn gc_clears_interrupted_writes() {
        let (_dir, store) = new_store();
        let tmp = store.root().join(TMP_DIR);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("stale"), b"partial download").unwrap();
        store.gc().unwrap();
        assert_eq!(tmp_files(&store), 0);
    }

    #[test]
    fn a_second_writer_waits_until_the_first_is_done() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("store");
        let (_store, first) =
            Store::open_locked(&root, || panic!("nothing else holds it")).unwrap();

        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let second_root = root.clone();
        let second = std::thread::spawn(move || {
            let (store, lock) =
                Store::open_locked(&second_root, || waiting_tx.send(()).unwrap()).unwrap();
            done_tx.send(()).unwrap();
            drop(lock);
            store
        });

        waiting_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "the second writer went ahead while the first held the lock"
        );
        drop(first);
        done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let store = second.join().unwrap();
        assert!(store.entries().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_the_writer_cannot_write_still_locks() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, store) = new_store();
        drop(store.lock(|| panic!("nothing else holds it")).unwrap());
        let path = store.root().join(LOCK_FILE);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let first = store.lock(|| panic!("nothing else holds it")).unwrap();
        let mut waited = false;
        let second = File::open(&path).unwrap();
        assert!(matches!(
            second.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(first);
        drop(store.lock(|| waited = true).unwrap());
        assert!(!waited);
    }

    #[test]
    fn an_open_store_can_be_locked_and_the_lock_file_stays() {
        let (_dir, store) = new_store();
        let lock = store.lock(|| panic!("nothing else holds it")).unwrap();
        store.gc().unwrap();
        drop(lock);
        assert!(store.root().join(LOCK_FILE).is_file());
        drop(store.lock(|| panic!("the lock was released")).unwrap());
    }

    #[test]
    fn readers_share_the_lock_and_a_writer_waits_for_them() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (_dir, store) = new_store();
        drop(store.lock(|| panic!("nothing else holds it")).unwrap());
        let first = store.read_lock(|| panic!("readers share")).unwrap();
        let second = store.read_lock(|| panic!("readers share")).unwrap();

        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let writer_store = store.clone();
        let writer = std::thread::spawn(move || {
            let lock = writer_store.lock(|| waiting_tx.send(()).unwrap()).unwrap();
            done_tx.send(()).unwrap();
            drop(lock);
        });
        waiting_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        drop(first);
        assert!(
            done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "the writer went ahead while a reader held the lock"
        );
        drop(second);
        done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        writer.join().unwrap();
    }

    #[test]
    fn a_reader_waits_for_a_writer() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (_dir, store) = new_store();
        let write = store.lock(|| panic!("nothing else holds it")).unwrap();
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let reader_store = store.clone();
        let reader = std::thread::spawn(move || {
            let lock = reader_store.read_lock(|| waiting_tx.send(()).unwrap());
            done_tx.send(lock.is_some()).unwrap();
        });
        waiting_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(done_rx.recv_timeout(Duration::from_millis(200)).is_err());
        drop(write);
        assert!(done_rx.recv_timeout(Duration::from_secs(10)).unwrap());
        reader.join().unwrap();
    }

    #[test]
    fn without_a_lock_file_a_reader_goes_ahead_and_writes_nothing() {
        let (_dir, store) = new_store();
        assert!(store
            .read_lock(|| panic!("there is nothing to wait for"))
            .is_none());
        assert!(!store.root().join(LOCK_FILE).exists());
    }
}
