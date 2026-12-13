//! Keeping only what a sync named: the rest of the store, and the blobs only it used, go.

mod common;

use std::collections::BTreeSet;

use common::*;
use enclave::manifest::SyncReport;

#[test]
fn only_what_the_sync_named_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let kept = put_image(&store, "docker.io/library/busybox:1.36", 41);
    let dropped = put_image(&store, "docker.io/library/busybox:1.35", 42);
    put_signature(&store, "docker.io/library/busybox", &kept.index.digest);
    put_signature(&store, "docker.io/library/busybox", &dropped.index.digest);
    let chart = put_chart(&store, &demo_chart("1.2.3"));
    let kept_blobs = manifest_blobs(&store, &kept.amd64);

    let report = SyncReport {
        added: vec![kept.name.clone()],
        present: vec![chart.name.clone()],
        failed: Vec::new(),
    };
    let (removed, gc) = store.retain(&report.named()).unwrap();

    assert!(removed.contains(&dropped.name));
    assert!(gc.removed > 0);
    let names: BTreeSet<String> = entry_digests(&store).into_keys().collect();
    assert!(names.contains(&kept.name));
    assert!(names.contains(&chart.name));
    assert!(!names.contains(&dropped.name));
    assert_eq!(
        store
            .list()
            .unwrap()
            .iter()
            .filter(|l| l.kind == enclave::store::Kind::Signature)
            .count(),
        1,
        "the dropped image's signature goes with it"
    );
    let blobs = blob_names(&store);
    assert!(kept_blobs.is_subset(&blobs));
    assert!(!blobs.contains(dropped.index.digest.hex()));
    assert_verified(&store);
}

#[test]
fn keeping_everything_removes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = new_store(dir.path(), "store");
    let image = put_image(&store, "registry.k8s.io/pause:3.10", 43);
    let before = blob_names(&store);

    let (removed, gc) = store.retain(&BTreeSet::from([image.name])).unwrap();

    assert!(removed.is_empty());
    assert_eq!(gc.removed, 0);
    assert_eq!(blob_names(&store), before);
}
