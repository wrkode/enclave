//! Commands that change the store take its lock exclusively and run one after the other.
//! Commands that read many blobs take it shared: they run together, and never alongside a
//! command that changes the store. `list` takes no lock.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use enclave::store::Store;

fn enclave(store: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_enclave"));
    command
        .arg("--store")
        .arg(store)
        .env_remove("ENCLAVE_STORE");
    command
}

fn stored_names(store: &Path) -> Vec<String> {
    let mut names: Vec<String> = Store::open_existing(store)
        .unwrap()
        .entries()
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    names
}

// Starts a command and returns once it has said it is waiting for the lock, checking that it
// has not finished.
fn spawn_waiting(command: &mut Command) -> Child {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (lines_tx, lines_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if lines_tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let line = lines_rx.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(
        line.contains("waiting for another enclave command"),
        "{line}"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "the command did not wait"
    );
    child
}

#[test]
fn a_reading_command_waits_for_a_writer() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let (_held, lock) = Store::open_locked(&store, || panic!("nothing else holds it")).unwrap();
    let mut verify = spawn_waiting(enclave(&store).arg("verify"));
    drop(lock);
    assert!(verify.wait().unwrap().success());
}

#[test]
fn a_writer_waits_for_readers_and_readers_share() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, b"hello\n").unwrap();
    let added = enclave(&store)
        .args(["add", "file"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(added.status.success(), "{added:?}");

    let reader = Store::open_existing(&store)
        .unwrap()
        .read_lock(|| panic!("nothing else holds it"))
        .unwrap();
    let mut remove = spawn_waiting(enclave(&store).args(["remove", "notes.txt"]));
    let save = enclave(&store)
        .arg("save")
        .arg("--output")
        .arg(dir.path().join("store.tar.zst"))
        .output()
        .unwrap();
    assert!(save.status.success(), "save waited or failed: {save:?}");

    drop(reader);
    assert!(remove.wait().unwrap().success());
    assert!(stored_names(&store).is_empty());
}

#[test]
fn a_writer_waits_for_the_lock_and_list_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, b"hello\n").unwrap();

    let (_held, lock) = Store::open_locked(&store, || panic!("nothing else holds it")).unwrap();
    let mut writer = spawn_waiting(enclave(&store).args(["add", "file"]).arg(&file));
    let list = enclave(&store).arg("list").output().unwrap();
    assert!(list.status.success(), "list waited or failed: {list:?}");

    drop(lock);
    assert!(writer.wait().unwrap().success());
    assert_eq!(stored_names(&store), vec!["notes.txt".to_string()]);
}

#[test]
fn writers_started_together_all_keep_their_entries() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let names: Vec<String> = (0..8).map(|i| format!("file-{i}.txt")).collect();
    let writers: Vec<_> = names
        .iter()
        .map(|name| {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("content of {name}\n")).unwrap();
            enclave(&store)
                .args(["add", "file"])
                .arg(&path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut writer in writers {
        assert!(writer.wait().unwrap().success());
    }
    assert_eq!(stored_names(&store), names);
}
