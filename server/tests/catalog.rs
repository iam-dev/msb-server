use std::path::Path;

use msb_server::{Mode, store::Store};

fn open(root: &Path, name: &str) -> Store {
    Store::open(root.join(name).join("control.sqlite3"), Mode::Server).unwrap()
}

#[test]
fn a_database_cannot_reopen_against_a_different_catalog() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("runtime");
    let store = open(root.path(), "server");
    assert_eq!(
        store.bind_server_catalog(&home).unwrap(),
        home.canonicalize().unwrap()
    );
    drop(store);

    let store = open(root.path(), "server");
    assert!(
        store
            .bind_server_catalog(root.path().join("other-runtime"))
            .is_err()
    );
    assert!(store.bind_server_catalog(&home).is_ok());
}

#[test]
fn a_catalog_rejects_other_databases_during_and_after_a_lease() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("runtime");
    let owner = open(root.path(), "owner");
    let reconciler_store = owner.clone();
    owner.bind_server_catalog(&home).unwrap();
    drop(owner);

    let stranger = open(root.path(), "stranger");
    let active = stranger.bind_server_catalog(&home).unwrap_err();
    assert!(active.to_string().contains("in use"), "{active}");
    drop(reconciler_store);
    let released = stranger.bind_server_catalog(&home).unwrap_err();
    assert!(
        released.to_string().contains("another database"),
        "{released}"
    );

    open(root.path(), "owner")
        .bind_server_catalog(&home)
        .unwrap();
}

#[test]
fn a_restored_database_reopens_only_the_backed_up_catalog() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("runtime");
    let source = open(root.path(), "original");
    source.bind_server_catalog(&home).unwrap();
    let snapshot = root.path().join("backup.sqlite3");
    source.backup(&snapshot).unwrap();

    let restored_path = root.path().join("restored").join("control.sqlite3");
    Store::restore(&restored_path, &snapshot, Mode::Server).unwrap();
    let restored = open(root.path(), "restored");
    assert!(restored.bind_server_catalog(&home).is_err());
    assert!(
        restored
            .bind_server_catalog(root.path().join("other-runtime"))
            .is_err()
    );
    drop(source);
    restored.bind_server_catalog(&home).unwrap();
    assert!(restored.needs_restore_reconciliation().unwrap());
}

#[test]
fn restoring_a_different_catalog_preserves_the_destination() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("runtime");
    let source = open(root.path(), "source");
    source
        .bind_server_catalog(root.path().join("source-runtime"))
        .unwrap();
    let snapshot = root.path().join("backup.sqlite3");
    source.backup(&snapshot).unwrap();
    let destination = open(root.path(), "destination");
    destination.bind_server_catalog(&home).unwrap();
    let path = destination.path().to_owned();
    let generation = destination.generation().unwrap();
    drop(destination);

    assert!(Store::restore(&path, &snapshot, Mode::Server).is_err());
    let destination = open(root.path(), "destination");
    assert_eq!(destination.generation().unwrap(), generation);
    destination.bind_server_catalog(&home).unwrap();
}

#[test]
fn a_snapshot_from_before_binding_preserves_the_destination_catalog() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("runtime");
    let source = open(root.path(), "source");
    let snapshot = root.path().join("backup.sqlite3");
    source.backup(&snapshot).unwrap();
    let destination = open(root.path(), "destination");
    destination.bind_server_catalog(&home).unwrap();
    let path = destination.path().to_owned();
    drop(destination);

    Store::restore(path, &snapshot, Mode::Server).unwrap();
    let reopened = open(root.path(), "destination");
    assert!(
        reopened
            .bind_server_catalog(root.path().join("other-runtime"))
            .is_err()
    );
    reopened.bind_server_catalog(&home).unwrap();
}

#[test]
fn legacy_sandbox_records_cannot_be_reconciled_against_an_unverified_home() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("runtime");
    let legacy = open(root.path(), "server");
    legacy
        .write::<_, rusqlite::Error>(|db| {
            db.execute_batch(
        "CREATE TABLE runtime_binding (singleton INTEGER PRIMARY KEY, demo INTEGER NOT NULL);
         INSERT INTO runtime_binding VALUES (1, 0);
         CREATE TABLE instances (id TEXT PRIMARY KEY, body TEXT NOT NULL);
         INSERT INTO instances VALUES ('running', '{\"state\":\"running\"}');",
    )
        })
        .unwrap();

    let error = legacy.bind_server_catalog(&home).unwrap_err();
    assert!(error.to_string().contains("legacy"), "{error}");
    assert!(!home.exists());
}

#[cfg(feature = "sdk")]
#[test]
fn live_server_rejects_a_mismatched_home_before_opening_the_sdk_catalog() {
    let root = tempfile::tempdir().unwrap();
    let original = open(root.path(), "server");
    original
        .bind_server_catalog(root.path().join("runtime"))
        .unwrap();
    drop(original);
    let other = root.path().join("other-runtime");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("config.json"), "not JSON").unwrap();

    let result = std::process::Command::new(env!("CARGO_BIN_EXE_msb-server"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(root.path().join("server"))
        .arg("--runtime-home")
        .arg(&other)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains("database belongs to a different runtime catalog"),
        "{error}"
    );
    assert!(!other.join("db").exists());
}
