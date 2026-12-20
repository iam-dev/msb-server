use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use axum::http::StatusCode;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
    backup::{Backup, StepResult},
    params,
};
use serde_json::{Value, json};

use crate::{
    ApiError, Mode, Principal,
    audit::{self, AuditEvent, MAX_AUDIT_PAGE_SIZE},
    now, password,
    retention::RetentionOverrides,
    uuid,
};

const AUTH_MIGRATION: &str = include_str!("../migrations/auth-001.sql");
pub const DATABASE_NAME: &str = "control.sqlite3";
const FALLBACK_PREFIX: &str = "audit-fallback";
const CATALOG_MARKER: &str = ".msb-server-catalog";
const CATALOG_LOCK: &str = ".msb-server.lock";
const DAY_SECONDS: i64 = 86_400;

pub(crate) fn settings(db: &Connection) -> rusqlite::Result<Value> {
    let unexpected_id: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM resources WHERE kind='settings' AND id<>'default')",
        [],
        |row| row.get(0),
    )?;
    if unexpected_id {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let saved: Option<(i64, String, bool)> = db
        .query_row(
            "SELECT version,body,deleted FROM resources WHERE kind='settings' AND id='default'
             ORDER BY version DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((version, body, deleted)) = saved else {
        return Ok(json!({
            "id":"default", "version":0, "max_cpu":16, "max_memory_mb":32768,
            "max_sandboxes":16, "max_per_user":4, "max_disk_mb":262144
        }));
    };
    let settings: Value = serde_json::from_str(&body).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(error))
    })?;
    if deleted
        || version <= 0
        || settings["id"] != "default"
        || settings["version"].as_i64() != Some(version)
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(settings)
}

fn prune_audit(
    tx: &Transaction<'_>,
    general_before: i64,
    gateway_before: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM audit_events WHERE
         (action = 'gateway.call' AND time < ?1) OR (action <> 'gateway.call' AND time < ?2)",
        params![gateway_before, general_before],
    )?;
    if tx.table_exists(None, "refusals")? {
        tx.execute("DELETE FROM refusals WHERE time < ?", [general_before])?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct Store(Arc<Inner>);

struct Inner {
    connection: Mutex<Connection>,
    path: PathBuf,
    fallback: PathBuf,
    catalog_lease: OnceLock<File>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>, mode: Mode) -> Result<Self> {
        let path = path.as_ref();
        create_data_dir(parent_dir(path))?;
        secure_open(path)?;
        let mut connection =
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        configure(&connection)?;
        migrate(&mut connection, mode)?;
        let _: String = connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        let fallback = path.with_extension(FALLBACK_PREFIX);
        create_data_dir(&fallback)?;
        Ok(Self(Arc::new(Inner {
            connection: Mutex::new(connection),
            path: path.into(),
            fallback,
            catalog_lease: OnceLock::new(),
        })))
    }

    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// Claim the isolated team catalog before handing its path to the runtime.
    /// All clones of the store, including the reconciler, retain the lease.
    pub fn bind_server_catalog(&self, home: impl AsRef<Path>) -> Result<PathBuf> {
        let home = home.as_ref();
        if self.read(check_catalog_binding)?.is_none() {
            create_data_dir(home)?;
        }
        let home = home
            .canonicalize()
            .context("opening the server runtime home")?;
        let lock_path = home.join(CATALOG_LOCK);
        require_regular_file(&lock_path)?;
        let lease = secure_open(&lock_path)?;
        lease.try_lock().context("runtime catalog is in use")?;
        self.write(|tx| -> Result<()> {
            let expected = check_catalog_binding(tx)?;
            let marker_path = home.join(CATALOG_MARKER);
            require_regular_file(&marker_path)?;
            let marker = match fs::read_to_string(&marker_path) {
                Ok(contents) => Some(
                    serde_json::from_str::<CatalogMarker>(&contents)
                        .context("invalid runtime catalog marker")?,
                ),
                Err(error) if error.kind() == ErrorKind::NotFound => None,
                Err(error) => return Err(error).context("reading runtime catalog marker"),
            };
            if let Some(expected) = expected {
                ensure!(
                    marker.is_some_and(|marker| marker.identity == expected),
                    "database belongs to a different runtime catalog"
                );
                return Ok(());
            }
            let claimant: String =
                tx.query_row("SELECT id FROM instance WHERE singleton = 1", [], |row| {
                    row.get(0)
                })?;
            let identity = if let Some(marker) = marker {
                ensure!(
                    marker.claimant == claimant,
                    "runtime catalog belongs to another database"
                );
                marker.identity
            } else {
                // Save the claimant before committing SQLite so an interrupted first
                // claim can be retried by the original database only.
                let marker = CatalogMarker {
                    identity: uuid(),
                    claimant,
                };
                let mut staging = tempfile::NamedTempFile::new_in(&home)?;
                serde_json::to_writer(&mut staging, &marker)?;
                staging.as_file().sync_all()?;
                staging.persist_noclobber(marker_path)?;
                sync_dir(&home)?;
                marker.identity
            };
            uuid::Uuid::parse_str(&identity).context("invalid runtime catalog identity")?;
            if runtime_binding(tx)?.is_none() {
                write_runtime_binding(tx, false)?;
            }
            write_catalog_binding(tx, &identity)
        })?;
        self.0
            .catalog_lease
            .set(lease)
            .map_err(|_| anyhow::anyhow!("runtime catalog already open"))?;
        Ok(home)
    }

    pub fn read<T, E>(&self, read: impl FnOnce(&Connection) -> Result<T, E>) -> Result<T, E>
    where
        E: From<rusqlite::Error>,
    {
        let connection = self
            .0
            .connection
            .lock()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        read(&connection)
    }

    pub fn write<T, E>(&self, write: impl FnOnce(&Transaction<'_>) -> Result<T, E>) -> Result<T, E>
    where
        E: From<rusqlite::Error>,
    {
        let mut connection = self
            .0
            .connection
            .lock()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = write(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    pub(crate) fn instance_id(&self) -> rusqlite::Result<String> {
        self.read(|db| {
            db.query_row("SELECT id FROM instance WHERE singleton = 1", [], |row| {
                row.get(0)
            })
        })
    }

    pub fn generation(&self) -> rusqlite::Result<i64> {
        self.read(generation)
    }

    pub fn needs_restore_reconciliation(&self) -> rusqlite::Result<bool> {
        self.read(|db| {
            db.query_row(
                "SELECT restore_pending FROM instance WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
        })
    }

    pub fn finish_restore_reconciliation(&self) -> rusqlite::Result<()> {
        self.write(|tx| {
            tx.execute(
                "UPDATE instance SET restore_pending = 0 WHERE singleton = 1",
                [],
            )?;
            Ok(())
        })
    }

    pub fn lookup_principal(&self, user_id: &str) -> rusqlite::Result<Option<Principal>> {
        self.read(|db| lookup_principal(db, user_id))
    }

    pub fn init_admin(&self, username: &str, input: &str, reset: bool) -> Result<()> {
        password::validate_username(username).map_err(anyhow::Error::msg)?;
        password::validate_password(input).map_err(anyhow::Error::msg)?;
        let password_hash = password::hash(input)?;
        self.write(|tx| {
            let mode: String =
                tx.query_row("SELECT mode FROM instance WHERE singleton = 1", [], |row| {
                    row.get(0)
                })?;
            ensure!(
                mode == Mode::Server.as_str(),
                "admin accounts are only available in server mode"
            );
            let user_id = if reset {
                let user_id = tx
                    .query_row(
                        "SELECT id FROM users WHERE username = ?1 AND admin = 1",
                        [username],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
                    .context("no administrator with that username")?;
                tx.execute(
                    "UPDATE users SET password_hash = ?1, active = 1 WHERE id = ?2",
                    params![password_hash, user_id],
                )?;
                revoke_account_credentials(tx, &user_id)?;
                user_id
            } else {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE admin = 1)",
                    [],
                    |row| row.get(0),
                )?;
                ensure!(
                    !exists,
                    "an administrator already exists; use --reset to recover its login"
                );
                let user_id = uuid();
                tx.execute(
                    "INSERT INTO users (id,username,password_hash,admin,active,created_at)
                    VALUES (?1,?2,?3,1,1,?4)",
                    params![user_id, username, password_hash, now()],
                )?;
                user_id
            };
            let action = if reset {
                "admin.reset"
            } else {
                "admin.initialize"
            };
            audit::record(
                tx,
                &AuditEvent::new("host", action, &user_id, "allow", "host_admin_command"),
            )?;
            Ok(())
        })
    }

    pub fn audit(&self, event: &AuditEvent) -> rusqlite::Result<()> {
        self.write(|tx| audit::record(tx, event))
    }

    pub fn audit_events(&self) -> rusqlite::Result<Vec<AuditEvent>> {
        self.read(|db| load_audit_events(db, None, None, MAX_AUDIT_PAGE_SIZE))
    }

    pub(crate) fn audit_event_page(
        &self,
        search: Option<&str>,
        before: Option<&str>,
        limit: usize,
        check_access: impl FnOnce(&Transaction<'_>) -> Result<(), ApiError>,
    ) -> Result<Option<Vec<AuditEvent>>, ApiError> {
        let mut db = readonly(self.path()).map_err(|error| {
            tracing::error!(%error, "audit database open failed");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Audit query failed")
        })?;
        // Check access, look up the cursor and read the page from one SQLite snapshot.
        let tx = db.transaction()?;
        check_access(&tx)?;
        let Some(before) = before else {
            return Ok(Some(load_audit_events(&tx, search, None, limit)?));
        };
        let cursor = tx
            .query_row(
                "SELECT time,sequence FROM audit_events WHERE event_id = ?1",
                [before],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        Ok(Some(load_audit_events(&tx, search, Some(cursor), limit)?))
    }

    /// Use after a safety action has succeeded. Audit failures never undo that action.
    pub fn audit_safety(&self, event: &AuditEvent) {
        if self.audit(event).is_ok() {
            return;
        }
        if let Err(error) = self.spool_event(event) {
            tracing::error!(audit_id = event.id, %error, "unable to persist safety event to fallback log");
            match serde_json::to_string(event) {
                Ok(event) => eprintln!("safety audit event: {event}"),
                Err(error) => tracing::error!(%error, "unable to encode safety audit event"),
            }
        }
    }

    fn spool_event(&self, event: &AuditEvent) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.0.fallback)?;
        serde_json::to_writer(&mut file, event)?;
        file.write_all(b"\n")?;
        file.as_file().sync_all()?;
        let path = self.0.fallback.join(format!("{}.json", event.id));
        match file.persist_noclobber(path) {
            Ok(_) => sync_dir(&self.0.fallback)?,
            Err(error) if error.error.kind() == ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub fn retry_fallback(&self) -> Result<usize> {
        let mut count = 0;
        for entry in fs::read_dir(&self.0.fallback)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let event: AuditEvent = serde_json::from_reader(file)?;
            self.audit(&event)?;
            match fs::remove_file(path) {
                Ok(()) => count += 1,
                Err(error) if error.kind() == ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(count)
    }

    pub fn prune_audit(&self, general_days: u32, gateway_days: u32) -> rusqlite::Result<()> {
        self.write(|tx| {
            let as_of = now();
            prune_audit(
                tx,
                as_of - i64::from(general_days) * DAY_SECONDS,
                as_of - i64::from(gateway_days) * DAY_SECONDS,
            )
        })
    }

    pub(crate) fn prune_retained_audit(
        &self,
        as_of: i64,
        overrides: RetentionOverrides,
    ) -> Result<()> {
        self.write(|tx| {
            let saved = settings(tx).context("read saved settings")?;
            let (general_days, gateway_days) = overrides
                .effective_days(&saved)
                .context("read effective audit retention windows")?;
            let general_before = as_of - i64::from(general_days) * DAY_SECONDS;
            let gateway_before = as_of - i64::from(gateway_days) * DAY_SECONDS;
            prune_audit(tx, general_before, gateway_before)?;
            tx.execute(
                "DELETE FROM gateway_calls WHERE started < ? AND outcome <> 'pending'",
                [gateway_before],
            )?;
            Ok(())
        })
    }

    pub fn backup(&self, destination: impl AsRef<Path>) -> Result<()> {
        backup(self.path(), destination)
    }

    pub fn restore(path: impl AsRef<Path>, snapshot: impl AsRef<Path>, mode: Mode) -> Result<()> {
        let path = path.as_ref();
        let snapshot = snapshot.as_ref();
        let _lease = InstanceLease::acquire(path)?;
        let _admin_lease = InstanceLease::acquire_admin(path)?;
        ensure!(
            path.canonicalize().ok().as_ref() != Some(&snapshot.canonicalize()?),
            "restore source must be a separate backup file"
        );
        let source = readonly(snapshot)?;
        let staging = tempfile::NamedTempFile::new_in(parent_dir(path))?;
        let mut prepared = Connection::open(staging.path())?;
        configure(&prepared)?;
        copy_database(&source, &mut prepared)?;
        let integrity: String = prepared.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        ensure!(
            integrity == "ok",
            "backup did not pass SQLite's consistency check"
        );
        let (snapshot_id, snapshot_mode): (String, String) = prepared.query_row(
            "SELECT id, mode FROM instance WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        ensure!(
            snapshot_mode == mode.as_str(),
            "backup belongs to {snapshot_mode} mode"
        );
        migrate(&mut prepared, mode)?;
        let snapshot_binding =
            runtime_binding(&prepared).context("checking backup runtime binding")?;
        let snapshot_catalog = catalog_binding(&prepared)?;
        ensure!(
            snapshot_catalog.is_none() || (mode == Mode::Server && snapshot_binding == Some(false)),
            "backup runtime catalog requires a live server binding"
        );
        let (instance_id, previous_generation, original) = if path.exists() {
            let original = readonly(path)?;
            let (id, original_mode, generation): (String, String, i64) = original.query_row(
                "SELECT id, mode, credential_generation FROM instance WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            ensure!(
                original_mode == mode.as_str(),
                "destination belongs to {original_mode} mode"
            );
            let original_binding =
                runtime_binding(&original).context("checking destination runtime binding")?;
            if let Some(binding) = original_binding {
                if let Some(snapshot_binding) = snapshot_binding {
                    ensure!(
                        snapshot_binding == binding,
                        "backup and destination use different runtime bindings (demo and live)"
                    );
                } else {
                    // Snapshots from before the first service run do not have a binding.
                    write_runtime_binding(&prepared, binding)?;
                }
            }
            let original_catalog = catalog_binding(&original)?;
            ensure!(
                original_catalog.is_none()
                    || (mode == Mode::Server && original_binding == Some(false)),
                "destination runtime catalog requires a live server binding"
            );
            match (original_catalog, snapshot_catalog.as_deref()) {
                (Some(original), Some(snapshot)) => ensure!(
                    original == snapshot,
                    "backup and destination use different runtime catalogs"
                ),
                (Some(original), None) => {
                    ensure!(
                        id == snapshot_id || !has_sandbox_records(&prepared)?,
                        "backup has sandbox records from an unverified runtime catalog"
                    );
                    write_catalog_binding(&prepared, &original)?;
                }
                (None, Some(_)) => ensure!(
                    id == snapshot_id || !has_sandbox_records(&original)?,
                    "destination has sandbox records from an unverified runtime catalog"
                ),
                (None, None) => (),
            }
            (id, generation, Some(original))
        } else {
            (uuid(), 0, None)
        };
        let accounts = original.as_ref().filter(|_| mode == Mode::Server);
        update_restored(&mut prepared, &instance_id, previous_generation, accounts)?;
        drop(original);
        secure_open(path)?;
        let mut destination = Connection::open(path)?;
        configure(&destination)?;
        copy_database(&prepared, &mut destination)?;
        Ok(())
    }
}

fn load_audit_events(
    db: &Connection,
    search: Option<&str>,
    cursor: Option<(i64, i64)>,
    limit: usize,
) -> rusqlite::Result<Vec<AuditEvent>> {
    let bound = if cursor.is_some() {
        "WHERE (time, sequence) < (?1, ?2)"
    } else {
        ""
    };
    let mut statement = db.prepare(&format!(
        "SELECT event_id,time,actor,action,target,outcome,reason,versions
         FROM audit_events {bound} ORDER BY time DESC, sequence DESC"
    ))?;
    let mut rows = match cursor {
        Some((time, sequence)) => statement.query(params![time, sequence])?,
        None => statement.query([])?,
    };
    let mut events = Vec::new();
    while events.len() < limit {
        let Some(row) = rows.next()? else {
            break;
        };
        if let Some(search) = search
            && !AuditEvent::row_matches(row, search)?
        {
            continue;
        }
        events.push(AuditEvent::from_row(row)?);
    }
    Ok(events)
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn runtime_binding(db: &Connection) -> Result<Option<bool>> {
    let object_type: Option<String> = db
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name = 'runtime_binding' COLLATE NOCASE",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(object_type) = object_type else {
        return Ok(None);
    };
    ensure!(object_type == "table", "runtime binding must be a table");
    let demo: i64 = db.query_row(
        "SELECT demo FROM runtime_binding WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    ensure!(matches!(demo, 0 | 1), "invalid runtime binding value");
    Ok(Some(demo == 1))
}

fn write_runtime_binding(db: &Connection, demo: bool) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE runtime_binding (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        demo INTEGER NOT NULL CHECK (demo IN (0, 1))
    )",
    )?;
    db.execute("INSERT INTO runtime_binding VALUES (1, ?1)", [demo])?;
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CatalogMarker {
    identity: String,
    claimant: String,
}

fn catalog_binding(db: &Connection) -> Result<Option<String>> {
    if !db.table_exists(None, "runtime_catalog_binding")? {
        return Ok(None);
    }
    let identity: String = db.query_row(
        "SELECT identity FROM runtime_catalog_binding WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    uuid::Uuid::parse_str(&identity).context("invalid database runtime catalog identity")?;
    Ok(Some(identity))
}

fn write_catalog_binding(db: &Connection, identity: &str) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE runtime_catalog_binding (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        identity TEXT NOT NULL
    )",
    )?;
    db.execute(
        "INSERT INTO runtime_catalog_binding VALUES (1, ?1)",
        [identity],
    )?;
    Ok(())
}

fn has_sandbox_records(db: &Connection) -> rusqlite::Result<bool> {
    if !db.table_exists(None, "instances")? {
        return Ok(false);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM instances)", [], |row| {
        row.get(0)
    })
}

fn check_catalog_binding(db: &Connection) -> Result<Option<String>> {
    let mode: String =
        db.query_row("SELECT mode FROM instance WHERE singleton = 1", [], |row| {
            row.get(0)
        })?;
    ensure!(
        mode == Mode::Server.as_str(),
        "a catalog lease requires server mode"
    );
    ensure!(
        runtime_binding(db)? != Some(true),
        "use separate data directories for demo and live runtimes"
    );
    let binding = catalog_binding(db)?;
    ensure!(
        binding.is_some() || !has_sandbox_records(db)?,
        "cannot establish the runtime catalog for legacy sandbox records"
    );
    Ok(binding)
}

fn require_regular_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(metadata.is_file(), "invalid runtime catalog file"),
        Err(error) if error.kind() == ErrorKind::NotFound => (),
        Err(error) => return Err(error).context("checking runtime catalog file"),
    }
    Ok(())
}

fn update_restored(
    db: &mut Connection,
    instance_id: &str,
    minimum: i64,
    original: Option<&Connection>,
) -> Result<()> {
    let next = generation(db)?
        .max(minimum)
        .checked_add(1)
        .context("credential generation exhausted")?;
    let tx = db.transaction()?;
    tx.execute(
        "UPDATE instance SET id = ?1, credential_generation = ?2, restore_pending = 1 WHERE singleton = 1",
        params![instance_id, next],
    )?;
    tx.execute("DELETE FROM sessions", [])?;
    tx.execute("DELETE FROM api_tokens", [])?;
    if let Some(original) = original {
        let accounts = original.unchecked_transaction()?;
        preserve_accounts(&tx, &accounts)?;
    }
    audit::record(
        &tx,
        &AuditEvent::new(
            "host",
            "store.restore",
            "database",
            "allow",
            "credentials_invalidated",
        ),
    )?;
    tx.commit()?;
    Ok(())
}

fn preserve_accounts(tx: &Transaction<'_>, original: &Connection) -> Result<()> {
    // Opening the database can precede init-admin. With no identity history
    // this is a fresh destination, even if its schema is already on disk.
    if !original.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |row| {
        row.get::<_, bool>(0)
    })? {
        return Ok(());
    }
    // Keep references to snapshot-only users valid while removing their access.
    tx.execute(
        "UPDATE users SET password_hash = NULL, admin = 0, active = 0",
        [],
    )?;
    let mut users = original
        .prepare("SELECT id, username, password_hash, admin, active, created_at FROM users")?;
    let mut users = users.query([])?;
    // A name collision must favor the current account without reusing the old ID.
    // The colon makes the archived name unavailable to the login and create APIs.
    let mut archive = tx.prepare(
        "UPDATE users SET username = ':restored:' || id WHERE username = ?1 AND id <> ?2",
    )?;
    let mut replace = tx.prepare(
        "INSERT INTO users (id, username, password_hash, admin, active, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET username = excluded.username,
            password_hash = excluded.password_hash, admin = excluded.admin,
            active = excluded.active, created_at = excluded.created_at
         WHERE users.username COLLATE BINARY = excluded.username
            OR excluded.username = ':restored:' || excluded.id",
    )?;
    while let Some(user) = users.next()? {
        let id: String = user.get(0)?;
        let username: String = user.get(1)?;
        archive.execute(params![username, id])?;
        let count = replace.execute(params![
            id,
            username,
            user.get::<_, Option<String>>(2)?,
            user.get::<_, bool>(3)?,
            user.get::<_, bool>(4)?,
            user.get::<_, i64>(5)?,
        ])?;
        ensure!(
            count == 1,
            "backup and destination disagree on an account identity"
        );
    }

    let mut members = tx.prepare("SELECT group_id, user_id FROM group_members")?;
    let members = members
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut current =
        original.prepare("SELECT 1 FROM group_members WHERE group_id = ?1 AND user_id = ?2")?;
    let mut remove =
        tx.prepare("DELETE FROM group_members WHERE group_id = ?1 AND user_id = ?2")?;
    for (group_id, user_id) in members {
        if !current.exists(params![group_id, user_id])? {
            remove.execute(params![group_id, user_id])?;
        }
    }
    Ok(())
}

pub fn backup(source: impl AsRef<Path>, destination: impl AsRef<Path>) -> Result<()> {
    let source = readonly(source.as_ref())?;
    let destination = destination.as_ref();
    let staging = tempfile::NamedTempFile::new_in(parent_dir(destination))?;
    {
        let mut prepared = Connection::open(staging.path())?;
        copy_database(&source, &mut prepared)?;
        let _: String = prepared.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
    }
    staging.as_file().sync_all()?;
    staging
        .persist_noclobber(destination)
        .with_context(|| format!("creating backup {}", destination.display()))?;
    sync_dir(parent_dir(destination))?;
    Ok(())
}

pub fn generation(connection: &Connection) -> rusqlite::Result<i64> {
    connection.query_row(
        "SELECT credential_generation FROM instance WHERE singleton = 1",
        [],
        |row| row.get(0),
    )
}

pub fn lookup_principal(db: &Connection, user_id: &str) -> rusqlite::Result<Option<Principal>> {
    let Some((username, admin)) = db
        .query_row(
            "SELECT username, admin FROM users WHERE id = ?1 AND active = 1",
            [user_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let mut statement =
        db.prepare("SELECT group_id FROM group_members WHERE user_id = ?1 ORDER BY group_id")?;
    let groups = statement
        .query_map([user_id], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(Principal {
        id: user_id.to_owned(),
        username,
        admin,
        groups,
    }))
}

pub(crate) fn revoke_account_credentials(
    tx: &Transaction<'_>,
    user_id: &str,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM sessions WHERE user_id = ?1", [user_id])?;
    tx.execute(
        "UPDATE api_tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
        params![now(), user_id],
    )?;
    Ok(())
}

fn migrate(db: &mut Connection, mode: Mode) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
        component TEXT NOT NULL,
        version INTEGER NOT NULL,
        PRIMARY KEY (component, version)
    ) STRICT;",
    )?;
    let version: Option<i64> = tx.query_row(
        "SELECT max(version) FROM schema_migrations WHERE component = 'auth'",
        [],
        |row| row.get(0),
    )?;
    match version {
        None => {
            tx.execute_batch(AUTH_MIGRATION)?;
            tx.execute(
                "INSERT INTO schema_migrations (component,version) VALUES ('auth',1)",
                [],
            )?;
            tx.execute(
                "INSERT INTO instance (singleton,id,mode,credential_generation) VALUES (1,?1,?2,1)",
                params![uuid(), mode.as_str()],
            )?;
            if mode == Mode::Local {
                tx.execute("INSERT INTO users (id,username,admin,active,created_at) VALUES ('local','local',1,1,?1)", [now()])?;
            }
        }
        Some(1) => (),
        Some(version) => {
            bail!("database auth schema version {version} is newer than this server supports")
        }
    }
    let actual_mode: String =
        tx.query_row("SELECT mode FROM instance WHERE singleton = 1", [], |row| {
            row.get(0)
        })?;
    ensure!(
        actual_mode == mode.as_str(),
        "database belongs to {actual_mode} mode; choose a different data directory"
    );
    tx.commit()?;
    Ok(())
}

fn configure(connection: &Connection) -> rusqlite::Result<()> {
    connection.busy_timeout(Duration::from_secs(3))?;
    connection.execute_batch("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF;")
}

fn readonly(path: &Path) -> Result<Connection> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {}", path.display()))?;
    configure(&connection)?;
    Ok(connection)
}

fn copy_database(source: &Connection, destination: &mut Connection) -> Result<()> {
    let backup = Backup::new(source, destination)?;
    let started = std::time::Instant::now();
    loop {
        match backup.step(128)? {
            StepResult::Done => return Ok(()),
            StepResult::More => (),
            StepResult::Busy | StepResult::Locked => std::thread::sleep(Duration::from_millis(25)),
            _ => bail!("unexpected SQLite backup state"),
        }
        ensure!(
            started.elapsed() < Duration::from_secs(30),
            "database copy did not finish in 30 seconds"
        );
    }
}

pub struct InstanceLease {
    _file: File,
}

impl InstanceLease {
    pub fn acquire(path: impl AsRef<Path>) -> Result<Self> {
        Self::acquire_at(path.as_ref(), "lock")
    }

    pub fn acquire_admin(path: impl AsRef<Path>) -> Result<Self> {
        Self::acquire_at(path.as_ref(), "admin.lock")
    }

    fn acquire_at(path: &Path, extension: &str) -> Result<Self> {
        create_data_dir(parent_dir(path))?;
        let lease = secure_open(&path.with_extension(extension))?;
        lease
            .try_lock()
            .with_context(|| format!("database {} is in use", path.display()))?;
        Ok(Self { _file: lease })
    }
}

pub fn create_data_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn secure_open(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn stop_owned(tx: &Transaction<'_>, user: &str) -> rusqlite::Result<Vec<String>> {
    tx.prepare("UPDATE instances SET body=json_set(body,'$.state','stopping')
                WHERE json_extract(body,'$.owner')=? AND json_extract(body,'$.state') IN ('starting','running')
                RETURNING id")?.query_map([user],|row|row.get(0))?.collect()
}
