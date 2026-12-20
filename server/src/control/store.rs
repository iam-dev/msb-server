//! Versioned control-plane records. All admission reads share the writer's transaction.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) const OVERVIEW_REFUSALS: &str = "((action = 'gateway.refuse' AND outcome = 'deny')
    OR (action = 'sandbox.start' AND outcome = 'denied'))";

pub fn migrate(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS resources(
 kind TEXT NOT NULL,id TEXT NOT NULL,version INTEGER NOT NULL,body TEXT NOT NULL,
 sealed TEXT, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(kind,id,version));
 CREATE TABLE IF NOT EXISTS network_epoch(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL);
 INSERT OR IGNORE INTO network_epoch VALUES(1,0);
 CREATE TABLE IF NOT EXISTS instances(id TEXT PRIMARY KEY, body TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS refusals(actor TEXT,reason TEXT,time INTEGER);
 CREATE INDEX IF NOT EXISTS gateway_refusal_history ON audit_events (target,actor,time DESC,sequence DESC)
 WHERE action='gateway.refuse' AND outcome='deny';",
    )?;
    db.execute_batch(&format!(
        "CREATE INDEX IF NOT EXISTS overview_refusals_time
             ON audit_events(time DESC, sequence DESC) WHERE {OVERVIEW_REFUSALS};
         CREATE INDEX IF NOT EXISTS overview_refusals_actor
             ON audit_events(actor, time DESC, sequence DESC) WHERE {OVERVIEW_REFUSALS};"
    ))?;
    Ok(())
}
pub fn epoch(db: &Connection) -> Result<u64> {
    Ok(db.query_row(
        "SELECT version FROM network_epoch WHERE singleton=1",
        [],
        |row| row.get(0),
    )?)
}
pub fn records(db: &Connection, kind: &str) -> Result<Vec<Value>> {
    let mut s=db.prepare("SELECT body FROM resources r WHERE kind=? AND deleted=0 AND version=(SELECT max(version) FROM resources WHERE kind=r.kind AND id=r.id) ORDER BY rowid")?;
    s.query_map([kind], |r| r.get::<_, String>(0))?
        .map(|x| decode(x?))
        .collect()
}
pub fn history(db: &Connection, kind: &str, id: &str) -> Result<Vec<Value>> {
    let mut s = db.prepare(
        "SELECT body FROM resources WHERE kind=? AND id=? AND deleted=0 ORDER BY version DESC",
    )?;
    s.query_map([kind, id], |r| r.get::<_, String>(0))?
        .map(|x| decode(x?))
        .collect()
}
fn decode(s: String) -> Result<Value> {
    serde_json::from_str(&s).map_err(|_| Fault::internal())
}
pub fn get(db: &Connection, kind: &str, id: &str) -> Result<Value> {
    let (data,deleted):(String,bool)=db.query_row("SELECT body,deleted FROM resources WHERE kind=? AND id=? ORDER BY version DESC LIMIT 1",[kind,id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or_else(Fault::missing)?;
    if deleted {
        return Err(Fault::missing());
    }
    decode(data)
}
pub fn settings(db: &Connection) -> Result<Value> {
    Ok(records(db,"settings")?.pop().unwrap_or_else(||json!({"id":"default","version":0,"max_cpu":16,"max_memory_mb":32768,"max_sandboxes":16,"max_per_user":4,"max_disk_mb":262144})))
}
pub fn boxes(db: &Connection) -> Result<Vec<Value>> {
    let mut s = db.prepare("SELECT body FROM instances ORDER BY rowid DESC")?;
    s.query_map([], |r| r.get::<_, String>(0))?
        .map(|x| decode(x?))
        .collect()
}
pub fn sandbox(db: &Connection, id: &str) -> Result<Value> {
    decode(
        db.query_row("SELECT body FROM instances WHERE id=?", [id], |r| r.get(0))
            .optional()?
            .ok_or_else(Fault::missing)?,
    )
}
pub fn save(db: &Connection, v: &Value) -> Result<()> {
    // Lifecycle operations can save an older row after awaiting the runtime.
    db.execute(
        "INSERT INTO instances VALUES(?,?) ON CONFLICT(id) DO UPDATE SET body=CASE
         WHEN json_type(instances.body, '$.last_admin_access') IS NOT NULL
         THEN json_set(excluded.body, '$.last_admin_access', instances.body -> '$.last_admin_access')
         ELSE excluded.body END",
        params![v["id"].as_str(), v.to_string()],
    )?;
    Ok(())
}
pub fn append(
    db: &Connection,
    kind: &str,
    v: &Value,
    sealed: Option<String>,
    deleted: bool,
) -> Result<()> {
    db.execute(
        "INSERT INTO resources VALUES(?,?,?,?,?,?)",
        params![
            kind,
            v["id"].as_str(),
            v["version"].as_u64(),
            v.to_string(),
            sealed,
            deleted
        ],
    )?;
    Ok(())
}
pub struct Vault(Option<LessSafeKey>);
impl Vault {
    pub fn new(key: Option<&[u8]>) -> anyhow::Result<Self> {
        let key = key
            .map(|bytes| {
                UnboundKey::new(&AES_256_GCM, bytes)
                    .map(LessSafeKey::new)
                    .map_err(|_| anyhow::anyhow!("master key file must contain 32 raw bytes"))
            })
            .transpose()?;
        Ok(Self(key))
    }
    fn key(&self) -> Result<&LessSafeKey> {
        self.0
            .as_ref()
            .ok_or_else(|| Fault::bad("master key file required"))
    }
    pub fn seal(&self, id: &str, value: &str) -> Result<String> {
        let nonce = rand::random::<[u8; 12]>();
        let mut data = value.as_bytes().to_vec();
        self.key()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(id.as_bytes()),
                &mut data,
            )
            .map_err(|_| Fault::internal())?;
        Ok(STANDARD.encode([nonce.as_slice(), &data].concat()))
    }
    pub fn reveal(&self, db: &Connection, kind: &str, id: &str) -> Result<String> {
        let cipher:String=db.query_row("SELECT sealed FROM resources WHERE kind=? AND id=? AND deleted=0 ORDER BY version DESC LIMIT 1",[kind,id],|r|r.get(0))?;
        self.open(id, &cipher)
    }
    fn open(&self, id: &str, cipher: &str) -> Result<String> {
        let mut data = STANDARD.decode(cipher).map_err(|_| Fault::internal())?;
        let (nonce, data) = data.split_at_mut_checked(12).ok_or_else(Fault::internal)?;
        let clear = self
            .key()?
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).map_err(|_| Fault::internal())?,
                Aad::from(id.as_bytes()),
                data,
            )
            .map_err(|_| Fault::internal())?;
        String::from_utf8(clear.to_vec()).map_err(|_| Fault::internal())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secrets_are_bound_to_identity() {
        let v = Vault::new(Some(&[1; 32])).unwrap();
        let s = v.seal("a", "sensitive").unwrap();
        assert!(!s.contains("sensitive"));
        assert_eq!(v.open("a", &s).unwrap(), "sensitive");
        assert!(v.open("b", &s).is_err());
        assert!(v.open("a", "AA==").is_err());
        assert!(Vault::new(None).unwrap().seal("a", "abc").is_err());
    }
    #[test]
    fn versions_are_immutable() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../../migrations/auth-001.sql"))
            .unwrap();
        migrate(&db).unwrap();
        for i in 1..=3 {
            append(
                &db,
                "policies",
                &json!({"id":"a","version":i}),
                None,
                i == 3,
            )
            .unwrap();
        }
        assert!(records(&db, "policies").unwrap().is_empty());
        assert!(get(&db, "policies", "a").is_err());
        assert_eq!(history(&db, "policies", "a").unwrap().len(), 2);
    }
}
