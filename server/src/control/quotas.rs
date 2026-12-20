use super::{admission::Capacity, *};
use rusqlite::Row;
use serde::Serialize;

#[derive(Default, Serialize)]
struct Limits {
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_mb: Option<u64>,
}

impl Limits {
    fn parse(value: &serde_json::Map<String, Value>) -> Result<Self> {
        let mut limits = Self::default();
        for (field, value) in value {
            let slot = match field.as_str() {
                "count" => &mut limits.count,
                "cpu" => &mut limits.cpu,
                "memory_mb" => &mut limits.memory_mb,
                "disk_mb" => &mut limits.disk_mb,
                _ => return Err(Fault::bad("unknown quota field")),
            };
            let limit = value
                .as_u64()
                .filter(|value| (1..=1_000_000_000).contains(value))
                .ok_or_else(|| Fault::bad("invalid quota limit"))?;
            *slot = Some(limit);
        }
        Ok(limits)
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            count: row.get("count")?,
            cpu: row.get("cpu")?,
            memory_mb: row.get("memory_mb")?,
            disk_mb: row.get("disk_mb")?,
        })
    }
}

pub(super) fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS team_quotas (
             user_id TEXT UNIQUE REFERENCES users(id) ON DELETE CASCADE,
             group_id TEXT UNIQUE REFERENCES groups(id) ON DELETE CASCADE,
             count INTEGER CHECK (count BETWEEN 1 AND 1000000000),
             cpu INTEGER CHECK (cpu BETWEEN 1 AND 1000000000),
             memory_mb INTEGER CHECK (memory_mb BETWEEN 1 AND 1000000000),
             disk_mb INTEGER CHECK (disk_mb BETWEEN 1 AND 1000000000),
             CHECK ((user_id IS NULL) <> (group_id IS NULL))
         ) STRICT;",
    )
}

pub(super) fn effective(tx: &Transaction<'_>, owner: &str, defaults: Capacity) -> Result<Capacity> {
    let limits = tx.query_row(
        "SELECT coalesce(u.count, g.count) AS count,
                coalesce(u.cpu, g.cpu) AS cpu,
                coalesce(u.memory_mb, g.memory_mb) AS memory_mb,
                coalesce(u.disk_mb, g.disk_mb) AS disk_mb
         FROM (
             SELECT max(q.count) AS count, max(q.cpu) AS cpu,
                    max(q.memory_mb) AS memory_mb, max(q.disk_mb) AS disk_mb
             FROM group_members m JOIN team_quotas q ON q.group_id = m.group_id
             WHERE m.user_id = ?1
         ) g LEFT JOIN team_quotas u ON u.user_id = ?1",
        [owner],
        Limits::from_row,
    )?;
    Ok(Capacity {
        count: limits.count.unwrap_or(defaults.count),
        cpu: limits.cpu.unwrap_or(defaults.cpu),
        memory: limits.memory_mb.unwrap_or(defaults.memory),
        disk: limits.disk_mb.unwrap_or(defaults.disk),
    })
}

pub(super) async fn list(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
) -> Reply {
    c.app.store.read(|db| {
        admin(&recheck(&c, db, &credential)?)?;
        let mut users = serde_json::Map::new();
        let mut groups = serde_json::Map::new();
        let mut query = db
            .prepare("SELECT user_id, group_id, count, cpu, memory_mb, disk_mb FROM team_quotas")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let limits = json!(Limits::from_row(row)?);
            if let Some(id) = row.get::<_, Option<String>>("user_id")? {
                users.insert(id, limits);
            } else {
                groups.insert(row.get("group_id")?, limits);
            }
        }
        Ok(Json(json!({"users":users,"groups":groups})))
    })
}

pub(super) async fn update(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path((scope, id)): Path<(String, String)>,
    crate::ApiJson(input): crate::ApiJson<Value>,
) -> Reply {
    c.app.store.write(|tx| {
        let actor = recheck(&c, tx, &credential)?;
        admin(&actor)?;
        let (user, group) = match scope.as_str() {
            "users" => (Some(&id), None),
            "groups" => (None, Some(&id)),
            _ => return Err(Fault::missing()),
        };
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1)
                 OR EXISTS(SELECT 1 FROM groups WHERE id = ?2)",
            params![user, group],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(Fault::missing());
        }
        let fields = input
            .as_object()
            .ok_or_else(|| Fault::bad("expected a quota object"))?;
        let limits = Limits::parse(fields)?;
        if fields.is_empty() {
            tx.execute(
                "DELETE FROM team_quotas WHERE user_id = ?1 OR group_id = ?2",
                params![user, group],
            )?;
        } else {
            tx.execute(
                "INSERT INTO team_quotas (user_id, group_id, count, cpu, memory_mb, disk_mb)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT DO UPDATE SET count = excluded.count, cpu = excluded.cpu,
                     memory_mb = excluded.memory_mb, disk_mb = excluded.disk_mb",
                params![
                    user,
                    group,
                    limits.count,
                    limits.cpu,
                    limits.memory_mb,
                    limits.disk_mb
                ],
            )?;
        }
        record(tx, &event(&actor, "quota.update", &format!("{scope}/{id}")))?;
        // SQLite can ignore an insert without returning an error.
        if tx.changes() != 1 {
            return Err(Fault::internal());
        }
        Ok(Json(json!(limits)))
    })
}
