use std::collections::BTreeMap;

use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};

use crate::{now, uuid};

/// Record only known actions and reasons, generated resource IDs, and version references.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuditEvent {
    pub(crate) id: String,
    time: i64,
    actor: String,
    action: String,
    target: String,
    outcome: String,
    reason: String,
    versions: BTreeMap<String, String>,
}

impl AuditEvent {
    pub fn new(
        actor: &str,
        action: &'static str,
        target: &str,
        outcome: &'static str,
        reason: &'static str,
    ) -> Self {
        Self {
            id: uuid(),
            time: now(),
            actor: actor.to_owned(),
            action: action.to_owned(),
            target: target.to_owned(),
            outcome: outcome.to_owned(),
            reason: reason.to_owned(),
            versions: BTreeMap::new(),
        }
    }

    pub fn with_version(mut self, kind: &'static str, version: &str) -> Self {
        let kind_lower = kind.to_ascii_lowercase();
        let sensitive = [
            "password",
            "token",
            "body",
            "authorization",
            "cookie",
            "csrf",
            "secret_value",
            "api_key",
            "provider_key",
        ];
        if !sensitive.iter().any(|field| kind_lower.contains(field)) {
            self.versions.insert(kind.to_owned(), version.to_owned());
        }
        self
    }

    pub(crate) fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let versions: String = row.get(7)?;
        let versions = serde_json::from_str(&versions).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                7,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
        Ok(Self {
            id: row.get(0)?,
            time: row.get(1)?,
            actor: row.get(2)?,
            action: row.get(3)?,
            target: row.get(4)?,
            outcome: row.get(5)?,
            reason: row.get(6)?,
            versions,
        })
    }
}

pub fn record(tx: &Transaction<'_>, event: &AuditEvent) -> rusqlite::Result<()> {
    let versions = serde_json::to_string(&event.versions)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    tx.execute(
        "INSERT INTO audit_events (event_id,time,actor,action,target,outcome,reason,versions)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(event_id) DO NOTHING",
        params![
            event.id,
            event.time,
            event.actor,
            event.action,
            event.target,
            event.outcome,
            event.reason,
            versions
        ],
    )?;
    Ok(())
}
