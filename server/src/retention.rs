use std::num::NonZeroU32;

use rusqlite::{Error, Result};
use serde_json::{Value, json};

#[derive(Clone, Copy)]
pub(crate) struct RetentionField {
    pub(crate) days: &'static str,
    locked: &'static str,
    default: u32,
}

const GENERAL: RetentionField = RetentionField {
    days: "audit_retention_days",
    locked: "audit_retention_locked",
    default: 180,
};
const GATEWAY: RetentionField = RetentionField {
    days: "gateway_audit_retention_days",
    locked: "gateway_audit_retention_locked",
    default: 30,
};

impl RetentionField {
    fn effective(self, settings: &Value, pinned: Option<NonZeroU32>) -> Result<u32> {
        if let Some(pinned) = pinned {
            return Ok(pinned.get());
        }
        match settings.get(self.days) {
            Some(value) => retention_days(value)
                .map(NonZeroU32::get)
                .ok_or(Error::InvalidQuery),
            None => Ok(self.default),
        }
    }
}

pub(crate) fn retention_days(value: &Value) -> Option<NonZeroU32> {
    NonZeroU32::new(u32::try_from(value.as_u64()?).ok()?)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct RetentionOverrides {
    pub(crate) general: Option<NonZeroU32>,
    pub(crate) gateway: Option<NonZeroU32>,
}

impl RetentionOverrides {
    pub(crate) fn fields(self) -> [(RetentionField, Option<NonZeroU32>); 2] {
        [(GENERAL, self.general), (GATEWAY, self.gateway)]
    }

    pub(crate) fn effective_days(self, settings: &Value) -> Result<(u32, u32)> {
        Ok((
            GENERAL.effective(settings, self.general)?,
            GATEWAY.effective(settings, self.gateway)?,
        ))
    }

    pub(crate) fn response(self, mut settings: Value) -> Result<Value> {
        for (field, pinned) in self.fields() {
            settings[field.days] = json!(field.effective(&settings, pinned)?);
            settings[field.locked] = json!(pinned.is_some());
        }
        Ok(settings)
    }
}
