use super::*;
use rusqlite::OptionalExtension;

pub(in super::super) fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS gateway_calls(
           id INTEGER PRIMARY KEY,
           user TEXT NOT NULL, sandbox TEXT NOT NULL, model TEXT NOT NULL,
           started INTEGER NOT NULL, duration_ms INTEGER,
           charged INTEGER NOT NULL, prompt INTEGER NOT NULL, output INTEGER NOT NULL,
           outcome TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS gateway_rolling ON gateway_calls(user,model,started);
         CREATE INDEX IF NOT EXISTS gateway_call_time ON gateway_calls(started);
         CREATE INDEX IF NOT EXISTS gateway_sandbox_time ON gateway_calls(sandbox,started);
         CREATE TABLE IF NOT EXISTS gateway_probes(
           model TEXT NOT NULL, provider TEXT NOT NULL, version INTEGER NOT NULL,
           upstream TEXT NOT NULL, factor INTEGER, revision INTEGER NOT NULL DEFAULT 0,
           PRIMARY KEY(model,provider,version,upstream)
         );",
    )?;
    let has_revision = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('gateway_probes') WHERE name='revision')",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    if !has_revision {
        db.execute_batch(
            "ALTER TABLE gateway_probes ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    Ok(())
}

pub(in super::super) fn recover_interrupted(db: &Transaction<'_>) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE gateway_calls SET outcome='interrupted' WHERE outcome='pending'",
        [],
    )?;
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    pub(super) model: String,
    pub(super) provider: String,
    pub(super) version: u64,
    pub(super) upstream: String,
}

impl Binding {
    pub(super) fn new(model: &Value, provider: &Value) -> Self {
        Self {
            model: text(model, "id").into(),
            provider: text(provider, "id").into(),
            version: num(provider, "version"),
            upstream: text(model, "upstream").into(),
        }
    }

    pub(super) fn factor(&self, db: &Connection) -> rusqlite::Result<Option<u64>> {
        db.query_row(
            "SELECT factor FROM gateway_probes WHERE model=? AND provider=? AND version=? AND upstream=?",
            params![self.model, self.provider, self.version, self.upstream],
            |r| r.get(0),
        )
        .optional()
        .map(Option::flatten)
    }

    pub(super) fn revision(&self, db: &Connection) -> rusqlite::Result<u64> {
        db.query_row(
            "SELECT revision FROM gateway_probes WHERE model=? AND provider=? AND version=? AND upstream=?",
            params![self.model, self.provider, self.version, self.upstream],
            |r| r.get(0),
        )
        .optional()
        .map(Option::unwrap_or_default)
    }
}

pub(super) fn save_probe(
    db: &Connection,
    binding: &Binding,
    revision: u64,
    factor: Option<u64>,
) -> rusqlite::Result<bool> {
    let written = db.execute(
        "INSERT INTO gateway_probes(model,provider,version,upstream,factor,revision)
         SELECT ?1,?2,?3,?4,?5,?6 + (?5 IS NULL) WHERE coalesce(
             (SELECT revision FROM gateway_probes WHERE model=?1 AND provider=?2 AND version=?3 AND upstream=?4),0
         )=?6
         ON CONFLICT(model,provider,version,upstream) DO UPDATE SET factor=excluded.factor, revision=excluded.revision",
        params![binding.model, binding.provider, binding.version, binding.upstream, factor, revision],
    )?;
    Ok(written == 1)
}

pub(super) fn invalidate_probe(db: &Connection, binding: &Binding) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO gateway_probes(model,provider,version,upstream,revision) VALUES(?,?,?,?,1)
         ON CONFLICT(model,provider,version,upstream) DO UPDATE SET factor=NULL, revision=revision+1",
        params![binding.model, binding.provider, binding.version, binding.upstream],
    )?;
    Ok(())
}

pub(super) fn rolling_day_start(as_of: u64) -> u64 {
    as_of.saturating_sub(86400)
}

pub(super) fn request_counts(
    db: &Connection,
    as_of: u64,
    user: Option<&str>,
) -> rusqlite::Result<(u64, u64, u64)> {
    db.query_row(
        "SELECT count(*),
                count(*) FILTER (WHERE outcome NOT IN ('success','pending')),
                count(*) FILTER (WHERE started>?1 AND started<=?2)
         FROM gateway_calls WHERE started>=?3 AND (?4 IS NULL OR user=?4)",
        params![
            as_of.saturating_sub(60),
            as_of,
            rolling_day_start(as_of),
            user
        ],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
}

pub(super) fn session_usage(
    db: &Connection,
    sandbox: &str,
    cutoff: u64,
    user: Option<&str>,
) -> rusqlite::Result<u64> {
    let mut query = db.prepare(
        "SELECT charged FROM gateway_calls WHERE sandbox=?1 AND started>=?2 AND (?3 IS NULL OR user=?3)",
    )?;
    let charges = query.query_map(params![sandbox, cutoff, user], |r| r.get(0))?;
    summarize_charges(charges).map(|(_, tokens)| tokens)
}

pub(in super::super) fn model_usage(
    db: &Connection,
    user: &str,
    model: &str,
    as_of: u64,
) -> rusqlite::Result<(u64, u64)> {
    let mut query =
        db.prepare("SELECT charged FROM gateway_calls WHERE user=? AND model=? AND started>=?")?;
    let charges = query.query_map(params![user, model, rolling_day_start(as_of)], |r| r.get(0))?;
    summarize_charges(charges)
}

fn summarize_charges(
    mut charges: impl Iterator<Item = rusqlite::Result<u64>>,
) -> rusqlite::Result<(u64, u64)> {
    // SQLite's integer SUM can overflow even when the total fits in a u64.
    charges.try_fold((0, 0_u64), |(requests, tokens), charged| {
        Ok((requests + 1, tokens.saturating_add(charged?)))
    })
}

pub(super) fn usage(db: &Connection, user: &str, model: &str) -> rusqlite::Result<u64> {
    model_usage(db, user, model, now()).map(|(_, tokens)| tokens)
}

#[derive(Debug)]
pub(super) struct Reservation {
    id: i64,
    pub(super) prompt: u64,
    pub(super) output: u64,
    started: std::time::Instant,
}

impl Reservation {
    pub(super) fn drift(&self, meter: Meter) -> bool {
        meter.prompt > self.prompt
            || meter.completion > self.output
            || meter.total > self.prompt + self.output
    }
}

pub(super) fn reserve(
    db: &Connection,
    user: &str,
    sandbox: &str,
    model: &str,
    prompt: u64,
    output: u64,
    token_limit: u64,
    request_limit: u64,
) -> Result<Reservation> {
    let denied = || Fault::new(StatusCode::TOO_MANY_REQUESTS, "model allowance exhausted");
    if request_limit > 0 {
        let requests: u64 = db.query_row(
            "SELECT count(*) FROM gateway_calls WHERE user=? AND model=? AND started>=?",
            params![user, model, rolling_day_start(now())],
            |r| r.get(0),
        )?;
        if requests >= request_limit {
            return Err(denied());
        }
    }
    let output = if token_limit > 0 {
        let used = usage(db, user, model)?;
        output.min(token_limit.saturating_sub(used).saturating_sub(prompt))
    } else {
        output
    };
    if output == 0 {
        return Err(denied());
    }
    let id = db.query_row(
        "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
         VALUES(?,?,?,?,?,?,?,'pending') RETURNING id",
        params![user, sandbox, model, now(), prompt + output, prompt, output],
        |r| r.get(0),
    )?;
    Ok(Reservation {
        id,
        prompt,
        output,
        started: std::time::Instant::now(),
    })
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Meter {
    pub(super) prompt: u64,
    pub(super) completion: u64,
    pub(super) total: u64,
    pub(super) complete: bool,
}

impl Meter {
    pub(super) fn read(body: &Value) -> Option<Self> {
        let usage = body.get("usage")?;
        let prompt = usage["prompt_tokens"].as_u64();
        let completion = usage["completion_tokens"].as_u64();
        let reasoning = usage["completion_tokens_details"]["reasoning_tokens"].as_u64();
        let total = usage["total_tokens"].as_u64();
        if prompt.is_none() && completion.is_none() && reasoning.is_none() && total.is_none() {
            return None;
        }
        let complete = prompt.is_some() && completion.is_some() && total.is_some();
        let inferred_completion = prompt
            .zip(total)
            .map_or(0, |(prompt, total)| total.saturating_sub(prompt));
        let prompt = prompt.unwrap_or_default();
        let completion = completion
            .unwrap_or_default()
            .max(reasoning.unwrap_or_default())
            .max(inferred_completion);
        let total = total
            .unwrap_or_default()
            .max(prompt.saturating_add(completion));
        Some(Self {
            prompt,
            completion,
            total,
            complete,
        })
    }

    pub(super) fn merge(self, next: Self) -> Self {
        let prompt = self.prompt.max(next.prompt);
        let completion = self.completion.max(next.completion);
        let total = self
            .total
            .max(next.total)
            .max(prompt.saturating_add(completion));
        Self {
            prompt,
            completion,
            total,
            complete: self.complete && next.complete,
        }
    }
}

pub(super) fn settle(
    db: &Connection,
    reservation: &Reservation,
    meter: Option<Meter>,
    outcome: &'static str,
) -> rusqlite::Result<()> {
    let duration =
        u64::try_from(reservation.started.elapsed().as_millis()).unwrap_or(i64::MAX as u64);
    let (prompt, output, total) = match meter {
        Some(meter) if meter.complete => (meter.prompt, meter.completion, meter.total),
        Some(meter) => (
            reservation.prompt.max(meter.prompt),
            reservation.output.max(meter.completion),
            meter.total,
        ),
        None => (reservation.prompt, reservation.output, 0),
    };
    let charged = total.max(prompt.saturating_add(output));
    let sqlite_count = |count: u64| count.min(i64::MAX as u64);
    db.execute(
        "UPDATE gateway_calls SET duration_ms=?, charged=?, prompt=?, output=?, outcome=? WHERE id=?",
        params![
            duration, sqlite_count(charged), sqlite_count(prompt), sqlite_count(output),
            outcome, reservation.id
        ],
    )?;
    Ok(())
}
