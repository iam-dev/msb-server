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
         CREATE TABLE IF NOT EXISTS gateway_probes(
           model TEXT NOT NULL, provider TEXT NOT NULL, version INTEGER NOT NULL,
           upstream TEXT NOT NULL, factor INTEGER,
           PRIMARY KEY(model,provider,version,upstream)
         );",
    )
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
}

pub(super) fn save_probe(
    db: &Connection,
    binding: &Binding,
    factor: Option<u64>,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO gateway_probes VALUES(?,?,?,?,?)
         ON CONFLICT(model,provider,version,upstream) DO UPDATE SET factor=excluded.factor",
        params![
            binding.model,
            binding.provider,
            binding.version,
            binding.upstream,
            factor
        ],
    )?;
    Ok(())
}

pub(super) fn since() -> u64 {
    now().saturating_sub(86400)
}

pub(in super::super) fn usage(db: &Connection, user: &str, model: &str) -> rusqlite::Result<u64> {
    let mut query =
        db.prepare("SELECT charged FROM gateway_calls WHERE user=? AND model=? AND started>=?")?;
    query
        .query_map(params![user, model, since()], |r| r.get::<_, u64>(0))?
        .try_fold(0_u64, |sum, value| {
            value.map(|value| sum.saturating_add(value))
        })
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
            params![user, model, since()],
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
    let start = now();
    db.execute(
        "DELETE FROM gateway_calls WHERE started<?",
        [start.saturating_sub(30 * 86400)],
    )?;
    let id = db.query_row(
        "INSERT INTO gateway_calls(user,sandbox,model,started,charged,prompt,output,outcome)
         VALUES(?,?,?,?,?,?,?,'pending') RETURNING id",
        params![user, sandbox, model, start, prompt + output, prompt, output],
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
}

impl Meter {
    pub(super) fn read(body: &Value) -> Option<Self> {
        let usage = body.get("usage")?;
        let prompt = usage["prompt_tokens"].as_u64()?;
        let completion = usage["completion_tokens"].as_u64()?;
        let reasoning = usage["completion_tokens_details"]["reasoning_tokens"]
            .as_u64()
            .unwrap_or(0);
        let completion = completion.max(reasoning);
        let total = usage["total_tokens"]
            .as_u64()?
            .max(prompt.saturating_add(completion));
        Some(Self {
            prompt,
            completion,
            total,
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
    let charged = meter
        .map(|meter| meter.total)
        .unwrap_or(reservation.prompt + reservation.output);
    db.execute(
        "UPDATE gateway_calls SET duration_ms=?, charged=?, prompt=?, output=?, outcome=? WHERE id=?",
        params![duration, charged.min(i64::MAX as u64), meter.map(|m| m.prompt.min(i64::MAX as u64)).unwrap_or(reservation.prompt), meter.map(|m| m.completion.min(i64::MAX as u64)).unwrap_or(reservation.output), outcome, reservation.id],
    )?;
    Ok(())
}
