//! Guest-only chat listeners, live authorization and provider accounting.
use super::*;
use axum::{
    body::Body,
    http::{HeaderMap, header},
    routing::post,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Mutex, Weak},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::watch, task::AbortHandle};

#[path = "gateway/accounting.rs"]
mod accounting;
#[path = "gateway/upstream.rs"]
mod upstream;
#[cfg(test)]
use accounting::usage;
use accounting::{
    Binding, Meter, Reservation, invalidate_probe, reserve, rolling_day_start, save_probe, settle,
};
pub(super) use accounting::{migrate, model_usage};
#[cfg(test)]
use upstream::Frames;
use upstream::{Endpoint, UpstreamProblem};

pub(super) struct Gateway {
    leases: Mutex<HashMap<String, Lease>>,
    client: Option<reqwest::Client>,
}

impl Default for Gateway {
    fn default() -> Self {
        Self {
            leases: Mutex::default(),
            client: upstream::client(true),
        }
    }
}

struct Lease {
    revoked: watch::Sender<bool>,
    listener: AbortHandle,
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.revoked.send_replace(true);
        self.listener.abort();
    }
}

#[derive(Clone)]
struct Session {
    control: Weak<Control>,
    sandbox: String,
    token: String,
    port: u16,
    generation: i64,
    revoked: watch::Receiver<bool>,
}
impl Session {
    fn accepts(&self, headers: &HeaderMap) -> bool {
        !*self.revoked.borrow()
            && headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
                .is_some_and(|token| bool::from(token.ct_eq(self.token.as_bytes())))
    }
}

fn protected_ports(rows: &[Value]) -> HashSet<u16> {
    rows.iter()
        .filter_map(|row| row["gateway_port"].as_u64()?.try_into().ok())
        .collect()
}

fn bind_listener(reserved: &HashSet<u16>) -> Result<(TcpListener, u16)> {
    for _ in 0..64 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
            .map_err(|_| Fault::unavailable("gateway listener unavailable"))?;
        let port = listener.local_addr().map_err(|_| Fault::internal())?.port();
        if !reserved.contains(&port) {
            listener
                .set_nonblocking(true)
                .map_err(|_| Fault::internal())?;
            return Ok((
                TcpListener::from_std(listener).map_err(|_| Fault::internal())?,
                port,
            ));
        }
    }
    Err(Fault::unavailable("gateway listener unavailable"))
}

pub(super) async fn launch(c: &C, id: &str) -> Result<msb_runtime::GatewayConfig> {
    if !c.demo || c.gateway.client.is_none() {
        return Err(Fault::unavailable("gateway unavailable"));
    }
    let (generation, reserved) = c.app.store.read(|db| -> Result<_> {
        Ok((crate::store::generation(db)?, protected_ports(&boxes(db)?)))
    })?;
    let mut leases = c.gateway.leases.lock().map_err(|_| Fault::internal())?;
    if leases.contains_key(id) {
        return Err(Fault::conflict("gateway listener already assigned"));
    }
    let (listener, port) = bind_listener(&reserved)?;
    let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let (revoked, receiver) = watch::channel(false);
    let session = Session {
        control: Arc::downgrade(c),
        sandbox: id.into(),
        token: token.clone(),
        port,
        generation,
        revoked: receiver,
    };
    let router = Router::new()
        .route("/v1/chat/completions", post(chat))
        .layer(Extension(session));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    leases.insert(
        id.to_owned(),
        Lease {
            revoked,
            listener: task.abort_handle(),
        },
    );
    Ok(msb_runtime::GatewayConfig { port, token })
}

pub(super) fn cancel(c: &C, id: &str) {
    if let Ok(leases) = c.gateway.leases.lock()
        && let Some(lease) = leases.get(id)
    {
        lease.revoked.send_replace(true);
    }
}

pub(super) fn release(c: &C, id: &str) {
    if let Ok(mut leases) = c.gateway.leases.lock() {
        leases.remove(id);
    }
}

pub(super) fn active(c: &C, id: &str) -> bool {
    c.gateway.leases.lock().is_ok_and(|leases| {
        leases
            .get(id)
            .is_some_and(|lease| !lease.listener.is_finished() && !*lease.revoked.borrow())
    })
}

pub(super) fn enforceable(
    db: &Connection,
    model: &Value,
    provider: &Value,
) -> rusqlite::Result<bool> {
    Ok(Binding::new(model, provider).factor(db)?.is_some())
}

pub(super) async fn status(
    Extension(c): Extension<C>,
    Extension(p): Extension<Principal>,
) -> Reply {
    c.app.store.read(|db| {
        let as_of = now();
        let day_start = rolling_day_start(as_of);
        let minute_start = as_of.saturating_sub(60);
        let mut sessions = Vec::new();
        for row in boxes(db)? {
            let id = text(&row, "id");
            if row["state"] == "running" && (p.admin || row["owner"] == p.id) && active(&c, id) {
                let used: u64 = db.query_row(
                    "SELECT coalesce(sum(charged),0) FROM gateway_calls
                     WHERE sandbox=? AND started>=? AND (? OR user=?)",
                    params![id, day_start, p.admin, p.id],
                    |r| r.get(0),
                )?;
                sessions.push(json!({"id":format!("{id}.{}",num(&row,"generation")),"sandbox":row["name"],"model":row["model"],"used":used}));
            }
        }
        let (requests, errors, requests_last_minute): (u64, u64, u64) = db.query_row(
            "SELECT count(*),
                    count(*) FILTER (WHERE outcome NOT IN ('success','pending')),
                    count(*) FILTER (WHERE started BETWEEN ? AND ?)
             FROM gateway_calls WHERE started>=? AND (? OR user=?)",
            params![minute_start, as_of, day_start, p.admin, p.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let healthy = c.demo && c.gateway.client.is_some()
            && records(db, "providers")?.iter().any(|provider| provider["enabled"] == true);
        let mut result = json!({
            "sessions": sessions,
            "requests": requests,
            "errors": errors,
            "requests_last_minute": requests_last_minute,
            "healthy": healthy,
        });
        if p.admin {
            let mut query = db.prepare(
                "SELECT DISTINCT model FROM gateway_calls WHERE outcome='drift' AND started>=?",
            )?;
            let models = query.query_map([day_start], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            result["models_with_drift"] = json!(models);
        }
        Ok(Json(result))
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Scope {
    user: String,
    binding: Binding,
    token_limit: u64,
    request_limit: u64,
    minimum_output: u64,
    factor: Option<u64>,
}

fn session_sandbox(db: &Connection, session: &Session) -> Result<Value> {
    if *session.revoked.borrow() || crate::store::generation(db)? != session.generation {
        return Err(Fault::deny());
    }
    let sandbox = sandbox(db, &session.sandbox)?;
    if sandbox["state"] != "running" || num(&sandbox, "gateway_port") != u64::from(session.port) {
        return Err(Fault::deny());
    }
    Ok(sandbox)
}

fn authorize_session(db: &Connection, session: &Session) -> Result<(Scope, Value, Value)> {
    let sandbox = session_sandbox(db, session)?;
    let user =
        crate::store::lookup_principal(db, text(&sandbox, "owner"))?.ok_or_else(Fault::deny)?;
    let model = get(db, "models", text(&sandbox, "model_id"))?;
    let template = get(db, "templates", text(&sandbox, "template_id"))?;
    if !grant(&user, &model)
        || !grant(&user, &template)
        || !strings(&template["models"]).any(|id| id == model["id"])
    {
        return Err(Fault::deny());
    }
    let provider = get(db, "providers", text(&model, "provider_id"))?;
    if provider["enabled"] != true {
        return Err(Fault::unavailable("provider unavailable"));
    }
    let binding = Binding::new(&model, &provider);
    let factor = binding.factor(db)?;
    let token_limit = num(&model, "daily_limit");
    if token_limit > 0 && factor.is_none() {
        return Err(Fault::unavailable(
            "model hard limit requires a conforming provider",
        ));
    }
    Ok((
        Scope {
            user: user.id,
            binding,
            token_limit,
            request_limit: num(&model, "request_limit"),
            minimum_output: num(&model, "minimum_output").max(1),
            factor,
        },
        model,
        provider,
    ))
}

fn lowered(old: u64, new: u64) -> bool {
    new != 0 && (old == 0 || new < old)
}

fn still_live(c: &C, session: &Session, scope: &Scope) -> bool {
    c.app
        .store
        .read(|db| authorize_session(db, session))
        .is_ok_and(|(current, _, _)| {
            current.user == scope.user
                && current.binding == scope.binding
                && !lowered(scope.token_limit, current.token_limit)
                && !lowered(scope.request_limit, current.request_limit)
                && (scope.factor.is_none() || current.factor.is_some())
        })
}

async fn while_live<F: Future>(
    c: &C,
    session: &Session,
    scope: &Scope,
    work: F,
) -> Option<F::Output> {
    let mut revoked = session.revoked.clone();
    if !still_live(c, session, scope) {
        return None;
    }
    let mut checks = tokio::time::interval(Duration::from_millis(250));
    checks.tick().await;
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            _ = revoked.wait_for(|cancelled| *cancelled) => return None,
            _ = checks.tick() => {
                if !still_live(c, session, scope) { return None }
            }
            result = &mut work => return still_live(c,session,scope).then_some(result),
        }
    }
}

struct Charge {
    control: C,
    scope: Scope,
    sandbox: String,
    reservation: Reservation,
    meter: Option<Meter>,
    outcome: &'static str,
}

impl Charge {
    fn revoked(&mut self) {
        self.outcome = "revoked";
    }
    fn meter(&mut self, meter: Option<Meter>) -> bool {
        if let Some(meter) = meter {
            self.meter = Some(self.meter.map_or(meter, |previous| previous.merge(meter)));
        }
        if self.meter.is_some_and(|meter| {
            meter.completion > self.reservation.output
                || (self.scope.factor.is_some() && self.reservation.drift(meter))
        }) {
            self.outcome = "drift";
            return false;
        }
        true
    }

    fn failure(&mut self, problem: UpstreamProblem) -> Fault {
        self.outcome = if problem == UpstreamProblem::Echo {
            "echo"
        } else {
            "provider-error"
        };
        Fault::new(StatusCode::BAD_GATEWAY, problem.reason())
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let drift = self.outcome == "drift";
        let target = &self.scope.binding.model;
        let result = self.control.app.store.write(|tx| -> rusqlite::Result<()> {
            settle(tx, &self.reservation, self.meter, self.outcome)?;
            if drift {
                invalidate_probe(tx, &self.scope.binding)?;
            }
            Ok(())
        });
        if result.is_err() && drift {
            // A failed settlement retains the original debit. Retry invalidation independently.
            let _ = self
                .control
                .app
                .store
                .write(|tx| invalidate_probe(tx, &self.scope.binding));
        }
        let reason = match self.outcome {
            "drift" => "provider usage exceeded the enforced bound",
            "echo" => "upstream response contained a provider credential",
            "revoked" => "gateway authorization changed",
            "provider-error" => "provider request failed",
            "interrupted" => "gateway response interrupted",
            _ => "",
        };
        let event = AuditEvent::new(
            &self.scope.user,
            "gateway.call",
            target,
            self.outcome,
            reason,
        )
        .with_version("sandbox", &self.sandbox);
        self.control.app.store.audit_safety(&event);
    }
}

fn audit_refusal(c: &C, session: &Session, error: &Fault) {
    let Ok(row) = c.app.store.read(|db| session_sandbox(db, session)) else {
        return;
    };
    let owner = text(&row, "owner");
    let reason = match error.0 {
        StatusCode::TOO_MANY_REQUESTS => "model allowance exhausted",
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => "gateway access denied",
        StatusCode::BAD_REQUEST => "invalid gateway request",
        _ => "gateway unavailable",
    };
    c.app.store.audit_safety(&AuditEvent::new(
        owner,
        "gateway.refuse",
        &session.sandbox,
        "deny",
        reason,
    ));
}

pub(super) fn refusal_reason(reason: &str) -> &str {
    match reason {
        "model allowance exhausted"
        | "gateway access denied"
        | "invalid gateway request"
        | "gateway unavailable" => reason,
        _ => "gateway request refused",
    }
}

async fn chat(
    Extension(session): Extension<Session>,
    headers: HeaderMap,
    body: std::result::Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Response> {
    if !session.accepts(&headers) {
        return Err(Fault::new(
            StatusCode::UNAUTHORIZED,
            "invalid gateway session",
        ));
    }
    let c = session
        .control
        .upgrade()
        .ok_or_else(|| Fault::unavailable("gateway unavailable"))?;
    let client = c
        .gateway
        .client
        .as_ref()
        .ok_or_else(|| Fault::unavailable("gateway unavailable"))?;
    let Json(input) = body
        .map_err(|_| Fault::bad("invalid chat completion request"))
        .inspect_err(|error| audit_refusal(&c, &session, error))?;
    let (scope, endpoint, request, streaming, reservation) = c
        .app
        .store
        .write(|tx| -> Result<_> {
            let (scope, model, provider) = authorize_session(tx, &session)?;
            let model_name = text(&input, "model");
            if model_name != model["id"] && model_name != model["name"] {
                return Err(Fault::deny());
            }
            let key = c.vault.reveal(tx, "providers", &scope.binding.provider)?;
            let endpoint = Endpoint::new(text(&provider, "url"), key)?;
            let (mut request, output, streaming) =
                upstream::guest_body(input, &scope.binding.upstream)?;
            let prompt = upstream::bound(&request, scope.factor.unwrap_or(upstream::BASE_FACTOR));
            let reservation = reserve(
                tx,
                &scope.user,
                &session.sandbox,
                &scope.binding.model,
                prompt,
                output,
                scope.token_limit,
                scope.request_limit,
            )?;
            if reservation.output < scope.minimum_output {
                return Err(Fault::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "model allowance exhausted",
                ));
            }
            upstream::apply_bound(&mut request, reservation.output);
            record(
                tx,
                &AuditEvent::new(
                    &scope.user,
                    "gateway.forward",
                    &scope.binding.model,
                    "allowed",
                    "",
                )
                .with_version("sandbox", &session.sandbox),
            )?;
            Ok((scope, endpoint, request, streaming, reservation))
        })
        .inspect_err(|error| audit_refusal(&c, &session, error))?;
    let mut charge = Charge {
        control: c.clone(),
        scope,
        sandbox: session.sandbox.clone(),
        reservation,
        meter: None,
        outcome: "interrupted",
    };
    let response = while_live(&c, &session, &charge.scope, endpoint.send(client, &request)).await;
    // The guest prompt is not retained while the provider streams its answer.
    drop(request);
    let response = match response {
        Some(Ok(response)) => response,
        Some(Err(problem)) => return Err(charge.failure(problem)),
        None => {
            charge.revoked();
            return Err(Fault::deny());
        }
    };

    if streaming {
        return Ok(stream_response(c, session, endpoint, response, charge));
    }
    let response = while_live(
        &c,
        &session,
        &charge.scope,
        endpoint.json_response(response),
    )
    .await;
    match response {
        Some(Ok(value)) => {
            if !charge.meter(Meter::read(&value)) {
                return Err(Fault::new(
                    StatusCode::BAD_GATEWAY,
                    "provider usage exceeded bound",
                ));
            }
            charge.outcome = "success";
            Ok(Json(value).into_response())
        }
        Some(Err(problem)) => Err(charge.failure(problem)),
        None => {
            charge.revoked();
            Err(Fault::deny())
        }
    }
}

fn stream_response(
    c: C,
    session: Session,
    endpoint: Endpoint,
    mut response: reqwest::Response,
    mut charge: Charge,
) -> Response {
    let stream = async_stream::stream! {
        let mut frames = endpoint.frames();
        loop {
            let next = frames.next();
            if !charge.meter(frames.take_meter()) {
                break;
            }
            let frame = match next {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    match while_live(&c, &session, &charge.scope, response.chunk()).await {
                        Some(Ok(Some(bytes))) => {
                            if let Err(problem) = frames.push(&bytes) {
                                charge.failure(problem);
                                break;
                            }
                        }
                        Some(Ok(None)) => break,
                        Some(Err(_)) => {
                            charge.failure(UpstreamProblem::Unavailable);
                            break;
                        }
                        None => {
                            charge.revoked();
                            break;
                        }
                    }
                    continue;
                }
                Err(problem) => {
                    charge.failure(problem);
                    break;
                }
            };
            if !still_live(&c, &session, &charge.scope) {
                charge.revoked();
                break;
            }
            if frame.done {
                charge.outcome = "success";
            }
            yield Ok::<_, std::convert::Infallible>(frame.bytes);
            if frame.done {
                break;
            }
        }
    };
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

pub(super) async fn probe(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Path(id): Path<String>,
) -> Reply {
    probe_model(&c, &cred, &id).await
}

pub(super) async fn probe_model(c: &C, cred: &Credential, id: &str) -> Reply {
    let client = c
        .gateway
        .client
        .as_ref()
        .ok_or_else(|| Fault::unavailable("gateway unavailable"))?;
    let (binding, revision, endpoint, actor) = c.app.store.write(|tx| -> Result<_> {
        let principal = recheck(c, tx, cred)?;
        admin(&principal)?;
        let model = get(tx, "models", id)?;
        let provider = get(tx, "providers", text(&model, "provider_id"))?;
        if provider["enabled"] != true {
            return Err(Fault::unavailable("provider unavailable"));
        }
        let binding = Binding::new(&model, &provider);
        let revision = binding.revision(tx)?;
        let key = c.vault.reveal(tx, "providers", &binding.provider)?;
        let endpoint = Endpoint::new(text(&provider, "url"), key)?;
        record(
            tx,
            &AuditEvent::new(&principal.id, "gateway.probe", id, "started", ""),
        )?;
        Ok((binding, revision, endpoint, principal.id))
    })?;
    let verify = |db: &Connection| -> Result<()> {
        admin(&recheck(c, db, cred)?)?;
        let current = get(db, "models", id)?;
        let provider = get(db, "providers", text(&current, "provider_id"))?;
        if binding != Binding::new(&current, &provider) || provider["enabled"] != true {
            return Err(Fault::conflict("provider or model changed during probe"));
        }
        if binding.revision(db)? != revision {
            return Err(Fault::conflict("provider usage drifted during probe"));
        }
        Ok(())
    };
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        conformance(client, &endpoint, &binding.upstream, || {
            c.app.store.read(&verify).is_ok()
        }),
    )
    .await
    .unwrap_or(Err(UpstreamProblem::Unavailable));
    let factor = result.as_ref().ok().copied();
    c.app.store.write(|tx| -> Result<()> {
        verify(tx)?;
        if !save_probe(tx, &binding, revision, factor)? {
            return Err(Fault::conflict("provider usage drifted during probe"));
        }
        Ok(())
    })?;
    let (outcome, reason) = match &result {
        Ok(_) => ("success", ""),
        Err(problem) => ("failed", problem.reason()),
    };
    c.app.store.audit_safety(&AuditEvent::new(
        &actor,
        "gateway.probe",
        id,
        outcome,
        reason,
    ));
    Ok(Json(
        json!({"enforceable":factor.is_some(),"reason":reason}),
    ))
}

async fn conformance(
    client: &reqwest::Client,
    endpoint: &Endpoint,
    model: &str,
    authorized: impl Fn() -> bool,
) -> std::result::Result<u64, UpstreamProblem> {
    let corpus = [
        json!({"messages":[{"role":"user","content":"Reply with one word."}]}),
        json!({"messages":[{"role":"user","content":"Call the ping tool."}],
            "tools":[{"type":"function","function":{"name":"ping","description":"Ping once",
              "parameters":{"type":"object","properties":{"destination":{"type":"string"}}}}}]}),
        json!({"messages":[{"role":"user","content":[{"type":"text","text":"Reply with a short JSON object."}]}],
            "response_format":{"type":"json_object"}}),
        json!({"messages":[{"role":"user","content":"Count from one to one hundred."}], "max_tokens": 1}),
    ];
    let mut factor = upstream::BASE_FACTOR;
    for sample in corpus {
        for streaming in [false, true] {
            let mut input = sample.clone();
            input["stream"] = json!(streaming);
            let output = input["max_tokens"].as_u64().unwrap_or(32);
            let (mut body, _, _) =
                upstream::guest_body(input, model).map_err(|_| UpstreamProblem::Invalid)?;
            upstream::apply_bound(&mut body, output);
            if !authorized() {
                return Err(UpstreamProblem::Unavailable);
            }
            let mut response = endpoint.send(client, &body).await?;
            let meter = if streaming {
                let mut frames = endpoint.frames();
                'response: loop {
                    while let Some(frame) = frames.next()? {
                        if frame.done {
                            break 'response frames.take_meter();
                        }
                    }
                    match response
                        .chunk()
                        .await
                        .map_err(|_| UpstreamProblem::Unavailable)?
                    {
                        Some(chunk) => frames.push(&chunk)?,
                        None => return Err(UpstreamProblem::Invalid),
                    }
                }
            } else {
                Meter::read(&endpoint.json_response(response).await?)
            }
            .ok_or(UpstreamProblem::Invalid)?;
            if !meter.complete
                || meter.completion > output
                || meter.total > meter.prompt.saturating_add(output)
            {
                return Err(UpstreamProblem::Invalid);
            }
            let candidate = meter
                .prompt
                .div_ceil(upstream::bound(&body, 1))
                .saturating_mul(2);
            if candidate > 16 {
                return Err(UpstreamProblem::Invalid);
            }
            factor = factor.max(candidate);
        }
    }
    Ok(factor)
}

#[cfg(test)]
#[path = "gateway/tests.rs"]
mod tests;
