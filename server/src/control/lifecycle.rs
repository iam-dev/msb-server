use super::admission::{Capacity, admit, admit_host};
use super::*;
use msb_runtime::{
    LaunchConfig, MountConfig, NetworkAction, NetworkProtocol, NetworkRule, SecretBinding,
};

fn capacity(b: &Value) -> Capacity {
    Capacity {
        count: 1,
        cpu: num(b, "cpu"),
        memory: num(b, "memory_mb"),
        disk: num(b, "disk_mb"),
    }
}
fn host_limit(settings: &Value) -> Capacity {
    Capacity {
        count: num(settings, "max_sandboxes"),
        cpu: num(settings, "max_cpu"),
        memory: num(settings, "max_memory_mb"),
        disk: num(settings, "max_disk_mb"),
    }
}
fn totals(list: &[Value], owner: Option<&str>, except: &str) -> Capacity {
    list.iter()
        .filter(|b| b["id"] != except && owner.is_none_or(|id| b["owner"] == id))
        .map(|b| {
            let state = if b["quarantined"] == true && b["confirmed_stopped"] == true {
                "stopped"
            } else {
                text(b, "state")
            };
            capacity(b).held(state)
        })
        .fold(Capacity::default(), |a, b| a + b)
}
pub(super) fn providers(db: &Connection) -> Result<Vec<String>> {
    let mut hosts = records(db, "providers")?
        .iter()
        .filter(|v| v["enabled"] == true)
        .map(provider_host)
        .collect::<Result<Vec<_>>>()?;
    hosts.sort_unstable();
    hosts.dedup();
    Ok(hosts)
}
fn model_for(db: &Connection, p: &Principal, t: &Value, choice: &str) -> Result<Value> {
    for id in strings(&t["models"]) {
        let Ok(m) = get(db, "models", id) else {
            continue;
        };
        if !choice.is_empty() && choice != id && choice != m["name"] {
            continue;
        }
        let Ok(provider) = get(db, "providers", text(&m, "provider_id")) else {
            continue;
        };
        if grant(p, &m)
            && provider["enabled"] == true
            && (num(&m, "daily_limit") == 0 || gateway::enforceable(db, &m, &provider)?)
        {
            return Ok(m);
        }
    }
    if t["id"] == opencode::TEMPLATE_ID && strings(&t["models"]).next().is_none() {
        return Err(Fault::bad(
            "configure a gateway model on the OpenCode template",
        ));
    }
    if !choice.is_empty() || strings(&t["models"]).next().is_some() {
        return Err(Fault::bad(
            "no usable granted model with an enabled provider",
        ));
    }
    Ok(Value::Null)
}
fn owner(db: &Connection, c: &Control, p: &Principal, id: &str) -> Result<Principal> {
    if c.local && id == p.id {
        return Ok(p.clone());
    }
    crate::store::lookup_principal(db, id)?.ok_or_else(Fault::deny)
}
fn reserve(
    tx: &Transaction,
    c: &Control,
    p: &Principal,
    id: &str,
    input: &Value,
    old: &Value,
) -> Result<(Value, LaunchConfig)> {
    let who = if old.is_null() {
        &p.id
    } else {
        text(old, "owner")
    };
    let user = owner(tx, c, p, who)?;
    let tid = text(input, "template_id");
    let t = get(tx, "templates", tid)?;
    if !grant(&user, &t) {
        return Err(Fault::deny());
    }
    let policy = get(tx, "policies", text(&t, "policy_id"))?;
    check_gateway_policy(&t, &policy)?;
    let secrets = bindings(tx, &t, &policy)?;
    let all = boxes(tx)?;
    if all
        .iter()
        .any(|b| b["owner"] == who && b["name"] == input["name"] && b["id"] != id)
    {
        return Err(Fault::conflict("name in use"));
    }
    let s = settings(tx)?;
    let host = host_limit(&s);
    let mut req = capacity(&t);
    for (field, val) in [("cpu", &mut req.cpu), ("memory_mb", &mut req.memory)] {
        if let Some(n) = input.get(field).and_then(Value::as_u64) {
            if n == 0 || (n > *val && old.is_null()) {
                return Err(Fault::bad("invalid resource reduction"));
            }
            *val = n.min(*val);
        }
    }
    let used = totals(&all, None, id);
    if c.local {
        admit_host(used, req, host)
    } else {
        let defaults = Capacity {
            count: num(&s, "max_per_user"),
            cpu: s["user_cpu"].as_u64().unwrap_or(host.cpu),
            memory: s["user_memory_mb"].as_u64().unwrap_or(host.memory),
            disk: s["user_disk_mb"].as_u64().unwrap_or(host.disk),
        };
        admit(
            totals(&all, Some(who), id),
            used,
            req,
            quotas::effective(tx, who, defaults)?,
            host,
        )
    }
    .map_err(Fault::conflict)?;
    let m = model_for(tx, &user, &t, text(input, "model"))?;
    if !c.demo && (!c.local || !m.is_null() || !secrets.is_empty() || !old.is_null()) {
        return Err(Fault::unavailable(
            "managed server launches, restarts, secrets and gateway require live proof approval",
        ));
    }
    if !m.is_null() {
        c.vault.reveal(tx, "providers", text(&m, "provider_id"))?;
    }
    let blocked = providers(tx)?;
    let mut cfg = LaunchConfig {
        name: format!("msb-{id}"),
        image: text(&t, "image").into(),
        cpu: req.cpu as u32,
        memory_mib: req.memory,
        disk_mib: req.disk,
        command: strings(&t["command"]).map(str::to_owned).collect(),
        env: serde_json::from_value(t["env"].clone()).unwrap_or_default(),
        ..Default::default()
    };
    if let Some(mounts) = input.get("mounts").and_then(Value::as_array) {
        if !c.local && !mounts.is_empty() {
            return Err(Fault::deny());
        }
        for mount in mounts {
            let path = std::path::Path::new(text(mount, "host"));
            if !path.is_absolute() || !path.is_dir() || !text(mount, "guest").starts_with('/') {
                return Err(Fault::bad("invalid mount"));
            }
            cfg.mounts.push(MountConfig {
                host: path.into(),
                guest: text(mount, "guest").into(),
                read_only: mount["read_only"] == true,
            });
        }
    }
    for h in &blocked {
        cfg.rules.push(NetworkRule {
            action: NetworkAction::Deny,
            destination: h.clone(),
            protocol: None,
            port: None,
        });
    }
    for r in policy["rules"].as_array().into_iter().flatten() {
        cfg.rules.push(NetworkRule {
            action: if r["action"] == "allow" {
                NetworkAction::Allow
            } else {
                NetworkAction::Deny
            },
            destination: text(r, "host").into(),
            protocol: match text(r, "protocol") {
                "tcp" => Some(NetworkProtocol::Tcp),
                "udp" => Some(NetworkProtocol::Udp),
                _ => None,
            },
            port: match num(r, "port") {
                0 => None,
                n => Some(n as u16),
            },
        });
    }
    if policy["default"] == "allow" {
        for h in ["group:public", "group:private"] {
            cfg.rules.push(NetworkRule {
                action: NetworkAction::Allow,
                destination: h.into(),
                protocol: None,
                port: None,
            });
        }
    }
    for secret in &secrets {
        cfg.secrets.push(SecretBinding {
            name: text(secret, "name").into(),
            env: text(secret, "env").into(),
            value: c.vault.reveal(tx, "secrets", text(secret, "id"))?,
            hosts: strings(&secret["hosts"]).map(str::to_owned).collect(),
        });
    }
    let versions: Value = secrets
        .iter()
        .map(|s| (text(s, "id").to_owned(), s["version"].clone()))
        .collect();
    let image_digest = old["image_digest"]
        .as_str()
        .filter(|_| !text(old, "runtime_id").is_empty())
        .map(str::to_owned)
        .or_else(|| msb_runtime::image_reference_digest(&cfg.image));
    let b = json!({"id":id,"name":input["name"],"owner":who,"username":user.username,
 "template_id":tid,"template":t["name"],"template_version":t["version"],"runtime_name":cfg.name,"runtime_id":old["runtime_id"],
 "policy_id":policy["id"],"policy_version":policy["version"],"rules":policy["rules"],"default":policy["default"],"blocked_hosts":blocked,"network_generation":epoch(tx)?,"launch_network_generation":epoch(tx)?,
 "secret_versions":versions,"bindings_pending":!secrets.is_empty() || !m.is_null(),"image":cfg.image,"image_digest":image_digest,"model_id":m["id"],"model":m["name"],"provider_id":m["provider_id"],"cpu":req.cpu,"memory_mb":req.memory,"disk_mb":req.disk,
 "state":"starting","external":false,"outdated":false,"started_at":now(),"last_activity":now(),"idle_seconds":t["idle_seconds"],"lifetime_seconds":t["lifetime_seconds"],
 "launch_id":Uuid::new_v4().to_string(),
 "generation":num(old,"generation")+1,
 "runtime_version":c.rt.version(),"admission_decision":"allowed",
 "requested":{"cpu":input["cpu"],"memory_mb":input["memory_mb"]},"mounts":input["mounts"]});
    save(tx, &b)?;
    record(tx, &event(p, "sandbox.reserve", id))?;
    Ok((b, cfg))
}
fn outdated(db: &Connection, b: &Value) -> Result<bool> {
    if b["external"] == true || b["template_id"].is_null() {
        return Ok(false);
    }
    for (k, key, version) in [
        ("templates", "template_id", "template_version"),
        ("policies", "policy_id", "policy_version"),
    ] {
        if !get(db, k, text(b, key)).is_ok_and(|v| v["version"] == b[version]) {
            return Ok(true);
        }
    }
    if let Some(map) = b["secret_versions"].as_object() {
        for (id, ver) in map {
            if !get(db, "secrets", id).is_ok_and(|s| &s["version"] == ver) {
                return Ok(true);
            }
        }
    }
    Ok(providers(db)?.iter().any(|h| !definitely_denied(b, h)))
}
fn visible(db: &Connection, p: &Principal, mut b: Value) -> Result<Value> {
    authorize(p, &b)?;
    b.as_object_mut().unwrap().remove("cancel_requested");
    if b["state"] != "starting" || b["external"] == true {
        b.as_object_mut().unwrap().remove("launch_id");
    }
    b["outdated"] = json!(outdated(db, &b)?);
    b["provider_block_count"] = json!(strings(&b["blocked_hosts"]).count());
    let mut query =
        db.prepare("SELECT prompt,output FROM gateway_calls WHERE sandbox=? AND started>=?")?;
    let mut observations = query.query(params![text(&b, "id"), now().saturating_sub(86400)])?;
    let (mut requests, mut input, mut output) = (0_u64, 0_u64, 0_u64);
    // SQLite's integer SUM can overflow even when the total fits in a u64.
    while let Some(row) = observations.next()? {
        requests = requests.saturating_add(1);
        input = input.saturating_add(row.get(0)?);
        output = output.saturating_add(row.get(1)?);
    }
    b["requests"] = json!(requests);
    b["input_tokens"] = json!(input);
    b["output_tokens"] = json!(output);
    if !p.admin {
        for field in [
            "blocked_hosts",
            "secret_versions",
            "bindings_pending",
            "provider_id",
            "runtime_id",
            "runtime_name",
            "gateway_port",
            "mounts",
        ] {
            b.as_object_mut().unwrap().remove(field);
        }
    }
    Ok(b)
}
pub(super) async fn list_boxes(
    Extension(c): Extension<C>,
    Extension(p): Extension<Principal>,
) -> Reply {
    c.app.store.read(|db| {
        let values = boxes(db)?
            .into_iter()
            .filter(|b| authorize(&p, b).is_ok())
            .map(|b| visible(db, &p, b))
            .collect::<Result<Vec<_>>>()?;
        Ok(Json(json!(values)))
    })
}
pub(super) async fn detail(
    Extension(c): Extension<C>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Reply {
    c.app
        .store
        .read(|db| visible(db, &p, sandbox(db, &id)?).map(Json))
}
pub(super) async fn create(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Json(v): Json<Value>,
) -> Reply {
    if !valid_name(text(&v, "name")) {
        return Err(Fault::bad("invalid name"));
    }
    launch(&c, &cred, &Uuid::new_v4().to_string(), Some(v)).await
}
pub(super) async fn start(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Path(id): Path<String>,
) -> Reply {
    launch(&c, &cred, &id, None).await
}
pub(super) async fn cancel_launch(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Path(id): Path<String>,
    crate::ApiJson(v): crate::ApiJson<Value>,
) -> Reply {
    let launch_id = Uuid::parse_str(text(&v, "launch_id"))
        .map_err(|_| Fault::bad("valid launch_id required"))?
        .to_string();
    let actor = c.app.store.write(|tx| {
        let actor = recheck(&c, tx, &cred)?;
        let mut b = sandbox(tx, &id)?;
        authorize(&actor, &b)?;
        if b["external"] == true || b["state"] != "starting" || b["launch_id"] != launch_id {
            return Err(Fault::conflict("launch attempt is no longer pending"));
        }
        b["cancel_requested"] = json!(true);
        stop_intent(tx, b)?;
        Ok(actor)
    })?;
    // Keep the reservation and listener until the launch settles. Hold the
    // store lock while revoking, so a newer attempt cannot publish its lease
    // between the check and the revocation.
    let _ = c.app.store.read(|db| -> Result<()> {
        let b = sandbox(db, &id)?;
        if b["cancel_requested"] == true && b["launch_id"] == launch_id {
            gateway::cancel(&c, &id);
        }
        Ok(())
    });
    c.app.store.audit_safety(
        &AuditEvent::new(&actor.id, "sandbox.cancel", &id, "requested", "")
            .with_version("launch", &launch_id),
    );
    Ok(Json(json!({"cancel_requested":true})))
}

async fn launch(c: &C, cred: &Credential, id: &str, new: Option<Value>) -> Reply {
    // Let a disconnected request leave the queue before it can dispatch any work.
    let guard = c.operations.clone().lock_owned().await;
    if c.local
        && new.is_none()
        && c.app
            .store
            .read(|db| sandbox(db, id))
            .is_ok_and(|b| b["external"] == true)
    {
        // External starts can wait indefinitely and stay tied to the request.
        return launch_locked(c, cred, id, new, false).await;
    }
    let (c, cred, id) = (c.clone(), cred.clone(), id.to_owned());
    tokio::spawn(async move {
        let _guard = guard;
        launch_locked(&c, &cred, &id, new, false).await
    })
    .await
    .map_err(|_| Fault::internal())?
}
fn record_launch_refusal(c: &Control, p: &Principal, id: &str, reason: &'static str) -> Result<()> {
    c.app.store.audit(&AuditEvent::new(
        &p.id,
        "sandbox.start",
        id,
        "denied",
        reason,
    ))?;
    Ok(())
}
const LAUNCH_CANCELLED: &str = "launch cancelled";

fn pending_launch(db: &Connection, b: &Value) -> Result<()> {
    let current = sandbox(db, text(b, "id"))?;
    if current["launch_id"] != b["launch_id"] {
        return Err(Fault::conflict("launch attempt changed"));
    }
    if current["state"] != "starting" {
        return Err(if current["cancel_requested"] == true {
            Fault::conflict(LAUNCH_CANCELLED)
        } else {
            Fault::deny()
        });
    }
    Ok(())
}

async fn launch_locked(
    c: &C,
    cred: &Credential,
    id: &str,
    new: Option<Value>,
    admin_only: bool,
) -> Reply {
    let actor = |db: &Connection| -> Result<Principal> {
        let p = recheck(c, db, cred)?;
        if admin_only {
            admin(&p)?;
        }
        Ok(p)
    };
    let p = &c.app.store.read(&actor)?;
    if !c.trusted.load(Ordering::Acquire) {
        return Err(Fault::unavailable("runtime inventory unavailable"));
    }
    let old = if new.is_none() {
        c.app.store.read(|db| sandbox(db, id))?
    } else {
        Value::Null
    };
    if !old.is_null() {
        authorize(p, &old)?;
        if !matches!(text(&old, "state"), "stopped" | "error") {
            return Err(Fault::conflict("stop before starting"));
        }
        if c.local && old["external"] == true {
            let mut b = old;
            let attempt = c.app.store.write(|tx| -> Result<()> {
                let current = actor(tx)?;
                authorize(&current, &b)?;
                let host = host_limit(&settings(tx)?);
                let used = totals(&boxes(tx)?, None, id);
                admit_host(used, capacity(&b), host).map_err(Fault::conflict)?;
                // A detached start can outlive the request or the final database
                // write. Keep its slot until inventory confirms the outcome.
                b["state"] = json!("starting");
                b["generation"] = json!(num(&b, "generation") + 1);
                b["confirmed_stopped"] = json!(false);
                save(tx, &b)?;
                record(tx, &event(&current, "external.start", id))?;
                Ok(())
            });
            if let Err(fault) = attempt {
                record_launch_refusal(c, p, id, fault.1)?;
                return Err(fault);
            }
            let info =
                c.rt.start(text(&b, "runtime_id"), None)
                    .await
                    .map_err(runtime_error)?;
            if info.state != SandboxState::Running {
                return Err(Fault::unavailable("external start not confirmed"));
            }
            b["state"] = json!("running");
            if let Some(digest) = info.image_digest {
                b["image_digest"] = json!(digest);
            }
            c.app.store.write(|tx| save(tx, &b))?;
            return Ok(Json(b));
        }
    }
    let mut input = new.unwrap_or_else(|| old.clone());
    if !old.is_null() {
        input["model"] = old["model_id"].clone();
        // Preserve the user's explicit reduction, bounded by the current template.
        for key in ["cpu", "memory_mb"] {
            input[key] = old["requested"][key].clone();
        }
    }
    let attempt = c.app.store.write(|tx| {
        let current = actor(tx)?;
        if !old.is_null() {
            authorize(&current, &old)?;
        }
        reserve(tx, c, &current, id, &input, &old)
    });
    let (mut b, mut cfg) = match attempt {
        Ok(pair) => pair,
        Err(e) => {
            record_launch_refusal(c, p, id, e.1)?;
            return Err(e);
        }
    };
    const SETUP_FAILED: &str = "launch setup failed before dispatch";
    if !b["model_id"].is_null() {
        let session = match gateway::launch(c, id).await {
            Ok(session) => session,
            Err(error) => {
                rollback_reservation(c, &old, &b, p, SETUP_FAILED)?;
                return Err(error);
            }
        };
        b["gateway_port"] = json!(session.port);
        if b["template_id"] == opencode::TEMPLATE_ID {
            opencode::configure(&mut cfg, &b, &session);
        }
        cfg.gateway = Some(session);
    }
    let dispatch = if cfg.gateway.is_some() {
        c.app.store.write(|tx| {
            pending_launch(tx, &b)?;
            save(tx, &b)
        })
    } else {
        c.app.store.read(|db| pending_launch(db, &b))
    };
    if let Err(error) = dispatch {
        gateway::release(c, id);
        rollback_reservation(c, &old, &b, p, SETUP_FAILED)?;
        return Err(error);
    }
    let existing = text(&old, "runtime_id");
    let launched = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        if existing.is_empty() {
            c.rt.create(&cfg).await
        } else {
            c.rt.start(existing, Some(&cfg)).await
        }
    })
    .await;
    if let Ok(Ok(info)) = &launched {
        b["runtime_id"] = json!(info.id);
        if let Some(digest) = &info.image_digest {
            b["image_digest"] = json!(digest);
        }
        if info.has_managed_bindings {
            b["bindings_pending"] = json!(true);
        }
    }
    match launched {
        Ok(Ok(info)) if info.state == SandboxState::Running => {
            let result = c.app.store.write(|tx| {
                let p = &actor(tx)?;
                authorize(p, &b)?;
                pending_launch(tx, &b)?;
                let user = owner(tx, c, p, text(&b, "owner"))?;
                let template = get(tx, "templates", text(&b, "template_id"))?;
                if outdated(tx, &b)? || !grant(&user, &template) {
                    return Err(Fault::conflict("configuration changed during launch"));
                }
                model_for(tx, &user, &template, text(&b, "model_id"))?;
                let mut running = b.clone();
                running["network_generation"] = json!(epoch(tx)?);
                running["state"] = json!("running");
                running["last_activity"] = json!(now());
                clear_launch_attempt(&mut running);
                save(tx, &running)?;
                record(tx, &event(p, "sandbox.start", id))?;
                visible(tx, p, sandbox(tx, id)?).map(Json)
            });
            if result.is_err() {
                let _ = halt(c, &b, "launch.rollback").await;
            }
            result
        }
        Ok(Err(msb_runtime::RuntimeError::BeforeCreate(_))) if existing.is_empty() => {
            const REJECTED: &str = "runtime rejected launch before creation";
            gateway::release(c, id);
            rollback_reservation(c, &old, &b, p, REJECTED)?;
            Err(Fault::unavailable(REJECTED))
        }
        outcome => {
            gateway::cancel(c, id);
            let stopped = matches!(outcome, Ok(Ok(info)) if info.state == SandboxState::Stopped);
            let cleanup = c.app.store.write(|tx| -> Result<_> {
                preserve_cancel_request(tx, &mut b)?;
                if stopped && b["cancel_requested"] == true {
                    b = stop_intent(tx, b.clone())?;
                    return Ok(true);
                }
                b["state"] = json!("quarantined");
                save(tx, &b)?;
                Ok(false)
            });
            if !matches!(&cleanup, Ok(true)) {
                c.trusted.store(false, Ordering::Release);
            }
            if cleanup? {
                let _ = confirmed(c, &mut b).await;
                return Err(Fault::conflict(LAUNCH_CANCELLED));
            }
            Err(Fault::unavailable(
                "launch unconfirmed; awaiting reconciliation",
            ))
        }
    }
}
// Roll back only when no VM operation was dispatched.
fn rollback_reservation(
    c: &C,
    old: &Value,
    b: &Value,
    actor: &Principal,
    reason: &'static str,
) -> Result<()> {
    let id = text(b, "id");
    let cancelled = c.app.store.write(|tx| -> Result<_> {
        let current = sandbox(tx, id)?;
        if current["launch_id"] != b["launch_id"] {
            return Err(Fault::conflict("launch attempt changed"));
        }
        if old.is_null() {
            tx.execute("DELETE FROM instances WHERE id=?", [id])?;
        } else {
            save(tx, old)?;
        }
        Ok(current["cancel_requested"] == true)
    })?;
    c.app.store.audit_safety(&AuditEvent::new(
        &actor.id,
        "sandbox.start",
        id,
        "failed",
        reason,
    ));
    if cancelled {
        return Err(Fault::conflict(LAUNCH_CANCELLED));
    }
    Ok(())
}

fn clear_launch_attempt(b: &mut Value) {
    let b = b.as_object_mut().unwrap();
    b.remove("launch_id");
    b.remove("cancel_requested");
}

fn preserve_cancel_request(db: &Connection, b: &mut Value) -> Result<()> {
    // The row held across a runtime call can predate cancellation.
    if b["launch_id"].is_string() && b["cancel_requested"] != true {
        let current = sandbox(db, text(b, "id"))?;
        if current["launch_id"] == b["launch_id"] && current["cancel_requested"] == true {
            b["cancel_requested"] = json!(true);
        }
    }
    Ok(())
}

async fn halt(c: &C, b: &Value, actor: &str) -> Result<Value> {
    let id = text(b, "id");
    gateway::cancel(c, id);
    audit_stop(c, id, actor);
    let b = c.app.store.write(|tx| stop_intent(tx, b.clone()))?;
    finish_stop(c, b).await
}
fn stop_intent(db: &Connection, mut b: Value) -> Result<Value> {
    preserve_cancel_request(db, &mut b)?;
    b["state"] = json!("stopping");
    b["confirmed_stopped"] = json!(false);
    save(db, &b)?;
    Ok(b)
}
fn audit_stop(c: &C, id: &str, actor: &str) {
    c.app
        .store
        .audit_safety(&AuditEvent::new(actor, "sandbox.stop", id, "requested", ""));
}
async fn finish_stop(c: &C, mut b: Value) -> Result<Value> {
    let id = text(&b, "runtime_id");
    if id.is_empty() {
        return Err(Fault::unavailable(
            "stop unconfirmed; awaiting reconciliation",
        ));
    }
    c.rt.stop(id).await.map_err(runtime_error)?;
    confirmed(c, &mut b).await?;
    Ok(b)
}
fn needs_cleanup(b: &Value) -> bool {
    b["external"] != true
        && b["bindings_pending"].as_bool().unwrap_or_else(|| {
            !text(b, "template_id").is_empty()
                && (!b["model_id"].is_null()
                    || b["secret_versions"]
                        .as_object()
                        .is_some_and(|map| !map.is_empty()))
        })
}
async fn confirmed(c: &C, b: &mut Value) -> Result<()> {
    if needs_cleanup(b) {
        if c.rt.clear_bindings(text(b, "runtime_id")).await.is_err() {
            c.trusted.store(false, Ordering::Release);
            let id = text(b, "id").to_owned();
            gateway::cancel(c, &id);
            let first_failure = b["cleanup_failed"] != true;
            b["cleanup_failed"] = json!(true);
            b["bindings_pending"] = json!(true);
            b["confirmed_stopped"] = json!(false);
            b["state"] = json!("stopping");
            c.app.store.write(|tx| save(tx, b))?;
            if first_failure {
                c.app.store.audit_safety(&AuditEvent::new(
                    "reconciler",
                    "sandbox.cleanup",
                    &id,
                    "pending",
                    "runtime binding cleanup unconfirmed",
                ));
            }
            return Err(Fault::unavailable(
                "binding cleanup unconfirmed; awaiting reconciliation",
            ));
        }
        b["bindings_pending"] = json!(false);
        b.as_object_mut().unwrap().remove("cleanup_failed");
    }
    gateway::release(c, text(b, "id"));
    b["state"] = if b["quarantined"] == true {
        json!("quarantined")
    } else {
        json!("stopped")
    };
    b["confirmed_stopped"] = json!(true);
    b["gateway_port"] = Value::Null;
    clear_launch_attempt(b);
    c.app.store.write(|tx| save(tx, b))
}
pub(super) async fn stop(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Path(id): Path<String>,
) -> Reply {
    let _guard = c.operations.lock().await;
    let p = cred.recheck(&c.app).map_err(|_| Fault::deny())?;
    let b = c.app.store.read(|db| sandbox(db, &id))?;
    authorize(&p, &b)?;
    if b["state"] != "stopped" {
        halt(&c, &b, &p.id).await?;
    }
    c.app.store.read(|db| {
        let current = recheck(&c, db, &cred)?;
        visible(db, &current, sandbox(db, &id)?).map(Json)
    })
}
pub(super) async fn revoke(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Path(id): Path<String>,
) -> Reply {
    let p = cred.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    let (sandbox_id, generation) = id.rsplit_once('.').ok_or_else(Fault::missing)?;
    let generation = generation.parse::<u64>().map_err(|_| Fault::missing())?;
    c.app.store.read(|db| -> Result<()> {
        let b = sandbox(db, sandbox_id)?;
        if b["generation"] != generation || b["state"] != "running" || b["gateway_port"].is_null() {
            return Err(Fault::missing());
        }
        gateway::cancel(&c, sandbox_id);
        Ok(())
    })?;
    let _guard = c.operations.lock().await;
    let b = c.app.store.read(|db| sandbox(db, sandbox_id))?;
    if b["generation"] != generation || b["state"] == "stopped" {
        return Ok(Json(json!({"revoked":true})));
    }
    halt(&c, &b, &p.id).await.map(Json)
}
pub(super) async fn remove(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Path(id): Path<String>,
) -> Reply {
    let _guard = c.operations.lock().await;
    let p = cred.recheck(&c.app).map_err(|_| Fault::deny())?;
    let b = c.app.store.read(|db| sandbox(db, &id))?;
    authorize(&p, &b)?;
    ready(&c)?;
    if !matches!(text(&b, "state"), "stopped" | "error")
        && !(p.admin && b["quarantined"] == true && b["confirmed_stopped"] == true)
    {
        return Err(Fault::conflict("stop before deleting"));
    }
    c.app.store.audit(&event(&p, "sandbox.delete", &id))?;
    if !text(&b, "runtime_id").is_empty() {
        c.rt.delete(text(&b, "runtime_id"))
            .await
            .map_err(runtime_error)?;
    }
    c.app
        .store
        .write(|tx| tx.execute("DELETE FROM instances WHERE id=?", [&id]))?;
    Ok(Json(json!({"id":id})))
}
#[derive(Default)]
struct SandboxBatch {
    completed: Vec<String>,
    affected: Vec<String>,
}
impl SandboxBatch {
    fn add(&mut self, id: String, succeeded: bool) {
        if succeeded {
            self.completed.push(id);
        } else {
            self.affected.push(id);
        }
    }

    fn finish(self, failure: &'static str, interruption: Option<Fault>) -> Result<Response> {
        let fault = interruption
            .or_else(|| (!self.affected.is_empty()).then(|| Fault::unavailable(failure)));
        match fault {
            None => Ok(Json(self.completed).into_response()),
            Some(fault) if self.completed.is_empty() && self.affected.is_empty() => Err(fault),
            Some(Fault(status, error, _)) => Ok((
                status,
                Json(json!({"error":error,"completed":self.completed,"affected":self.affected})),
            )
                .into_response()),
        }
    }
}

pub(super) async fn stop_user_sandboxes(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Path(user): Path<String>,
) -> Result<Response> {
    let _guard = c.operations.lock().await;
    // Authorize and persist the entire safety action together. Reconciliation can
    // finish the stops if the client disconnects while the runtime is busy.
    let (actor, targets) = c.app.store.write(|tx| {
        let actor = recheck(&c, tx, &cred)?;
        admin(&actor)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=?)",
            [&user],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(Fault::missing());
        }
        let targets = boxes(tx)?
            .into_iter()
            .filter(|b| {
                b["owner"] == user
                    && b["external"] != true
                    && b["confirmed_stopped"] != true
                    && matches!(
                        text(b, "state"),
                        "starting" | "running" | "stopping" | "quarantined"
                    )
            })
            .map(|b| stop_intent(tx, b))
            .collect::<Result<Vec<_>>>()?;
        Ok((actor, targets))
    })?;
    for b in &targets {
        gateway::cancel(&c, text(b, "id"));
    }
    c.app.store.audit_safety(&AuditEvent::new(
        &actor.username,
        "user.stop_sandboxes",
        &user,
        "requested",
        "",
    ));
    let mut batch = SandboxBatch::default();
    for b in targets {
        let id = text(&b, "id").to_owned();
        audit_stop(&c, &id, &actor.username);
        batch.add(id, finish_stop(&c, b).await.is_ok());
    }
    batch.finish("one or more sandbox stops failed", None)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestartQuery {
    kind: Option<String>,
    id: Option<String>,
}

fn restart_candidate(db: &Connection, b: &Value, scope: Option<(&str, &str)>) -> Result<bool> {
    if b["state"] != "running" || b["external"] == true {
        return Ok(false);
    }
    let associated = match scope {
        None => true,
        Some(("templates", id)) => b["template_id"] == id,
        Some(("policies", id)) => b["policy_id"] == id,
        Some(("secrets", id)) => b["secret_versions"].get(id).is_some(),
        Some(("providers", id)) => match b.get("provider_id") {
            Some(provider) => provider == id,
            None if b["model_id"].is_string() => match get(db, "models", text(b, "model_id")) {
                Ok(model) => model["provider_id"] == id,
                Err(Fault(StatusCode::NOT_FOUND, _, _)) => false,
                Err(e) => return Err(e),
            },
            None => false,
        },
        Some(_) => false,
    };
    Ok(associated && outdated(db, b)?)
}

pub(super) async fn restart_outdated(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    query: std::result::Result<Query<RestartQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response> {
    let _guard = c.operations.lock().await;
    let p = cred.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    let Query(query) = query.map_err(|_| Fault::bad("invalid restart scope"))?;
    let scope = match (query.kind.as_deref(), query.id.as_deref()) {
        (None, None) => None,
        (Some(kind @ ("policies" | "templates" | "secrets" | "providers")), Some(id))
            if !id.is_empty() =>
        {
            Some((kind, id))
        }
        _ => {
            return Err(Fault::bad(
                "provide both a supported kind and a resource id",
            ));
        }
    };
    if !c.demo {
        return Err(Fault::unavailable(
            "managed restarts require live proof approval",
        ));
    }
    ready(&c)?;
    let ids = c.app.store.read(|db| -> Result<Vec<String>> {
        admin(&recheck(&c, db, &cred)?)?;
        if let Some((kind, id)) = scope {
            get(db, kind, id)?;
        }
        let mut ids = Vec::new();
        for b in boxes(db)? {
            if restart_candidate(db, &b, scope)? {
                ids.push(text(&b, "id").to_owned());
            }
        }
        Ok(ids)
    })?;
    let mut batch = SandboxBatch::default();
    for id in ids {
        let prepared = ready(&c).and_then(|_| {
            c.app.store.write(|tx| {
                let actor = recheck(&c, tx, &cred)?;
                admin(&actor)?;
                if let Some((kind, id)) = scope {
                    get(tx, kind, id)?;
                }
                let b = sandbox(tx, &id)?;
                if restart_candidate(tx, &b, scope)? {
                    Ok(Some((actor, stop_intent(tx, b)?)))
                } else {
                    Ok(None)
                }
            })
        });
        let (actor, b) = match prepared {
            Ok(Some(prepared)) => prepared,
            Ok(None) => continue,
            Err(error) => return batch.finish("one or more sandbox restarts failed", Some(error)),
        };
        gateway::cancel(&c, &id);
        audit_stop(&c, &id, &actor.username);
        let succeeded = finish_stop(&c, b).await.is_ok()
            && launch_locked(&c, &cred, &id, None, true).await.is_ok();
        batch.add(id, succeeded);
    }
    batch.finish("one or more sandbox restarts failed", None)
}
fn expired(b: &Value) -> bool {
    [
        ("idle_seconds", "last_activity"),
        ("lifetime_seconds", "started_at"),
    ]
    .iter()
    .any(|(limit, since)| {
        let duration = num(b, limit);
        duration > 0 && now().saturating_sub(num(b, since)) >= duration
    })
}
pub(super) async fn reconcile(c: &C) -> Result<()> {
    let _guard = c.operations.lock().await;
    let mut inventory = c.rt.inventory().await.map_err(runtime_error)?;
    let mut trusted = true;
    let restored = c.app.store.needs_restore_reconciliation()?;
    for mut b in c.app.store.read(|db| boxes(db))? {
        let id = text(&b, "id").to_owned();
        let rid = text(&b, "runtime_id");
        let index = inventory.iter().position(|i| {
            if rid.is_empty() {
                matches!(text(&b, "state"), "starting" | "stopping" | "quarantined")
                    && i.name == text(&b, "runtime_name")
            } else {
                i.id == rid
            }
        });
        let Some(index) = index else {
            if b["external"] == true {
                c.app
                    .store
                    .write(|tx| tx.execute("DELETE FROM instances WHERE id=?", [id]))?;
            } else if !c.demo
                && (needs_cleanup(&b)
                    || (matches!(text(&b, "state"), "starting" | "stopping" | "quarantined")
                        && b["confirmed_stopped"] != true))
            {
                // A create may finish after a timeout or crash. A missing catalog entry
                // alone cannot establish that the in-flight operation has terminated.
                trusted = false;
                gateway::cancel(c, &id);
                if b["state"] != "quarantined" {
                    b["state"] = json!("quarantined");
                    c.app.store.write(|tx| save(tx, &b))?;
                    c.app.store.audit_safety(&AuditEvent::new(
                        "reconciler",
                        "sandbox.quarantine",
                        &id,
                        "pending",
                        "runtime outcome unconfirmed",
                    ));
                }
            } else if !rid.is_empty() || b["state"] != "error" {
                gateway::cancel(c, &id);
                gateway::release(c, &id);
                b["runtime_id"] = Value::Null;
                b["gateway_port"] = Value::Null;
                b["state"] = json!("error");
                clear_launch_attempt(&mut b);
                c.app.store.write(|tx| save(tx, &b))?;
            }
            continue;
        };
        let info = inventory.swap_remove(index);
        b["runtime_id"] = json!(info.id);
        let pending =
            info.has_managed_bindings && b["external"] != true && b["bindings_pending"] != true;
        let digest = info
            .image_digest
            .filter(|digest| b["image_digest"] != *digest);
        if pending || digest.is_some() {
            b = c.app.store.write(|tx| -> Result<_> {
                let mut current = sandbox(tx, &id)?;
                current["runtime_id"] = b["runtime_id"].clone();
                if let Some(value) = digest {
                    current["image_digest"] = json!(value);
                }
                if pending {
                    current["bindings_pending"] = json!(true);
                    current["confirmed_stopped"] = json!(false);
                }
                save(tx, &current)?;
                Ok(current)
            })?;
        }
        match info.state {
            SandboxState::Unknown => {
                trusted = false;
                gateway::cancel(c, &id);
                b["state"] = json!("quarantined");
                b["confirmed_stopped"] = json!(false);
                c.app.store.write(|tx| save(tx, &b))?;
            }
            SandboxState::Stopped => {
                let externally_stopped = b["external"] == true && b["state"] == "running";
                if needs_cleanup(&b)
                    || externally_stopped
                    || (b["state"] != "stopped" && b["confirmed_stopped"] != true)
                {
                    gateway::cancel(c, &id);
                    if confirmed(c, &mut b).await.is_err() {
                        trusted = false;
                    }
                }
            }
            SandboxState::Running => {
                if b["external"] == true && c.local {
                    if b["state"] != "running" || b["confirmed_stopped"] == true {
                        if b["state"] != "starting" {
                            b["generation"] = json!(num(&b, "generation") + 1);
                        }
                        b["state"] = json!("running");
                        b["confirmed_stopped"] = json!(false);
                        c.app.store.write(|tx| save(tx, &b))?;
                    }
                    continue;
                }
                if restored
                    || b["state"] != "running"
                    || expired(&b)
                    || (!c.local && c.app.store.lookup_principal(text(&b, "owner"))?.is_none())
                    || (!b["model_id"].is_null() && !gateway::active(c, &id))
                {
                    if restored
                        || matches!(
                            text(&b, "state"),
                            "starting" | "quarantined" | "stopped" | "error"
                        )
                    {
                        b["quarantined"] = json!(true);
                    }
                    if halt(c, &b, "reconciler").await.is_err() {
                        trusted = false
                    }
                }
            }
        }
    }
    for info in inventory {
        let id = Uuid::new_v4().to_string();
        let state = if c.local {
            match info.state {
                SandboxState::Running => "running",
                SandboxState::Stopped => "stopped",
                SandboxState::Unknown => "quarantined",
            }
        } else {
            "quarantined"
        };
        let mut b = json!({"id":id,"bindings_pending":!c.local && info.has_managed_bindings,"name":info.name,"runtime_id":info.id,"runtime_name":info.name,"image":info.image,"image_digest":info.image_digest,"owner":"local","username":"local","state":state,"external":c.local,"quarantined":!c.local,"outdated":false});
        c.app.store.write(|tx| save(tx, &b))?;
        if !c.local {
            c.app.store.audit_safety(&AuditEvent::new(
                "reconciler",
                "sandbox.quarantine",
                &id,
                "requested",
                "unknown inventory",
            ));
            let result = match info.state {
                SandboxState::Running => halt(c, &b, "reconciler").await.map(|_| ()),
                SandboxState::Stopped => confirmed(c, &mut b).await,
                SandboxState::Unknown => Ok(()),
            };
            if result.is_err() {
                trusted = false;
            }
        }
        if info.state == SandboxState::Unknown {
            trusted = false
        }
    }
    if restored && trusted {
        c.app.store.finish_restore_reconciliation()?;
    }
    c.trusted.store(trusted, Ordering::Release);
    Ok(())
}
pub(super) async fn overview(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
) -> Reply {
    let (used, total, cpu) = super::metrics::snapshot().await;
    c.app.store.read(|db| {
        let tx = db.unchecked_transaction()?;
        let p = recheck(&c, &tx, &credential)?;
        let mut list = boxes(&tx)?;
        list.retain(|b| authorize(&p, b).is_ok());
        let reserved = totals(&list, None, "");
        let running = list.iter().filter(|b| b["state"] == "running").count();
        let gateway = c.demo
            && records(&tx, "providers")?
                .iter()
                .any(|x| x["enabled"] == true);
        let refusals = recent_refusals(&tx, &p)?;
        Ok(Json(json!({
            "runtime": if c.demo { "demo" } else { "microsandbox" },
            "inventory_trusted": c.trusted.load(Ordering::Acquire),
            "gateway": gateway,
            "running": running,
            "reserved_cpu": reserved.cpu,
            "reserved_memory_mb": reserved.memory,
            "reserved_disk_mb": reserved.disk,
            "cpu_total": std::thread::available_parallelism().ok().map(|n| n.get()),
            "cpu_percent": cpu,
            "memory_used_mb": used,
            "memory_total_mb": total,
            "refusals": refusals,
        })))
    })
}

fn recent_refusals(db: &Connection, p: &Principal) -> rusqlite::Result<Vec<Value>> {
    let actor = (!p.admin).then_some(p.id.as_str());
    let actor_filter = if actor.is_some() {
        "AND events.actor = ?1"
    } else {
        ""
    };
    let mut query = db.prepare(&format!(
        "SELECT users.username, events.reason, events.time, events.action
         FROM audit_events AS events JOIN users ON users.id = events.actor
         WHERE {OVERVIEW_REFUSALS} {actor_filter}
         ORDER BY events.time DESC, events.sequence DESC LIMIT 10"
    ))?;
    query
        .query_map(rusqlite::params_from_iter(actor), |row| {
            let username = row.get::<_, String>(0)?;
            let reason = row.get::<_, String>(1)?;
            let time = row.get::<_, u64>(2)?;
            let action = row.get::<_, String>(3)?;
            let reason = if action == "gateway.refuse" {
                gateway::refusal_reason(&reason)
            } else {
                &reason
            };
            Ok(json!({"username": username, "reason": reason, "time": time}))
        })?
        .collect()
}
