use super::*;
use crate::retention::retention_days;
const KINDS: [&str; 5] = ["templates", "policies", "providers", "models", "secrets"];
#[derive(Clone, Copy)]
struct Kind(&'static str);
pub(super) fn resource_routes() -> Router<AppState> {
    let mut r = Router::new();
    for kind in KINDS {
        let collection = Router::new()
            .route(&format!("/{kind}"), route_get(list).post(add))
            .route(
                &format!("/{kind}/{{id}}"),
                axum::routing::put(update).delete(drop_record),
            )
            .layer(Extension(Kind(kind)));
        r = r.merge(collection);
    }
    r
}
async fn list(
    Extension(c): Extension<C>,
    Extension(p): Extension<Principal>,
    Extension(Kind(k)): Extension<Kind>,
) -> Reply {
    if !matches!(k, "templates" | "models") {
        admin(&p)?
    }
    c.app.store.read(|db| {
        let as_of = now();
        let mut values = records(db, k)?;
        values.retain(|v| grant(&p, v));
        for v in &mut values {
            if k == "models" {
                v["enforceable"] = json!(get(db, "providers", text(v, "provider_id")).is_ok_and(
                    |provider| { gateway::enforceable(db, v, &provider).unwrap_or(false) }
                ));
                let (requests, tokens) = gateway::model_usage(db, &p.id, text(v, "id"), as_of)?;
                v["used"] = json!(tokens);
                v["daily_limit"] = json!(num(v, "daily_limit"));
                v["requests_used"] = json!(requests);
                v["request_limit"] = json!(num(v, "request_limit"));
            }
            if !p.admin {
                v.as_object_mut().unwrap().retain(|k, _| {
                    matches!(
                        k.as_str(),
                        "id" | "name"
                            | "version"
                            | "image"
                            | "memory_mb"
                            | "cpu"
                            | "models"
                            | "used"
                            | "daily_limit"
                            | "requests_used"
                            | "request_limit"
                    )
                });
            }
        }
        Ok(Json(json!(values)))
    })
}
pub(super) async fn versions(
    Extension(c): Extension<C>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Reply {
    admin(&p)?;
    c.app
        .store
        .read(|db| Ok(Json(json!(history(db, "policies", &id)?))))
}
async fn add(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Extension(Kind(k)): Extension<Kind>,
    Json(v): Json<Value>,
) -> Reply {
    let Json(mut created) = change(&c, &cred, k, None, Some(v)).await?;
    if k == "models" {
        created["enforceable"] = json!(false);
        if !c.demo {
            match gateway::probe_model(&c, &cred, text(&created, "id")).await {
                Ok(Json(result)) => {
                    created["enforceable"] = result["enforceable"].clone();
                    if result["enforceable"] == false {
                        created["probe_reason"] = result["reason"].clone();
                    }
                }
                Err(fault) => created["probe_reason"] = json!(fault.1),
            }
        }
    }
    Ok(Json(created))
}
async fn update(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Extension(Kind(k)): Extension<Kind>,
    Path(id): Path<String>,
    Json(v): Json<Value>,
) -> Reply {
    change(&c, &cred, k, Some(id), Some(v)).await
}
async fn drop_record(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Extension(Kind(k)): Extension<Kind>,
    Path(id): Path<String>,
) -> Reply {
    change(&c, &cred, k, Some(id), None).await
}
async fn change(
    c: &C,
    cred: &Credential,
    k: &'static str,
    id: Option<String>,
    input: Option<Value>,
) -> Reply {
    let _guard = if k == "templates" {
        Some(c.template_writes.lock().await)
    } else {
        None
    };
    let (result, safety) = c.app.store.write(|tx| -> Result<_> {
        let p = &recheck(c, tx, cred)?;
        admin(p)?;
        let old = id
            .as_deref()
            .map(|id| get(tx, k, id))
            .transpose()?
            .unwrap_or(Value::Null);
        let id = id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let deleted = input.is_none();
        let mut v = input.unwrap_or_else(|| old.clone());
        let fields = v
            .as_object_mut()
            .ok_or_else(|| Fault::bad("expected an object"))?;
        if k == "models" {
            for field in ["enforceable", "used", "requests_used"] {
                fields.remove(field);
            }
        }
        let mut sealed = None;
        let replacing_key = v
            .get("key")
            .is_some_and(|key| key.as_str().is_some_and(|s| !s.is_empty()));
        if !deleted {
            let field = match k {
                "secrets" => Some("value"),
                "providers" => Some("key"),
                _ => None,
            };
            if let Some(field) = field {
                let raw = v.as_object_mut().unwrap().remove(field);
                let supplied = raw
                    .as_ref()
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                if k == "providers"
                    && old["enabled"] == true
                    && v["enabled"] == false
                    && old["url"] == v["url"]
                    && old["name"] == v["name"]
                    && supplied.is_none()
                {
                    // A missing master key must not prevent an emergency disable.
                    // The unchanged ciphertext remains bound to this resource ID.
                    sealed = Some(tx.query_row(
                        "SELECT sealed FROM resources WHERE kind=? AND id=? AND version=?",
                        rusqlite::params![k, id, num(&old, "version")],
                        |row| row.get(0),
                    )?);
                } else {
                    let value = match supplied {
                        Some(s) => s.to_owned(),
                        None if !old.is_null() => {
                            if k == "providers" && old["url"] != v["url"] {
                                return Err(Fault::bad(
                                    "supply a new key when changing provider URL",
                                ));
                            }
                            c.vault.reveal(tx, k, &id)?
                        }
                        None => return Err(Fault::bad("credential required")),
                    };
                    if k == "providers"
                        && (value.len() > 4096 || !value.bytes().all(|b| b.is_ascii_graphic()))
                    {
                        return Err(Fault::bad("invalid provider key"));
                    }
                    sealed = Some(c.vault.seal(&id, &value)?);
                }
            }
            v["id"] = json!(id);
            // Revoking grants must remain possible if a provider has drifted or
            // another dependency became unavailable since the previous version.
            if !strict_grant_removal(k, &old, &v) {
                validate(tx, k, &mut v, c.local || c.demo)?;
            }
            if records(tx, k)?
                .iter()
                .any(|other| other["id"] != id && other["name"] == v["name"])
            {
                return Err(Fault::conflict("name already exists"));
            }
            if k == "providers" && v["enabled"] == true {
                let host = provider_host(&v)?;
                let affected: Vec<String> = boxes(tx)?
                    .iter()
                    .filter(|b| {
                        !matches!(text(b, "state"), "stopped" | "error")
                            && !(b["state"] == "quarantined" && b["confirmed_stopped"] == true)
                            && !definitely_denied(b, &host)
                    })
                    .map(|b| text(b, "id").to_owned())
                    .collect();
                if !affected.is_empty() {
                    return Err(Fault(
                        StatusCode::CONFLICT,
                        "stop incompatible sandboxes before enabling this provider",
                        affected,
                    ));
                }
            }
        }
        v["id"] = json!(id);
        v["version"] = json!(num(&old, "version") + 1);
        let before = if k == "providers" {
            providers(tx)?
        } else {
            vec![]
        };
        append(tx, k, &v, sealed, deleted)?;
        if k == "providers" && before != providers(tx)? {
            tx.execute("UPDATE network_epoch SET version=version+1", [])?;
        }
        let event = event(
            p,
            if deleted {
                "resource.delete"
            } else {
                "resource.save"
            },
            &id,
        )
        .with_version(k, &v["version"].to_string());
        let safety = if deleted {
            matches!(k, "providers" | "templates" | "models" | "secrets")
        } else {
            strict_grant_removal(k, &old, &v)
                || (k == "providers"
                    && old["enabled"] == true
                    && v["enabled"] == false
                    && !replacing_key
                    && old["url"] == v["url"]
                    && old["name"] == v["name"])
        };
        if !safety {
            record(tx, &event)?;
        }
        Ok((Json(v), safety.then_some(event)))
    })?;
    if let Some(event) = safety {
        c.app.store.audit_safety(&event);
    }
    Ok(result)
}

// Compare sets in both directions. A request that removes one membership but
// grants another must still have a successful transactional audit write.
fn strict_grant_removal(kind: &str, old: &Value, next: &Value) -> bool {
    if !matches!(kind, "templates" | "models") || old.is_null() {
        return false;
    }
    let public = |v: &Value| v["public"] == true;
    if next.get("public").is_some_and(|v| !v.is_boolean()) || (!public(old) && public(next)) {
        return false;
    }
    let mut reduced = public(old) && !public(next);
    for field in ["users", "groups"] {
        if next.get(field).is_some_and(|values| {
            !values
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_string))
        }) {
            return false;
        }
        let before = strings(&old[field]).collect::<std::collections::BTreeSet<_>>();
        let after = strings(&next[field]).collect::<std::collections::BTreeSet<_>>();
        if !after.is_subset(&before) {
            return false;
        }
        reduced |= before != after;
    }
    let fixed = |v: &Value| {
        let mut copy = v.clone();
        if let Some(map) = copy.as_object_mut() {
            for field in ["version", "public", "users", "groups"] {
                map.remove(field);
            }
            if kind == "models" {
                for field in ["daily_limit", "request_limit"] {
                    if map.get(field).and_then(Value::as_u64) == Some(0) {
                        map.remove(field);
                    }
                }
            }
        }
        copy
    };
    reduced && fixed(old) == fixed(next)
}
pub(super) fn definitely_denied(v: &Value, host: &str) -> bool {
    if strings(&v["blocked_hosts"]).any(|h| h == host) {
        return true;
    }
    if v["default"] != "deny" {
        return false;
    }
    v["rules"].as_array().is_some_and(|rules| {
        rules.iter().all(|r| {
            let h = text(r, "host");
            r["action"] == "deny" || (domain(h) && !h.eq_ignore_ascii_case(host))
        })
    })
}
pub(super) fn domain(h: &str) -> bool {
    h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || x == b'-')
        })
        && h.parse::<std::net::IpAddr>().is_err()
}
pub(super) fn provider_host(v: &Value) -> Result<String> {
    let u = url::Url::parse(text(v, "url")).map_err(|_| Fault::bad("invalid URL"))?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(Fault::bad("HTTPS provider URL required"));
    }
    Ok(u.host_str()
        .filter(|h| domain(h))
        .ok_or_else(|| Fault::bad("provider domain required"))?
        .to_owned())
}
pub(super) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.trim() == s
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " _./-:".contains(c))
}
fn valid_env(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with("MSB_")
        && !matches!(
            s,
            "SANDBOX_GATEWAY_URL" | "SANDBOX_GATEWAY_TOKEN" | "OPENCODE_GATEWAY_TOKEN"
        )
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn allowed(policy: &Value, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    for r in policy["rules"].as_array().into_iter().flatten() {
        // The credential is sent over HTTPS. A UDP rule cannot admit or deny it.
        if r["protocol"] == "udp" || !matches!(num(r, "port"), 0 | 443) {
            continue;
        }
        let h = text(r, "host").to_ascii_lowercase();
        if h.strip_prefix("domain:").unwrap_or(&h) == host
            || h.strip_prefix("*.")
                .or_else(|| h.strip_prefix("suffix:"))
                .is_some_and(|suffix| host.ends_with(&format!(".{suffix}")))
            || matches!(h.as_str(), "public" | "group:public" | "*" | "any")
        {
            return r["action"] == "allow";
        }
        if r["action"] == "deny" && !domain(&h) {
            return false;
        }
    }
    policy["default"] == "allow"
}
pub(super) fn bindings(db: &Connection, t: &Value, policy: &Value) -> Result<Vec<Value>> {
    let mut bindings = vec![];
    let mut vars = std::collections::HashSet::new();
    let blocked = providers(db)?;
    for id in strings(&t["secret_ids"]) {
        let s = get(db, "secrets", id)?;
        if !strings(&s["hosts"]).all(|host| {
            !blocked.iter().any(|h| h.eq_ignore_ascii_case(host)) && allowed(policy, host)
        }) {
            return Err(Fault::bad("secret destination denied by policy"));
        }
        let env = text(&s, "env");
        if !valid_env(env) || !vars.insert(env.to_owned()) || t["env"].get(env).is_some() {
            return Err(Fault::bad("duplicate environment variable"));
        }
        bindings.push(s);
    }
    Ok(bindings)
}
fn validate(db: &Connection, k: &str, v: &mut Value, flexible: bool) -> Result<()> {
    if !valid_name(text(v, "name")) {
        return Err(Fault::bad("invalid name"));
    }
    for field in ["users", "groups", "models", "secret_ids", "hosts"] {
        if let Some(array) = v.get(field) {
            if !array
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_string))
            {
                return Err(Fault::bad("expected string array"));
            }
        }
    }
    let fields = match k {
        "templates" => {
            if text(v, "image").is_empty()
                || !(1..=255).contains(&num(v, "cpu"))
                || !(64..=1048576).contains(&num(v, "memory_mb"))
            {
                return Err(Fault::bad("invalid image or resources"));
            }
            for timer in ["idle_seconds", "lifetime_seconds"] {
                if v.get(timer).is_some_and(|x| x.as_u64().is_none()) {
                    return Err(Fault::bad("timeouts must be nonnegative whole seconds"));
                }
            }
            if let Some(command) = v.get("command") {
                let args = command
                    .as_array()
                    .ok_or_else(|| Fault::bad("expected a startup argument array"))?;
                if args
                    .iter()
                    .any(|arg| arg.as_str().is_none_or(|s| s.contains('\0')))
                    || args
                        .first()
                        .is_some_and(|s| s.as_str().is_none_or(str::is_empty))
                {
                    return Err(Fault::bad("invalid startup command"));
                }
            }
            if !flexible
                && !text(v, "image")
                    .split_once("@sha256:")
                    .is_some_and(|(_, h)| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(Fault::bad("server images must be pinned by digest"));
            }
            let policy = get(db, "policies", text(v, "policy_id"))?;
            check_gateway_policy(v, &policy)?;
            bindings(db, v, &policy)?;
            for id in strings(&v["models"]) {
                get(db, "models", id)?;
            }
            if let Some(env) = v.get("env") {
                if !env.as_object().is_some_and(|o| {
                    o.iter()
                        .all(|(k, x)| valid_env(k) && x.as_str().is_some_and(|s| !s.contains('\0')))
                }) {
                    return Err(Fault::bad("invalid environment"));
                }
            }
            if v.get("disk_mb").is_none() {
                v["disk_mb"] = json!(4096)
            }
            if !(1..=1048576).contains(&num(v, "disk_mb")) {
                return Err(Fault::bad("invalid disk size"));
            }
            "image cpu memory_mb disk_mb policy_id secret_ids models users groups public env command idle_seconds lifetime_seconds allow_broad_internet"
        }
        "policies" => {
            if !matches!(text(v, "default"), "allow" | "deny") {
                return Err(Fault::bad("invalid default"));
            }
            for rule in v["rules"]
                .as_array()
                .ok_or_else(|| Fault::bad("rules required"))?
            {
                if !matches!(text(rule, "action"), "allow" | "deny")
                    || text(rule, "host").is_empty()
                    || text(rule, "host")
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
                    || rule
                        .get("port")
                        .is_some_and(|x| x.as_u64().is_none_or(|p| p > 65535))
                    || !matches!(text(rule, "protocol"), "" | "tcp" | "udp")
                {
                    return Err(Fault::bad("invalid rule"));
                }
            }
            opencode::check_policy_change(db, v)?;
            "rules default"
        }
        "models" => {
            get(db, "providers", text(v, "provider_id"))?;
            if !valid_name(text(v, "upstream")) {
                return Err(Fault::bad("upstream model required"));
            }
            for key in ["daily_limit", "request_limit"] {
                if v.get(key)
                    .is_some_and(|x| x.as_u64().is_none_or(|n| n > i64::MAX as u64))
                {
                    return Err(Fault::bad("invalid model limit"));
                }
            }
            if num(v, "daily_limit") > 0
                && !gateway::enforceable(db, v, &get(db, "providers", text(v, "provider_id"))?)?
            {
                return Err(Fault::bad("hard token limits require a verified provider"));
            }
            if v.get("minimum_output")
                .is_some_and(|val| !matches!(val.as_u64(), Some(1..=4096)))
            {
                return Err(Fault::bad("invalid minimum output"));
            }
            "provider_id upstream users groups public daily_limit request_limit minimum_output"
        }
        "providers" => {
            provider_host(v)?;
            "url enabled"
        }
        "secrets" => {
            if !valid_env(text(v, "env"))
                || strings(&v["hosts"]).next().is_none()
                || !strings(&v["hosts"]).all(domain)
            {
                return Err(Fault::bad(
                    "environment name and exact destination domains required",
                ));
            }
            "env hosts"
        }
        _ => return Err(Fault::missing()),
    };
    v.as_object_mut()
        .unwrap()
        .retain(|key, _| key == "name" || fields.split_whitespace().any(|f| key == f));
    Ok(())
}
pub(super) fn check_gateway_policy(t: &Value, p: &Value) -> Result<()> {
    if t["id"] == opencode::TEMPLATE_ID {
        return opencode::check_template(t, p);
    }
    let broad = p["default"] == "allow"
        || p["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|r| r["action"] == "allow" && !domain(text(r, "host")));
    if strings(&t["models"]).next().is_some()
        && broad
        && (t["allow_broad_internet"] != true || text(t, "name").eq_ignore_ascii_case("opencode"))
    {
        return Err(Fault::bad("gateway requires a strict allow list"));
    }
    Ok(())
}
pub(super) async fn read_settings(
    Extension(c): Extension<C>,
    Extension(p): Extension<Principal>,
) -> Reply {
    admin(&p)?;
    c.app
        .store
        .read(|db| Ok(Json(c.app.retention_overrides.response(settings(db)?)?)))
}
pub(super) async fn update_settings(
    Extension(c): Extension<C>,
    Extension(cred): Extension<Credential>,
    Json(v): Json<Value>,
) -> Reply {
    c.app.store.write(|tx| {
        let p = recheck(&c, tx, &cred)?;
        admin(&p)?;
        let mut s = settings(tx)?;
        let version = num(&s, "version");
        let fields = c.app.retention_overrides.fields();
        let changes_retention = fields.iter().any(|(field, _)| v.get(field.days).is_some());
        if (changes_retention || v.get("version").is_some())
            && v["version"].as_u64() != Some(version)
        {
            return Err(Fault::conflict(
                "settings version is missing or out of date",
            ));
        }
        let mut audit = event(&p, "settings.update", "default");
        for (field, pinned) in fields {
            if let Some(value) = v.get(field.days) {
                if pinned.is_some() {
                    return Err(Fault::conflict("retention is managed by a host flag"));
                }
                let days =
                    retention_days(value).ok_or_else(|| Fault::bad("invalid retention days"))?;
                s[field.days] = json!(days.get());
                audit = audit.with_version(field.days, &days.to_string());
            }
        }
        for key in [
            "max_sandboxes",
            "max_cpu",
            "max_memory_mb",
            "max_per_user",
            "max_disk_mb",
            "user_cpu",
            "user_memory_mb",
            "user_disk_mb",
        ] {
            if let Some(val) = v.get(key) {
                if !matches!(val.as_u64(), Some(1..=1000000000)) {
                    return Err(Fault::bad("invalid limit"));
                }
                s[key] = val.clone();
            }
        }
        let version = version + 1;
        s["version"] = json!(version);
        append(tx, "settings", &s, None, false)?;
        record(tx, &audit.with_version("settings", &version.to_string()))?;
        Ok(Json(c.app.retention_overrides.response(s)?))
    })
}
