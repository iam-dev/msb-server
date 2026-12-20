//! The built-in OpenCode template and its gateway-only configuration.
use super::*;
use msb_runtime::{GatewayConfig, LaunchConfig};

pub(super) const TEMPLATE_ID: &str = "opencode";
const POLICY_ID: &str = "opencode-egress";
const IMAGE: &str = "ghcr.io/anomalyco/opencode:1.18.4@sha256:a55db0fdcaca7b28651014f2f7ff8164d6cd188fa0be2fcedf2e4222e5c3b2c9";
const STARTUP_COMMAND: &[&str] = &[
    "/bin/sh",
    "-c",
    "mkdir -p /workspace && exec /bin/sleep infinity",
];
const GATEWAY_TOKEN_ENV: &str = "MSB_OPENCODE_GATEWAY_TOKEN";

pub(super) fn migrate(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS control_migrations(name TEXT PRIMARY KEY NOT NULL)",
    )?;
    if tx.execute(
        "INSERT OR IGNORE INTO control_migrations VALUES('opencode-v1')",
        [],
    )? == 0
    {
        return Ok(());
    }
    let policy = json!({
        "id":POLICY_ID, "name":seed_name(tx, "policies", "OpenCode Egress")?, "version":1,
        "default":"deny", "rules":[]
    });
    let template = json!({
        "id":TEMPLATE_ID, "name":seed_name(tx, "templates", "OpenCode")?, "version":1,
        "image":IMAGE, "policy_id":POLICY_ID, "cpu":2, "memory_mb":2048, "disk_mb":4096,
        "command":STARTUP_COMMAND, "env":{}, "secret_ids":[], "models":[], "users":[],
        "groups":[], "public":false, "allow_broad_internet":false
    });
    append(tx, "policies", &policy, None, false)?;
    append(tx, "templates", &template, None, false)
}

fn seed_name(tx: &Transaction<'_>, kind: &str, name: &str) -> Result<String> {
    let existing = records(tx, kind)?;
    let mut candidate = name.to_owned();
    let mut suffix = 1;
    while existing
        .iter()
        .any(|resource| resource["name"] == candidate)
    {
        candidate = format!("{name} built-in {suffix}");
        suffix += 1;
    }
    Ok(candidate)
}

pub(super) fn check_template(template: &Value, policy: &Value) -> Result<()> {
    if template["image"] != IMAGE || template["command"] != json!(STARTUP_COMMAND) {
        return Err(Fault::bad(
            "OpenCode requires its pinned image and startup command",
        ));
    }
    if template.get("env").is_some_and(|env| *env != json!({}))
        || strings(&template["secret_ids"]).next().is_some()
    {
        return Err(Fault::bad(
            "OpenCode uses gateway-managed credentials and environment",
        ));
    }
    if template["allow_broad_internet"] == true {
        return Err(Fault::bad("OpenCode requires a strict allow list"));
    }
    check_policy(policy)
}

pub(super) fn check_policy_change(db: &Connection, policy: &Value) -> Result<()> {
    let used_by_opencode = match get(db, "templates", TEMPLATE_ID) {
        Ok(template) => template["policy_id"] == policy["id"],
        Err(Fault(StatusCode::NOT_FOUND, ..)) => false,
        Err(error) => return Err(error),
    };
    if used_by_opencode || policy["id"] == POLICY_ID {
        check_policy(policy)?;
    }
    Ok(())
}

fn check_policy(policy: &Value) -> Result<()> {
    let strict = policy["default"] == "deny"
        && policy["rules"].as_array().is_some_and(|rules| {
            rules.iter().all(|rule| {
                rule["action"] == "deny"
                    || (rule["action"] == "allow" && resources::domain(text(rule, "host")))
            })
        });
    if !strict {
        return Err(Fault::bad("OpenCode requires a strict allow list"));
    }
    Ok(())
}

pub(super) fn configure(launch: &mut LaunchConfig, sandbox: &Value, gateway: &GatewayConfig) {
    let model = text(sandbox, "model_id");
    let config = json!({
        "autoupdate": false, "share": "disabled", "enabled_providers": ["msb"],
        "shell": "/bin/sh", "model": format!("msb/{model}"), "small_model": format!("msb/{model}"),
        "provider": {"msb": {
            "npm": "@ai-sdk/openai-compatible", "name": "MSB Gateway",
            "options": {
                "baseURL": format!("http://host.microsandbox.internal:{}/v1", gateway.port),
                "apiKey": format!("{{env:{GATEWAY_TOKEN_ENV}}}"),
            },
            "models": { (model): {
                "name": sandbox["model"], "limit": {"context":32768,"output":4096}, "tool_call":true
            } }
        }}
    });
    launch.env.extend([
        ("OPENCODE_CONFIG_CONTENT".into(), config.to_string()),
        ("OPENCODE_DISABLE_MODELS_FETCH".into(), "1".into()),
        ("OPENCODE_DISABLE_PROJECT_CONFIG".into(), "1".into()),
        (GATEWAY_TOKEN_ENV.into(), gateway.token.clone()),
    ]);
}

pub(super) fn terminal_command(sandbox: &Value) -> Vec<String> {
    if sandbox["template_id"] == TEMPLATE_ID {
        vec!["/usr/local/bin/opencode".into(), "/workspace".into()]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_selects_the_authorized_gateway_model_and_session() {
        let mut launch = LaunchConfig::default();
        configure(
            &mut launch,
            &json!({"model_id":"model-id","model":"Team model"}),
            &GatewayConfig {
                port: 41000,
                token: "sandbox-session".into(),
            },
        );
        let config: Value = serde_json::from_str(&launch.env["OPENCODE_CONFIG_CONTENT"]).unwrap();
        let gateway = &config["provider"]["msb"];
        assert_eq!(config["enabled_providers"], json!(["msb"]));
        assert_eq!(config["model"], "msb/model-id");
        assert_eq!(config["small_model"], config["model"]);
        assert_eq!(gateway["models"]["model-id"]["name"], "Team model");
        assert_eq!(
            gateway["options"]["baseURL"],
            "http://host.microsandbox.internal:41000/v1"
        );
        assert_eq!(
            gateway["options"]["apiKey"],
            "{env:MSB_OPENCODE_GATEWAY_TOKEN}"
        );
        assert!(!config.to_string().contains("sandbox-session"));
        assert_eq!(launch.env["MSB_OPENCODE_GATEWAY_TOKEN"], "sandbox-session");
        assert_eq!(launch.env["OPENCODE_DISABLE_MODELS_FETCH"], "1");
        assert_eq!(launch.env["OPENCODE_DISABLE_PROJECT_CONFIG"], "1");
        assert!(launch.secrets.is_empty());
    }

    #[test]
    fn only_the_builtin_template_opens_opencode() {
        assert_eq!(
            terminal_command(&json!({"template_id":"opencode", "template":"Renamed"})),
            ["/usr/local/bin/opencode", "/workspace"],
        );
        assert!(
            terminal_command(&json!({"template_id":"custom", "template":"OpenCode"})).is_empty()
        );
    }
}
