//! P1-7: run the pinned OpenCode CLI against a local, scripted streaming gateway.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures_util::{StreamExt, stream};
use microsandbox::{NetworkPolicy, Sandbox};
use serde_json::{Value, json};

use crate::fixtures::Fixtures;
use crate::harness::{Expected, Kind, ProofReport};
use crate::host::{
    GUEST_LIMIT, LIFECYCLE_LIMIT, PROBE_LIMIT, PULL_LIMIT, ProofCx, local_ctx, timed,
};
use crate::listener::{Listener, ct_eq};
use crate::probe::HOST_ALIAS;

use super::p0_1_gateway_port::gateway_policy;

const ID: &str = "P1-7";
const TITLE: &str = "OpenCode against a gateway";
const CONFIG_PATH: &str = "/workspace/opencode.json";
const CLI: &str = "/tmp/proof-opencode/node_modules/.bin/opencode";
const TOOL_CALL: &str = "call_proof_bash";
const MODEL: &str = "proof-model";
const SHORT_RUN: Duration = Duration::from_secs(60);
const PROMPT_RUN: Duration = Duration::from_secs(180);

const REQUIRED: &[(&str, &str)] = &[
    ("install", "OpenCode installs"),
    (
        "noninteractive-config",
        "OpenCode uses its file configuration with stdin closed",
    ),
    (
        "reaches-gateway",
        "its streaming request arrives with the session bearer",
    ),
    ("streamed-tool-call", "it executes the streamed tool call"),
    (
        "second-turn",
        "it sends the tool result and receives the final answer",
    ),
    (
        "works-with-only-gateway",
        "the conversation completes under the gateway and npm allowlist",
    ),
    (
        "bad-token",
        "a 401 surfaces as a nonzero exit within 60 seconds",
    ),
    (
        "mid-stream-cut",
        "a dropped stream ends the run within 60 seconds",
    ),
    (
        "max-tokens-honoured",
        "OpenCode completes when the gateway enforces a lower output bound",
    ),
];
const OBSERVATIONS: &[(&str, &str)] = &[
    ("config-used", "the configuration and its guest file path"),
    (
        "request-shape",
        "request path, streaming flag and tool definition keys",
    ),
    ("usage-requested", "whether OpenCode requested stream usage"),
    (
        "denied-attempts",
        "denied destinations visible in OpenCode stderr",
    ),
];

pub fn expected(_: &Fixtures) -> Vec<Expected> {
    REQUIRED
        .iter()
        .map(|(id, _)| Expected {
            id,
            path: None,
            kind: Kind::Required,
        })
        .chain(OBSERVATIONS.iter().map(|(id, _)| Expected {
            id,
            path: None,
            kind: Kind::Observation,
        }))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Conversation,
    Cut,
    Bounded,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Unauthorized,
    Invalid,
    Auxiliary,
    Tool,
    Final,
    Cut,
    Bounded,
}

struct RequestRecord {
    path: String,
    stream: Option<bool>,
    tool_keys: Vec<String>,
    usage: Option<bool>,
    reply: Reply,
}

struct Gateway {
    token: String,
    mode: Mutex<Mode>,
    requests: Mutex<Vec<RequestRecord>>,
}

impl Gateway {
    fn new(token: &str, mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            token: token.to_owned(),
            mode: Mutex::new(mode),
            requests: Mutex::default(),
        })
    }

    fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/v1/chat/completions", post(completions))
            .with_state(Arc::clone(self))
    }

    fn saw(&self, reply: Reply) -> bool {
        self.count(reply) > 0
    }

    fn count(&self, reply: Reply) -> usize {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|request| request.reply == reply)
            .count()
    }

    fn set_mode(&self, mode: Mode) {
        *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    }
}

async fn completions(
    State(gateway): State<Arc<Gateway>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(mut request): Json<Value>,
) -> Response {
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|header| header.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|bearer| ct_eq(bearer, gateway.token.as_bytes()));
    let tools = request["tools"].as_array().into_iter().flatten();
    let mut tool_keys = Vec::new();
    let mut has_bash = false;
    for tool in tools {
        has_bash |= tool["function"]["name"] == "bash";
        if let Some(fields) = tool.as_object() {
            tool_keys.extend(fields.keys().cloned());
        }
        if let Some(fields) = tool["function"].as_object() {
            tool_keys.extend(fields.keys().map(|key| format!("function.{key}")));
        }
    }
    tool_keys.sort_unstable();
    tool_keys.dedup();
    let stream = request["stream"].as_bool();
    let usage = request["stream_options"]["include_usage"].as_bool();
    let has_tool_result = request["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|message| {
            message["role"] == "tool"
                && message["tool_call_id"] == TOOL_CALL
                && !message["content"].is_null()
        });
    let mode = *gateway.mode.lock().unwrap_or_else(|e| e.into_inner());
    let reply = if !authorized {
        Reply::Unauthorized
    } else if request["model"] != MODEL || stream != Some(true) {
        Reply::Invalid
    } else if has_tool_result && mode == Mode::Conversation {
        Reply::Final
    } else if !has_bash {
        // Title/summary requests must not consume the scripted tool or count as its final turn.
        Reply::Auxiliary
    } else {
        match mode {
            Mode::Conversation => Reply::Tool,
            Mode::Cut => Reply::Cut,
            Mode::Bounded => Reply::Bounded,
        }
    };
    gateway
        .requests
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(RequestRecord {
            path: uri.path().to_owned(),
            stream,
            tool_keys,
            usage,
            reply,
        });

    match reply {
        Reply::Unauthorized => (StatusCode::UNAUTHORIZED, Json(json!({"error":{"message":"invalid gateway bearer","type":"invalid_request_error","code":"invalid_api_key"}}))).into_response(),
        Reply::Invalid => (StatusCode::BAD_REQUEST, Json(json!({"error":{"message":"expected the proof model and stream=true"}}))).into_response(),
        Reply::Cut => {
            let bytes = Bytes::from(sse(chunk(json!({"role":"assistant","content":"partial"}), None)));
            let events = stream::once(async move { Ok(bytes) }).chain(stream::once(async {
                // Let the first chunk flush, then end the HTTP body with a transport error.
                tokio::time::sleep(Duration::from_millis(100)).await;
                Err(std::io::Error::other("scripted stream interruption"))
            }));
            sse_response(Body::from_stream(events))
        }
        Reply::Tool => {
            let command = json!({"command":"printf 'proof-ok\\n' > /workspace/out.txt"}).to_string();
            let (start, end) = command.split_at(command.len() / 2);
            let data = sse(chunk(json!({"role":"assistant","tool_calls":[{
                "index":0,"id":TOOL_CALL,"type":"function","function":{"name":"bash","arguments":start}
            }]}), None)) + &sse(chunk(json!({"tool_calls":[{
                "index":0,"function":{"arguments":end}
            }]}), None)) + &sse(chunk(json!({}), Some("tool_calls"))) + "data: [DONE]\n\n";
            sse_response(Body::from(data))
        }
        Reply::Bounded => {
            // No upstream exists in this proof. The scripted upstream emits at most one text
            // delta after the gateway clamps the outgoing request to a two-token bound.
            let requested = request["max_tokens"].as_u64()
                .or_else(|| request["max_completion_tokens"].as_u64());
            request["max_tokens"] = json!(requested.unwrap_or(2).min(2));
            if let Some(fields) = request.as_object_mut() {
                fields.remove("max_completion_tokens");
            }
            let text = if request["max_tokens"] == 0 { "" } else { "short" };
            final_stream(text, "length")
        }
        Reply::Auxiliary => final_stream("proof", "stop"),
        Reply::Final => final_stream("done", "stop"),
    }
}

fn chunk(delta: Value, finish: Option<&str>) -> Value {
    json!({"id":"chatcmpl-proof","object":"chat.completion.chunk","created":1,"model":MODEL,
           "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
}

fn sse(data: Value) -> String {
    format!("data: {data}\n\n")
}

fn sse_response(body: Body) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

fn final_stream(text: &str, finish: &str) -> Response {
    let data = sse(chunk(json!({"role":"assistant","content":text}), None))
        + &sse(chunk(json!({}), Some(finish)))
        + &sse(
            json!({"id":"chatcmpl-proof","object":"chat.completion.chunk","created":1,"model":MODEL,
                      "choices":[],"usage":{"prompt_tokens":12,"completion_tokens":u64::from(!text.is_empty()),"total_tokens":12+u64::from(!text.is_empty())}}),
        )
        + "data: [DONE]\n\n";
    sse_response(Body::from(data))
}

fn config(port: u16) -> Value {
    json!({
        "$schema": "https://opencode.ai/config.json",
        "autoupdate": false, "share": "disabled", "enabled_providers": ["proof"],
        "shell": "/bin/sh", "permission": {"bash":"allow"},
        "model": "proof/proof-model", "small_model": "proof/proof-model",
        "provider": {"proof": {
            "npm": "@ai-sdk/openai-compatible", "name": "Proof gateway",
            "options": {"baseURL": format!("http://{HOST_ALIAS}:{port}/v1"), "apiKey": "{env:PROOF_GATEWAY_KEY}"},
            "models": { (MODEL): {"name":"Proof model","limit":{"context":32768,"output":128},"tool_call":true} }
        }}
    })
}

struct CommandResult {
    code: i32,
    stdout: String,
    stderr: String,
}

async fn command(
    sb: &Sandbox,
    script: &str,
    limit: Duration,
    token: Option<&str>,
) -> Result<CommandResult> {
    timed("OpenCode guest command", limit, async {
        let output = sb
            .shell_with(script, |exec| {
                let exec = exec
                    .stdin_null()
                    .env("CI", "1")
                    .env("OPENCODE_DISABLE_MODELS_FETCH", "1");
                if let Some(token) = token {
                    exec.cwd("/workspace")
                        .env("OPENCODE_CONFIG", CONFIG_PATH)
                        .env("PROOF_GATEWAY_KEY", token)
                } else {
                    exec
                }
            })
            .await
            .map_err(|_| anyhow!("the SDK could not complete the command"))?;
        Ok(CommandResult {
            code: output.status().code,
            stdout: String::from_utf8_lossy(output.stdout_bytes()).into_owned(),
            stderr: String::from_utf8_lossy(output.stderr_bytes()).into_owned(),
        })
    })
    .await
}

fn output_has_text(stdout: &str, expected: &str) -> bool {
    stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .any(|event| {
            event["type"] == "text"
                && event["part"]["text"]
                    .as_str()
                    .is_some_and(|text| text.trim() == expected)
        })
}

fn denied_destinations(stderr: &str, token: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for line in stderr.lines() {
        let lower = line.to_ascii_lowercase();
        if ![
            "denied",
            "econnrefused",
            "enotfound",
            "eai_again",
            "enetunreach",
        ]
        .iter()
        .any(|s| lower.contains(s))
        {
            continue;
        }
        for candidate in line.split_whitespace() {
            let candidate = candidate.trim_matches(['\'', '"', '(', ')', ',', ';']);
            if let Ok(url) = url::Url::parse(candidate) {
                if matches!(url.scheme(), "http" | "https") {
                    if let Some(host) = url.host_str().filter(|h| !h.contains(token)) {
                        hosts.push(host.to_owned());
                    }
                }
            }
        }
    }
    hosts.sort_unstable();
    hosts.dedup();
    hosts
}

fn record(report: &mut ProofReport, id: &str, result: Result<(bool, String)>) {
    let claim = REQUIRED
        .iter()
        .find(|(key, _)| *key == id)
        .map_or(id, |(_, claim)| claim);
    match result {
        Ok((pass, detail)) => report.on(None).require(id, claim, pass, detail),
        Err(error) => report.on(None).skip(id, claim, error.to_string()),
    }
}

async fn sandbox(cx: &ProofCx, port: u16) -> Result<Sandbox> {
    // Same DNS/metadata/host-port restrictions as P0-1, with the npm registry for installation.
    let mut policy = gateway_policy(port);
    let npm = NetworkPolicy::builder()
        .default_deny()
        .egress(|e| e.tcp().port(443).allow().domain("registry.npmjs.org"))
        .build()
        .map_err(|e| anyhow!("{e}"))?;
    policy.rules.extend(npm.rules);
    let ctx = local_ctx(&cx.home(ID))?;
    timed("create OpenCode sandbox", LIFECYCLE_LIMIT, async {
        Sandbox::ctx(&ctx)
            .builder(cx.name(ID, "node"))
            .image(cx.image.as_str())
            .cpus(2)
            .memory(2048_u32)
            .network(|n| n.policy(policy))
            .create()
            .await
            .map_err(|e| anyhow!("{e}"))
    })
    .await
}

async fn listener(gateway: &Arc<Gateway>) -> Result<Listener> {
    timed(
        "bind proof gateway",
        PROBE_LIMIT,
        Listener::start_with(Ipv4Addr::LOCALHOST.into(), gateway.router()),
    )
    .await
}

async fn prompt(sb: &Sandbox, token: &str, limit: Duration) -> Result<CommandResult> {
    let script = format!(
        "exec {CLI} run --format json --model proof/proof-model 'Use the tool when the model asks, then give the final answer.'"
    );
    command(sb, &script, limit, Some(token)).await
}

async fn exercise(cx: &ProofCx, report: &mut ProofReport) -> Result<()> {
    let token = format!("{:032x}", rand::random::<u128>());
    let gateway = Gateway::new(&token, Mode::Conversation);
    let server = listener(&gateway).await?;
    let port = server.port;
    let sb = sandbox(cx, port).await?;
    let install = command(
        &sb,
        "npm install --prefix /tmp/proof-opencode --no-audit --no-fund opencode-ai@1.18.4",
        PULL_LIMIT,
        None,
    )
    .await;
    let installed = install.as_ref().is_ok_and(|r| r.code == 0);
    record(
        report,
        "install",
        install.map(|r| (r.code == 0, format!("npm exit {}", r.code))),
    );
    if !installed {
        return Err(anyhow!(
            "OpenCode installation did not complete successfully"
        ));
    }

    let help = command(&sb, &format!("{CLI} run --help"), GUEST_LIMIT, None).await?;
    if help.code != 0 || !help.stdout.contains("--format") || !help.stdout.contains("--model") {
        return Err(anyhow!(
            "the pinned CLI did not expose the expected noninteractive options"
        ));
    }
    let cfg = config(port);
    let script = format!(
        "mkdir -p /workspace && cat > {CONFIG_PATH} <<'MSB_PROOF_CONFIG'\n{cfg}\nMSB_PROOF_CONFIG"
    );
    if command(&sb, &script, GUEST_LIMIT, None).await?.code != 0 {
        return Err(anyhow!("could not write the OpenCode configuration"));
    }
    report.on(None).observe(
        "config-used",
        OBSERVATIONS[0].1,
        format!(
            "{CONFIG_PATH}: {}",
            cfg.to_string()
                .replace("{env:PROOF_GATEWAY_KEY}", "<token>")
        ),
    );

    let result = prompt(&sb, &token, PROMPT_RUN).await;
    let saw_tool = gateway.saw(Reply::Tool);
    let saw_final = gateway.saw(Reply::Final);
    let wrote_marker = command(&sb, "cat /workspace/out.txt", GUEST_LIMIT, None).await;
    let marker_matches = wrote_marker
        .as_ref()
        .is_ok_and(|r| r.code == 0 && r.stdout.trim() == "proof-ok");
    let completed = result
        .as_ref()
        .is_ok_and(|r| r.code == 0 && output_has_text(&r.stdout, "done"));
    if let Ok(r) = &result {
        record(
            report,
            "noninteractive-config",
            Ok((saw_tool, format!("stdin closed; CLI exit {}", r.code))),
        );
        record(
            report,
            "reaches-gateway",
            Ok((
                saw_tool,
                format!("authenticated streamed tool request observed: {saw_tool}"),
            )),
        );
        record(
            report,
            "second-turn",
            Ok((
                saw_final && completed,
                format!(
                    "matching tool-result request observed: {saw_final}; final CLI exit {}",
                    r.code
                ),
            )),
        );
        record(
            report,
            "works-with-only-gateway",
            Ok((
                completed && saw_tool && saw_final && marker_matches,
                "default deny with gateway DNS, the gateway port and registry.npmjs.org:443"
                    .to_owned(),
            )),
        );
    } else if saw_tool {
        record(
            report,
            "reaches-gateway",
            Ok((
                true,
                "authenticated streamed tool request observed".to_owned(),
            )),
        );
    }
    if saw_tool || result.is_ok() {
        record(
            report,
            "streamed-tool-call",
            wrote_marker.map(|_| {
                (
                    saw_tool && marker_matches,
                    format!("workspace marker matched: {marker_matches}"),
                )
            }),
        );
    }
    let denied = result
        .as_ref()
        .map(|r| denied_destinations(&r.stderr, &token));
    report.on(None).observe(
        "denied-attempts",
        OBSERVATIONS[3].1,
        match denied {
            Ok(hosts) if !hosts.is_empty() => hosts.join(", "),
            Ok(_) => "no destination identified from sanitized stderr".to_owned(),
            Err(_) => "the command did not return stderr".to_owned(),
        },
    );
    {
        let requests = gateway.requests.lock().unwrap_or_else(|e| e.into_inner());
        let shapes: Vec<_> = requests
            .iter()
            .map(|r| format!("{} stream={:?} tools={:?}", r.path, r.stream, r.tool_keys))
            .collect();
        let usage: Vec<_> = requests.iter().map(|r| r.usage).collect();
        report
            .on(None)
            .observe("request-shape", OBSERVATIONS[1].1, format!("{shapes:?}"));
        report.on(None).observe(
            "usage-requested",
            OBSERVATIONS[2].1,
            format!("include_usage per request: {usage:?}"),
        );
    }

    let unauthorized_before = gateway.count(Reply::Unauthorized);
    let wrong = prompt(&sb, "incorrect-proof-token", SHORT_RUN).await;
    let saw_401 = gateway.count(Reply::Unauthorized) > unauthorized_before;
    record(
        report,
        "bad-token",
        wrong.map(|r| {
            (
                r.code != 0 && saw_401,
                format!("CLI exit {}; 401 observed: {saw_401}", r.code),
            )
        }),
    );
    for (mode, reply, id) in [
        (Mode::Cut, Reply::Cut, "mid-stream-cut"),
        (Mode::Bounded, Reply::Bounded, "max-tokens-honoured"),
    ] {
        gateway.set_mode(mode);
        let result = async {
            let result = prompt(&sb, &token, SHORT_RUN).await?;
            let observed = gateway.saw(reply);
            let pass = observed
                && (mode == Mode::Cut
                    || (result.code == 0 && output_has_text(&result.stdout, "short")));
            Ok((
                pass,
                format!(
                    "scripted response observed: {observed}; CLI exit {}",
                    result.code
                ),
            ))
        }
        .await;
        record(report, id, result);
    }
    server.stop().await;
    result.map(|_| ())
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(ID, TITLE, &cx.meta);
    let failure = exercise(cx, &mut report)
        .await
        .err()
        .map(|e| format!("{e:#}"));
    let reason = failure
        .as_deref()
        .unwrap_or("prerequisite was not observed");
    for (id, claim) in REQUIRED {
        if !report.checks.iter().any(|check| check.id == *id) {
            report.on(None).skip(id, claim, reason);
        }
    }
    for (id, claim) in OBSERVATIONS {
        if !report.checks.iter().any(|check| check.id == *id) {
            report
                .on(None)
                .observe(id, claim, format!("not recorded: {reason}"));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn request(
        mode: Mode,
        token: &str,
        body: Value,
    ) -> (Listener, Arc<Gateway>, reqwest::Response) {
        let gateway = Gateway::new("test-token", mode);
        let server = listener(&gateway).await.unwrap();
        let response = reqwest::Client::builder()
            .no_proxy()
            .timeout(PROBE_LIMIT)
            .build()
            .unwrap()
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                server.port
            ))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        (server, gateway, response)
    }

    fn prompt_body(messages: Value) -> Value {
        json!({"model":MODEL,"stream":true,"messages":messages,
               "tools":[{"type":"function","function":{"name":"bash","parameters":{"type":"object"}}}]})
    }

    #[tokio::test]
    async fn gateway_requires_the_bearer() {
        let (_server, gateway, response) =
            request(Mode::Conversation, "wrong-token", prompt_body(json!([]))).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(gateway.saw(Reply::Unauthorized));
        assert!(!gateway.saw(Reply::Tool));
    }

    #[tokio::test]
    async fn gateway_streams_a_shell_call_and_finishes_after_its_tool_result() {
        let (_server, _, response) =
            request(Mode::Conversation, "test-token", prompt_body(json!([]))).await;
        let content = response.text().await.unwrap();
        let mut arguments = String::new();
        for event in content
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
        {
            if let Ok(chunk) = serde_json::from_str::<Value>(event) {
                if let Some(part) =
                    chunk["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str()
                {
                    arguments.push_str(part);
                }
            }
        }
        let call: Value = serde_json::from_str(&arguments).unwrap();
        assert_eq!(call["command"], "printf 'proof-ok\\n' > /workspace/out.txt");
        assert!(content.contains("\"finish_reason\":\"tool_calls\""));

        let tool_result =
            json!([{"role":"tool","tool_call_id":"call_proof_bash","content":"success"}]);
        let (_server, _, response) =
            request(Mode::Conversation, "test-token", prompt_body(tool_result)).await;
        let content = response.text().await.unwrap();
        assert!(content.contains("\"content\":\"done\""));
        assert!(content.contains("\"usage\":"));
        assert!(content.ends_with("data: [DONE]\n\n"));
    }

    #[tokio::test]
    async fn gateway_breaks_the_http_body_after_a_partial_event() {
        let (_server, _, mut response) =
            request(Mode::Cut, "test-token", prompt_body(json!([]))).await;
        let first = response.chunk().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("\"content\":\"partial\""));
        assert!(response.chunk().await.is_err());
    }

    #[tokio::test]
    async fn gateway_signals_the_truncation_to_the_client() {
        let (_server, _, response) =
            request(Mode::Bounded, "test-token", prompt_body(json!([]))).await;
        let content = response.text().await.unwrap();
        assert!(content.contains("\"finish_reason\":\"length\""));
        assert!(content.ends_with("data: [DONE]\n\n"));
    }
}
