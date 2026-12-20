use super::*;
use axum::http::HeaderMap;
use std::collections::{HashMap, VecDeque};

const MAX_REPLY: usize = 2 * 1024 * 1024;
pub(super) const DEFAULT_OUTPUT: u64 = 4096;
const MAX_OUTPUT: u64 = 1_000_000;
pub(super) const BASE_FACTOR: u64 = 2;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum UpstreamProblem {
    Echo,
    Unavailable,
    Invalid,
}

impl UpstreamProblem {
    pub(super) fn reason(&self) -> &'static str {
        match self {
            Self::Echo => "upstream response contained a provider credential",
            Self::Unavailable => "provider request failed",
            Self::Invalid => "provider response was invalid",
        }
    }
}
type UpstreamResult<T> = std::result::Result<T, UpstreamProblem>;

pub(super) fn client(https_only: bool) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(45))
        .timeout(Duration::from_secs(180))
        .build()
        .ok()
}

pub(super) struct Endpoint {
    url: url::Url,
    key: String,
}

impl Endpoint {
    pub(super) fn new(raw: &str, key: String) -> Result<Self> {
        if key.is_empty() || key.len() > 4096 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Fault::unavailable("invalid provider credentials"));
        }
        let mut url =
            url::Url::parse(raw).map_err(|_| Fault::unavailable("invalid provider URL"))?;
        let path = url.path().trim_end_matches('/');
        let path = if path.ends_with("/chat/completions") {
            path.to_owned()
        } else if path.is_empty() {
            "/v1/chat/completions".to_owned()
        } else {
            format!("{path}/chat/completions")
        };
        url.set_path(&path);
        Ok(Self { url, key })
    }

    pub(super) async fn send(
        &self,
        client: &reqwest::Client,
        body: &Value,
    ) -> UpstreamResult<reqwest::Response> {
        let response = client
            .post(self.url.clone())
            .bearer_auth(&self.key)
            .json(body)
            .send()
            .await
            .map_err(|_| UpstreamProblem::Unavailable)?;
        self.check_headers(response.headers())?;
        if !response.status().is_success() {
            return Err(UpstreamProblem::Unavailable);
        }
        Ok(response)
    }

    fn check_headers(&self, headers: &HeaderMap) -> UpstreamResult<()> {
        for (name, value) in headers {
            self.check(name.as_str().as_bytes())?;
            self.check(value.as_bytes())?;
        }
        Ok(())
    }

    pub(super) fn check(&self, bytes: &[u8]) -> UpstreamResult<()> {
        guard(bytes, self.key.as_bytes())
    }

    pub(super) async fn json_response(
        &self,
        mut response: reqwest::Response,
    ) -> UpstreamResult<Value> {
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| UpstreamProblem::Unavailable)?
        {
            if bytes.len() + chunk.len() > MAX_REPLY {
                return Err(UpstreamProblem::Invalid);
            }
            bytes.extend_from_slice(&chunk);
        }
        self.check(&bytes)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| UpstreamProblem::Invalid)?;
        check_json(&value, self.key.as_bytes(), "", &mut None)?;
        if !value.is_object() || value.get("error").is_some() {
            return Err(UpstreamProblem::Invalid);
        }
        Ok(value)
    }

    pub(super) fn frames(&self) -> Frames {
        Frames::new(&self.key)
    }
}

pub(super) fn guest_body(mut value: Value, upstream: &str) -> Result<(Value, u64, bool)> {
    let bad = || Fault::bad("invalid chat completion request");
    let request = value.as_object_mut().ok_or_else(bad)?;
    if request.get("n").is_some_and(|n| n.as_u64() != Some(1)) {
        return Err(bad());
    }
    if request
        .get("stream")
        .is_some_and(|stream| !stream.is_boolean())
    {
        return Err(bad());
    }
    let Some(messages) = request
        .get("messages")
        .and_then(Value::as_array)
        .filter(|m| !m.is_empty())
    else {
        return Err(bad());
    };
    for message in messages {
        if !message.is_object() {
            return Err(bad());
        }
        if let Some(content) = message.get("content") {
            let text_parts = content.as_array().is_some_and(|parts| {
                parts
                    .iter()
                    .all(|part| part["type"] == "text" && part["text"].is_string())
            });
            if !content.is_null() && !content.is_string() && !text_parts {
                return Err(bad());
            }
        }
        if message.get("audio").is_some_and(|audio| !audio.is_null()) {
            return Err(bad());
        }
    }

    let mut output = None;
    for field in ["max_tokens", "max_completion_tokens"] {
        if let Some(bound) = request.remove(field) {
            let bound = bound
                .as_u64()
                .filter(|n| (1..=MAX_OUTPUT).contains(n))
                .ok_or_else(bad)?;
            output = Some(output.map_or(bound, |n: u64| n.min(bound)));
        }
    }
    // Forward text chat fields only, including tool calls and response schemas.
    request.retain(|field, _| {
        matches!(
            field.as_str(),
            "messages"
                | "stream"
                | "tools"
                | "tool_choice"
                | "parallel_tool_calls"
                | "temperature"
                | "top_p"
                | "stop"
                | "frequency_penalty"
                | "presence_penalty"
                | "logprobs"
                | "top_logprobs"
                | "logit_bias"
                | "seed"
                | "response_format"
                | "reasoning_effort"
                | "functions"
                | "function_call"
        )
    });
    request.insert("model".into(), json!(upstream));
    let streaming = request.get("stream") == Some(&Value::Bool(true));
    if streaming {
        request.insert("stream_options".into(), json!({"include_usage":true}));
    }
    Ok((value, output.unwrap_or(DEFAULT_OUTPUT), streaming))
}

pub(super) fn bound(body: &Value, factor: u64) -> u64 {
    // Includes every outbound JSON field and spare space for the output bound.
    (body.to_string().len() as u64 + 40).saturating_mul(factor)
}

pub(super) fn apply_bound(body: &mut Value, output: u64) {
    body["max_tokens"] = json!(output);
}

pub(super) struct Frame {
    pub(super) bytes: Vec<u8>,
    pub(super) done: bool,
}
impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

struct Prefix {
    len: usize,
    first_frame: u64,
}

#[derive(Default)]
struct StreamScan {
    frame: u64,
    prefixes: HashMap<String, Prefix>,
}

pub(super) struct Frames {
    pending: Vec<u8>,
    scan: usize,
    key: Vec<u8>,
    stream: StreamScan,
    held: VecDeque<Frame>,
    held_bytes: usize,
    meter: Option<Meter>,
    ready: usize,
}

impl Frames {
    pub(super) fn new(key: &str) -> Self {
        Self {
            pending: vec![],
            scan: 0,
            key: key.as_bytes().into(),
            stream: StreamScan::default(),
            held: VecDeque::new(),
            held_bytes: 0,
            meter: None,
            ready: 0,
        }
    }

    pub(super) fn push(&mut self, data: &[u8]) -> UpstreamResult<()> {
        if self.held_bytes + self.pending.len() + data.len() > MAX_REPLY {
            return Err(UpstreamProblem::Invalid);
        }
        self.pending.extend_from_slice(data);
        Ok(())
    }

    // Billing follows parsed usage, even when the stream ends with held bytes.
    pub(super) fn take_meter(&mut self) -> Option<Meter> {
        self.meter.take()
    }

    pub(super) fn next(&mut self) -> UpstreamResult<Option<Frame>> {
        // A decoded string may continue after unrelated events or keepalives.
        // Release only frames before the oldest possible match. A valid [DONE]
        // ends all continuations. EOF or an error drops unresolved frames.
        while self.ready == 0 {
            let Some(frame) = self.parse()? else {
                return Ok(None);
            };
            if self.held.len() >= 8192 {
                return Err(UpstreamProblem::Invalid);
            }
            if frame.done {
                self.stream.prefixes.clear();
            }
            self.held_bytes += frame.bytes.len();
            self.held.push_back(frame);
            self.stream.frame += 1;
            let first_held = self.stream.frame - self.held.len() as u64;
            let safe_until = self
                .stream
                .prefixes
                .values()
                .map(|p| p.first_frame)
                .min()
                .unwrap_or(self.stream.frame);
            self.ready = (safe_until - first_held) as usize;
        }
        let frame = self.held.pop_front().expect("ready frame");
        self.held_bytes -= frame.bytes.len();
        self.ready -= 1;
        Ok(Some(frame))
    }

    fn parse(&mut self) -> UpstreamResult<Option<Frame>> {
        let Some(end) = (self.scan..self.pending.len()).find_map(|i| {
            let remaining = &self.pending[i..];
            if remaining.starts_with(b"\n\n") || remaining.starts_with(b"\r\n\n") {
                Some(i + if remaining[0] == b'\r' { 3 } else { 2 })
            } else if remaining.starts_with(b"\n\r\n") {
                Some(i + 3)
            } else {
                None
            }
        }) else {
            self.scan = self.pending.len().saturating_sub(3);
            return Ok(None);
        };
        self.scan = 0;
        let bytes: Vec<u8> = self.pending.drain(..end).collect();
        guard(&bytes, &self.key)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| UpstreamProblem::Invalid)?;
        let data = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|line| line.strip_prefix(' ').unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n");
        let done = data.trim() == "[DONE]";
        let meter = if done || data.is_empty() {
            None
        } else {
            let value: Value = serde_json::from_str(&data).map_err(|_| UpstreamProblem::Invalid)?;
            check_json(&value, &self.key, "", &mut Some(&mut self.stream))?;
            if !value.is_object() || value.get("error").is_some() {
                return Err(UpstreamProblem::Invalid);
            }
            Meter::read(&value)
        };
        if let Some(meter) = meter {
            self.meter = Some(self.meter.map_or(meter, |previous| previous.merge(meter)));
        }
        Ok(Some(Frame { bytes, done }))
    }
}

fn guard(bytes: &[u8], key: &[u8]) -> UpstreamResult<()> {
    if !key.is_empty() && bytes.windows(key.len()).any(|window| window == key) {
        return Err(UpstreamProblem::Echo);
    }
    Ok(())
}

fn check_json(
    value: &Value,
    key: &[u8],
    path: &str,
    stream: &mut Option<&mut StreamScan>,
) -> UpstreamResult<()> {
    match value {
        Value::String(s) => {
            let bytes = s.as_bytes();
            guard(bytes, key)?;
            if let Some(stream) = stream.as_mut() {
                let previous = stream.prefixes.remove(path);
                let mut joined = Vec::new();
                if let Some(prefix) = &previous {
                    joined.extend_from_slice(&key[..prefix.len]);
                    joined.extend_from_slice(&bytes[..bytes.len().min(key.len() - 1)]);
                    guard(&joined, key)?;
                }
                let candidate = if previous.is_some() && bytes.len() < key.len() {
                    joined.as_slice()
                } else {
                    bytes
                };
                let limit = candidate.len().min(key.len().saturating_sub(1));
                if let Some(len) = (1..=limit).rev().find(|&n| candidate.ends_with(&key[..n])) {
                    if stream.prefixes.len() >= 256 {
                        return Err(UpstreamProblem::Invalid);
                    }
                    let first_frame = if len > bytes.len() {
                        previous
                            .expect("prefix includes previous bytes")
                            .first_frame
                    } else {
                        stream.frame
                    };
                    stream
                        .prefixes
                        .insert(path.to_owned(), Prefix { len, first_frame });
                }
            }
        }
        Value::Object(object) => {
            for (name, child) in object {
                guard(name.as_bytes(), key)?;
                // Prevent punctuation in a field name from aliasing a nested path.
                check_json(child, key, &format!("{path}.{}:{name}", name.len()), stream)?;
            }
        }
        Value::Array(values) => {
            for (index, child) in values.iter().enumerate() {
                let index = child["index"].as_u64().unwrap_or(index as u64);
                check_json(child, key, &format!("{path}[{index}]"), stream)?;
            }
        }
        _ => {}
    }
    Ok(())
}
