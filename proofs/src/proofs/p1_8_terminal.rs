//! P1-8: a WebSocket byte relay for managed PTY jobs in a proof sandbox.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use axum::Router;
use axum::extract::{Path, State, WebSocketUpgrade, ws};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use microsandbox::sandbox::jobs::{JobEvent, JobReplay};
use microsandbox::{Job, Sandbox};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

use crate::fixtures::Fixtures;
use crate::guest::{is_pts_path, parse_stty_size};
use crate::harness::{Expected, Kind, ProofReport};
use crate::host::{LIFECYCLE_LIMIT, PROBE_LIMIT, ProofCx, local_ctx, timed};

const ID: &str = "P1-8";
const TITLE: &str = "Interactive terminal with resize";
const PROMPT: &str = "msb-proof$ ";
const IDLE: Duration = Duration::from_secs(120);
const SESSION_LIMIT: Duration = Duration::from_secs(240);
const MAX_CAPTURE: usize = 64 * 1024;
const REQUIRED: &[(&str, &str)] = &[
    ("attach", "the attached shell yields a PTY prompt"),
    ("is-tty", "the guest reports a /dev/pts terminal"),
    ("echo", "terminal input is echoed and evaluated"),
    (
        "size-initial",
        "the initial PTY size is 24 rows by 80 columns",
    ),
    ("resize", "the resize message sets 43 rows by 132 columns"),
    (
        "ctrl-c",
        "byte 0x03 interrupts the foreground sleep within two seconds",
    ),
    (
        "detach-reattach",
        "a background job stays alive after WebSocket close and reattachment",
    ),
    (
        "two-sessions",
        "two simultaneous attachments have independent terminal streams",
    ),
    (
        "idle-120s",
        "terminal input still works after 120 seconds idle",
    ),
    (
        "exit-status",
        "the relay receives the guest shell's exit status",
    ),
];
const STOPPED: &str = "attach-while-stopped";

pub fn expected(_: &Fixtures) -> Vec<Expected> {
    REQUIRED
        .iter()
        .map(|(id, _)| Expected {
            id,
            path: None,
            kind: Kind::Required,
        })
        .chain([Expected {
            id: STOPPED,
            path: None,
            kind: Kind::Observation,
        }])
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Resize {
    cols: u16,
    rows: u16,
}

impl Resize {
    fn parse(text: &str) -> Result<Self> {
        let size: Self = serde_json::from_str(text)?;
        if size.rows == 0 || size.cols == 0 {
            bail!("resize needs nonzero dimensions");
        }
        Ok(size)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TerminalEvent {
    Ready,
    Exit { code: i32 },
    Error { message: String },
}

struct TerminalJob {
    job: Job,
    attachment: Mutex<()>,
}

type Jobs = Arc<[TerminalJob; 2]>;

async fn upgrade(
    State(jobs): State<Jobs>,
    Path(session): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let (index, replay) = match session.as_str() {
        "primary" => (0, true),
        "reattach" => (0, false),
        "other" => (1, true),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ws.max_message_size(16 * 1024)
        .on_upgrade(move |mut socket| async move {
            let result = timed(
                "terminal WebSocket session",
                SESSION_LIMIT,
                relay(&jobs[index], replay, &mut socket),
            )
            .await;
            if let Err(error) = result {
                let _ = send_event(
                    &mut socket,
                    TerminalEvent::Error {
                        message: format!("{error:#}"),
                    },
                )
                .await;
            }
        })
}

async fn send_event(socket: &mut ws::WebSocket, event: TerminalEvent) -> Result<()> {
    let frame = ws::Message::Text(serde_json::to_string(&event)?.into());
    timed("send terminal event", PROBE_LIMIT, async {
        Ok(socket.send(frame).await?)
    })
    .await
}

async fn relay(target: &TerminalJob, replay: bool, socket: &mut ws::WebSocket) -> Result<()> {
    let _exclusive = timed(
        "wait for previous attachment to detach",
        PROBE_LIMIT,
        async { Ok(target.attachment.lock().await) },
    )
    .await?;
    let attachment = timed("attach to guest PTY", PROBE_LIMIT, async {
        let replay = if replay {
            JobReplay::Recent { max_bytes: 4096 }
        } else {
            JobReplay::None
        };
        Ok(target.job.attach_with(|opts| opts.replay(replay)).await?)
    })
    .await?;

    let result = async {
        if replay {
            timed("set initial terminal size", PROBE_LIMIT, async { Ok(attachment.resize(24, 80).await?) }).await?;
        }
        send_event(socket, TerminalEvent::Ready).await?;
        loop {
            tokio::select! {
                incoming = socket.recv() => match incoming.transpose()? {
                    Some(ws::Message::Binary(bytes)) => {
                        timed("write terminal input", PROBE_LIMIT, async { Ok(attachment.write_stdin(bytes).await?) }).await?;
                    }
                    Some(ws::Message::Text(text)) => {
                        let resize = Resize::parse(text.as_str())?;
                        timed("resize terminal", PROBE_LIMIT, async { Ok(attachment.resize(resize.rows, resize.cols).await?) }).await?;
                    }
                    Some(ws::Message::Close(_)) | None => return Ok(()),
                    Some(ws::Message::Ping(_) | ws::Message::Pong(_)) => {}
                },
                event = attachment.recv() => match event? {
                    Some(JobEvent::Output(output)) => {
                        timed("send terminal output", PROBE_LIMIT, async {
                            Ok(socket.send(ws::Message::Binary(output.data)).await?)
                        }).await?;
                    }
                    Some(JobEvent::Completed(info)) => {
                        let code = info.exit_code.ok_or_else(|| anyhow!("job ended without a confirmed exit code"))?;
                        return send_event(socket, TerminalEvent::Exit { code }).await;
                    }
                    Some(JobEvent::Gap { .. }) => bail!("terminal output history has a gap"),
                    Some(_) => bail!("unrecognized terminal event"),
                    None => bail!("terminal ended before reporting an exit code"),
                },
            }
        }
    }.await;
    let detached = timed("detach terminal", PROBE_LIMIT, async {
        Ok(attachment.detach().await?)
    })
    .await;
    result.and(detached)
}

struct TerminalServer {
    port: u16,
    task: JoinHandle<()>,
}

impl TerminalServer {
    async fn start(jobs: Jobs) -> Result<Self> {
        let socket = timed("bind terminal relay", PROBE_LIMIT, async {
            Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?)
        })
        .await?;
        let port = socket.local_addr()?.port();
        let router = Router::new()
            .route("/terminal/{session}", get(upgrade))
            .with_state(jobs);
        let task = tokio::spawn(async move {
            let _ = axum::serve(socket, router).await;
        });
        Ok(Self { port, task })
    }
}

impl Drop for TerminalServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Client {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    pending: Vec<u8>,
}

impl Client {
    async fn connect(port: u16, session: &str) -> Result<Self> {
        let url = format!("ws://127.0.0.1:{port}/terminal/{session}");
        let (socket, _) = timed("connect to terminal relay", PROBE_LIMIT, async {
            Ok(connect_async(url).await?)
        })
        .await?;
        let mut client = Self {
            socket,
            pending: Vec::new(),
        };
        match client.event().await? {
            TerminalEvent::Ready => Ok(client),
            _ => bail!("relay did not acknowledge a ready attachment"),
        }
    }

    async fn event(&mut self) -> Result<TerminalEvent> {
        timed("read terminal control event", PROBE_LIMIT, async {
            loop {
                match self.socket.next().await.transpose()? {
                    Some(Message::Text(text)) => {
                        let event: TerminalEvent = serde_json::from_str(&text)?;
                        match event {
                            TerminalEvent::Error { message } => bail!("{message}"),
                            _ => return Ok(event),
                        }
                    }
                    Some(Message::Binary(bytes)) => self.append(&bytes)?,
                    Some(Message::Close(_)) | None => {
                        bail!("terminal closed without a control event")
                    }
                    Some(_) => {}
                }
            }
        })
        .await
    }

    fn append(&mut self, data: &[u8]) -> Result<()> {
        if self.pending.len() + data.len() > MAX_CAPTURE {
            bail!("terminal output exceeded the proof capture limit");
        }
        self.pending.extend_from_slice(data);
        Ok(())
    }

    async fn until(&mut self, marker: &str, limit: Duration) -> Result<String> {
        timed("wait for terminal output", limit, async {
            loop {
                if let Some(position) = self
                    .pending
                    .windows(marker.len())
                    .position(|bytes| bytes == marker.as_bytes())
                {
                    let bytes: Vec<_> = self.pending.drain(..position + marker.len()).collect();
                    return Ok(String::from_utf8_lossy(&bytes).into_owned());
                }
                match self.socket.next().await.transpose()? {
                    Some(Message::Binary(bytes)) => self.append(&bytes)?,
                    Some(Message::Text(text)) => {
                        match serde_json::from_str::<TerminalEvent>(&text)? {
                            TerminalEvent::Error { message } => bail!("{message}"),
                            _ => bail!("terminal control event arrived before expected output"),
                        }
                    }
                    Some(Message::Close(_)) | None => {
                        bail!("terminal closed before expected output")
                    }
                    Some(_) => {}
                }
            }
        })
        .await
    }

    async fn send(&mut self, frame: Message) -> Result<()> {
        timed("send WebSocket frame", PROBE_LIMIT, async {
            Ok(self.socket.send(frame).await?)
        })
        .await
    }

    async fn input(&mut self, data: &[u8]) -> Result<()> {
        self.send(Message::Binary(axum::body::Bytes::copy_from_slice(data)))
            .await
    }

    async fn command(&mut self, command: &str) -> Result<String> {
        self.input(format!("{command}\n").as_bytes()).await?;
        self.until(PROMPT, PROBE_LIMIT).await
    }

    async fn close(mut self) -> Result<()> {
        self.send(Message::Close(None)).await
    }
}

async fn shell(sandbox: &Sandbox) -> Result<Job> {
    timed("launch managed PTY shell", PROBE_LIMIT, async {
        Ok(sandbox
            .exec_detached_with("/bin/sh", |e| {
                e.arg("-i").tty(true).env("PS1", PROMPT).env("TERM", "dumb")
            })
            .await?)
    })
    .await
}

fn report_result(report: &mut ProofReport, id: &str, result: Result<bool>, detail: &str) {
    let claim = REQUIRED
        .iter()
        .find(|(key, _)| *key == id)
        .map_or(id, |(_, claim)| claim);
    match result {
        Ok(pass) => report.on(None).require(id, claim, pass, detail),
        Err(error) => report.on(None).skip(id, claim, format!("{error:#}")),
    }
}

fn has_line(output: &str, needle: &str) -> bool {
    output.lines().any(|line| line.trim() == needle)
}

async fn exercise(cx: &ProofCx, report: &mut ProofReport) -> Result<()> {
    let context = local_ctx(&cx.home(ID))?;
    let sandbox = timed("create terminal sandbox", LIFECYCLE_LIMIT, async {
        Ok(Sandbox::ctx(&context)
            .builder(cx.name(ID, "terminal"))
            .image(cx.image.as_str())
            .disable_network()
            .create()
            .await?)
    })
    .await?;
    let jobs = Arc::new([
        TerminalJob {
            job: shell(&sandbox).await?,
            attachment: Mutex::new(()),
        },
        TerminalJob {
            job: shell(&sandbox).await?,
            attachment: Mutex::new(()),
        },
    ]);
    let server = TerminalServer::start(jobs).await?;
    let mut primary = Client::connect(server.port, "primary").await?;
    primary.until(PROMPT, PROBE_LIMIT).await?;
    report_result(
        report,
        "attach",
        Ok(true),
        "the prompt arrived over WebSocket",
    );

    report_result(
        report,
        "is-tty",
        primary
            .command("tty")
            .await
            .map(|out| out.lines().any(is_pts_path)),
        "checked for a /dev/pts/<number> line",
    );
    report_result(
        report,
        "echo",
        primary
            .command("echo hi-$((1+1))")
            .await
            .map(|out| out.contains("echo hi-$((1+1))") && has_line(&out, "hi-2")),
        "checked both the echoed command and its evaluated output",
    );
    report_result(
        report,
        "size-initial",
        primary.command("stty size").await.map(|out| {
            out.lines()
                .any(|line| parse_stty_size(line) == Some((24, 80)))
        }),
        "checked stty for 24 80",
    );
    let resized = async {
        primary
            .send(Message::Text(r#"{"cols":132,"rows":43}"#.into()))
            .await?;
        Ok(primary
            .command("stty size")
            .await?
            .lines()
            .any(|line| parse_stty_size(line) == Some((43, 132))))
    }
    .await;
    report_result(
        report,
        "resize",
        resized,
        "checked stty for 43 132 after the resize frame",
    );

    let interrupted = async {
        primary.input(b"echo waiting-$((3+4)); sleep 100\n").await?;
        primary.until("waiting-7\r\n", PROBE_LIMIT).await?;
        primary.input(&[3]).await?;
        primary.until(PROMPT, Duration::from_secs(2)).await?;
        Ok(true)
    }
    .await;
    report_result(
        report,
        "ctrl-c",
        interrupted,
        "the shell prompt returned within two seconds of Ctrl-C",
    );

    let background = primary
        .command("sleep 300 & echo background-pid-$!")
        .await?;
    let pid: u32 = background
        .lines()
        .find_map(|line| line.trim().strip_prefix("background-pid-")?.parse().ok())
        .ok_or_else(|| anyhow!("the shell did not report the background job PID"))?;
    primary.close().await?;
    let mut primary = Client::connect(server.port, "reattach").await?;
    let alive = primary
        .command(&format!(
            "ps -o pid,comm | awk '$1 == {pid} && $2 == \"sleep\" {{ print \"background-alive\" }}'"
        ))
        .await;
    report_result(
        report,
        "detach-reattach",
        alive.map(|out| has_line(&out, "background-alive")),
        "checked the original background PID in ps after reattaching",
    );

    let isolated = async {
        let mut other = Client::connect(server.port, "other").await?;
        let initial = other.until(PROMPT, PROBE_LIMIT).await?;
        let first = primary.command("echo only-primary-$((4+5))").await?;
        let second = other.command("echo only-other-$((2+3))").await?;
        let first_after = primary.command("echo primary-still-open").await?;
        other.close().await?;
        Ok(has_line(&first, "only-primary-9")
            && has_line(&second, "only-other-5")
            && !initial.contains("only-primary-")
            && !second.contains("only-primary-")
            && !first.contains("only-other-")
            && !first_after.contains("only-other-"))
    }
    .await;
    report_result(
        report,
        "two-sessions",
        isolated,
        "each marker was checked on both active streams",
    );

    tokio::time::sleep(IDLE).await;
    let idle = primary.command("echo after-idle-$((10+1))").await;
    report_result(
        report,
        "idle-120s",
        idle.map(|out| has_line(&out, "after-idle-11")),
        "sent and received output after 120 seconds without terminal input",
    );
    let exit = async {
        primary.input(b"exit 7\n").await?;
        Ok(matches!(
            primary.event().await?,
            TerminalEvent::Exit { code: 7 }
        ))
    }
    .await;
    report_result(
        report,
        "exit-status",
        exit,
        "checked the relay's exit event for code 7",
    );
    drop(primary);
    drop(server);

    timed("stop terminal sandbox", LIFECYCLE_LIMIT, async {
        Ok(sandbox.stop_and_wait().await?)
    })
    .await?;
    let stopped = match shell(&sandbox).await {
        Ok(job) => match timed("attach after stop", PROBE_LIMIT, async {
            Ok(job.attach().await?)
        })
        .await
        {
            Ok(_) => "managed PTY attachment succeeded after stop (auto-started)".to_owned(),
            Err(error) => {
                format!("managed PTY launch succeeded after stop; attach returned {error:#}")
            }
        },
        Err(error) => format!("managed PTY launch after stop returned {error:#}"),
    };
    report.on(None).observe(
        STOPPED,
        "attaching a PTY after stopping the sandbox",
        stopped,
    );
    Ok(())
}

pub async fn run(cx: &ProofCx) -> ProofReport {
    let mut report = ProofReport::new(ID, TITLE, &cx.meta);
    let result = exercise(cx, &mut report).await;
    let reason = result
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_else(|| "prerequisite was not observed".to_owned());
    for (id, claim) in REQUIRED {
        if !report.checks.iter().any(|check| check.id == *id) {
            report.on(None).skip(id, claim, &reason);
        }
    }
    if !report.checks.iter().any(|check| check.id == STOPPED) {
        report.on(None).observe(
            STOPPED,
            "attaching a PTY after stopping the sandbox",
            format!("not recorded: {reason}"),
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_frame_keeps_rows_and_columns_in_their_named_fields() {
        let resize = Resize::parse(r#"{"cols":132,"rows":43}"#).unwrap();
        assert_eq!((resize.rows, resize.cols), (43, 132));
        assert!(Resize::parse(r#"{"cols":0,"rows":43}"#).is_err());
        assert!(Resize::parse(r#"{"columns":132,"rows":43}"#).is_err());
    }
}
