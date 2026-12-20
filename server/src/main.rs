use std::{
    io::{IsTerminal, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail, ensure};
use axum::Router;
use clap::{Args, Parser, Subcommand, ValueEnum};
use msb_server::{
    AppState, Mode, app,
    store::{self, DATABASE_NAME, InstanceLease, Store},
};
use tokio::{net::TcpListener, signal, time};

#[derive(Parser)]
#[command(version, about = "Control server for microsandbox")]
struct Cli {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Run the multi-user control server.
    Serve {
        #[arg(long, alias = "bind", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        #[arg(long)]
        allow_non_loopback: bool,
        #[arg(long)]
        public_url: Option<String>,
        #[command(flatten)]
        options: RunOptions,
    },
    /// Run the personal loopback control server.
    Local {
        #[arg(long, alias = "bind", default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long)]
        no_open: bool,
        #[command(flatten)]
        options: RunOptions,
    },
    /// Create the first server administrator or reset an existing administrator.
    InitAdmin {
        username: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        reset: bool,
    },
    /// Take an online SQLite snapshot at a new path.
    Backup {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = CommandMode::Server)]
        mode: CommandMode,
    },
    /// Restore a snapshot into a stopped instance and invalidate its credentials.
    Restore {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = CommandMode::Server)]
        mode: CommandMode,
    },
}

#[derive(Args)]
struct RunOptions {
    /// Use the demonstration runtime with synthetic sandboxes.
    #[arg(long)]
    demo: bool,
    /// Read the master key for provider credentials and secrets from this file.
    #[arg(long)]
    master_key_file: Option<PathBuf>,
    /// Override the microsandbox home.
    #[arg(long)]
    runtime_home: Option<PathBuf>,
    /// Pin the general audit retention window (days) for this process.
    #[arg(long)]
    audit_retention_days: Option<NonZeroU32>,
    /// Pin the gateway audit retention window (days) for this process.
    #[arg(long)]
    gateway_audit_retention_days: Option<NonZeroU32>,
}

#[derive(Clone, Copy, ValueEnum)]
enum CommandMode {
    Server,
    Local,
}

impl From<CommandMode> for Mode {
    fn from(mode: CommandMode) -> Self {
        match mode {
            CommandMode::Server => Self::Server,
            CommandMode::Local => Self::Local,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    match cli.command {
        Operation::Serve {
            listen,
            allow_non_loopback,
            public_url,
            options,
        } => {
            ensure!(
                listen.ip().is_loopback() || allow_non_loopback,
                "use --allow-non-loopback to bind outside loopback"
            );
            let directory = data_directory(cli.data_dir, Mode::Server)?;
            run(Mode::Server, listen, public_url, false, options, &directory).await
        }
        Operation::Local {
            listen,
            no_open,
            options,
        } => {
            ensure!(
                listen.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST),
                "local listens on 127.0.0.1 only"
            );
            let directory = data_directory(cli.data_dir, Mode::Local)?;
            run(Mode::Local, listen, None, no_open, options, &directory).await
        }
        Operation::InitAdmin {
            username,
            password_stdin,
            reset,
        } => {
            let directory = data_directory(cli.data_dir, Mode::Server)?;
            let path = directory.join(DATABASE_NAME);
            let password = read_password(password_stdin)?;
            let _lease = InstanceLease::acquire_admin(&path)?;
            Store::open(path, Mode::Server)?.init_admin(&username, &password, reset)?;
            println!("Administrator account is ready.");
            Ok(())
        }
        Operation::Backup { path, mode } => {
            let directory = data_directory(cli.data_dir, mode.into())?;
            store::backup(directory.join(DATABASE_NAME), &path)?;
            println!("Backed up the database to {}", path.display());
            Ok(())
        }
        Operation::Restore { path, mode } => {
            let mode = mode.into();
            let directory = data_directory(cli.data_dir, mode)?;
            Store::restore(directory.join(DATABASE_NAME), &path, mode)?;
            println!("Restored the database. Existing sessions and tokens have been revoked.");
            Ok(())
        }
    }
}

async fn run(
    mode: Mode,
    listen: SocketAddr,
    public_url: Option<String>,
    no_open: bool,
    options: RunOptions,
    data_dir: &Path,
) -> Result<()> {
    let path = data_dir.join(DATABASE_NAME);
    let _lease = InstanceLease::acquire(&path)?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("listening on {listen}"))?;
    let address = listener.local_addr()?;
    let origin = public_url.unwrap_or_else(|| {
        let scheme = if address.ip().is_loopback() {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{address}")
    });
    let state = AppState::open(path, mode, origin)?.with_audit_retention_overrides(
        options.audit_retention_days,
        options.gateway_audit_retention_days,
    );
    let router = application(state.clone(), &options, data_dir).await?;
    msb_server::control::recover_interrupted_calls(&state.store)?;
    let worker_state = state.clone();
    let maintenance = tokio::spawn(async move {
        let mut tick = time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let state = worker_state.clone();
            let result =
                tokio::task::spawn_blocking(move || state.maintain_audit(SystemTime::now())).await;
            match result {
                Ok(Ok(())) => (),
                Ok(Err(error)) => tracing::warn!(%error, "audit maintenance will retry"),
                Err(error) => tracing::warn!(%error, "audit maintenance worker failed"),
            }
        }
    });
    tracing::info!(%address, mode = mode.as_str(), "control server is listening");
    if let Some(token) = state.local_token() {
        let browser_url = format!("{}/#token={token}", state.public_origin());
        if no_open {
            println!("{browser_url}");
        } else {
            open_browser(browser_url);
        }
    }
    let result = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    maintenance.abort();
    result?;
    Ok(())
}

async fn application(state: AppState, options: &RunOptions, data_dir: &Path) -> Result<Router> {
    use std::sync::Arc;
    let local = state.mode == Mode::Local;
    let key = options
        .master_key_file
        .as_ref()
        .map(std::fs::read)
        .transpose()
        .context("read master key")?;
    let rt: Arc<dyn msb_runtime::Runtime> = if options.demo {
        ensure!(
            options.runtime_home.is_none(),
            "demo does not use a runtime home"
        );
        Arc::new(msb_runtime::FakeRuntime::default())
    } else {
        #[cfg(feature = "sdk")]
        {
            ensure!(
                !local || options.runtime_home.is_none(),
                "local uses the operator's catalog"
            );
            let home = if local {
                None
            } else {
                let home = options
                    .runtime_home
                    .clone()
                    .unwrap_or_else(|| data_dir.join("runtime"));
                Some(state.store.bind_server_catalog(home)?)
            };
            Arc::new(msb_runtime::MicrosandboxRuntime::new(home)?)
        }
        #[cfg(not(feature = "sdk"))]
        {
            let _ = data_dir;
            bail!("rebuild with the SDK or explicitly select --demo")
        }
    };
    let extra =
        msb_server::control::routes(state.clone(), rt, options.demo, local, key.as_deref()).await?;
    Ok(app(state, extra).fallback(msb_server::web::dashboard))
}

fn data_directory(override_path: Option<PathBuf>, mode: Mode) -> Result<PathBuf> {
    if let Some(path) = override_path {
        ensure!(
            !path.as_os_str().is_empty(),
            "data directory cannot be empty"
        );
        return Ok(path);
    }
    let state_root = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .context("set XDG_STATE_HOME, HOME, or --data-dir")?;
    Ok(state_root.join("msb-server").join(mode.as_str()))
}

fn read_password(from_stdin: bool) -> Result<String> {
    if from_stdin {
        let mut value = String::new();
        std::io::stdin().take(1027).read_to_string(&mut value)?;
        if value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
        ensure!(
            !value.contains(['\n', '\r']),
            "provide one password on stdin"
        );
        return Ok(value);
    }
    if !std::io::stdin().is_terminal() {
        bail!("use --password-stdin when running without a terminal");
    }
    let password = rpassword::prompt_password("Administrator password: ")?;
    let confirmation = rpassword::prompt_password("Confirm password: ")?;
    ensure!(password == confirmation, "passwords did not match");
    Ok(password)
}

fn open_browser(url: String) {
    std::thread::spawn(move || {
        let browser = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        let result = Command::new(browser)
            .arg(&url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !result.is_ok_and(|status| status.success()) {
            println!("{url}");
        }
    });
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            tokio::select! { _ = signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            return;
        }
    }
    let _ = signal::ctrl_c().await;
}
