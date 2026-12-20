#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_https_for_non_loopback() {
        for s in [
            "http://localhost.evil",
            "http://example.org",
            "https://user@host",
            "https://host/foo",
            "file:///tmp/x",
            "https://host/?x",
        ] {
            assert!(origin(s).is_err(), "{s}")
        }
        assert_eq!(
            origin("https://example.org:443/").unwrap(),
            "https://example.org"
        );
        assert_eq!(
            origin("http://127.0.0.1:3100").unwrap(),
            "http://127.0.0.1:3100"
        );
    }
    #[test]
    fn credentials_are_per_origin() {
        let mut cfg = Config::default();
        cfg.add("team", "https://example.org").unwrap();
        cfg.current().unwrap().token = "token".into();
        cfg.add("team", "https://new.example.org").unwrap();
        assert!(cfg.current().unwrap().token.is_empty());
    }
    #[test]
    fn atomic_private_credentials() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings");
        Config::default().save(&p).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
};
#[derive(Parser)]
#[command(version, about = "Manage microsandbox instances")]
struct Cli {
    #[arg(long, global = true)]
    instance: Option<String>,
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Save an origin, or select an existing instance. No arguments lists instances.
    Instance {
        name: Option<String>,
        url: Option<String>,
    },
    /// Enter a server password (username supplied) or an existing bearer token.
    Login {
        username: Option<String>,
        #[arg(long)]
        stdin: bool,
    },
    Logout,
    Overview,
    Templates,
    /// List or manage cached images.
    Images {
        #[command(subcommand)]
        operation: Option<Image>,
    },
    Models,
    Sandbox {
        #[command(subcommand)]
        operation: Sandbox,
    },
    Term {
        id: String,
    },
    /// Use ID:/absolute/path for the sandbox side.
    Cp {
        source: String,
        destination: String,
    },
    /// Call any /api/v1 route. Pass --json - to read the body from stdin.
    Api {
        method: String,
        path: String,
        #[arg(long)]
        json: Option<String>,
    },
}
#[derive(Subcommand)]
enum Image {
    /// Pull an image into the cache.
    Pull {
        #[arg(value_name = "REF")]
        reference: String,
    },
    /// Remove a cached image.
    Remove {
        #[arg(value_name = "REF")]
        reference: String,
    },
    /// Remove unused cached images.
    Prune,
}
#[derive(Subcommand)]
enum Sandbox {
    List,
    Show {
        id: String,
    },
    Create {
        name: String,
        template_id: String,
        #[arg(long)]
        model: Option<String>,
    },
    Start {
        id: String,
    },
    Stop {
        id: String,
    },
    /// Request cancellation of a pending managed launch.
    Cancel {
        id: String,
        launch_id: String,
    },
    Delete {
        id: String,
    },
    Logs {
        id: String,
    },
    /// Show recent gateway refusals for a sandbox.
    GatewayRefusals {
        id: String,
    },
}
#[derive(Default, Serialize, Deserialize)]
struct Config {
    selected: String,
    instances: BTreeMap<String, Instance>,
}
#[derive(Serialize, Deserialize)]
struct Instance {
    url: String,
    token: String,
    #[serde(default)]
    token_id: Option<String>,
}
fn origin(raw: &str) -> Result<String> {
    let u = Url::parse(raw)?;
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    ensure!(
        u.scheme() == "https" || (u.scheme() == "http" && local),
        "use HTTPS or loopback HTTP"
    );
    ensure!(
        u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none()
            && u.username().is_empty()
            && u.password().is_none(),
        "supply only the origin"
    );
    Ok(u.origin().ascii_serialization())
}
impl Config {
    fn add(&mut self, name: &str, url: &str) -> Result<()> {
        ensure!(
            !name.is_empty() && !name.chars().any(char::is_control),
            "invalid instance name"
        );
        let url = origin(url)?;
        self.instances.insert(
            name.into(),
            Instance {
                url,
                token: String::new(),
                token_id: None,
            },
        );
        self.selected = name.into();
        Ok(())
    }
    fn current(&mut self) -> Result<&mut Instance> {
        self.instances
            .get_mut(&self.selected)
            .context("add an instance with msbctl instance NAME URL")
    }
    fn save(&self, path: &Path) -> Result<()> {
        let parent = path.parent().context("missing config directory")?;
        std::fs::create_dir_all(parent)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer(&mut temp, self)?;
        temp.as_file().sync_all()?;
        temp.persist(path)?;
        Ok(())
    }
}
fn read_stdin() -> Result<String> {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s)?;
    Ok(s.trim_end().into())
}
fn segment(id: &str) -> Result<&str> {
    ensure!(
        !id.is_empty()
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
        "invalid ID"
    );
    Ok(id)
}
trait RequireSuccess: Sized {
    fn require_success(self) -> Result<Self>;
}
impl RequireSuccess for reqwest::Response {
    fn require_success(self) -> Result<Self> {
        ensure!(
            self.status().is_success(),
            "unexpected API status {}",
            self.status()
        );
        Ok(self)
    }
}
impl Instance {
    fn client(&self) -> Result<Client> {
        ensure!(origin(&self.url)? == self.url, "invalid instance");
        Ok(Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?)
    }
    fn url(&self, path: &str) -> Result<Url> {
        let u = Url::parse(&format!(
            "{}/api/v1/{}",
            self.url,
            path.trim_start_matches('/')
        ))?;
        ensure!(
            u.origin().ascii_serialization() == self.url && u.path().starts_with("/api/v1/"),
            "invalid path"
        );
        Ok(u)
    }
    async fn login(
        &mut self,
        client: &Client,
        username: Option<String>,
        secret: String,
    ) -> Result<()> {
        if let Some(user) = username {
            let res = client
                .post(self.url("login")?)
                .header("origin", &self.url)
                .json(&json!({"username":user,"password":secret}))
                .send()
                .await?
                .require_success()?;
            let cookie = res
                .headers()
                .get("set-cookie")
                .context("missing session")?
                .to_str()?
                .split(';')
                .next()
                .unwrap()
                .to_string();
            let data: Value = res.json().await?;
            let request = |path| -> Result<_> {
                Ok(client
                    .post(self.url(path)?)
                    .header("cookie", &cookie)
                    .header("origin", &self.url)
                    .header(
                        "x-csrf-token",
                        data["csrf"].as_str().context("missing CSRF token")?,
                    ))
            };
            let token = request("tokens")?
                .json(&json!({"name":"msbctl"}))
                .send()
                .await?;
            let _ = request("logout")?.send().await;
            let result: Value = token.require_success()?.json().await?;
            self.token = result["token"]
                .as_str()
                .context("missing API token")?
                .to_string();
            self.token_id = result["id"].as_str().map(str::to_owned);
        } else {
            client
                .get(self.url("me")?)
                .bearer_auth(&secret)
                .send()
                .await?
                .require_success()?;
            self.token = secret;
            self.token_id = None;
        }
        Ok(())
    }
    async fn revoke_token(&self) -> Result<()> {
        if let Some(id) = &self.token_id {
            self.request(
                &self.client()?,
                "DELETE",
                &format!("tokens/{}", segment(id)?),
                None,
            )
            .await?;
        }
        Ok(())
    }
    async fn request(
        &self,
        client: &Client,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<()> {
        let method = method.to_uppercase().parse()?;
        self.request_url(client, method, self.url(path)?, body)
            .await
    }
    async fn request_url(
        &self,
        client: &Client,
        method: Method,
        url: Url,
        body: Option<Value>,
    ) -> Result<()> {
        let mut req = client.request(method, url).bearer_auth(&self.token);
        if let Some(data) = body {
            req = req.json(&data)
        }
        let res = req.send().await?;
        let status = res.status();
        let data = res.bytes().await?;
        if !status.is_success() {
            bail!("{}: {}", status, String::from_utf8_lossy(&data))
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&data) {
            println!("{}", serde_json::to_string_pretty(&v)?)
        } else {
            std::io::stdout().write_all(&data)?
        }
        Ok(())
    }
    async fn cp(&self, client: &Client, src: &str, dst: &str) -> Result<()> {
        let (remote, local, upload) = match (src.split_once(":/"), dst.split_once(":/")) {
            (Some(r), None) => (r, dst, false),
            (None, Some(r)) => (r, src, true),
            _ => bail!("specify one ID:/path"),
        };
        let mut u = self.url(&format!("sandboxes/{}/files", segment(remote.0)?))?;
        u.query_pairs_mut()
            .append_pair("path", &format!("/{}", remote.1));
        if upload {
            client
                .put(u)
                .bearer_auth(&self.token)
                .body(std::fs::read(local)?)
                .send()
                .await?
                .require_success()?;
        } else {
            let data = client
                .get(u)
                .query(&[("download", true)])
                .bearer_auth(&self.token)
                .send()
                .await?
                .require_success()?
                .bytes()
                .await?;
            std::fs::File::create_new(local)?.write_all(&data)?;
        }
        Ok(())
    }
    async fn term(&self, id: &str) -> Result<()> {
        use crossterm::terminal::*;
        use futures_util::{SinkExt, StreamExt};

        use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
        let mut url = self.url(&format!("sandboxes/{}/terminal", segment(id)?))?;
        url.set_scheme(if url.scheme() == "https" { "wss" } else { "ws" })
            .map_err(|_| anyhow::anyhow!("invalid protocol"))?;
        let mut req = url.as_str().into_client_request()?;
        req.headers_mut()
            .insert("authorization", format!("Bearer {}", self.token).parse()?);
        // Establish exactly one connection. Never follow a redirect with credentials.
        let tcp = tokio::net::TcpStream::connect((
            url.host_str().unwrap().trim_matches(['[', ']']),
            url.port_or_known_default().unwrap(),
        ))
        .await?;
        let (mut socket, _) = tokio_tungstenite::client_async_tls(req, tcp).await?;
        struct Raw;
        impl Drop for Raw {
            fn drop(&mut self) {
                let _ = disable_raw_mode();
            }
        }
        enable_raw_mode()?;
        let _raw = Raw;
        // An idle stdin read must not hold Tokio shutdown open after remote revocation.
        let (sender, mut input) = tokio::sync::mpsc::channel(8);
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0; 4096];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 || buf[..n] == [29] || sender.blocking_send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut timer = tokio::time::interval(std::time::Duration::from_millis(300));
        let mut previous = (0, 0);
        loop {
            tokio::select! {
            _=timer.tick()=>{let (cols,rows)=size()?;if previous!=(cols,rows){previous=(cols,rows);socket.send(Message::Text(json!({"rows":rows,"cols":cols}).to_string().into())).await?;}}
            data=input.recv()=>{let Some(data)=data else{break};socket.send(Message::Binary(data.into())).await?;}
            msg=socket.next()=>match msg.transpose()?{
            Some(Message::Binary(data))=>{let mut out=std::io::stdout();out.write_all(&data)?;out.flush()?;},
            None|Some(Message::Close(_))=>break,_=>{}
            }
            }
        }
        Ok(())
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = Cli::parse();
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".config"));
    let path = root.join("msbctl/instances.json");
    let mut config: Config = match std::fs::read(&path) {
        Ok(data) => serde_json::from_slice(&data)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e.into()),
    };
    if let Action::Instance { name, url } = args.command {
        if let Some(name) = name {
            if let Some(url) = url {
                config.add(&name, &url)?
            } else {
                ensure!(config.instances.contains_key(&name), "unknown instance");
                config.selected = name;
            }
            config.save(&path)?;
        }
        for (name, i) in config.instances {
            println!(
                "{} {} {}",
                if name == config.selected { "*" } else { " " },
                name,
                i.url
            )
        }
        return Ok(());
    }
    let selected = config.selected.clone();
    if let Some(name) = args.instance {
        config.selected = name
    }
    let i = config.current()?;
    if matches!(args.command, Action::Logout) {
        let credentials = Instance {
            url: i.url.clone(),
            token: std::mem::take(&mut i.token),
            token_id: i.token_id.take(),
        };
        config.selected = selected;
        config.save(&path)?;
        return credentials
            .revoke_token()
            .await
            .context("failed to revoke server token after clearing local credentials");
    }
    let client = i.client()?;
    let (method, path_api, body) = match args.command {
        Action::Instance { .. } | Action::Logout => unreachable!(),
        Action::Login { username, stdin } => {
            let secret = if stdin {
                read_stdin()?
            } else {
                rpassword::prompt_password(if username.is_some() {
                    "Password: "
                } else {
                    "Token: "
                })?
            };
            i.login(&client, username, secret).await?;
            config.selected = selected;
            return config.save(&path);
        }
        Action::Api { method, path, json } => {
            let body = json
                .map(|s| -> Result<Value> {
                    Ok(serde_json::from_str(&if s == "-" {
                        read_stdin()?
                    } else {
                        s
                    })?)
                })
                .transpose()?;
            return i.request(&client, &method, &path, body).await;
        }
        Action::Term { id } => return i.term(&id).await,
        Action::Cp {
            source,
            destination,
        } => return i.cp(&client, &source, &destination).await,
        Action::Overview => ("GET", "overview".into(), None),
        Action::Templates => ("GET", "templates".into(), None),
        Action::Images { operation } => match operation {
            None => ("GET", "images".into(), None),
            Some(Image::Pull { reference }) => (
                "POST",
                "images".into(),
                Some(json!({"reference": reference})),
            ),
            Some(Image::Remove { reference }) => {
                let mut url = i.url("images")?;
                url.query_pairs_mut().append_pair("reference", &reference);
                return i.request_url(&client, Method::DELETE, url, None).await;
            }
            Some(Image::Prune) => ("POST", "images/prune".into(), None),
        },
        Action::Models => ("GET", "models".into(), None),
        Action::Sandbox { operation } => match operation {
            Sandbox::List => ("GET", "sandboxes".into(), None),
            Sandbox::Create {
                name,
                template_id,
                model,
            } => (
                "POST",
                "sandboxes".into(),
                Some(json!({"name":name,"template_id":template_id,"model":model})),
            ),
            Sandbox::Show { id } => ("GET", format!("sandboxes/{}", segment(&id)?), None),
            Sandbox::Start { id } => ("POST", format!("sandboxes/{}/start", segment(&id)?), None),
            Sandbox::Stop { id } => ("POST", format!("sandboxes/{}/stop", segment(&id)?), None),
            Sandbox::Cancel { id, launch_id } => (
                "POST",
                format!("sandboxes/{}/cancel", segment(&id)?),
                Some(json!({"launch_id": launch_id})),
            ),
            Sandbox::Logs { id } => ("GET", format!("sandboxes/{}/logs", segment(&id)?), None),
            Sandbox::GatewayRefusals { id } => (
                "GET",
                format!("sandboxes/{}/gateway-refusals", segment(&id)?),
                None,
            ),
            Sandbox::Delete { id } => ("DELETE", format!("sandboxes/{}", segment(&id)?), None),
        },
    };
    i.request(&client, method, &path_api, body).await
}

#[tokio::test]
async fn redirected_login_never_saves_a_token() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut i = Instance {
        url: format!("http://{}", listener.local_addr().unwrap()),
        token: String::new(),
        token_id: None,
    };
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = listener.accept().await.unwrap();
        s.read(&mut [0; 4096]).await.unwrap();
        s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    assert!(i.login(&client, None, "invalid".into()).await.is_err());
    assert!(i.token.is_empty());
}
