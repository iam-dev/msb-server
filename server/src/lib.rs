use std::{
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, patch, post, put},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use tokio::sync::Semaphore;
use url::Url;

mod accounts;
pub mod audit;
mod auth;
pub mod authz;
mod password;
mod retention;
pub mod store;

pub use auth::Credential;

use retention::RetentionOverrides;
use store::Store;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Server,
    Local,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Local => "local",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Principal {
    pub id: String,
    pub username: String,
    pub admin: bool,
    pub groups: Vec<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub mode: Mode,
    retention_overrides: RetentionOverrides,
    security: Arc<Security>,
    on_disable: Arc<std::sync::OnceLock<Box<dyn Fn(&[String]) + Send + Sync>>>,
}

struct Security {
    origin: String,
    authority: String,
    cookie_name: String,
    local: Option<LocalCredentials>,
    password_slots: Arc<Semaphore>,
    audit_search_slots: Arc<Semaphore>,
    dummy_password: String,
}

struct LocalCredentials {
    token: String,
    boot_id: String,
    generation: i64,
}

impl AppState {
    /// `authority` accepts a host (HTTPS by default) or the full public origin.
    pub fn open(path: impl AsRef<Path>, mode: Mode, authority: String) -> Result<Self> {
        let origin = public_origin(&authority)?;
        let store = Store::open(path, mode)?;
        let local = if mode == Mode::Local {
            Some(LocalCredentials {
                token: auth::new_token(),
                boot_id: uuid(),
                generation: store.generation()?,
            })
        } else {
            None
        };
        let instance_id = store.instance_id()?;
        let security = Arc::new(Security {
            authority: origin
                .split_once("://")
                .expect("origin contains a scheme")
                .1
                .to_owned(),
            origin,
            cookie_name: format!("__Host-msb-{instance_id}"),
            local,
            password_slots: Arc::new(Semaphore::new(4)),
            audit_search_slots: Arc::new(Semaphore::new(2)),
            dummy_password: password::hash(&auth::new_token())?,
        });
        Ok(Self {
            store,
            mode,
            retention_overrides: Default::default(),
            security,
            on_disable: Default::default(),
        })
    }

    pub fn with_audit_retention_overrides(
        mut self,
        general: Option<NonZeroU32>,
        gateway: Option<NonZeroU32>,
    ) -> Self {
        self.retention_overrides = RetentionOverrides { general, gateway };
        self
    }

    pub fn maintain_audit(&self, as_of: SystemTime) -> Result<()> {
        let as_of = i64::try_from(as_of.duration_since(UNIX_EPOCH)?.as_secs())?;
        if let Err(error) = self.store.retry_fallback() {
            tracing::warn!(%error, "audit fallback replay will retry");
        }
        self.store
            .prune_retained_audit(as_of, self.retention_overrides)?;
        Ok(())
    }

    pub fn local_token(&self) -> Option<&str> {
        self.security
            .local
            .as_ref()
            .map(|local| local.token.as_str())
    }

    pub fn public_origin(&self) -> &str {
        &self.security.origin
    }
}

fn public_origin(input: &str) -> Result<String> {
    let input = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let url = Url::parse(&input).context("invalid public URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "public URL must be an HTTP(S) origin with no path, query, credentials, or fragment"
    );
    Ok(url.origin().ascii_serialization())
}

pub fn app(state: AppState, extra: Router<AppState>) -> Router {
    let mut protected = Router::new()
        .route("/api/v1/me", get(auth::me))
        .route("/api/v1/logout", post(auth::logout))
        .route("/api/v1/audit", get(accounts::audit));
    let mut public = Router::new().route("/api/v1/status", get(status));
    match state.mode {
        Mode::Server => {
            public = public.route("/api/v1/login", post(auth::login));
            protected = protected
                .route(
                    "/api/v1/users",
                    get(accounts::users).post(accounts::create_user),
                )
                .route("/api/v1/users/{id}", patch(accounts::update_user))
                .route(
                    "/api/v1/groups",
                    get(accounts::groups).post(accounts::create_group),
                )
                .route(
                    "/api/v1/groups/{id}",
                    patch(accounts::update_group).delete(accounts::delete_group),
                )
                .route(
                    "/api/v1/groups/{id}/members/{user_id}",
                    put(accounts::add_member).delete(accounts::remove_member),
                )
                .route(
                    "/api/v1/tokens",
                    get(accounts::tokens).post(accounts::issue_token),
                )
                .route(
                    "/api/v1/tokens/{id}",
                    axum::routing::delete(accounts::revoke_token),
                );
        }
        Mode::Local => {
            public = public.route("/api/v1/local/session", post(auth::local_session));
        }
    }
    let protected = protected
        .layer(DefaultBodyLimit::max(64 * 1024))
        .merge(extra)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authenticate,
        ));
    public
        .layer(DefaultBodyLimit::max(64 * 1024))
        .merge(protected)
        .route("/api/v1/{*unrecognized}", any(api_not_found))
        .method_not_allowed_fallback(method_not_allowed)
        .route_layer(middleware::from_fn_with_state(state.clone(), check_origin))
        .with_state(state)
}

async fn status(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({"mode": state.mode}))
}

async fn api_not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "API route not found")
}

async fn method_not_allowed() -> ApiError {
    ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
}

async fn check_origin(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let mut response = match state
        .security
        .check_request(request.headers(), request.uri())
    {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

impl Security {
    fn check_request(&self, headers: &HeaderMap, uri: &Uri) -> Result<(), ApiError> {
        let mut hosts = headers.get_all(header::HOST).iter();
        let host = match hosts.next() {
            Some(value) => value.to_str().ok(),
            None => uri.authority().map(|authority| authority.as_str()),
        };
        if !host.is_some_and(|host| host.eq_ignore_ascii_case(&self.authority))
            || hosts.next().is_some()
        {
            return Err(ApiError::forbidden("Unexpected Host"));
        }
        if headers.contains_key(header::ORIGIN) {
            self.require_origin(headers)?;
        }
        Ok(())
    }

    fn require_origin(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        if origins
            .next()
            .is_none_or(|value| value.as_bytes() != self.origin.as_bytes())
            || origins.next().is_some()
        {
            return Err(ApiError::forbidden("Unexpected Origin"));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "Authentication required")
    }

    fn forbidden(message: &'static str) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    fn bad_request(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn not_found(message: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    fn conflict(message: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.status, self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<rusqlite::Error> for ApiError {
    fn from(error: rusqlite::Error) -> Self {
        tracing::error!(%error, "database operation failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Database operation failed",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

struct ApiJson<T>(T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(request, state)
            .await
            .map_err(|error| ApiError::new(error.status(), "Invalid JSON request"))?;
        Ok(Self(value))
    }
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock precedes Unix epoch")
        .as_secs() as i64
}

pub(crate) fn uuid() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub mod control;
pub mod web;
