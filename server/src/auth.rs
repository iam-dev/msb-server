use axum::{
    Extension, Json,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{
    ApiError, ApiJson, AppState, Principal,
    audit::{self, AuditEvent},
    now, password, store,
};

const SESSION_LIFETIME: i64 = 86_400;
const SESSION_IDLE: i64 = 1_800;
const CSRF_HEADER: &str = "x-csrf-token";

#[derive(Clone)]
pub struct Credential(Kind);

#[derive(Clone)]
enum Kind {
    Browser([u8; 32]),
    Token([u8; 32]),
    Local(String),
}

struct Authenticated {
    user: Principal,
    csrf: Option<String>,
}

impl Credential {
    /// Check current validity without refreshing the idle deadline.
    pub fn recheck(&self, state: &AppState) -> Result<Principal, ApiError> {
        state.store.read(|db| self.recheck_in(state, db))
    }

    pub fn recheck_in(&self, state: &AppState, db: &Connection) -> Result<Principal, ApiError> {
        Ok(self.lookup(state, db, now())?.user)
    }

    /// Browser WebSockets offer `csrf.<value>` in Sec-WebSocket-Protocol.
    pub fn check_browser_csrf(
        &self,
        state: &AppState,
        headers: &HeaderMap,
    ) -> Result<(), ApiError> {
        if !matches!(self.0, Kind::Browser(_)) {
            return Ok(());
        }
        state.security.require_origin(headers)?;
        let identity = state.store.read(|db| self.lookup(state, db, now()))?;
        let csrf = identity.csrf.ok_or_else(ApiError::unauthorized)?;
        let valid = headers
            .get_all(header::SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|protocols| protocols.split(','))
            .filter_map(|protocol| protocol.trim().strip_prefix("csrf."))
            .any(|value| same_token(value, &csrf));
        if !valid {
            return Err(ApiError::forbidden("Invalid CSRF token"));
        }
        Ok(())
    }

    fn lookup(
        &self,
        state: &AppState,
        db: &Connection,
        now: i64,
    ) -> Result<Authenticated, ApiError> {
        let generation = store::generation(db)?;
        let (user_id, csrf) = match &self.0 {
            Kind::Browser(hash) => {
                let boot_id = state
                    .security
                    .local
                    .as_ref()
                    .map(|local| local.boot_id.as_str());
                let (user_id, csrf) = db.query_row(
                    "SELECT user_id, csrf FROM sessions WHERE token_hash = ?1 AND generation = ?2
                        AND expires_at > ?3 AND idle_expires_at > ?3 AND boot_id IS ?4",
                    params![hash.as_slice(),generation,now,boot_id], |row| Ok((row.get(0)?, row.get(1)?)),
                ).optional()?.ok_or_else(ApiError::unauthorized)?;
                (user_id, Some(csrf))
            }
            Kind::Token(hash) => {
                let user_id = db
                    .query_row(
                        "SELECT user_id FROM api_tokens WHERE token_hash = ?1 AND generation = ?2
                        AND expires_at > ?3 AND revoked_at IS NULL",
                        params![hash.as_slice(), generation, now],
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or_else(ApiError::unauthorized)?;
                (user_id, None)
            }
            Kind::Local(boot_id) => {
                let local = state
                    .security
                    .local
                    .as_ref()
                    .ok_or_else(ApiError::unauthorized)?;
                if local.boot_id != *boot_id || local.generation != generation {
                    return Err(ApiError::unauthorized());
                }
                ("local".to_owned(), None)
            }
        };
        let user = store::lookup_principal(db, &user_id)?.ok_or_else(ApiError::unauthorized)?;
        Ok(Authenticated { user, csrf })
    }

    fn refresh(&self, state: &AppState, now: i64) -> Result<(), ApiError> {
        if matches!(&self.0, Kind::Local(_)) {
            return Ok(());
        }
        state.store.write(|tx| {
            self.lookup(state, tx, now)?;
            match &self.0 {
                Kind::Browser(hash) => {
                    tx.execute("UPDATE sessions SET idle_expires_at = ?1 WHERE token_hash = ?2 AND idle_expires_at < ?1",
                        params![now + SESSION_IDLE,hash.as_slice()])?;
                }
                Kind::Token(hash) => {
                    tx.execute("UPDATE api_tokens SET last_used_at = ?1 WHERE token_hash = ?2 AND (last_used_at IS NULL OR last_used_at < ?1)",
                        params![now,hash.as_slice()])?;
                }
                Kind::Local(_) => (),
            }
            Ok(())
        })
    }
}

fn find_credential(state: &AppState, headers: &HeaderMap) -> Result<Credential, ApiError> {
    let mut authorization = headers.get_all(header::AUTHORIZATION).iter();
    if let Some(value) = authorization.next() {
        let (scheme, token) = value
            .to_str()
            .ok()
            .and_then(|value| value.split_once(' '))
            .ok_or_else(ApiError::unauthorized)?;
        if !scheme.eq_ignore_ascii_case("Bearer")
            || authorization.next().is_some()
            || !valid_token(token)
        {
            return Err(ApiError::unauthorized());
        }
        if let Some(local) = &state.security.local {
            if !same_token(token, &local.token) {
                return Err(ApiError::unauthorized());
            }
            return Ok(Credential(Kind::Local(local.boot_id.clone())));
        }
        return Ok(Credential(Kind::Token(token_hash(token))));
    }
    let mut matching = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|cookie| cookie.to_str().ok())
        .flat_map(|cookies| cookies.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter_map(|(name, value)| (name == state.security.cookie_name).then_some(value));
    let token = matching
        .next()
        .filter(|value| valid_token(value))
        .ok_or_else(ApiError::unauthorized)?;
    if matching.next().is_some() {
        return Err(ApiError::unauthorized());
    }
    Ok(Credential(Kind::Browser(token_hash(token))))
}

pub(crate) async fn authenticate(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    match authenticate_request(&state, &mut request) {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    }
}

fn authenticate_request(state: &AppState, request: &mut Request) -> Result<(), ApiError> {
    let credential = find_credential(state, request.headers())?;
    let timestamp = now();
    let identity = state
        .store
        .read(|db| credential.lookup(state, db, timestamp))?;
    if let Some(csrf) = &identity.csrf {
        let read = matches!(
            *request.method(),
            Method::GET | Method::HEAD | Method::OPTIONS
        );
        if read && request.headers().contains_key(CSRF_HEADER) {
            // A cookie is shared across tabs. A dashboard read pins itself to
            // the session it booted with, even if another tab just signed in.
            let mut tokens = request.headers().get_all(CSRF_HEADER).iter();
            if tokens
                .next()
                .and_then(|token| token.to_str().ok())
                .is_none_or(|value| !same_token(value, csrf))
                || tokens.next().is_some()
            {
                return Err(ApiError::unauthorized());
            }
        }
        if !read {
            let check = state
                .security
                .require_origin(request.headers())
                .and_then(|()| {
                    let mut tokens = request.headers().get_all(CSRF_HEADER).iter();
                    if tokens
                        .next()
                        .and_then(|token| token.to_str().ok())
                        .is_none_or(|value| !same_token(value, csrf))
                        || tokens.next().is_some()
                    {
                        return Err(ApiError::forbidden("Invalid CSRF token"));
                    }
                    Ok(())
                });
            if let Err(error) = check {
                state.store.audit(&AuditEvent::new(
                    &identity.user.username,
                    "auth.csrf",
                    &identity.user.id,
                    "deny",
                    "csrf_validation_failed",
                ))?;
                return Err(error);
            }
        }
        request.extensions_mut().insert(Csrf(csrf.clone()));
    }
    // Safety routes can still authenticate and revoke access when an ancillary write fails.
    if let Err(error) = credential.refresh(state, timestamp) {
        if error.status != StatusCode::INTERNAL_SERVER_ERROR {
            return Err(error);
        }
        if request.method() == Method::GET {
            return Err(error);
        }
    }
    request.extensions_mut().insert(identity.user);
    request.extensions_mut().insert(credential);
    Ok(())
}

#[derive(Clone)]
pub(crate) struct Csrf(String);

#[derive(Deserialize)]
pub(crate) struct Login {
    username: String,
    password: String,
}

pub(crate) async fn login(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<Login>,
) -> Result<Response, ApiError> {
    let account = if password::validate_username(&input.username).is_ok() {
        state.store.read::<_, rusqlite::Error>(|db| {
            db.query_row(
                "SELECT id, password_hash FROM users
                 WHERE username = ?1 AND active = 1 AND password_hash IS NOT NULL",
                [&input.username],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
        })?
    } else {
        None
    };
    let encoded = account
        .as_ref()
        .map(|(_, encoded)| encoded)
        .unwrap_or(&state.security.dummy_password)
        .clone();
    let input_password = input.password;
    let matches = password_work(&state, move || {
        input_password.len() <= 1024 && password::verify(&input_password, &encoded)
    })
    .await?;
    let Some((user_id, password_hash)) = account.filter(|_| matches) else {
        state.store.audit(&AuditEvent::new(
            "anonymous",
            "auth.login",
            "account",
            "deny",
            "invalid_credentials",
        ))?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password",
        ));
    };
    issue_session(&state, &user_id, Some(&password_hash))
}

#[derive(Deserialize)]
pub(crate) struct LocalSession {
    token: String,
}

pub(crate) async fn local_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(input): ApiJson<LocalSession>,
) -> Result<Response, ApiError> {
    state.security.require_origin(&headers)?;
    let local = state
        .security
        .local
        .as_ref()
        .ok_or_else(ApiError::unauthorized)?;
    if !same_token(&input.token, &local.token) || state.store.generation()? != local.generation {
        state.store.audit(&AuditEvent::new(
            "anonymous",
            "auth.login",
            "local",
            "deny",
            "invalid_credentials",
        ))?;
        return Err(ApiError::unauthorized());
    }
    issue_session(&state, "local", None)
}

fn issue_session(
    state: &AppState,
    user_id: &str,
    password_hash: Option<&str>,
) -> Result<Response, ApiError> {
    let token = new_token();
    let hash = token_hash(&token);
    let csrf = new_token();
    let now = now();
    let boot_id = state
        .security
        .local
        .as_ref()
        .map(|local| local.boot_id.as_str());
    let user = state.store.write::<_, ApiError>(|tx| {
        let user = store::lookup_principal(tx, user_id)?.ok_or_else(ApiError::unauthorized)?;
        let generation = store::generation(tx)?;
        if let Some(encoded) = password_hash {
            let current: Option<String> = tx.query_row("SELECT password_hash FROM users WHERE id = ?1", [user_id], |row| row.get(0))?;
            if current.as_deref() != Some(encoded) {
                return Err(ApiError::unauthorized());
            }
        } else if state.security.local.as_ref().is_none_or(|local| local.generation != generation) {
            return Err(ApiError::unauthorized());
        }
        tx.execute("INSERT INTO sessions (token_hash,user_id,generation,boot_id,csrf,expires_at,idle_expires_at)
            VALUES (?1,?2,?3,?4,?5,?6,?7)", params![hash.as_slice(),user_id,generation,boot_id,csrf,now + SESSION_LIFETIME,now + SESSION_IDLE])?;
        audit::record(tx, &AuditEvent::new(&user.username, "auth.login", user_id, "allow", "signed_in"))?;
        Ok(user)
    })?;
    let headers = [(header::SET_COOKIE, cookie(state, &token, SESSION_LIFETIME))];
    Ok((headers, Json(json!({ "user": user, "csrf": csrf }))).into_response())
}

pub(crate) async fn logout(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(credential): Extension<Credential>,
) -> Result<Response, ApiError> {
    let Credential(Kind::Browser(hash)) = credential else {
        return Err(ApiError::bad_request("Logout requires a browser session"));
    };
    state.store.write::<_, ApiError>(|tx| {
        tx.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            [hash.as_slice()],
        )?;
        Ok(())
    })?;
    state.store.audit_safety(&AuditEvent::new(
        &principal.username,
        "auth.logout",
        &principal.id,
        "allow",
        "session_revoked",
    ));
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie(&state, "", 0))],
    )
        .into_response())
}

pub(crate) async fn me(
    Extension(user): Extension<Principal>,
    csrf: Option<Extension<Csrf>>,
) -> Json<serde_json::Value> {
    Json(
        json!({ "id": user.id, "username": user.username, "admin": user.admin, "groups": user.groups,
        "csrf": csrf.map(|Extension(csrf)| csrf.0) }),
    )
}

fn cookie(state: &AppState, token: &str, max_age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{}={token}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict",
        state.security.cookie_name
    ))
    .expect("generated session cookie is always valid")
}

pub(crate) async fn password_work<T: Send + 'static>(
    state: &AppState,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    let permit = state
        .security
        .password_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many concurrent sign-in or password requests",
            )
        })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "password operation failed");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Password operation failed",
        )
    })
}

pub(crate) fn new_token() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub(crate) fn token_hash(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

fn valid_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn same_token(value: &str, expected: &str) -> bool {
    valid_token(value) && bool::from(value.as_bytes().ct_eq(expected.as_bytes()))
}

pub(crate) fn require_admin(principal: &Principal) -> Result<(), ApiError> {
    if crate::authz::can_manage(principal) {
        Ok(())
    } else {
        Err(ApiError::forbidden("Administrator access required"))
    }
}

pub(crate) fn current_admin(
    credential: &Credential,
    state: &AppState,
    tx: &Transaction<'_>,
) -> Result<Principal, ApiError> {
    let principal = credential.recheck_in(state, tx)?;
    require_admin(&principal)?;
    Ok(principal)
}
