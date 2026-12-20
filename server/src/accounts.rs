use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::StatusCode,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    ApiError, ApiJson, AppState, Credential, Principal,
    audit::{self, AuditEvent, MAX_AUDIT_PAGE_SIZE},
    auth::{self, current_admin, require_admin},
    authz, now, password, store, uuid,
};

const DEFAULT_TOKEN_LIFETIME: i64 = 30 * 86_400;
const MAX_TOKEN_LIFETIME: i64 = 365 * 86_400;

#[derive(Serialize)]
pub(crate) struct User {
    id: String,
    username: String,
    admin: bool,
    active: bool,
    created_at: i64,
    groups: Vec<String>,
}

impl User {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            username: row.get(1)?,
            admin: row.get(2)?,
            active: row.get(3)?,
            created_at: row.get(4)?,
            groups: Vec::new(),
        })
    }

    fn load_groups(&mut self, db: &Connection) -> rusqlite::Result<()> {
        let mut query =
            db.prepare("SELECT group_id FROM group_members WHERE user_id = ?1 ORDER BY group_id")?;
        self.groups = query
            .query_map([&self.id], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(())
    }
}

pub(crate) async fn users(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<User>>, ApiError> {
    require_admin(&principal)?;
    state.store.read(|db| {
        let mut query =
            db.prepare("SELECT id,username,admin,active,created_at FROM users ORDER BY username")?;
        let mut users = query
            .query_map([], User::from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for user in &mut users {
            user.load_groups(db)?;
        }
        Ok(Json(users))
    })
}

#[derive(Deserialize)]
pub(crate) struct CreateUser {
    username: String,
    password: String,
    #[serde(default)]
    admin: bool,
}

pub(crate) async fn create_user(
    State(state): State<AppState>,
    Extension(actor): Extension<Principal>,
    Extension(credential): Extension<Credential>,
    ApiJson(input): ApiJson<CreateUser>,
) -> Result<(StatusCode, Json<User>), ApiError> {
    require_admin(&actor)?;
    password::validate_username(&input.username).map_err(ApiError::bad_request)?;
    password::validate_password(&input.password).map_err(ApiError::bad_request)?;
    let encoded = auth::password_work(&state, move || password::hash(&input.password))
        .await?
        .map_err(|error| {
            tracing::error!(%error, "password hashing failed");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Password operation failed",
            )
        })?;
    let user = User {
        id: uuid(),
        username: input.username,
        admin: input.admin,
        active: true,
        created_at: now(),
        groups: Vec::new(),
    };
    state.store.write::<_, ApiError>(|tx| {
        let actor = current_admin(&credential, &state, tx)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE username = ?1)", [&user.username], |row| row.get(0))?;
        if exists {
            return Err(ApiError::conflict("Username already exists"));
        }
        tx.execute("INSERT INTO users (id,username,password_hash,admin,active,created_at) VALUES (?1,?2,?3,?4,1,?5)",
            params![user.id,user.username,encoded,user.admin,user.created_at])?;
        audit::record(tx, &allowed(&actor, "user.create", &user.id, "user_created"))?;
        Ok(())
    })?;
    Ok((StatusCode::CREATED, Json(user)))
}

#[derive(Deserialize)]
pub(crate) struct UpdateUser {
    admin: Option<bool>,
    active: Option<bool>,
}

pub(crate) async fn update_user(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    Path(user_id): Path<String>,
    ApiJson(input): ApiJson<UpdateUser>,
) -> Result<Json<User>, ApiError> {
    if input.admin.is_none() && input.active.is_none() {
        return Err(ApiError::bad_request(
            "Set admin or active to update a user",
        ));
    }
    let (user, fallback, stop) = state.store.write::<_, ApiError>(|tx| {
        let actor = current_admin(&credential, &state, tx)?;
        let mut user = tx
            .query_row(
                "SELECT id,username,admin,active,created_at FROM users WHERE id = ?1",
                [&user_id],
                User::from_row,
            )
            .optional()?
            .ok_or_else(|| ApiError::not_found("User not found"))?;
        let admin = input.admin.unwrap_or(user.admin);
        let active = input.active.unwrap_or(user.active);
        if user.admin && user.active && (!admin || !active) {
            let other: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id <> ?1 AND admin = 1 AND active = 1)",
                [&user_id],
                |row| row.get(0),
            )?;
            if !other {
                return Err(ApiError::conflict("Keep at least one active administrator"));
            }
        }
        let revoking = (user.admin && !admin) || (user.active && !active);
        let granting = (!user.admin && admin) || (!user.active && active);
        if revoking && granting {
            return Err(ApiError::bad_request(
                "Change the role and active status in separate requests",
            ));
        }
        let reason = if revoking {
            "access_revoked"
        } else {
            "user_updated"
        };
        let event = allowed(&actor, "user.update", &user_id, reason);
        tx.execute(
            "UPDATE users SET admin = ?1, active = ?2 WHERE id = ?3",
            params![admin, active, user_id],
        )?;
        let fallback = if revoking {
            store::revoke_account_credentials(tx, &user_id)?;
            Some(event)
        } else {
            audit::record(tx, &event)?;
            None
        };
        user.admin = admin;
        user.active = active;
        user.load_groups(tx)?;
        // Persist the stop intent alongside credential revocation. A later re-enable
        // must never resurrect the original gateway lease or launch.
        let stop = if !active && state.on_disable.get().is_some() {
            store::stop_owned(tx, &user.id)?
        } else {
            Vec::new()
        };
        Ok((user, fallback, stop))
    })?;
    if let Some(notify) = state.on_disable.get()
        && !stop.is_empty()
    {
        notify(&stop)
    }
    if let Some(event) = fallback {
        state.store.audit_safety(&event);
    }
    Ok(Json(user))
}

#[derive(Serialize)]
pub(crate) struct Group {
    id: String,
    name: String,
    members: Vec<String>,
}

impl Group {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            name: row.get(1)?,
            members: Vec::new(),
        })
    }

    fn load_members(&mut self, db: &Connection) -> rusqlite::Result<()> {
        let mut query =
            db.prepare("SELECT user_id FROM group_members WHERE group_id = ?1 ORDER BY user_id")?;
        self.members = query
            .query_map([&self.id], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(())
    }
}

pub(crate) async fn groups(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<Group>>, ApiError> {
    require_admin(&principal)?;
    state.store.read(|db| {
        let mut query = db.prepare("SELECT id,name FROM groups ORDER BY name")?;
        let mut groups = query
            .query_map([], Group::from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for group in &mut groups {
            group.load_members(db)?;
        }
        Ok(Json(groups))
    })
}

#[derive(Deserialize)]
pub(crate) struct Name {
    name: String,
}

pub(crate) async fn create_group(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    ApiJson(input): ApiJson<Name>,
) -> Result<(StatusCode, Json<Group>), ApiError> {
    let name = validate_name(&input.name)?.to_owned();
    let group = Group {
        id: uuid(),
        name,
        members: Vec::new(),
    };
    state.store.write::<_, ApiError>(|tx| {
        let actor = current_admin(&credential, &state, tx)?;
        ensure_group_name(tx, &group.name, &group.id)?;
        tx.execute(
            "INSERT INTO groups (id,name) VALUES (?1,?2)",
            params![group.id, group.name],
        )?;
        audit::record(
            tx,
            &allowed(&actor, "group.create", &group.id, "group_created"),
        )?;
        Ok(())
    })?;
    Ok((StatusCode::CREATED, Json(group)))
}

pub(crate) async fn update_group(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    Path(group_id): Path<String>,
    ApiJson(input): ApiJson<Name>,
) -> Result<Json<Group>, ApiError> {
    let name = validate_name(&input.name)?.to_owned();
    state.store.write(|tx| {
        let actor = current_admin(&credential, &state, tx)?;
        ensure_group_name(tx, &name, &group_id)?;
        if tx.execute(
            "UPDATE groups SET name = ?1 WHERE id = ?2",
            params![name, group_id],
        )? == 0
        {
            return Err(ApiError::not_found("Group not found"));
        }
        audit::record(
            tx,
            &allowed(&actor, "group.update", &group_id, "group_updated"),
        )?;
        let mut group = Group {
            id: group_id,
            name,
            members: Vec::new(),
        };
        group.load_members(tx)?;
        Ok(Json(group))
    })
}

pub(crate) async fn delete_group(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    Path(group_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let event = state.store.write::<_, ApiError>(|tx| {
        let actor = current_admin(&credential, &state, tx)?;
        if tx.execute("DELETE FROM groups WHERE id = ?1", [&group_id])? == 0 {
            return Err(ApiError::not_found("Group not found"));
        }
        Ok(allowed(
            &actor,
            "group.delete",
            &group_id,
            "group_access_revoked",
        ))
    })?;
    state.store.audit_safety(&event);
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn add_member(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    Path((group_id, user_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    state.store.write::<_, ApiError>(|tx| {
        let actor = current_admin(&credential, &state, tx)?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM groups WHERE id = ?1) AND EXISTS(SELECT 1 FROM users WHERE id = ?2)",
            params![group_id,user_id], |row| row.get(0))?;
        if !exists {
            return Err(ApiError::not_found("Group or user not found"));
        }
        if tx.execute("INSERT INTO group_members (group_id,user_id) VALUES (?1,?2) ON CONFLICT DO NOTHING", params![group_id,user_id])? != 0 {
            audit::record(tx, &allowed(&actor, "group.member.add", &format!("{group_id}/{user_id}"), "membership_granted"))?;
        }
        Ok(())
    })?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn remove_member(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    Path((group_id, user_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let event = state.store.write::<_, ApiError>(|tx| {
        let actor = current_admin(&credential, &state, tx)?;
        if tx.execute(
            "DELETE FROM group_members WHERE group_id = ?1 AND user_id = ?2",
            params![group_id, user_id],
        )? == 0
        {
            return Err(ApiError::not_found("Group membership not found"));
        }
        Ok(allowed(
            &actor,
            "group.member.remove",
            &format!("{group_id}/{user_id}"),
            "membership_revoked",
        ))
    })?;
    state.store.audit_safety(&event);
    Ok(StatusCode::NO_CONTENT)
}

fn ensure_group_name(tx: &Transaction<'_>, name: &str, id: &str) -> Result<(), ApiError> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM groups WHERE name = ?1 AND id <> ?2)",
        params![name, id],
        |row| row.get(0),
    )?;
    if exists {
        return Err(ApiError::conflict("Group name already exists"));
    }
    Ok(())
}

fn validate_name(value: &str) -> Result<&str, ApiError> {
    let value = value.trim();
    if !(1..=128).contains(&value.len()) || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "Name must be 1–128 bytes without control characters",
        ));
    }
    Ok(value)
}

#[derive(Serialize)]
pub(crate) struct Token {
    id: String,
    user_id: String,
    name: String,
    created_at: i64,
    expires_at: i64,
    last_used_at: Option<i64>,
    revoked_at: Option<i64>,
}

impl Token {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            user_id: row.get(1)?,
            name: row.get(2)?,
            created_at: row.get(3)?,
            expires_at: row.get(4)?,
            last_used_at: row.get(5)?,
            revoked_at: row.get(6)?,
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct TokenQuery {
    user_id: Option<String>,
}

pub(crate) async fn tokens(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<TokenQuery>,
) -> Result<Json<Vec<Token>>, ApiError> {
    let owner = query.user_id.as_deref().unwrap_or(&principal.id);
    if !authz::owns_or_admin(&principal, owner) {
        return Err(ApiError::forbidden("Cannot list another user's tokens"));
    }
    state.store.read(|db| {
        let mut query = db.prepare("SELECT id,user_id,name,created_at,expires_at,last_used_at,revoked_at FROM api_tokens
            WHERE user_id = ?1 AND generation = (SELECT credential_generation FROM instance WHERE singleton = 1)
            ORDER BY created_at DESC, id")?;
        Ok(Json(query.query_map([owner], Token::from_row)?.collect::<rusqlite::Result<_>>()?))
    })
}

#[derive(Deserialize)]
pub(crate) struct IssueToken {
    name: String,
    expires_in_seconds: Option<i64>,
}

pub(crate) async fn issue_token(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    ApiJson(input): ApiJson<IssueToken>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let name = validate_name(&input.name)?;
    let lifetime = input.expires_in_seconds.unwrap_or(DEFAULT_TOKEN_LIFETIME);
    if !(1..=MAX_TOKEN_LIFETIME).contains(&lifetime) {
        return Err(ApiError::bad_request(
            "Token expiry must be between 1 second and 365 days",
        ));
    }
    let id = uuid();
    let secret = auth::new_token();
    let hash = auth::token_hash(&secret);
    let issued_at = now();
    let expires_at = issued_at + lifetime;
    let user_id = state.store.write::<_, ApiError>(|tx| {
        let user = credential.recheck_in(&state, tx)?;
        let generation = store::generation(tx)?;
        tx.execute(
            "INSERT INTO api_tokens (id,user_id,token_hash,generation,name,created_at,expires_at)
            VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                id,
                user.id,
                hash.as_slice(),
                generation,
                name,
                issued_at,
                expires_at
            ],
        )?;
        audit::record(tx, &allowed(&user, "token.issue", &id, "token_issued"))?;
        Ok(user.id)
    })?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({ "id": id, "user_id": user_id, "name": name, "created_at": issued_at,
        "expires_at": expires_at, "last_used_at": null, "revoked_at": null, "token": secret }),
        ),
    ))
}

pub(crate) async fn revoke_token(
    State(state): State<AppState>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let event = state.store.write::<_, ApiError>(|tx| {
        let actor = credential.recheck_in(&state, tx)?;
        let owner: String = tx
            .query_row(
                "SELECT user_id FROM api_tokens WHERE id = ?1",
                [&id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| ApiError::not_found("Token not found"))?;
        if !authz::owns_or_admin(&actor, &owner) {
            return Err(ApiError::not_found("Token not found"));
        }
        if tx.execute(
            "UPDATE api_tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now(), id],
        )? == 0
        {
            return Ok(None);
        }
        Ok(Some(allowed(&actor, "token.revoke", &id, "token_revoked")))
    })?;
    if let Some(event) = event {
        state.store.audit_safety(&event);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuditQuery {
    q: Option<String>,
    before: Option<String>,
    limit: Option<usize>,
}

pub(crate) async fn audit(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(credential): Extension<Credential>,
    query: Result<Query<AuditQuery>, QueryRejection>,
) -> Result<Json<Vec<AuditEvent>>, ApiError> {
    require_admin(&principal)?;
    let Query(query) = query.map_err(|_| ApiError::bad_request("Invalid audit query"))?;
    let limit = query.limit.unwrap_or(MAX_AUDIT_PAGE_SIZE);
    if !(1..=MAX_AUDIT_PAGE_SIZE).contains(&limit) {
        return Err(ApiError::bad_request("Audit limit must be from 1 to 1000"));
    }
    let text = query.q.as_deref().unwrap_or_default().trim();
    if text.chars().count() > 256 {
        return Err(ApiError::bad_request("Audit query exceeds 256 characters"));
    }
    let search = (!text.is_empty()).then(|| text.to_lowercase());
    let permit = if search.is_some() {
        Some(
            state
                .security
                .audit_search_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Too many concurrent audit searches",
                    )
                })?,
        )
    } else {
        None
    };
    let page = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        state
            .store
            .audit_event_page(search.as_deref(), query.before.as_deref(), limit, |tx| {
                current_admin(&credential, &state, tx).map(|_| ())
            })
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "audit query failed");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Audit query failed")
    })??
    .ok_or_else(|| ApiError::bad_request("Invalid or expired audit cursor"))?;
    Ok(Json(page))
}

fn allowed(
    actor: &Principal,
    action: &'static str,
    target: &str,
    reason: &'static str,
) -> AuditEvent {
    AuditEvent::new(&actor.username, action, target, "allow", reason)
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        body::Body,
        http::{Request, header},
        middleware::{self, Next},
        routing::get,
    };
    use tower::ServiceExt;

    use super::*;

    fn local_state() -> (tempfile::TempDir, AppState) {
        let directory = tempfile::tempdir().unwrap();
        let state = AppState::open(
            directory.path().join("db.sqlite3"),
            crate::Mode::Local,
            "control.example".into(),
        )
        .unwrap();
        (directory, state)
    }

    fn audit_request(state: &AppState, uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header(header::HOST, "control.example")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", state.local_token().unwrap()),
            )
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn saturated_audit_search_keeps_unfiltered_pages_available() {
        let (_directory, state) = local_state();
        let router = crate::app(state.clone(), Router::new());

        let slots = &state.security.audit_search_slots;
        let occupied = slots
            .try_acquire_many(slots.available_permits().try_into().unwrap())
            .unwrap();
        for (uri, status) in [
            ("/api/v1/audit?q=event", StatusCode::TOO_MANY_REQUESTS),
            ("/api/v1/audit", StatusCode::OK),
            ("/api/v1/audit?q=+&limit=1", StatusCode::OK),
        ] {
            let response = router
                .clone()
                .oneshot(audit_request(&state, uri))
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{uri}");
        }

        drop(occupied);
        let response = router
            .oneshot(audit_request(&state, "/api/v1/audit?q=event"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn audit_rechecks_access_before_reading_the_page() {
        for (update, status) in [
            ("UPDATE users SET admin = 0", StatusCode::FORBIDDEN),
            (
                "UPDATE instance SET credential_generation = credential_generation + 1",
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let (_directory, state) = local_state();
            let router = Router::new()
                .route("/api/v1/audit", get(audit))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    move |State(state): State<AppState>, request: Request<Body>, next: Next| async move {
                        state
                            .store
                            .write::<_, rusqlite::Error>(|db| db.execute(update, []))
                            .unwrap();
                        next.run(request).await
                    },
                ))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth::authenticate,
                ))
                .with_state(state.clone());
            let response = router
                .oneshot(audit_request(&state, "/api/v1/audit?q=event"))
                .await
                .unwrap();
            assert_eq!(response.status(), status);
        }
    }
}
