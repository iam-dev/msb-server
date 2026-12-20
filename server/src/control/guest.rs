use super::*;
use axum::{
    body::Bytes,
    extract::ws::{Message, WebSocketUpgrade},
    http::HeaderMap,
};
use futures_util::StreamExt;
use msb_runtime::{ImageInfo, RuntimeError, image_reference_digest, image_reference_key};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
};

fn guest(
    c: &Control,
    cred: &Credential,
    id: &str,
    action: &'static str,
    generation: Option<u64>,
) -> Result<Value> {
    ready(c)?;
    c.app.store.write(|tx| {
        let p = &recheck(c, tx, cred)?;
        let mut b = sandbox(tx, id)?;
        authorize(p, &b)?;
        if b["state"] != "running" {
            return Err(Fault::conflict("guest is not running"));
        }
        if generation.is_some_and(|expected| expected != num(&b, "generation")) {
            return Err(Fault::conflict("sandbox restarted; reopen Files"));
        }
        b["last_activity"] = json!(now());
        save(tx, &b)?;
        record_access(tx, p, &b, id, action)?;
        Ok(b)
    })
}
fn record_access(
    tx: &Transaction,
    p: &Principal,
    b: &Value,
    id: &str,
    action: &'static str,
) -> Result<()> {
    if b["owner"] != p.id {
        let notice = json!({"by":p.username,"time":now(),"action":action});
        tx.execute(
            "UPDATE instances SET body=json_set(body, '$.last_admin_access', json(?)) WHERE id=?",
            params![notice.to_string(), id],
        )?;
    }
    record(tx, &event(p, action, id))?;
    Ok(())
}
fn authorize_read(
    c: &C,
    db: &Connection,
    cred: &Credential,
    original: &Value,
) -> Result<Principal> {
    let p = recheck(c, db, cred)?;
    let current = sandbox(db, text(original, "id"))?;
    if current["generation"] != original["generation"]
        || current["runtime_id"] != original["runtime_id"]
        || current["owner"] != original["owner"]
    {
        return Err(Fault::deny());
    }
    authorize(&p, &current)?;
    Ok(p)
}
pub(super) async fn logs(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
) -> Result<String> {
    ready(&c)?;
    let b = c.app.store.read(|db| -> Result<_> {
        let p = recheck(&c, db, &credential)?;
        let b = sandbox(db, &id)?;
        authorize(&p, &b)?;
        Ok(b)
    })?;
    let mut stream =
        c.rt.logs(text(&b, "runtime_id"), 500, false)
            .await
            .map_err(runtime_error)?;
    let mut buf = vec![];
    while let Some(entry) = stream.next().await {
        let entry = entry.map_err(runtime_error)?;
        if buf.len() + entry.data.len() > 2 * 1024 * 1024 {
            break;
        }
        buf.extend(entry.data);
        buf.push(b'\n');
    }
    // Record a successful read only once the output is buffered. Keep the
    // response private until the final access check and audit both commit.
    c.app.store.write(|tx| {
        let p = authorize_read(&c, tx, &credential, &b)?;
        record_access(tx, &p, &b, &id, "sandbox.logs")
    })?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub(super) async fn gateway_refusals(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
) -> Reply {
    c.app.store.read(|db| {
        let tx = db.unchecked_transaction()?;
        let p = recheck(&c, &tx, &credential)?;
        let b = sandbox(&tx, &id)?;
        authorize(&p, &b)?;
        let owner = b["owner"].as_str().ok_or_else(Fault::internal)?;
        let mut stmt = tx.prepare(
            "SELECT time,reason FROM audit_events
             WHERE target=? AND actor=? AND action='gateway.refuse' AND outcome='deny'
             ORDER BY time DESC,sequence DESC LIMIT 50",
        )?;
        let entries = stmt
            .query_map(params![id, owner], |row| {
                let time: i64 = row.get(0)?;
                let reason: String = row.get(1)?;
                Ok(json!({"time":time,"reason":gateway::refusal_reason(&reason)}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Json(json!(entries)))
    })
}

#[derive(Deserialize)]
pub(super) struct FileQuery {
    path: String,
    #[serde(default)]
    download: bool,
    generation: Option<u64>,
}
pub(super) async fn files(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Result<Response> {
    let b = guest(&c, &credential, &id, "files.read", q.generation)?;
    let rid = text(&b, "runtime_id");
    if q.download {
        let data = c.rt.read_file(rid, &q.path).await.map_err(runtime_error)?;
        c.app
            .store
            .read(|db| authorize_read(&c, db, &credential, &b))?;
        return Ok((
            [
                ("content-type", "application/octet-stream"),
                ("content-disposition", "attachment"),
                ("x-content-type-options", "nosniff"),
            ],
            data,
        )
            .into_response());
    }
    let list = c.rt.list_files(rid, &q.path).await.map_err(runtime_error)?;
    c.app
        .store
        .read(|db| authorize_read(&c, db, &credential, &b))?;
    Ok(Json(list.into_iter().map(|f|json!({"name":f.name,"size":f.size_bytes,"directory":f.kind==msb_runtime::FileKind::Directory})).collect::<Vec<_>>()).into_response())
}
pub(super) async fn upload(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
    data: Bytes,
) -> Reply {
    let _guard = c.operations.lock().await;
    let b = guest(&c, &credential, &id, "files.write", q.generation)?;
    c.rt.write_file(text(&b, "runtime_id"), &q.path, &data)
        .await
        .map_err(runtime_error)?;
    Ok(Json(json!({"size":data.len()})))
}
pub(super) async fn delete_file(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Reply {
    let _guard = c.operations.lock().await;
    let b = guest(&c, &credential, &id, "files.delete", q.generation)?;
    c.rt.delete_file(text(&b, "runtime_id"), &q.path)
        .await
        .map_err(runtime_error)?;
    Ok(Json(json!({})))
}
pub(super) async fn terminal(
    Extension(c): Extension<C>,
    Extension(credential): Extension<crate::Credential>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    credential
        .check_browser_csrf(&c.app, &headers)
        .map_err(|_| Fault::deny())?;
    let b = guest(&c, &credential, &id, "terminal.open", None)?;
    let command = opencode::terminal_command(&b);
    let mut term =
        c.rt.terminal(text(&b, "runtime_id"), &command, 24, 80)
            .await
            .map_err(runtime_error)?;
    let protocol = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.starts_with("csrf."))
        .map(str::to_owned);
    let ws = if let Some(token) = protocol {
        ws.protocols([token])
    } else {
        ws
    };
    Ok(ws.max_message_size(65536).on_upgrade(move|mut socket|async move{
 let mut interval=tokio::time::interval(std::time::Duration::from_secs(2));
 let mut active=false;
 loop{tokio::select!{
 _=interval.tick()=>{
 let Ok(user)=credential.recheck(&c.app) else{break};
 let check=c.app.store.write(|tx|->Result<()>{
 let mut current=sandbox(tx,&id)?;authorize(&user,&current)?;
 if current["generation"]!=b["generation"]||current["state"]!="running"{return Err(Fault::deny())}
 if active{current["last_activity"]=json!(now());save(tx,&current)?;}
 Ok(())
 });
 if check.is_err(){break}
 active=false;
 }
 out=term.output.next()=>match out{
 Some(Ok(bytes))=>if socket.send(Message::Binary(bytes.into())).await.is_err(){break},
 _=>break
 },
 msg=socket.recv()=>match msg{
 Some(Ok(Message::Binary(data)))=>{active=true;if term.control.write(&data).await.is_err(){break}},
 Some(Ok(Message::Text(s)))=>{
 #[derive(Deserialize)]struct Resize{rows:u16,cols:u16}
 let Ok(size)=serde_json::from_str::<Resize>(&s) else{break};
 if term.control.resize(size.rows,size.cols).await.is_err(){break}
 }
 Some(Ok(Message::Ping(_)|Message::Pong(_)))=>{},
 _=>break
 }
 }}
 let _=term.control.close().await;
 }))
}
pub(super) async fn images(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
) -> Reply {
    let list = c.rt.list_images().await.map_err(runtime_error)?;
    let cached = cached_digests(&list);
    let (p, templates, boxes) = c.app.store.read(|db| -> Result<_> {
        Ok((
            recheck(&c, db, &credential)?,
            records(db, "templates")?,
            boxes(db)?,
        ))
    })?;
    let templates: Vec<_> = templates
        .iter()
        .filter(|t| grant(&p, t))
        .map(|t| {
            (
                text(t, "name"),
                ImageIdentity::reference(text(t, "image"), &cached),
            )
        })
        .collect();
    let boxes: Vec<_> = boxes
        .iter()
        .filter(|b| authorize(&p, b).is_ok())
        .map(|b| {
            (
                text(b, "name"),
                text(b, "runtime_id"),
                ImageIdentity::sandbox(b, &cached),
            )
        })
        .collect();
    let projected: Vec<_> = list.into_iter().map(|image| {
        let identity = ImageIdentity::cached(&image);
        let template_names: Vec<_> = templates.iter()
            .filter(|(_, t)| t.matches(&identity))
            .map(|(name, _)| *name)
            .collect();
        let sandbox_names: Vec<_> = boxes.iter()
            .filter(|(_, id, b)| b.matches(&identity) || image.used_by.iter().any(|used| used == id))
            .map(|(name, _, _)| *name)
            .collect();
        json!({"reference":image.reference,"architecture":image.architecture,"size":image.size_bytes,
               "digest":image.digest,"templates":template_names,"sandboxes":sandbox_names})
    }).collect();
    Ok(Json(json!(projected)))
}

#[derive(Default)]
struct ImageIdentity {
    reference: Option<String>,
    digests: Vec<String>,
}

impl ImageIdentity {
    fn reference(reference: &str, cached: &BTreeMap<String, Vec<String>>) -> Self {
        let key = image_reference_key(reference).ok();
        let mut digests = key
            .as_ref()
            .and_then(|key| cached.get(key).cloned())
            .unwrap_or_default();
        digests.extend(image_reference_digest(reference));
        Self {
            reference: key,
            digests,
        }
    }

    fn cached(image: &ImageInfo) -> Self {
        Self {
            reference: image_reference_key(&image.reference).ok(),
            digests: image_reference_digest(&image.reference)
                .into_iter()
                .chain(image_reference_digest(&image.digest))
                .collect(),
        }
    }

    fn sandbox(sandbox: &Value, cached: &BTreeMap<String, Vec<String>>) -> Self {
        // A sandbox keeps its original manifest when its tag gets pulled again.
        if let Some(digest) = image_reference_digest(text(sandbox, "image_digest")) {
            return Self {
                digests: vec![digest],
                ..Self::default()
            };
        }
        Self::reference(text(sandbox, "image"), cached)
    }

    fn matches(&self, other: &Self) -> bool {
        (self.reference.is_some() && self.reference == other.reference)
            || self
                .digests
                .iter()
                .any(|digest| other.digests.contains(digest))
    }
}

fn cached_digests(images: &[ImageInfo]) -> BTreeMap<String, Vec<String>> {
    let mut cached = BTreeMap::<_, Vec<_>>::new();
    for image in images {
        if let Ok(reference) = image_reference_key(&image.reference)
            && let Some(digest) = image_reference_digest(&image.digest)
        {
            cached.entry(reference).or_default().push(digest);
        }
    }
    cached
}

#[derive(Deserialize)]
pub(super) struct Image {
    reference: String,
}

const INVALID_IMAGE_REFERENCE: &str = "invalid OCI image reference";
const IMAGE_REFERENCED: &str = "image referenced";

fn image_runtime_error(error: RuntimeError) -> Fault {
    match error {
        RuntimeError::NotFound(_) => Fault::new(StatusCode::NOT_FOUND, "image not found"),
        RuntimeError::Conflict(_) => Fault::conflict(IMAGE_REFERENCED),
        error => runtime_error(error),
    }
}

fn record_image_change(
    c: &C,
    credential: &Credential,
    action: &'static str,
    outcome: &'static str,
    reason: &'static str,
) -> Result<(String, String)> {
    let operation = crate::uuid();
    c.app.store.write(|tx| {
        let p = recheck(c, tx, credential)?;
        admin(&p)?;
        record(
            tx,
            &AuditEvent::new(&p.username, action, "cache", outcome, reason)
                .with_version("operation", &operation),
        )?;
        Ok((p.username, operation))
    })
}

async fn change_image<T>(
    c: &C,
    credential: &Credential,
    action: &'static str,
    change: impl Future<Output = msb_runtime::Result<T>>,
) -> Result<T> {
    let (actor, operation) = record_image_change(c, credential, action, "started", "")?;
    let result = change.await.map_err(image_runtime_error);
    let (outcome, reason) = match &result {
        Ok(_) => ("success", ""),
        Err(fault) => ("error", fault.1),
    };
    c.app.store.audit_safety(
        &AuditEvent::new(&actor, action, "cache", outcome, reason)
            .with_version("operation", &operation),
    );
    result
}

fn image_metadata(c: &C, credential: &Credential, metadata: impl serde::Serialize) -> Reply {
    c.app.store.read(|db| admin(&recheck(c, db, credential)?))?;
    Ok(Json(json!(metadata)))
}

pub(super) async fn pull(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Json(q): Json<Image>,
) -> Reply {
    let _images = c.image_writes.lock().await;
    let p = credential.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    ready(&c)?;
    image_reference_key(&q.reference).map_err(|_| Fault::bad(INVALID_IMAGE_REFERENCE))?;
    let image = change_image(&c, &credential, "image.pull", c.rt.pull_image(&q.reference)).await?;
    image_metadata(&c, &credential, image)
}
pub(super) async fn remove_image(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Query(q): Query<Image>,
) -> Reply {
    let _images = c.image_writes.lock().await;
    let _operation = c.operations.lock().await;
    let _templates = c.template_writes.lock().await;
    let p = credential.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    ready(&c)?;
    let images = c.rt.list_images().await.map_err(runtime_error)?;
    let cached = cached_digests(&images);
    let selected = ImageIdentity::reference(&q.reference, &cached);
    if selected.reference.is_none() {
        return Err(Fault::bad(INVALID_IMAGE_REFERENCE));
    }
    let keep = protected_images(&c, &cached)?;
    if keep.iter().any(|image| image.matches(&selected))
        || images.iter().any(|image| {
            !image.used_by.is_empty() && ImageIdentity::cached(image).matches(&selected)
        })
    {
        record_image_change(&c, &credential, "image.remove", "denied", IMAGE_REFERENCED)?;
        return Err(Fault::conflict(IMAGE_REFERENCED));
    }
    change_image(
        &c,
        &credential,
        "image.remove",
        c.rt.remove_image(&q.reference),
    )
    .await?;
    Ok(Json(json!({})))
}
fn protected_images(c: &C, cached: &BTreeMap<String, Vec<String>>) -> Result<Vec<ImageIdentity>> {
    c.app.store.read(|db| {
        let mut keep: Vec<_> = records(db, "templates")?
            .iter()
            .map(|t| ImageIdentity::reference(text(t, "image"), cached))
            .collect();
        keep.extend(boxes(db)?.iter().map(|b| ImageIdentity::sandbox(b, cached)));
        Ok(keep)
    })
}
pub(super) async fn prune(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
) -> Reply {
    let _images = c.image_writes.lock().await;
    let _operation = c.operations.lock().await;
    let _templates = c.template_writes.lock().await;
    let p = credential.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    ready(&c)?;
    let images = c.rt.list_images().await.map_err(runtime_error)?;
    let keep = protected_images(&c, &cached_digests(&images))?;
    let mut references: BTreeSet<_> = images
        .into_iter()
        .filter(|image| {
            let identity = ImageIdentity::cached(image);
            !image.used_by.is_empty() || keep.iter().any(|protected| protected.matches(&identity))
        })
        .map(|image| image.reference)
        .collect();
    references.extend(
        keep.into_iter()
            .flat_map(|image| image.digests.into_iter().chain(image.reference)),
    );
    let keep: Vec<_> = references.into_iter().collect();
    let removed = change_image(&c, &credential, "image.prune", c.rt.prune_images(&keep)).await?;
    image_metadata(&c, &credential, removed)
}
