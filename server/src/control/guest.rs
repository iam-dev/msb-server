use super::*;
use axum::{
    body::Bytes,
    extract::ws::{Message, WebSocketUpgrade},
    http::HeaderMap,
};
use futures_util::StreamExt;
use serde::Deserialize;

fn guest(c: &Control, cred: &Credential, id: &str, action: &'static str) -> Result<Value> {
    ready(c)?;
    c.app.store.write(|tx| {
        let p = &recheck(c, tx, cred)?;
        let mut b = sandbox(tx, id)?;
        authorize(p, &b)?;
        if b["state"] != "running" {
            return Err(Fault::conflict("guest is not running"));
        }
        b["last_activity"] = json!(now());
        if b["owner"] != p.id {
            b["last_admin_access"] = json!({"by":p.username,"time":now(),"action":action});
        }
        save(tx, &b)?;
        record(tx, &event(p, action, id))?;
        Ok(b)
    })
}
pub(super) async fn logs(
    Extension(c): Extension<C>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<String> {
    ready(&c)?;
    let b = c.app.store.read(|db| sandbox(db, &id))?;
    authorize(&p, &b)?;
    c.app.store.audit(&event(&p, "sandbox.logs", &id))?;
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
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
#[derive(Deserialize)]
pub(super) struct FileQuery {
    path: String,
    #[serde(default)]
    download: bool,
}
pub(super) async fn files(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Result<Response> {
    let b = guest(&c, &credential, &id, "files.read")?;
    let rid = text(&b, "runtime_id");
    if q.download {
        let data = c.rt.read_file(rid, &q.path).await.map_err(runtime_error)?;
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
    Ok(Json(list.into_iter().map(|f|json!({"name":f.name,"size":f.size_bytes,"directory":f.kind==msb_runtime::FileKind::Directory})).collect::<Vec<_>>()).into_response())
}
pub(super) async fn upload(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
    data: Bytes,
) -> Reply {
    let b = guest(&c, &credential, &id, "files.write")?;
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
    let b = guest(&c, &credential, &id, "files.delete")?;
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
    let b = guest(&c, &credential, &id, "terminal.open")?;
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
    Extension(p): Extension<Principal>,
) -> Reply {
    let list = c.rt.list_images().await.map_err(runtime_error)?;
    let boxes = c.app.store.read(|db| boxes(db))?;
    let projected=list.into_iter().map(|image|{
 let names=boxes.iter().filter(|b|authorize(&p,b).is_ok()&&(b["image"]==image.reference||image.used_by.iter().any(|id|b["runtime_id"]==*id))).map(|b|&b["name"]).collect::<Vec<_>>();
 json!({"reference":image.reference,"architecture":image.architecture,"size":image.size_bytes,"digest":image.digest,"sandboxes":names})
 }).collect::<Vec<_>>();
    Ok(Json(json!(projected)))
}
#[derive(Deserialize)]
pub(super) struct Image {
    reference: String,
}
pub(super) async fn pull(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Json(q): Json<Image>,
) -> Reply {
    let p = credential.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    ready(&c)?;
    c.app.store.audit(&event(&p, "image.pull", "cache"))?;
    let image = c.rt.pull_image(&q.reference).await.map_err(runtime_error)?;
    Ok(Json(json!(image)))
}
pub(super) async fn remove_image(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
    Query(q): Query<Image>,
) -> Reply {
    let p = credential.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    ready(&c)?;
    let keep = protected_images(&c)?;
    if keep.contains(&q.reference) {
        return Err(Fault::conflict("image referenced"));
    }
    c.app.store.audit(&event(&p, "image.remove", "cache"))?;
    c.rt.remove_image(&q.reference)
        .await
        .map_err(runtime_error)?;
    Ok(Json(json!({})))
}
fn protected_images(c: &C) -> Result<Vec<String>> {
    c.app.store.read(|db| {
        let mut keep = records(db, "templates")?;
        keep.extend(boxes(db)?);
        Ok(keep.iter().map(|v| text(v, "image").to_owned()).collect())
    })
}
pub(super) async fn prune(
    Extension(c): Extension<C>,
    Extension(credential): Extension<Credential>,
) -> Reply {
    let p = credential.recheck(&c.app).map_err(|_| Fault::deny())?;
    admin(&p)?;
    ready(&c)?;
    c.app.store.audit(&event(&p, "image.prune", "cache"))?;
    let removed =
        c.rt.prune_images(&protected_images(&c)?)
            .await
            .map_err(runtime_error)?;
    Ok(Json(json!(removed)))
}
