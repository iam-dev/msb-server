use axum::{
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
fn asset(name: &str) -> Option<&'static [u8]> {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"))
}
pub async fn dashboard(method: Method, uri: Uri) -> Response {
    if !matches!(method, Method::GET | Method::HEAD) || uri.path().starts_with("/api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = uri.path().trim_start_matches('/');
    let name = if path.is_empty() || !path.contains('.') {
        "index.html"
    } else {
        path
    };
    let Some(bytes) = asset(name) else {
        return if name == "index.html" {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Dashboard unavailable. Build web assets and recompile the server.",
            )
                .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    };
    let mime = mime_guess::from_path(name).first_or_octet_stream();
    ([("content-type",mime.as_ref()),("x-content-type-options","nosniff"),("referrer-policy","no-referrer"),
 ("cache-control",if name.starts_with("assets/"){"public,max-age=31536000,immutable"}else{"no-cache"}),
 ("content-security-policy","default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")],bytes).into_response()
}
