//! The static build of `web/`, embedded in the binary.

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "$FB_WEB_DIST"]
struct Dist;

fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "json" | "webmanifest" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Serves a file, a brotli copy when the browser takes one, and `index.html` for a client-side
/// route (a path with no extension).
pub fn serve(path: &str, req_headers: &HeaderMap) -> Response {
    let path = path.trim_start_matches('/');
    let mut name = if path.is_empty() { "index.html" } else { path };
    let routed = !name.rsplit('/').next().unwrap_or("").contains('.');
    if routed {
        name = "index.html";
    }
    let wants_br = req_headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|p| p.trim().starts_with("br")));
    let (file, brotli) = match (wants_br, Dist::get(&format!("{name}.br"))) {
        (true, Some(f)) => (Some(f), true),
        _ => (Dist::get(name), false),
    };
    let Some(file) = file else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("not found"))
            .unwrap_or_default();
    };
    let immutable = name.starts_with("assets/") || name.starts_with("fonts/");
    let mut b = Response::builder()
        .header(header::CONTENT_TYPE, mime(name))
        .header(header::VARY, "Accept-Encoding")
        .header(
            header::CACHE_CONTROL,
            if immutable {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            },
        );
    if brotli {
        b = b.header(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
    }
    b.body(Body::from(file.data.into_owned()))
        .unwrap_or_default()
}
