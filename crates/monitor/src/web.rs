// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

//! Serves the embedded Vite/React build. The whole SPA is compiled into the binary via
//! `rust-embed`, so the monitor ships as a single artifact (DESIGN §12).

use axum::{
    body::Body,
    extract::Path,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

pub async fn index() -> Response {
    serve("index.html")
}

pub async fn asset(uri: Uri, Path(path): Path<String>) -> Response {
    let trimmed = path.trim_start_matches('/');
    if trimmed == "api" || trimmed.starts_with("api/") || uri.path() == "/api" || uri.path().starts_with("/api/") {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"not found"}"#,
        )
            .into_response();
    }
    if Assets::get(trimmed).is_some() {
        serve(trimmed)
    } else {
        // Unknown non-API path: hand back index.html so client-side routing works.
        serve("index.html")
    }
}

fn serve(path: &str) -> Response {
    match Assets::get(path) {
        Some(content) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            (
                [(header::CONTENT_TYPE, mime.as_ref())],
                Body::from(content.data.into_owned()),
            )
                .into_response()
        },
        None => (
            StatusCode::NOT_FOUND,
            "UI assets not embedded; build the web frontend (npm run build) and rebuild.",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unmatched_api_paths_return_json_not_found_instead_of_spa_index() {
        let resp = asset("/api/unknown".parse().unwrap(), Path("api/unknown".to_string())).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/json")
        );

        let root_api = asset("/api".parse().unwrap(), Path("api".to_string())).await;
        assert_eq!(root_api.status(), StatusCode::NOT_FOUND);

        let spa_route = asset("/ledger".parse().unwrap(), Path("ledger".to_string())).await;
        assert_eq!(spa_route.status(), StatusCode::OK);
        assert_eq!(
            spa_route
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/html")
        );
    }
}
