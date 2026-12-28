//! Liveness / readiness probes for orchestrators and load balancers.
//!
//! * `GET /healthz` — liveness: the process is up and serving HTTP. Never
//!   touches a dependency, so a slow database does not get the pod killed.
//! * `GET /readyz` — readiness: PostgreSQL answers `SELECT 1` and the S3 bucket
//!   is reachable, each within a short deadline. Returns 503 with the failing
//!   check names otherwise, so traffic is routed away from an instance that
//!   cannot serve. With the local blob cache (`[blob_cache]`) an unreachable
//!   S3 is not a failure: the instance still serves what it has cached, so it
//!   answers 200 with `"status": "degraded"` and `"object_store": "degraded"`.
//!
//! * `GET /version` — the running build: crate version and, when the image was
//!   built with `FORGE_GIT_SHA`, the source revision.
//!
//! All are unauthenticated and reveal nothing beyond check names and the
//! build identity.
//!
//! While the server starts (migrations, the startup checks), the listener is
//! already bound and [`starting_router`] answers it: `/healthz` 200, so a
//! startup or liveness probe does not kill a pod in the middle of a long
//! migration, `/readyz` and every other path 503 with `Retry-After`, so no
//! traffic is routed to it yet (#825).

use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use axum::Router;
use serde_json::json;

use crate::state::AppState;

const CHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Whether `path` is one of [`health_router`]'s endpoints, which ignore who
/// asks: the principal middleware then asks no trusted-header realm, whose
/// answer may need the database.
pub(crate) fn is_health_path(path: &str) -> bool {
    matches!(path, "/healthz" | "/readyz" | "/version")
}

/// Router with the probe and version endpoints.
pub fn health_router() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/version", get(version))
}

/// Router that answers while the server starts, before [`health_router`]'s
/// state exists: alive, not ready.
pub fn starting_router() -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/version", get(version))
        .fallback(starting)
}

async fn starting() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, "5")],
        Json(json!({ "status": "starting" })),
    )
        .into_response()
}

async fn version() -> Response {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "revision": option_env!("FORGE_GIT_SHA").unwrap_or("unknown"),
    }))
    .into_response()
}

async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

async fn readyz(State(state): State<AppState>) -> Response {
    let db = tokio::time::timeout(
        CHECK_TIMEOUT,
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.pool),
    );
    let s3 = tokio::time::timeout(CHECK_TIMEOUT, state.blob_store.ping());
    let (db, s3) = tokio::join!(db, s3);

    let db_ok = matches!(db, Ok(Ok(1)));
    let s3_ok = matches!(s3, Ok(Ok(())));
    if !db_ok {
        tracing::warn!(result = ?db.map(|r| r.map(|_| ())), "readiness: database check failed");
    }
    if !s3_ok {
        tracing::warn!(result = ?s3.map(|r| r.map(|_| ())), "readiness: object-store check failed");
    }
    // With the local blob cache, cached packages keep resolving while S3 is
    // down: stay in the Service and report the object store degraded.
    let degraded = !s3_ok && state.blob_store.cache().is_some();
    let (status, label) = match (db_ok, s3_ok || degraded) {
        (true, true) if degraded => (StatusCode::OK, "degraded"),
        (true, true) => (StatusCode::OK, "ok"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    };
    let object_store = if degraded {
        json!("degraded")
    } else {
        json!(s3_ok)
    };
    (
        status,
        Json(json!({
            "status": label,
            "checks": { "database": db_ok, "object_store": object_store },
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    async fn get_status(path: &str) -> (StatusCode, Option<String>, String) {
        let response = starting_router()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let retry_after = response
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (
            status,
            retry_after,
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }

    #[tokio::test]
    async fn a_starting_server_is_alive_and_not_ready() {
        assert_eq!(get_status("/healthz").await.0, StatusCode::OK);
        assert_eq!(get_status("/version").await.0, StatusCode::OK);
        for path in ["/readyz", "/v2/", "/repository/nuget/index.json", "/"] {
            let (status, retry_after, body) = get_status(path).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(retry_after.as_deref(), Some("5"), "{path}");
            assert_eq!(body, r#"{"status":"starting"}"#, "{path}");
        }
    }
}
