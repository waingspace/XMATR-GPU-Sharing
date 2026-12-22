use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::db;
use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/health/ready", get(ready))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/tasks", post(submit_task))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({"status": "ok"}))
}

async fn ready(State(s): State<AppState>) -> Response {
    // S3 readiness semantics:
    // - `queue`: task queue reachable. When Redis is down and the explicit
    //   in-memory fallback was enabled, `queue_degraded` is true and `queue`
    //   reports false (the in-memory queue is non-durable and non-shared).
    // - `db`: PostgreSQL pool reachable. With no `DATABASE_URL` configured the
    //   data plane is intentionally disabled (WP-1/WP-2 persistence not wired
    //   on this path), so `db` is false and the endpoint returns 503 until a
    //   database is configured (e.g. via WP-6 compose).
    let queue_ok = s.queue.ready().await && !s.queue_degraded;
    let db_ok = match &s.db {
        Some(pool) => db::ping(pool).await.is_ok(),
        None => false,
    };
    let code = if queue_ok && db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(serde_json::json!({
            "queue": queue_ok,
            "queue_degraded": s.queue_degraded,
            "db": db_ok,
        })),
    )
        .into_response()
}

async fn list_nodes(State(s): State<AppState>) -> impl IntoResponse {
    Json(s.registry.list().await)
}

#[derive(Debug, Deserialize)]
struct SubmitTaskReq {
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct SubmitTaskResp {
    task_id: String,
    status: &'static str,
}

async fn submit_task(State(s): State<AppState>, Json(req): Json<SubmitTaskReq>) -> Response {
    // WP-5: validate `template_id` against the signed template catalog. The
    // catalog only resolves a manifest whose signature verifies AND whose
    // publisher is trusted, so an unknown/tampered/untrusted template is
    // rejected with 400 `TASK_TEMPLATE_NOT_FOUND` (08 error codes, S4).
    let template_id = match req.template_id.as_deref() {
        Some(id) if !id.is_empty() => id,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "TASK_TEMPLATE_REQUIRED" })),
            )
                .into_response();
        }
    };
    if !s.templates.contains(template_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "TASK_TEMPLATE_NOT_FOUND" })),
        )
            .into_response();
    }
    let _ = req.params;
    let task_id = uuid::Uuid::new_v4().to_string();
    match s.queue.push(&task_id).await {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(SubmitTaskResp {
                task_id,
                status: "QUEUED",
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
