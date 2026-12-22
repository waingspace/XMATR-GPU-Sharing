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
    let queue_ok = s.queue.ready().await;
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
        Json(serde_json::json!({ "queue": queue_ok, "db": db_ok })),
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
    let _ = req.template_id;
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
