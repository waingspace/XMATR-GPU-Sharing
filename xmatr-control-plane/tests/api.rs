use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use xmatr_control_plane::queue::{MemoryTaskQueue, TaskQueue};
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::state::AppState;
use xmatr_control_plane::{api, tls};

async fn spawn_api(state: AppState) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, api::router(state)).await.unwrap();
    });
    // give the server a moment to start accepting
    tokio::time::sleep(Duration::from_millis(100)).await;
    addr
}

fn state() -> AppState {
    tls::install_default_provider();
    let queue: Arc<dyn TaskQueue> = Arc::new(MemoryTaskQueue::new());
    AppState {
        queue,
        registry: NodeRegistry::new(),
        db: None,
        templates: xmatr_templates::TemplateCatalog::from_env_or_default(),
        queue_degraded: false,
    }
}

#[tokio::test]
async fn health_returns_ok() {
    let addr = spawn_api(state()).await;
    let resp = reqwest::get(format!("http://{addr}/health")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn submit_task_is_queued() {
    let app = state();
    let queue = app.queue.clone();
    let addr = spawn_api(app).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/v1/tasks"))
        .json(&serde_json::json!({"template_id": "gpu.benchmark.v1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "QUEUED");
    let task_id = body["task_id"].as_str().unwrap().to_string();

    // The task id the API enqueued must be what the scheduler would pop.
    let popped = queue.pop().await.unwrap();
    assert_eq!(popped, task_id);
}

#[tokio::test]
async fn submit_task_rejects_invalid_params() {
    let app = state();
    let queue = app.queue.clone();
    let addr = spawn_api(app).await;
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/v1/tasks"))
        .json(&serde_json::json!({
            "template_id": "gpu.benchmark.v1",
            "params": {"duration_seconds": 1}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "TASK_INPUT_INVALID_SCHEMA");
    assert!(queue.is_empty().await);
}

#[tokio::test]
async fn submit_task_validates_image_input_schema() {
    let app = state();
    let queue = app.queue.clone();
    let addr = spawn_api(app).await;
    let client = reqwest::Client::new();
    let inputs = serde_json::json!({
        "source_image": {
            "url": "https://s3.example.com/input.jpg",
            "sha256": "a".repeat(64),
            "format": "jpeg"
        }
    });
    let valid = serde_json::json!({
        "template_id": "image.transform.v1",
        "params": {"format": "png", "resize": {"width": 1920, "height": 1080}},
        "inputs": inputs
    });
    let resp = client
        .post(format!("http://{addr}/v1/tasks"))
        .json(&valid)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    assert!(queue.pop().await.is_ok());

    let mut invalid_params = valid.clone();
    invalid_params["params"]["quality"] = serde_json::json!(101);
    let resp = client
        .post(format!("http://{addr}/v1/tasks"))
        .json(&invalid_params)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "TASK_INPUT_INVALID_SCHEMA");

    let mut invalid_input = valid;
    invalid_input["inputs"]["source_image"]["url"] = serde_json::json!("not a URI");
    let resp = client
        .post(format!("http://{addr}/v1/tasks"))
        .json(&invalid_input)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "TASK_INPUT_INVALID_SCHEMA");
    assert!(queue.is_empty().await);
}

#[tokio::test]
async fn submit_task_rejects_unknown_template() {
    // WP-5: a template_id not in the signed/trusted catalog is rejected with
    // 400 TASK_TEMPLATE_NOT_FOUND and never enqueued.
    let app = state();
    let queue = app.queue.clone();
    let addr = spawn_api(app).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/v1/tasks"))
        .json(&serde_json::json!({"template_id": "nonexistent.template.v9"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "TASK_TEMPLATE_NOT_FOUND");
    // Nothing should have been enqueued.
    assert!(queue.is_empty().await);
}

#[tokio::test]
async fn submit_task_rejects_missing_template() {
    let addr = spawn_api(state()).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/v1/tasks"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "TASK_TEMPLATE_REQUIRED");
}

#[tokio::test]
async fn list_nodes_empty() {
    let addr = spawn_api(state()).await;
    let resp = reqwest::get(format!("http://{addr}/v1/nodes"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body.as_array().unwrap().is_empty());
}
