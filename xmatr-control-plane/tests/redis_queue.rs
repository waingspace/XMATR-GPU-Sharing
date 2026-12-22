//! S13 regression: the task queue's blocking `BRPOP` consumer must run on a
//! dedicated Redis connection so it cannot deadlock producers or the readiness
//! probe. Skipped automatically when `REDIS_URL` is unset (CI without Redis).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xmatr_control_plane::queue::{RedisTaskQueue, TaskQueue};

fn redis_url() -> Option<String> {
    std::env::var("REDIS_URL").ok()
}

fn unique_key() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("xmatr-test-{nanos}")
}

async fn del_key(url: &str, key: &str) {
    let client = redis::Client::open(url).expect("redis client");
    let mut con = client
        .get_multiplexed_async_connection()
        .await
        .expect("redis connect");
    let _: () = redis::cmd("DEL")
        .arg(key)
        .query_async(&mut con)
        .await
        .expect("redis DEL");
}

#[tokio::test]
async fn pop_brpop_does_not_block_push_or_ready() {
    let Some(url) = redis_url() else {
        eprintln!("REDIS_URL not set; skipping redis isolation test");
        return;
    };
    let key = unique_key();
    del_key(&url, &key).await;

    let queue = Arc::new(
        RedisTaskQueue::connect(&url, &key)
            .await
            .expect("connect redis queue"),
    );

    // Spawn a blocking pop on an empty queue. BRPOP (timeout 0) monopolizes
    // the consumer connection (pop_mgr) until a value arrives.
    let q_pop = queue.clone();
    let pop_handle = tokio::spawn(async move { q_pop.pop().await });
    // Let the BRPOP begin blocking before we exercise the command connection.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // ready() and push() use the separate command connection (cmd_mgr). They
    // must complete promptly; if the connections were shared they would queue
    // behind the blocking BRPOP and these timeouts would fire.
    let ready = tokio::time::timeout(Duration::from_secs(2), queue.ready()).await;
    assert!(ready.is_ok(), "ready() must not be blocked by pop's BRPOP");
    assert!(ready.unwrap(), "redis must report ready");

    let push = tokio::time::timeout(Duration::from_secs(2), queue.push("task-iso-1")).await;
    assert!(push.is_ok(), "push() must not be blocked by pop's BRPOP");
    push.unwrap().expect("push must succeed");

    // The blocked consumer must now receive the pushed task id.
    let popped = tokio::time::timeout(Duration::from_secs(3), pop_handle)
        .await
        .expect("pop must resolve after push")
        .expect("pop task must not panic")
        .expect("pop must succeed");
    assert_eq!(popped, "task-iso-1");

    del_key(&url, &key).await;
}
