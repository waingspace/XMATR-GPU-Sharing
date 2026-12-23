use std::collections::VecDeque;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{Mutex, Notify};

use crate::error::{Error, Result};

/// Task queue the scheduler consumes. `pop` blocks until a task id is
/// available; implementations are allowed to lose data on crash (the durable
/// source of truth is PostgreSQL, rebuilt by WP-2's outbox — see the data model).
#[async_trait]
pub trait TaskQueue: Send + Sync {
    async fn push(&self, task_id: &str) -> Result<()>;
    /// Block until a task id is available, then remove and return it.
    async fn pop(&self) -> Result<String>;
    /// Non-blocking check that the queue currently holds no tasks.
    async fn is_empty(&self) -> bool;
    /// Liveness probe for `/health/ready`.
    async fn ready(&self) -> bool;
}

/// Redis-backed queue using `LPUSH` / `BRPOP` on `key`.
///
/// The blocking `BRPOP` (timeout 0) monopolizes its connection for as long as
/// the queue is empty, so `pop` uses a connection dedicated to consumption
/// while `push` and `ready` share a separate one. Sharing a single connection
/// would deadlock producers and the readiness probe behind an idle consumer.
pub struct RedisTaskQueue {
    cmd_mgr: redis::aio::ConnectionManager,
    pop_mgr: redis::aio::ConnectionManager,
    key: String,
}

impl RedisTaskQueue {
    pub async fn connect(url: &str, key: &str) -> Result<Self> {
        let client = redis::Client::open(url).map_err(|e| Error::Redis(e.to_string()))?;
        let cmd_mgr = redis::aio::ConnectionManager::new(client.clone())
            .await
            .map_err(|e| Error::Redis(e.to_string()))?;
        let pop_mgr = redis::aio::ConnectionManager::new(client)
            .await
            .map_err(|e| Error::Redis(e.to_string()))?;
        Ok(Self {
            cmd_mgr,
            pop_mgr,
            key: key.to_string(),
        })
    }
}

#[async_trait]
impl TaskQueue for RedisTaskQueue {
    async fn push(&self, task_id: &str) -> Result<()> {
        let mut con = self.cmd_mgr.clone();
        redis::cmd("LPUSH")
            .arg(&self.key)
            .arg(task_id)
            .query_async::<()>(&mut con)
            .await
            .map_err(|e| Error::Redis(e.to_string()))?;
        Ok(())
    }

    async fn pop(&self) -> Result<String> {
        let mut con = self.pop_mgr.clone();
        let (_key, val): (String, String) = redis::cmd("BRPOP")
            .arg(&self.key)
            .arg(0)
            .query_async(&mut con)
            .await
            .map_err(|e| Error::Redis(e.to_string()))?;
        Ok(val)
    }

    async fn is_empty(&self) -> bool {
        let mut con = self.cmd_mgr.clone();
        let len: i64 = match redis::cmd("LLEN")
            .arg(&self.key)
            .query_async(&mut con)
            .await
        {
            Ok(v) => v,
            Err(_) => return false,
        };
        len == 0
    }

    async fn ready(&self) -> bool {
        let mut con = self.cmd_mgr.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut con)
            .await
            .is_ok()
    }
}

/// In-memory queue for tests and for degraded startup when Redis is absent.
#[derive(Clone, Default)]
pub struct MemoryTaskQueue {
    inner: Arc<Mutex<VecDeque<String>>>,
    notify: Arc<Notify>,
}

impl MemoryTaskQueue {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl TaskQueue for MemoryTaskQueue {
    async fn push(&self, task_id: &str) -> Result<()> {
        self.inner.lock().await.push_back(task_id.to_string());
        self.notify.notify_one();
        Ok(())
    }

    async fn pop(&self) -> Result<String> {
        loop {
            {
                let mut q = self.inner.lock().await;
                if let Some(id) = q.pop_front() {
                    return Ok(id);
                }
            }
            self.notify.notified().await;
        }
    }

    async fn is_empty(&self) -> bool {
        self.inner.lock().await.is_empty()
    }

    async fn ready(&self) -> bool {
        true
    }
}
