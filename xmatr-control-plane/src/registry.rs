use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Serialize;
use tokio::sync::{mpsc, RwLock};

use crate::error::{Error, Result};
use crate::protocol::{Message, NodeRegister};

#[derive(Debug, Clone, Serialize)]
pub struct NodeInfo {
    pub id: String,
    pub hostname: String,
    pub node_version: String,
    pub supported_templates: Vec<String>,
    pub online: bool,
}

/// Live node registry. Node identity persistence (PostgreSQL) and reputation
/// scoring are WP-2+; for the WP-1 skeleton the registry is in-memory and
/// populated by live mTLS registrations on port 8091.
#[derive(Clone, Default)]
pub struct NodeRegistry {
    inner: Arc<RwLock<HashMap<String, NodeEntry>>>,
    conn_gen: Arc<AtomicU64>,
}

struct NodeEntry {
    info: NodeRegister,
    online: bool,
    tx: mpsc::UnboundedSender<Message>,
    /// Identifies the live connection that owns this entry. A disconnecting
    /// connection only marks the node offline if it still owns the entry, so a
    /// racing reconnect cannot be flipped offline by the old connection (S8).
    conn_id: u64,
}

impl NodeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_conn_id(&self) -> u64 {
        self.conn_gen.fetch_add(1, Ordering::Relaxed)
    }

    /// Register (or refresh) a node and wire its outbound lease channel.
    ///
    /// Returns the assigned connection id, which the caller must pass back to
    /// `mark_offline` so only the owning connection can take the node offline
    /// (S8). Rejects when a different certificate fingerprint already owns the
    /// same `node_id`, preventing an impersonator from hijacking a registered
    /// node's lease channel (B1).
    pub async fn register(
        &self,
        info: NodeRegister,
        tx: mpsc::UnboundedSender<Message>,
    ) -> Result<u64> {
        let id = info.node_id.clone();
        let fingerprint = info.cert_fingerprint.clone();
        let mut guard = self.inner.write().await;
        if let Some(existing) = guard.get(&id) {
            if existing.info.cert_fingerprint != fingerprint {
                return Err(Error::Protocol(format!(
                    "node_id {id} already registered with a different certificate fingerprint"
                )));
            }
        }
        let conn_id = self.next_conn_id();
        guard.insert(
            id,
            NodeEntry {
                info,
                online: true,
                tx,
                conn_id,
            },
        );
        Ok(conn_id)
    }

    /// Remove a failed registration only if this connection still owns the entry.
    pub async fn remove_registration(&self, node_id: &str, conn_id: u64) {
        let mut guard = self.inner.write().await;
        if guard
            .get(node_id)
            .is_some_and(|entry| entry.conn_id == conn_id)
        {
            guard.remove(node_id);
        }
    }

    /// Mark a node offline, but only when `conn_id` still owns the entry (S8):
    /// a stale connection dropping after a reconnect must not take the new
    /// connection offline.
    pub async fn mark_offline(&self, node_id: &str, conn_id: u64) {
        let mut guard = self.inner.write().await;
        if let Some(e) = guard.get_mut(node_id) {
            if e.conn_id == conn_id {
                e.online = false;
            }
        }
    }

    pub async fn list(&self) -> Vec<NodeInfo> {
        self.inner
            .read()
            .await
            .values()
            .map(|e| NodeInfo {
                id: e.info.node_id.clone(),
                hostname: e.info.hostname.clone(),
                node_version: e.info.node_version.clone(),
                supported_templates: e.info.supported_templates.clone(),
                online: e.online,
            })
            .collect()
    }

    /// Pick an online node for a task. WP-1 uses first-fit; filtering by
    /// template, resources and reputation lands in later work packages.
    pub async fn pick_for(&self, _task_id: &str) -> Option<String> {
        self.inner
            .read()
            .await
            .values()
            .find(|e| e.online)
            .map(|e| e.info.node_id.clone())
    }

    /// Send a message to a registered node's mTLS stream. Returns false when
    /// the node has no live connection.
    pub async fn send(&self, node_id: &str, msg: Message) -> bool {
        let guard = self.inner.read().await;
        match guard.get(node_id) {
            Some(e) => e.tx.send(msg).is_ok(),
            None => false,
        }
    }
}
