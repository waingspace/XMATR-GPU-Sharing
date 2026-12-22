use std::collections::HashMap;
use std::sync::Arc;

use serde::Serialize;
use tokio::sync::{mpsc, RwLock};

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
}

struct NodeEntry {
    info: NodeRegister,
    online: bool,
    tx: mpsc::UnboundedSender<Message>,
}

impl NodeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or refresh) a node and wire its outbound lease channel.
    pub fn register(&self, info: NodeRegister, tx: mpsc::UnboundedSender<Message>) {
        let id = info.node_id.clone();
        let entry = NodeEntry {
            info,
            online: true,
            tx,
        };
        self.inner
            .try_write()
            .expect("registry lock poisoned")
            .insert(id, entry);
    }

    pub fn mark_offline(&self, node_id: &str) {
        if let Some(e) = self
            .inner
            .try_write()
            .expect("registry lock poisoned")
            .get_mut(node_id)
        {
            e.online = false;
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
    pub fn pick_for(&self, _task_id: &str) -> Option<String> {
        self.inner
            .try_read()
            .expect("registry lock poisoned")
            .values()
            .find(|e| e.online)
            .map(|e| e.info.node_id.clone())
    }

    /// Send a message to a registered node's mTLS stream. Returns false when
    /// the node has no live connection.
    pub fn send(&self, node_id: &str, msg: Message) -> bool {
        let guard = self.inner.try_read().expect("registry lock poisoned");
        match guard.get(node_id) {
            Some(e) => e.tx.send(msg).is_ok(),
            None => false,
        }
    }
}
