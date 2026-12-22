use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Protocol version spoken by this control plane skeleton (see 08-模块边界协议).
pub const PROTOCOL_VERSION: &str = "1.0.0";

/// Versioned wire envelope shared by every control-plane <-> node message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub protocol_version: String,
    pub message_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub sent_at: String,
    #[serde(flatten)]
    pub body: MessageBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "message_type",
    content = "payload",
    rename_all = "SCREAMING_SNAKE_CASE"
)]
pub enum MessageBody {
    NodeRegister(Box<NodeRegister>),
    LeaseAssign(Box<LeaseAssign>),
    TaskComplete(Box<TaskComplete>),
    NodeAck(Box<NodeAck>),
    Heartbeat(Box<Heartbeat>),
}

impl Message {
    pub fn new(body: MessageBody) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            message_id: Uuid::new_v4().to_string(),
            trace_id: None,
            sent_at: chrono::Utc::now().to_rfc3339(),
            body,
        }
    }

    pub fn with_trace(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeRegister {
    pub node_id: String,
    pub node_version: String,
    pub hostname: String,
    #[serde(default)]
    pub supported_templates: Vec<String>,
    pub heartbeat_interval_seconds: u64,
    /// SHA-256 fingerprint of the client certificate presented on the mTLS
    /// connection (`sha256:<hex>`). The control plane re-derives this from the
    /// peer certificate and must find an exact match (security check #3).
    pub cert_fingerprint: String,
    pub cert_serial: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateRef {
    pub id: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseAssign {
    pub task_id: String,
    pub attempt_id: String,
    pub template: TemplateRef,
    pub service_tier: String,
    pub pool_id: String,
    pub lease_token: String,
    pub lease_expires_at: String,
}

impl LeaseAssign {
    pub fn new(task_id: impl Into<String>, node_id: impl Into<String>) -> Self {
        let node_id = node_id.into();
        Self {
            task_id: task_id.into(),
            attempt_id: Uuid::new_v4().to_string(),
            template: TemplateRef {
                id: "gpu.benchmark.v1".into(),
                version: "1.0.0".into(),
            },
            service_tier: "standard".into(),
            pool_id: "default".into(),
            lease_token: format!("lease-{}-{}", node_id, Uuid::new_v4()),
            lease_expires_at: (chrono::Utc::now() + chrono::Duration::minutes(30)).to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskComplete {
    pub task_id: String,
    pub attempt_id: String,
    pub lease_token: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeAck {
    pub message_id: String,
    pub accepted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Heartbeat {
    pub node_id: String,
    pub healthy: bool,
}
