use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::identity;

/// Protocol version spoken by this skeleton (see the XMATR wire protocol).
///
/// This is a P0 **skeleton subset** of the wire-protocol schema: optional fields are
/// accepted and echoed so the wire format stays forward-compatible, but typed
/// modeling of `os` / `hardware_capabilities` / `resource_limits` / etc. lands
/// in WP-3 (node) and WP-5 (scheduling). Peers sending a different major/minor
/// version are rejected at registration (08 `PROTOCOL_VERSION_MISMATCH`).
pub const PROTOCOL_VERSION: &str = "1.0.0";

/// Max line length accepted on the 8091 node channel (S11).
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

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

    /// Reject messages whose protocol version does not match this side (08
    /// `PROTOCOL_VERSION_MISMATCH`).
    pub fn check_protocol_version(&self) -> Result<()> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(Error::Protocol(format!(
                "protocol version mismatch: peer={} expected={}",
                self.protocol_version, PROTOCOL_VERSION
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeRegister {
    pub node_id: String,
    pub node_version: String,
    pub hostname: String,
    /// Skeleton subset: full typed `os { family, version }` arrives in WP-3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<serde_json::Value>,
    /// Skeleton subset: full typed `hardware_capabilities` arrives in WP-3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_capabilities: Option<serde_json::Value>,
    #[serde(default)]
    pub supported_templates: Vec<String>,
    pub heartbeat_interval_seconds: u64,
    /// SHA-256 fingerprint of the client certificate presented on the mTLS
    /// connection (`sha256:<hex>`). The control plane re-derives this from the
    /// peer certificate and must find an exact match (security check #1).
    pub cert_fingerprint: String,
    /// Hex serial number of the peer certificate; compared to the value the
    /// control plane parses from the peer cert (security check #3).
    pub cert_serial: String,
    /// base64( ed25519 signature of `signing_payload()` ) signed with the node
    /// identity key whose public key is embedded in `node_id` (security check
    /// #2). Required — a missing or invalid signature rejects registration.
    pub signature: String,
}

impl NodeRegister {
    /// Deterministic bytes that the node signs and the control plane verifies:
    /// the registration payload with the `signature` field removed, serialized
    /// with sorted object keys (serde_json's default `BTreeMap`). Both sides
    /// must use this exact construction.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut value = serde_json::to_value(self).expect("serialize NodeRegister");
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        serde_json::to_vec(&value).expect("serialize signing payload")
    }

    /// Verify the ed25519 signature against the public key embedded in
    /// `node_id`. Binds the registration to the node identity (identity-binding / registration validation).
    pub fn verify_signature(&self) -> Result<()> {
        identity::verify_node_signature(&self.node_id, &self.signing_payload(), &self.signature)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TemplateRef {
    pub id: String,
    pub version: String,
    /// Skeleton subset: added for forward-compatibility; populated in WP-5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LeaseAssign {
    pub task_id: String,
    pub attempt_id: String,
    pub template: TemplateRef,
    pub service_tier: String,
    pub pool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Skeleton subset: `replication { role, sample_rate }` (wire protocol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication: Option<serde_json::Value>,
    pub lease_token: String,
    pub lease_expires_at: String,
    /// Skeleton subset: `resource_limits` (wire protocol), populated in WP-5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_limits: Option<serde_json::Value>,
    /// Skeleton subset: object-storage proxy URLs, WP-5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_urls: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
    /// Skeleton subset: control-plane signature over the lease (wire protocol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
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
                image_digest: None,
            },
            service_tier: "standard".into(),
            pool_id: "default".into(),
            region: None,
            replication: None,
            lease_token: format!("lease-{}-{}", node_id, Uuid::new_v4()),
            lease_expires_at: (chrono::Utc::now() + chrono::Duration::minutes(30)).to_rfc3339(),
            resource_limits: None,
            input_urls: None,
            result_url: None,
            params: None,
            signature: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
