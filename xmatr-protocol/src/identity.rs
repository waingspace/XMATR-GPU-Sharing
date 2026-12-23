use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::signature::{self, UnparsedPublicKey};

use crate::error::{Error, Result};

/// Every node identity is an ed25519 public key; its `node_id` carries that key
/// so the mTLS client certificate (CN) and the registration signature can both
/// be bound to it (identity-binding / registration validation).
pub const NODE_ID_PREFIX: &str = "node-ed25519-pubkey-";

/// Render a 32-byte ed25519 public key as the canonical node id.
pub fn node_id_from_pubkey(pubkey: &[u8; 32]) -> String {
    format!("{}{}", NODE_ID_PREFIX, hex::encode(pubkey))
}

/// Extract the 32-byte ed25519 public key embedded in a node id, or `None` if
/// the id is malformed.
pub fn pubkey_from_node_id(node_id: &str) -> Option<[u8; 32]> {
    let hex_part = node_id.strip_prefix(NODE_ID_PREFIX)?;
    let bytes = hex::decode(hex_part).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Verify an ed25519 signature (base64) over `payload` using the public key
/// embedded in `node_id`.
pub fn verify_node_signature(node_id: &str, payload: &[u8], signature_b64: &str) -> Result<()> {
    let pubkey = pubkey_from_node_id(node_id)
        .ok_or_else(|| Error::Protocol(format!("invalid node_id format: {node_id}")))?;
    let signature = B64
        .decode(signature_b64)
        .map_err(|e| Error::Protocol(format!("signature base64 decode failed: {e}")))?;
    let key = UnparsedPublicKey::new(&signature::ED25519, pubkey);
    key.verify(payload, &signature)
        .map_err(|_| Error::Protocol("node signature verification failed".into()))
}

/// Base64-encode bytes (used by callers building a signed registration).
pub fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
