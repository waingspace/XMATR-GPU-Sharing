use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use xmatr_protocol::identity::{b64_encode, node_id_from_pubkey, pubkey_from_node_id};

use crate::error::{Error, Result};

/// A node's ed25519 identity: the private key that signs `NODE_REGISTER`, and
/// the derived `node_id` (`node-ed25519-pubkey-<64hex>`) whose embedded public
/// key the control plane uses to verify that signature (identity-binding / registration rules).
pub struct NodeIdentity {
    pub node_id: String,
    signing_key: Ed25519KeyPair,
    pkcs8: Vec<u8>,
}

impl NodeIdentity {
    /// Generate a fresh ed25519 identity. The PKCS#8 bytes are retained so the
    /// key can be persisted to disk and reloaded.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| Error::Identity(format!("generate ed25519 keypair: {e}")))?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// Reconstruct an identity from PKCS#8 DER bytes (as written by
    /// [`NodeIdentity::to_pkcs8`]).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let signing_key = Ed25519KeyPair::from_pkcs8(der)
            .map_err(|e| Error::Identity(format!("parse ed25519 keypair: {e}")))?;
        let pubkey = pubkey_bytes(&signing_key);
        Ok(Self {
            node_id: node_id_from_pubkey(&pubkey),
            signing_key,
            pkcs8: der.to_vec(),
        })
    }

    /// The 32-byte ed25519 public key embedded in `node_id`.
    pub fn public_key(&self) -> [u8; 32] {
        pubkey_bytes(&self.signing_key)
    }

    /// `node_id` is well-formed and its embedded public key matches this
    /// identity's public key (the binding invariant the control plane checks).
    pub fn verify_self_consistency(&self) -> bool {
        pubkey_from_node_id(&self.node_id) == Some(self.public_key())
    }

    /// Sign a payload's canonical bytes and return the base64 signature the
    /// control plane expects in `NodeRegister.signature`.
    pub fn sign_payload(&self, payload: &[u8]) -> String {
        b64_encode(self.signing_key.sign(payload).as_ref())
    }

    /// PKCS#8 DER bytes for disk persistence.
    pub fn to_pkcs8(&self) -> Vec<u8> {
        self.pkcs8.clone()
    }
}

fn pubkey_bytes(kp: &Ed25519KeyPair) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(kp.public_key().as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmatr_protocol::identity::{pubkey_from_node_id, verify_node_signature, NODE_ID_PREFIX};

    #[test]
    fn generate_is_self_consistent() {
        let id = NodeIdentity::generate().expect("generate");
        assert!(id.verify_self_consistency());
        assert_eq!(id.node_id.len(), NODE_ID_PREFIX.len() + 64);
    }

    #[test]
    fn pkcs8_roundtrip_preserves_identity() {
        let id = NodeIdentity::generate().expect("generate");
        let der = id.to_pkcs8();
        let restored = NodeIdentity::from_pkcs8(&der).expect("from_pkcs8");
        assert_eq!(restored.node_id, id.node_id);
        assert_eq!(restored.public_key(), id.public_key());
        assert!(restored.verify_self_consistency());
    }

    #[test]
    fn node_id_embeds_public_key() {
        let id = NodeIdentity::generate().expect("generate");
        assert_eq!(pubkey_from_node_id(&id.node_id), Some(id.public_key()));
    }

    #[test]
    fn signature_verifies_under_node_id_pubkey() {
        let id = NodeIdentity::generate().expect("generate");
        let payload = b"xmatr registration payload";
        let sig = id.sign_payload(payload);
        verify_node_signature(&id.node_id, payload, &sig).expect("signature must verify");
    }

    #[test]
    fn tampered_signature_fails() {
        let id = NodeIdentity::generate().expect("generate");
        let payload = b"xmatr registration payload";
        let mut sig = id.sign_payload(payload);
        // Flip the first base64 character to another valid alphabet char.
        let first = sig.chars().next().unwrap();
        let replacement = if first == 'a' { 'b' } else { 'a' };
        sig.replace_range(..first.len_utf8(), &replacement.to_string());
        assert!(verify_node_signature(&id.node_id, payload, &sig).is_err());
    }
}
