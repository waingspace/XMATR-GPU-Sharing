use std::time::Duration;

use xmatr_protocol::protocol::{Message, MessageBody, NodeRegister};

use crate::cert::LoadedCert;
use crate::identity::NodeIdentity;

/// Default heartbeat cadence advertised to the control plane.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Version reported in `NODE_REGISTER`; tracks the crate version for the
/// skeleton (full semver + capabilities lands in WP-5).
pub const NODE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Build a correctly-signed `NODE_REGISTER` message for this identity and cert.
///
/// The signature covers `NodeRegister::signing_payload()` (the payload minus
/// the `signature` field, canonical JSON) and is verified by the control plane
/// against the ed25519 public key embedded in `node_id` (registration validation).
pub fn build_register_message(
    identity: &NodeIdentity,
    cert: &LoadedCert,
    hostname: &str,
    heartbeat_interval_seconds: u64,
) -> Message {
    let mut reg = NodeRegister {
        node_id: identity.node_id.clone(),
        node_version: NODE_VERSION.to_string(),
        hostname: hostname.to_string(),
        os: Some(os_family()),
        hardware_capabilities: None,
        supported_templates: Vec::new(),
        heartbeat_interval_seconds,
        cert_fingerprint: cert.fingerprint.clone(),
        cert_serial: cert.serial_hex.clone(),
        signature: String::new(),
    };
    reg.signature = identity.sign_payload(&reg.signing_payload());
    Message::new(MessageBody::NodeRegister(Box::new(reg)))
}

fn os_family() -> serde_json::Value {
    serde_json::json!({ "family": std::env::consts::OS })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmatr_protocol::protocol::{MessageBody, PROTOCOL_VERSION};

    use crate::cert::LoadedCert;
    use crate::identity::NodeIdentity;

    fn fake_cert() -> LoadedCert {
        LoadedCert {
            cert_pem: b"cert".to_vec(),
            key_pem: b"key".to_vec(),
            fingerprint: "sha256:abcdef".to_string(),
            serial_hex: "01:02".to_string(),
            not_after: None,
            common_name: None,
        }
    }

    #[test]
    fn build_register_is_signed_and_well_formed() {
        let id = NodeIdentity::generate().expect("generate");
        let cert = fake_cert();
        let msg = build_register_message(&id, &cert, "host-1", 30);

        assert_eq!(msg.protocol_version, PROTOCOL_VERSION);
        let MessageBody::NodeRegister(reg) = msg.body else {
            panic!("expected NODE_REGISTER");
        };
        assert_eq!(reg.node_id, id.node_id);
        assert_eq!(reg.hostname, "host-1");
        assert_eq!(reg.cert_fingerprint, cert.fingerprint);
        assert_eq!(reg.cert_serial, cert.serial_hex);
        assert_eq!(reg.heartbeat_interval_seconds, 30);
        assert_eq!(reg.node_version, NODE_VERSION);
        assert!(reg.os.is_some(), "os family must be reported");
        // The signature must verify against the pubkey embedded in node_id —
        // this is exactly what the control plane checks on connect.
        reg.verify_signature().expect("signature must verify");
    }

    #[test]
    fn signature_covers_the_payload() {
        let id = NodeIdentity::generate().expect("generate");
        let cert = fake_cert();
        let msg = build_register_message(&id, &cert, "host-1", 30);
        let MessageBody::NodeRegister(mut reg) = msg.body else {
            panic!("expected NODE_REGISTER");
        };
        // Tampering with any signed field invalidates the signature.
        reg.hostname = "host-2".to_string();
        assert!(
            reg.verify_signature().is_err(),
            "tampered payload must fail"
        );
    }
}
