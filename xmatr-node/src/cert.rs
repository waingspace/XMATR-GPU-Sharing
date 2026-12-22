use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

use xmatr_protocol::cert::{cert_fingerprint_sha256, PeerCert};

use crate::error::{Error, Result};

/// The mTLS client certificate + key loaded from the node's secrets directory,
/// plus the derived binding fields declared in `NODE_REGISTER`.
pub struct LoadedCert {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    /// `sha256:<hex>` of the certificate DER — must equal what the control plane
    /// re-derives from the peer cert (B1 check ①).
    pub fingerprint: String,
    /// Lowercase hex serial of the certificate (B1 check ③).
    pub serial_hex: String,
    /// Certificate `notAfter`, persisted to `nodes.cert_not_after`.
    pub not_after: Option<DateTime<Utc>>,
    /// Subject CN — must equal the node's `node_id` (B1 check ②).
    pub common_name: Option<String>,
}

/// Resolve the node secrets directory.
///
/// Windows: `%ProgramData%\XMATR\secrets` (ACL restricted to the node service
/// account at install time, WP-6). Other platforms: `/etc/xmatr/secrets`.
/// Overridable with `XMATR_SECRETS_DIR` for testing and non-standard installs.
pub fn secrets_dir() -> PathBuf {
    if let Ok(p) = std::env::var("XMATR_SECRETS_DIR") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    {
        let program_data =
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(program_data).join("XMATR").join("secrets")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/xmatr/secrets")
    }
}

/// Load `node.crt` and `node.key` from `dir` and derive the binding fields.
pub fn load_from_dir(dir: &Path) -> Result<LoadedCert> {
    let cert_pem = std::fs::read(dir.join("node.crt"))?;
    let key_pem = std::fs::read(dir.join("node.key"))?;
    parse(&cert_pem, &key_pem)
}

/// Parse PEM cert + key and derive fingerprint / serial / not_after / CN.
pub fn parse(cert_pem: &[u8], key_pem: &[u8]) -> Result<LoadedCert> {
    let certs = xmatr_protocol::cert::read_certs(cert_pem)?;
    let der = certs
        .first()
        .ok_or_else(|| Error::Tls("no certificate found in node.crt".into()))?;
    let fingerprint = cert_fingerprint_sha256(der);
    let peer = PeerCert::from_der(der)?;
    // Validate the key loads before we report success.
    let _ = xmatr_protocol::cert::read_key(key_pem)?;
    Ok(LoadedCert {
        cert_pem: cert_pem.to_vec(),
        key_pem: key_pem.to_vec(),
        fingerprint,
        serial_hex: peer.serial_hex,
        not_after: peer.not_after,
        common_name: peer.common_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair,
    };
    use xmatr_protocol::cert::cert_fingerprint_sha256;

    fn make_ca() -> (Certificate, KeyPair) {
        let mut params =
            CertificateParams::new(vec!["XMATR Node Test CA".to_string()]).expect("ca params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("ca key");
        let cert = params.self_signed(&key).expect("ca self-signed");
        (cert, key)
    }

    fn issue_client(ca: &Certificate, ca_key: &KeyPair, cn: &str) -> (Certificate, KeyPair) {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        let mut params = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("ee params");
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().expect("ee key");
        let cert = params.signed_by(&key, ca, ca_key).expect("ee signed");
        (cert, key)
    }

    fn bound_cert(node_id: &str) -> (Vec<u8>, Vec<u8>, Certificate) {
        xmatr_protocol::cert::install_default_provider();
        let (ca, ca_key) = make_ca();
        let (cert, key) = issue_client(&ca, &ca_key, node_id);
        (
            cert.pem().into_bytes(),
            key.serialize_pem().into_bytes(),
            cert,
        )
    }

    #[test]
    fn parse_derives_binding_fields_and_fingerprint_matches_der() {
        use crate::identity::NodeIdentity;
        let id = NodeIdentity::generate().expect("generate identity");
        let (cert_pem, key_pem, cert) = bound_cert(&id.node_id);

        let loaded = parse(&cert_pem, &key_pem).expect("parse");
        // Fingerprint must equal what the control plane re-derives from the DER.
        assert_eq!(
            loaded.fingerprint,
            cert_fingerprint_sha256(cert.der().as_ref()),
            "fingerprint must match the cert DER"
        );
        assert!(loaded.fingerprint.starts_with("sha256:"));
        assert!(!loaded.serial_hex.is_empty(), "serial must be present");
        assert_eq!(loaded.common_name.as_deref(), Some(id.node_id.as_str()));
        assert!(loaded.not_after.is_some(), "not_after must be parsed");
    }

    #[test]
    fn fingerprint_is_stable_across_reparse() {
        use crate::identity::NodeIdentity;
        let id = NodeIdentity::generate().expect("generate identity");
        let (cert_pem, key_pem, _) = bound_cert(&id.node_id);
        let a = parse(&cert_pem, &key_pem).expect("parse a");
        let b = parse(&cert_pem, &key_pem).expect("parse b");
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.serial_hex, b.serial_hex);
    }

    #[test]
    fn parse_rejects_empty_cert() {
        assert!(parse(b"", b"").is_err());
    }
}
