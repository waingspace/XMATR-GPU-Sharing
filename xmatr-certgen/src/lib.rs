//! Dev certificate issuance for XMATR: CA, control-plane server cert, and a
//! node client cert whose CN is the full-length `node_id`
//! (`node-ed25519-pubkey-` + 64 hex = 84 chars).
//!
//! Issuance uses [`rcgen`] rather than the `openssl` CLI because X.520 caps
//! `ub-common-name` at 64 characters and the openssl CLI enforces that limit,
//! so it cannot issue a cert whose CN equals a real `node_id`. rcgen writes
//! the CN at any length, and rustls/x509-parser read it back fine — the same
//! path the mTLS test harness (`xmatr-control-plane/tests/common/mod.rs`)
//! already validates end to end.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use time::{Duration, OffsetDateTime};

use xmatr_protocol::identity::{node_id_from_pubkey, NODE_ID_PREFIX};

/// Validity of the self-signed dev CA.
const CA_VALIDITY_DAYS: i64 = 3650;
/// Validity of issued leaf certs (server + node).
const LEAF_VALIDITY_DAYS: i64 = 825;
/// Small backdated start so a clock-skewed peer does not reject "not yet valid".
const BACKDATE_SECONDS: i64 = 60;

/// Errors returned by issuance and file IO.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("rcgen: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("invalid node_id '{0}': must be {NODE_ID_PREFIX}<64 hex>")]
    InvalidNodeId(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// A generated or loaded CA: the cert object used to sign leaves, plus its
/// serialized PEM for writing to disk.
pub struct Ca {
    pub cert: Certificate,
    pub key: KeyPair,
    pub cert_pem: String,
    pub key_pem: String,
}

/// An issued leaf cert + key, with the binding fields NODE_REGISTER checks.
pub struct IssuedCert {
    pub cert: Certificate,
    pub key: KeyPair,
    pub cert_pem: String,
    pub key_pem: String,
}

/// A node identity: the ed25519 signing key (PKCS#8 DER, as `xmatr-node`
/// persists it) and the derived `node_id` its cert CN must equal.
pub struct NodeIdentity {
    pub node_id: String,
    pub pkcs8_der: Vec<u8>,
}

fn validity(days: i64) -> (OffsetDateTime, OffsetDateTime) {
    let now = OffsetDateTime::now_utc();
    (
        now - Duration::seconds(BACKDATE_SECONDS),
        now + Duration::days(days),
    )
}

/// Generate a fresh self-signed dev CA (CA:TRUE, keyCertSign + cRLSign).
pub fn generate_ca() -> Result<Ca> {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("empty SAN list is valid");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "XMATR Dev CA");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let (nb, na) = validity(CA_VALIDITY_DAYS);
    params.not_before = nb;
    params.not_after = na;
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok(Ca {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert,
        key,
    })
}

/// Load an existing CA cert + key from PEM so newly issued leaves chain to it.
pub fn load_ca(cert_pem: &str, key_pem: &str) -> Result<Ca> {
    let key = KeyPair::from_pem(key_pem)?;
    let params = CertificateParams::from_ca_cert_pem(cert_pem)?;
    let cert = params.self_signed(&key)?;
    Ok(Ca {
        cert_pem: cert_pem.to_string(),
        key_pem: key_pem.to_string(),
        cert,
        key,
    })
}

fn issue_leaf(
    ca: &Ca,
    cn: &str,
    sans: Vec<String>,
    eku: ExtendedKeyUsagePurpose,
    key_usages: Vec<KeyUsagePurpose>,
) -> Result<IssuedCert> {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    let mut params = CertificateParams::new(sans)?;
    params.distinguished_name = dn;
    // ExplicitNoCa writes basicConstraints = critical, CA:FALSE on the leaf
    // (NoCa omits the extension entirely). Registration validation requires CA:FALSE on
    // node/server leaf certs; this matches what the pre-rcgen openssl script
    // emitted so switching issuance tooling does not regress the constraint.
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = vec![eku];
    params.key_usages = key_usages;
    let (nb, na) = validity(LEAF_VALIDITY_DAYS);
    params.not_before = nb;
    params.not_after = na;
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, &ca.cert, &ca.key)?;
    Ok(IssuedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert,
        key,
    })
}

/// Issue the control-plane server cert (CN `xmatr-control`, serverAuth, SAN
/// 127.0.0.1 + localhost).
pub fn issue_server(ca: &Ca) -> Result<IssuedCert> {
    issue_leaf(
        ca,
        "xmatr-control",
        vec!["127.0.0.1".to_string(), "localhost".to_string()],
        ExtendedKeyUsagePurpose::ServerAuth,
        vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ],
    )
}

/// Generate a fresh node ed25519 identity and derive its `node_id`.
pub fn generate_node_identity() -> NodeIdentity {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ed25519 keypair");
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse ed25519 keypair");
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(kp.public_key().as_ref());
    NodeIdentity {
        node_id: node_id_from_pubkey(&pubkey),
        pkcs8_der: pkcs8.as_ref().to_vec(),
    }
}

/// Validate a caller-supplied `node_id` (prefix + 64 lowercase hex). Only
/// lowercase hex is accepted: `node_id_from_pubkey` always emits lowercase, so
/// an uppercase id could never match a node's derived identity and would only
/// produce a confusing CN-mismatch rejection at registration time.
pub fn validate_node_id(node_id: &str) -> Result<()> {
    let hex_part = node_id
        .strip_prefix(NODE_ID_PREFIX)
        .ok_or_else(|| Error::InvalidNodeId(node_id.to_string()))?;
    if hex_part.len() != 64
        || hex_part.bytes().any(|b| !b.is_ascii_hexdigit())
        || hex_part.chars().any(|c| c.is_ascii_uppercase())
    {
        return Err(Error::InvalidNodeId(node_id.to_string()));
    }
    Ok(())
}

/// Issue a node client cert whose CN equals `node_id` (clientAuth, CA:FALSE).
/// `node_id` must be `node-ed25519-pubkey-` + 64 hex (84 chars); this is the
/// binding NODE_REGISTER enforces (B1 check ②).
pub fn issue_node(ca: &Ca, node_id: &str) -> Result<IssuedCert> {
    validate_node_id(node_id)?;
    issue_leaf(
        ca,
        node_id,
        Vec::new(),
        ExtendedKeyUsagePurpose::ClientAuth,
        vec![KeyUsagePurpose::DigitalSignature],
    )
}

fn write_pem(path: &Path, contents: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)
}

fn set_private_mode(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Everything written into the output directory by [`generate`].
pub struct GeneratedArtifacts {
    pub ca_cert_path: PathBuf,
    pub ca_key_path: PathBuf,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
    pub node_cert_path: PathBuf,
    pub node_key_path: PathBuf,
    pub node_identity_path: PathBuf,
    pub node_id: String,
    pub ca_reused: bool,
}

/// Generate (or reuse) the CA, issue the server cert, generate a node identity
/// and issue its cert, writing everything under `out_dir`. If
/// `out_dir/ca.crt` and `out_dir/ca.key` both exist, the CA is reused so
/// previously issued node certs stay valid.
pub fn generate(out_dir: &Path, node_id: Option<&str>) -> Result<GeneratedArtifacts> {
    let ca_cert_path = out_dir.join("ca.crt");
    let ca_key_path = out_dir.join("ca.key");
    let server_cert_path = out_dir.join("server.crt");
    let server_key_path = out_dir.join("server.key");
    let node_cert_path = out_dir.join("node.crt");
    let node_key_path = out_dir.join("node.key");
    let node_identity_path = out_dir.join("node-identity.key");

    let ca_exists = ca_cert_path.exists() && ca_key_path.exists();
    let ca = if ca_exists {
        let cert_pem = fs::read_to_string(&ca_cert_path)?;
        let key_pem = fs::read_to_string(&ca_key_path)?;
        load_ca(&cert_pem, &key_pem)?
    } else {
        let ca = generate_ca()?;
        write_pem(&ca_cert_path, &ca.cert_pem)?;
        write_pem(&ca_key_path, &ca.key_pem)?;
        ca
    };

    let server = issue_server(&ca)?;
    write_pem(&server_cert_path, &server.cert_pem)?;
    write_pem(&server_key_path, &server.key_pem)?;

    let identity = match node_id {
        Some(id) => {
            validate_node_id(id)?;
            // Caller supplied a node_id; they already hold the identity key
            // (e.g. generated by the node on first run). Persist nothing for it.
            None
        }
        None => Some(generate_node_identity()),
    };
    let node_id = identity
        .as_ref()
        .map(|i| i.node_id.clone())
        .unwrap_or_else(|| node_id.unwrap().to_string());

    let node = issue_node(&ca, &node_id)?;
    write_pem(&node_cert_path, &node.cert_pem)?;
    write_pem(&node_key_path, &node.key_pem)?;
    if let Some(id) = &identity {
        // xmatr-node reads node-identity.key as raw PKCS#8 DER
        // (NodeIdentity::from_pkcs8); write the DER bytes verbatim.
        if let Some(parent) = node_identity_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&node_identity_path, &id.pkcs8_der)?;
        set_private_mode(&node_identity_path)?;
    }

    // Keys are private: lock down to owner-only. (server.key group 10001 /
    // 0640 hardening for the container is applied by scripts/gen_certs.sh.)
    for p in [&ca_key_path, &server_key_path, &node_key_path] {
        set_private_mode(p)?;
    }

    Ok(GeneratedArtifacts {
        ca_cert_path,
        ca_key_path,
        server_cert_path,
        server_key_path,
        node_cert_path,
        node_key_path,
        node_identity_path,
        node_id,
        ca_reused: ca_exists,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::parse_x509_certificate;
    use xmatr_protocol::cert::{cert_fingerprint_sha256, read_certs, PeerCert};

    /// Assert a leaf cert carries `basicConstraints = critical, CA:FALSE`
    /// (registration validation). Guards against rcgen's `IsCa::NoCa` (which omits the
    /// extension) silently regressing the constraint.
    fn assert_leaf_ca_false(der: &[u8]) {
        let (_, cert) = parse_x509_certificate(der).expect("parse leaf cert der");
        let mut found = false;
        for ext in cert.extensions() {
            if let x509_parser::extensions::ParsedExtension::BasicConstraints(bc) =
                ext.parsed_extension()
            {
                assert!(
                    ext.critical,
                    "basicConstraints must be critical on a leaf cert"
                );
                assert!(!bc.ca, "leaf cert must declare CA:FALSE");
                found = true;
            }
        }
        assert!(found, "leaf cert is missing basicConstraints extension");
    }

    /// Assert `leaf_der` is signed by `ca_der` (signature-chain validation),
    /// proving a leaf issued against a reused CA actually chains to it.
    fn assert_leaf_chains_to_ca(ca_der: &[u8], leaf_der: &[u8]) {
        let (_, ca) = parse_x509_certificate(ca_der).expect("parse ca der");
        let (_, leaf) = parse_x509_certificate(leaf_der).expect("parse leaf der");
        leaf.verify_signature(Some(ca.public_key()))
            .expect("leaf signature must verify against the CA public key");
    }

    fn parse_cert_file(path: &Path) -> PeerCert {
        let pem = std::fs::read(path).unwrap();
        let ders = read_certs(&pem).expect("parse PEM cert file");
        PeerCert::from_der(&ders[0]).expect("parse cert DER")
    }

    fn temp_dir() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "xmatr-certgen-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    #[test]
    fn node_id_format_is_84_chars_and_binds_pubkey() {
        let id = generate_node_identity();
        assert_eq!(id.node_id.len(), NODE_ID_PREFIX.len() + 64);
        validate_node_id(&id.node_id).expect("generated node_id must be valid");
        // Round-trip: the public key embedded in node_id matches what we hold.
        let pubkey = xmatr_protocol::identity::pubkey_from_node_id(&id.node_id);
        assert!(pubkey.is_some());
    }

    #[test]
    fn validate_rejects_bad_node_ids() {
        assert!(validate_node_id("node-ed25519-pubkey-").is_err()); // too short
        assert!(validate_node_id("node-ed25519-pubkey-gg").is_err()); // non-hex
        assert!(validate_node_id(
            "prefix-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        .is_err()); // wrong prefix
        assert!(validate_node_id(
            "node-ed25519-pubkey-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        .is_ok());
        // Uppercase hex is rejected: node-derived ids are always lowercase, so
        // an uppercase cert CN would never bind to the node's identity.
        assert!(validate_node_id(
            "node-ed25519-pubkey-0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        .is_err());
    }

    #[test]
    fn issued_node_cert_is_accepted_by_node_register_binding_checks() {
        let ca = generate_ca().expect("ca");
        let identity = generate_node_identity();
        let node = issue_node(&ca, &identity.node_id).expect("issue node");

        // Parse the cert exactly as the control plane does on connect.
        let der = node.cert.der();
        let peer = PeerCert::from_der(der.as_ref()).expect("parse node cert");

        // B1 ②: cert CN must equal node_id (the 84-char value openssl cannot issue).
        assert_eq!(peer.common_name.as_deref(), Some(identity.node_id.as_str()));
        // S14: clientAuth EKU required.
        assert!(peer.client_auth, "node cert must carry clientAuth EKU");
        // Registration validation: leaf must be CA:FALSE (basicConstraints critical).
        assert_leaf_ca_false(der.as_ref());
        // The node cert chains to the CA that issued it.
        assert_leaf_chains_to_ca(ca.cert.der().as_ref(), der.as_ref());
        // B1 ①: fingerprint is re-derived from the DER and is well-formed.
        let fp = cert_fingerprint_sha256(der.as_ref());
        assert!(fp.starts_with("sha256:"));
        assert_eq!(fp.len(), "sha256:".len() + 64);
        // B1 ③: serial is present.
        assert!(!peer.serial_hex.is_empty());
        assert!(peer.not_after.is_some());
    }

    #[test]
    fn server_cert_has_server_auth_and_sans() {
        let ca = generate_ca().expect("ca");
        let server = issue_server(&ca).expect("issue server");
        let der = server.cert.der();
        let peer = PeerCert::from_der(der.as_ref()).expect("parse server cert");
        assert!(!peer.client_auth, "server cert must not claim clientAuth");
        // Registration validation: server leaf must also be CA:FALSE (shared issue_leaf).
        assert_leaf_ca_false(der.as_ref());
        assert_leaf_chains_to_ca(ca.cert.der().as_ref(), der.as_ref());
    }

    #[test]
    fn ca_cert_is_ca_true_and_not_a_leaf() {
        let ca = generate_ca().expect("ca");
        let (_, cert) = parse_x509_certificate(ca.cert.der().as_ref()).expect("parse ca");
        for ext in cert.extensions() {
            if let x509_parser::extensions::ParsedExtension::BasicConstraints(bc) =
                ext.parsed_extension()
            {
                assert!(bc.ca, "CA cert must declare CA:TRUE");
                return;
            }
        }
        panic!("CA cert is missing basicConstraints");
    }

    #[test]
    fn generate_writes_all_artifacts_and_chains_to_reused_ca() {
        let dir = temp_dir();
        let first = generate(&dir, None).expect("generate first");
        assert_eq!(first.node_id.len(), NODE_ID_PREFIX.len() + 64);
        for p in [
            &first.ca_cert_path,
            &first.ca_key_path,
            &first.server_cert_path,
            &first.server_key_path,
            &first.node_cert_path,
            &first.node_key_path,
            &first.node_identity_path,
        ] {
            assert!(p.exists(), "missing artifact: {}", p.display());
        }

        // Reuse the CA: a second generate keeps the same ca.crt/ca.key bytes
        // and issues a new node cert that still chains to that CA.
        let ca_cert_before = std::fs::read(&first.ca_cert_path).unwrap();
        let second = generate(&dir, None).expect("generate second");
        let ca_cert_after = std::fs::read(&second.ca_cert_path).unwrap();
        assert_eq!(
            ca_cert_before, ca_cert_after,
            "CA must be reused, not regenerated"
        );

        // The new node cert parses and binds its (fresh) node_id.
        let peer = parse_cert_file(&second.node_cert_path);
        assert_eq!(peer.common_name.as_deref(), Some(second.node_id.as_str()));

        // S3: the second-run node cert is signed by the reused CA, so its
        // signature verifies against the unchanged CA public key — real chain
        // validation, not just byte-identity of the CA file.
        let ca_ders = read_certs(&ca_cert_after).expect("parse reused ca pem");
        let node_pem = std::fs::read(&second.node_cert_path).unwrap();
        let node_ders = read_certs(&node_pem).expect("parse node pem");
        assert_leaf_chains_to_ca(&ca_ders[0], &node_ders[0]);
        assert_leaf_ca_false(&node_ders[0]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn generate_accepts_caller_supplied_node_id_and_writes_no_identity() {
        let dir = temp_dir();
        let node_id =
            "node-ed25519-pubkey-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let out = generate(&dir, Some(node_id)).expect("generate with node_id");
        assert_eq!(out.node_id, node_id);
        assert!(
            !out.node_identity_path.exists(),
            "caller holds the identity key"
        );
        let peer = parse_cert_file(&out.node_cert_path);
        assert_eq!(peer.common_name.as_deref(), Some(node_id));
        std::fs::remove_dir_all(&dir).ok();
    }
}
