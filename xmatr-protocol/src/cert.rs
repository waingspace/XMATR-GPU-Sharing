use std::sync::Arc;

use chrono::{DateTime, Utc};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use rustls_pemfile::{certs, private_key};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn read_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    certs(&mut &*pem)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(Error::from)
}

pub fn read_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    private_key(&mut &*pem)?.ok_or_else(|| Error::Tls("no private key found in PEM".into()))
}

/// Install the aws-lc-rs crypto provider as the process default so shortcut
/// constructors and rcgen work without per-call provider wiring.
pub fn install_default_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Build a client config that presents `client_cert` and trusts `ca_cert`.
pub fn build_client_config(
    ca_cert_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for cert in read_certs(ca_cert_pem)? {
        roots.add(cert).map_err(|e| Error::Tls(e.to_string()))?;
    }
    let cert_chain = read_certs(client_cert_pem)?;
    let key_der = read_key(client_key_pem)?;
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, key_der)?;
    Ok(Arc::new(cfg))
}

/// Build a client config that trusts `ca_cert` but presents no client
/// certificate — used by tests to prove the server rejects unauthenticated
/// peers when mTLS is required.
pub fn build_client_config_no_auth(ca_cert_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for cert in read_certs(ca_cert_pem)? {
        roots.add(cert).map_err(|e| Error::Tls(e.to_string()))?;
    }
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// SHA-256 fingerprint of a DER-encoded certificate, formatted
/// `sha256:<lowercase-hex>` to match `NodeRegister.cert_fingerprint`.
pub fn cert_fingerprint_sha256(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Identity fields parsed from an X.509 certificate, used on both sides to bind
/// the mTLS certificate to the node identity declared in `NODE_REGISTER` (B1).
pub struct PeerCert {
    /// Subject CommonName, if present.
    pub common_name: Option<String>,
    /// Serial number as a lowercase hex string (matches `raw_serial_as_string`).
    pub serial_hex: String,
    /// Whether the EKU extension includes `clientAuth`.
    pub client_auth: bool,
    /// Certificate `notAfter` as UTC, if parseable. Persisted to
    /// `nodes.cert_not_after` so expiry can be tracked (data model / registration validation).
    pub not_after: Option<DateTime<Utc>>,
}

impl PeerCert {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let (_, cert) = x509_parser::parse_x509_certificate(der)
            .map_err(|e| Error::Tls(format!("parse peer certificate: {e}")))?;
        let common_name = cert
            .subject()
            .iter_common_name()
            .find_map(|attr| attr.as_str().ok().map(|s| s.to_string()));
        let serial_hex = cert.raw_serial_as_string();
        let client_auth = cert
            .extended_key_usage()
            .ok()
            .flatten()
            .map(|eku| eku.value.client_auth)
            .unwrap_or(false);
        let not_after = DateTime::<Utc>::from_timestamp(cert.validity().not_after.timestamp(), 0);
        Ok(Self {
            common_name,
            serial_hex,
            client_auth,
            not_after,
        })
    }
}
