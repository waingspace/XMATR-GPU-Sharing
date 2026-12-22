use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pemfile::{certs, private_key};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn read_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    certs(&mut &*pem)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(Error::from)
}

fn read_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    private_key(&mut &*pem)?.ok_or_else(|| Error::Tls("no private key found in PEM".into()))
}

/// Install the aws-lc-rs crypto provider as the process default so shortcut
/// constructors and rcgen work without per-call provider wiring.
pub fn install_default_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Build an mTLS server config: presents `server_cert`, and — when
/// `require_client` is true — only accepts peers presenting a certificate
/// chained to `ca_cert`.
pub fn build_server_config(
    ca_cert_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    require_client: bool,
) -> Result<Arc<ServerConfig>> {
    let mut roots = RootCertStore::empty();
    for cert in read_certs(ca_cert_pem)? {
        roots.add(cert).map_err(|e| Error::Tls(e.to_string()))?;
    }
    let verifier = if require_client {
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|e| Error::Tls(e.to_string()))?
    } else {
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .allow_unauthenticated()
            .build()
            .map_err(|e| Error::Tls(e.to_string()))?
    };
    let cert_chain = read_certs(server_cert_pem)?;
    let key_der = read_key(server_key_pem)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key_der)?;
    Ok(Arc::new(cfg))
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

/// Identity fields parsed from a peer client certificate, used to bind the
/// mTLS certificate to the node identity declared in `NODE_REGISTER` (B1).
pub struct PeerCert {
    /// Subject CommonName, if present.
    pub common_name: Option<String>,
    /// Serial number as a lowercase hex string (matches `raw_serial_as_string`).
    pub serial_hex: String,
    /// Whether the EKU extension includes `clientAuth`.
    pub client_auth: bool,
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
        Ok(Self {
            common_name,
            serial_hex,
            client_auth,
        })
    }
}
