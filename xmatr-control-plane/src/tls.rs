use std::sync::Arc;

use rustls::{RootCertStore, ServerConfig};

pub use xmatr_protocol::cert::*;

use crate::error::{Error, Result};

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
