#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use xmatr_control_plane::identity;
use xmatr_control_plane::protocol::{Message, MessageBody, NodeRegister};
use xmatr_control_plane::tls;
use xmatr_control_plane::tls::PeerCert;

/// A node identity: the ed25519 key whose public key is embedded in `node_id`,
/// matching the node identity-binding / registration validation rules.
pub struct NodeIdentity {
    pub node_id: String,
    signing_key: Ed25519KeyPair,
}

impl NodeIdentity {
    pub fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ed25519 keypair");
        let signing_key =
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse ed25519 keypair");
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(signing_key.public_key().as_ref());
        let node_id = identity::node_id_from_pubkey(&pubkey);
        Self {
            node_id,
            signing_key,
        }
    }

    /// Sign a registration payload's canonical bytes and return the base64
    /// signature the control plane expects in `NodeRegister.signature`.
    pub fn sign_payload(&self, payload: &[u8]) -> String {
        let sig = self.signing_key.sign(payload);
        identity::b64_encode(sig.as_ref())
    }
}

/// A client certificate issued from a test CA, with the derived fingerprint and
/// serial the control plane compares against the peer cert.
pub struct IssuedClient {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
    pub serial_hex: String,
}

pub struct TestCerts {
    pub ca_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub client_fingerprint: String,
    pub client_serial_hex: String,
    pub identity: NodeIdentity,
    ca_cert: Certificate,
    ca_key: KeyPair,
}

impl TestCerts {
    /// Issue another client certificate from the *same* CA with CN bound to
    /// `cn` but a fresh key — producing a different certificate fingerprint.
    /// Used to exercise the registry's different-fingerprint override guard (B1).
    pub fn issue_client(&self, cn: &str) -> IssuedClient {
        let (cert, key) = issue(
            &self.ca_cert,
            &self.ca_key,
            cn,
            "127.0.0.1",
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        let fingerprint = tls::cert_fingerprint_sha256(cert.der().as_ref());
        let serial_hex = serial_hex(&cert);
        IssuedClient {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            fingerprint,
            serial_hex,
        }
    }
}

fn make_ca() -> (Certificate, KeyPair) {
    let mut params = CertificateParams::new(vec!["XMATR Test CA".to_string()]).expect("ca params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().expect("ca key");
    let cert = params.self_signed(&key).expect("ca self-signed");
    (cert, key)
}

fn issue(
    issuer: &Certificate,
    issuer_key: &KeyPair,
    cn: &str,
    san: &str,
    eku: ExtendedKeyUsagePurpose,
) -> (Certificate, KeyPair) {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    let mut params = CertificateParams::new(vec![san.to_string()]).expect("ee params");
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.extended_key_usages = vec![eku];
    let key = KeyPair::generate().expect("ee key");
    let cert = params
        .signed_by(&key, issuer, issuer_key)
        .expect("ee signed");
    (cert, key)
}

fn serial_hex(cert: &Certificate) -> String {
    PeerCert::from_der(cert.der())
        .expect("parse issued cert")
        .serial_hex
}

pub fn make_certs() -> TestCerts {
    tls::install_default_provider();
    let identity = NodeIdentity::generate();
    let (ca_cert, ca_key) = make_ca();
    let (server_cert, server_key) = issue(
        &ca_cert,
        &ca_key,
        "xmatr-control",
        "127.0.0.1",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    // Client cert CN is bound to the node identity.
    let (client_cert, client_key) = issue(
        &ca_cert,
        &ca_key,
        &identity.node_id,
        "127.0.0.1",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client_fingerprint = tls::cert_fingerprint_sha256(client_cert.der().as_ref());
    let client_serial_hex = serial_hex(&client_cert);
    TestCerts {
        ca_pem: ca_cert.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
        client_fingerprint,
        client_serial_hex,
        identity,
        ca_cert,
        ca_key,
    }
}

/// Build a client cert/key signed by a *different* CA, to prove the server
/// rejects untrusted client certificates.
pub fn make_foreign_client() -> (String, String) {
    let (ca_cert, ca_key) = make_ca();
    let (client_cert, client_key) = issue(
        &ca_cert,
        &ca_key,
        "node-ed25519-pubkey-foreign",
        "127.0.0.1",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    (client_cert.pem(), client_key.serialize_pem())
}

fn build_register(node_id: String, fingerprint: String, serial: String) -> NodeRegister {
    NodeRegister {
        node_id,
        node_version: "0.1.0".to_string(),
        hostname: "test-node".to_string(),
        os: None,
        hardware_capabilities: None,
        supported_templates: vec!["gpu.benchmark.v1".to_string()],
        heartbeat_interval_seconds: 30,
        cert_fingerprint: fingerprint,
        cert_serial: serial,
        signature: String::new(),
    }
}

/// Build a correctly-signed NODE_REGISTER for `certs`, with the supplied
/// fingerprint/serial (defaults taken from `certs` when `None`).
pub fn signed_register(
    certs: &TestCerts,
    node_id: Option<&str>,
    fingerprint: Option<&str>,
    serial: Option<&str>,
    signature: Option<&str>,
) -> Message {
    let node_id = node_id.unwrap_or(&certs.identity.node_id).to_string();
    let fingerprint = fingerprint.unwrap_or(&certs.client_fingerprint).to_string();
    let serial = serial.unwrap_or(&certs.client_serial_hex).to_string();
    let mut reg = build_register(node_id, fingerprint, serial);
    reg.signature = match signature {
        Some(s) => s.to_string(),
        None => certs.identity.sign_payload(&reg.signing_payload()),
    };
    Message::new(MessageBody::NodeRegister(Box::new(reg)))
}

/// Build a signed NODE_REGISTER for an arbitrary `identity` declaring an
/// explicit fingerprint/serial (e.g. a second client cert from the same CA).
pub fn signed_register_for(
    identity: &NodeIdentity,
    fingerprint: &str,
    serial: &str,
    signature: Option<&str>,
) -> Message {
    let mut reg = build_register(
        identity.node_id.clone(),
        fingerprint.to_string(),
        serial.to_string(),
    );
    reg.signature = match signature {
        Some(s) => s.to_string(),
        None => identity.sign_payload(&reg.signing_payload()),
    };
    Message::new(MessageBody::NodeRegister(Box::new(reg)))
}

/// Convenience: a valid registration for `certs`.
pub fn register_message(certs: &TestCerts) -> Message {
    signed_register(certs, None, None, None, None)
}

pub async fn connect_mtls(
    addr: std::net::SocketAddr,
    config: std::sync::Arc<rustls::ClientConfig>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let connector = TlsConnector::from(config);
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("server name");
    connector.connect(name, tcp).await.expect("tls handshake")
}

pub async fn write_message<S: AsyncWriteExt + Unpin>(stream: &mut S, msg: &Message) {
    let mut line = serde_json::to_string(msg).expect("serialize");
    line.push('\n');
    stream.write_all(line.as_bytes()).await.expect("write");
}

pub async fn read_message<S: AsyncReadExt + Unpin>(stream: &mut S) -> Message {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.expect("read");
        if n == 0 {
            panic!("unexpected EOF");
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    serde_json::from_slice(&buf).expect("parse message")
}

// --- shared real-DB test harness --------------------------------------------
// Used by every test that drives the mTLS node channel: registration now fails
// closed without a DB (revocation check cannot run), so these tests need a
// throwaway Postgres. Skipped automatically when XMATR_TEST_DATABASE_URL is
// unset; each test gets an isolated schema that is dropped on teardown.

pub const MIGRATION_SQL: &str =
    include_str!("../../../infra/migrations/20261222000000_p0_core_schema.sql");

pub fn test_database_url() -> Option<String> {
    std::env::var("XMATR_TEST_DATABASE_URL").ok()
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_schema() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = SCHEMA_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("xmatr_test_{nanos}_{seq}")
}

/// Build a connection URL whose `search_path` points at `schema`, so every
/// pooled connection lands in the throwaway schema.
fn url_with_schema(base: &str, schema: &str) -> String {
    let value = format!("-c search_path={schema}");
    let encoded = value.replace(' ', "%20").replace('=', "%3D");
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}options={encoded}")
}

async fn drop_schema(base: &PgPool, schema: &str) -> Result<(), sqlx::Error> {
    sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(base)
        .await
        .map(|_| ())
}

/// A throwaway schema that is dropped on explicit teardown or RAII drop.
pub struct TestDb {
    pub pool: Arc<PgPool>,
    base: PgPool,
    base_url: String,
    schema: String,
}

impl TestDb {
    pub async fn new(base_url: &str) -> Self {
        let schema = unique_schema();
        let base = PgPool::connect(base_url).await.expect("connect base db");
        sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
            .execute(&base)
            .await
            .expect("create test schema");
        let pool = Arc::new(
            PgPool::connect(&url_with_schema(base_url, &schema))
                .await
                .expect("connect test schema"),
        );
        use sqlx::Executor;
        (&*pool)
            .execute(MIGRATION_SQL)
            .await
            .expect("apply core migration");
        Self {
            pool,
            base,
            base_url: base_url.to_string(),
            schema,
        }
    }

    pub fn schema_name(&self) -> &str {
        &self.schema
    }

    pub async fn teardown(mut self) {
        drop_schema(&self.base, &self.schema)
            .await
            .expect("drop test schema");
        self.schema.clear();
        self.base.close().await;
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if self.schema.is_empty() {
            return;
        }
        let schema = std::mem::take(&mut self.schema);
        let base_url = self.base_url.clone();
        // Async cleanup cannot be awaited during unwinding, so use a dedicated thread and runtime.
        let cleanup = std::thread::Builder::new()
            .name("xmatr-test-db-cleanup".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        eprintln!("failed to build test cleanup runtime: {e}");
                        return;
                    }
                };
                runtime.block_on(async {
                    match PgPool::connect(&base_url).await {
                        Ok(base) => {
                            if let Err(e) = drop_schema(&base, &schema).await {
                                eprintln!("failed to drop test schema {schema}: {e}");
                            }
                            base.close().await;
                        }
                        Err(e) => eprintln!("failed to connect for test schema cleanup: {e}"),
                    }
                });
            });
        match cleanup {
            Ok(handle) => {
                if handle.join().is_err() {
                    eprintln!("test schema cleanup thread panicked");
                }
            }
            Err(e) => eprintln!("failed to spawn test schema cleanup: {e}"),
        }
    }
}
