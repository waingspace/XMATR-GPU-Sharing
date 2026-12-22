use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use xmatr_control_plane::protocol::{Message, MessageBody};
use xmatr_control_plane::tls;

pub struct TestCerts {
    pub ca_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub client_fingerprint: String,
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
    san: &str,
    eku: ExtendedKeyUsagePurpose,
) -> (Certificate, KeyPair) {
    let mut params = CertificateParams::new(vec![san.to_string()]).expect("ee params");
    params.is_ca = IsCa::NoCa;
    params.extended_key_usages = vec![eku];
    let key = KeyPair::generate().expect("ee key");
    let cert = params
        .signed_by(&key, issuer, issuer_key)
        .expect("ee signed");
    (cert, key)
}

pub fn make_certs() -> TestCerts {
    tls::install_default_provider();
    let (ca_cert, ca_key) = make_ca();
    let (server_cert, server_key) = issue(
        &ca_cert,
        &ca_key,
        "127.0.0.1",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_cert, client_key) = issue(
        &ca_cert,
        &ca_key,
        "127.0.0.1",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client_fingerprint = tls::cert_fingerprint_sha256(client_cert.der().as_ref());
    TestCerts {
        ca_pem: ca_cert.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
        client_fingerprint,
    }
}

/// Build a client cert/key signed by a *different* CA, to prove the server
/// rejects untrusted client certificates.
pub fn make_foreign_client() -> (String, String) {
    let (ca_cert, ca_key) = make_ca();
    let (client_cert, client_key) = issue(
        &ca_cert,
        &ca_key,
        "127.0.0.1",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    (client_cert.pem(), client_key.serialize_pem())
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

pub fn register_message(fingerprint: &str) -> Message {
    use xmatr_control_plane::protocol::NodeRegister;
    Message::new(MessageBody::NodeRegister(Box::new(NodeRegister {
        node_id: "node-test-1".to_string(),
        node_version: "0.1.0".to_string(),
        hostname: "test-node".to_string(),
        supported_templates: vec!["gpu.benchmark.v1".to_string()],
        heartbeat_interval_seconds: 30,
        cert_fingerprint: fingerprint.to_string(),
        cert_serial: "deadbeef".to_string(),
        signature: None,
    })))
}
