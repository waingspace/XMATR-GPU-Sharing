mod common;

use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::broadcast;
use xmatr_control_plane::node_channel;
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::tls;

use common::{connect_mtls, make_certs, make_foreign_client, register_message, write_message};

async fn spawn_channel(
    certs: &common::TestCerts,
    require_client: bool,
    registry: NodeRegistry,
) -> (std::net::SocketAddr, broadcast::Sender<()>) {
    tls::install_default_provider();
    let tls_config = tls::build_server_config(
        certs.ca_pem.as_bytes(),
        certs.server_cert_pem.as_bytes(),
        certs.server_key_pem.as_bytes(),
        require_client,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
    tokio::spawn(async move {
        let _ = node_channel::run(listener, tls_config, registry, shutdown_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    (addr, shutdown_tx)
}

#[tokio::test]
async fn mtls_accepts_valid_client_and_registers_node() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let (addr, _shutdown) = spawn_channel(&certs, true, registry.clone()).await;

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;

    write_message(&mut stream, &register_message(&certs.client_fingerprint)).await;

    // The server must have recorded the node after NODE_REGISTER.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let nodes = registry.list().await;
    assert_eq!(nodes.len(), 1, "node should be registered");
    assert_eq!(nodes[0].id, "node-test-1");
    assert!(nodes[0].online);
}

/// Assert that a connected peer is rejected: it never registers, and any
/// attempt to use the channel fails. Under TLS 1.3 the server's fatal alert
/// can arrive after the client considers the handshake complete, so `connect`
/// may return `Ok`; the rejection surfaces on the first read instead.
async fn assert_rejected(
    addr: std::net::SocketAddr,
    client_cfg: std::sync::Arc<rustls::ClientConfig>,
    registry: NodeRegistry,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let connect = connector.connect(name, tcp).await;

    let mut usable = false;
    if let Ok(mut stream) = connect {
        let msg = register_message("sha256:deadbeef");
        let mut line = serde_json::to_string(&msg).unwrap();
        line.push('\n');
        let _ = stream.write_all(line.as_bytes()).await;
        let _ = stream.flush().await;
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
        usable = matches!(read, Ok(Ok(n)) if n > 0);
    }
    assert!(!usable, "rejected peer must not be able to use the channel");

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        registry.list().await.is_empty(),
        "rejected peer must not appear in the registry"
    );
}

#[tokio::test]
async fn mtls_rejects_client_without_certificate() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let (addr, _shutdown) = spawn_channel(&certs, true, registry.clone()).await;

    let client_cfg = tls::build_client_config_no_auth(certs.ca_pem.as_bytes()).unwrap();
    assert_rejected(addr, client_cfg, registry).await;
}

#[tokio::test]
async fn mtls_rejects_foreign_ca_client() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let (addr, _shutdown) = spawn_channel(&certs, true, registry.clone()).await;

    let (foreign_cert, foreign_key) = make_foreign_client();
    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        foreign_cert.as_bytes(),
        foreign_key.as_bytes(),
    )
    .unwrap();
    assert_rejected(addr, client_cfg, registry).await;
}

#[tokio::test]
async fn register_rejects_mismatched_cert_fingerprint() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let (addr, _shutdown) = spawn_channel(&certs, true, registry.clone()).await;

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;

    // Lie about the fingerprint: it must not match the peer cert.
    write_message(
        &mut stream,
        &register_message("sha256:00000000000000000000000000000000"),
    )
    .await;

    tokio::time::sleep(Duration::from_millis(200)).await;
    let nodes = registry.list().await;
    assert!(
        nodes.is_empty(),
        "node with mismatched fingerprint must not register"
    );
}

#[tokio::test]
async fn assigned_lease_is_delivered_over_mtls_channel() {
    use xmatr_control_plane::protocol::MessageBody;

    let certs = make_certs();
    let registry = NodeRegistry::new();
    let (addr, _shutdown) = spawn_channel(&certs, true, registry.clone()).await;

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;
    write_message(&mut stream, &register_message(&certs.client_fingerprint)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Inject a lease directly via the registry (as the scheduler would).
    let lease = xmatr_control_plane::protocol::LeaseAssign::new("task-abc", "node-test-1");
    let msg =
        xmatr_control_plane::protocol::Message::new(MessageBody::LeaseAssign(Box::new(lease)));
    let delivered = registry.send("node-test-1", msg);
    assert!(delivered, "registry.send must reach the live channel");

    let received = common::read_message(&mut stream).await;
    match received.body {
        MessageBody::LeaseAssign(l) => assert_eq!(l.task_id, "task-abc"),
        other => panic!("expected LEASE_ASSIGN, got {other:?}"),
    }
}
