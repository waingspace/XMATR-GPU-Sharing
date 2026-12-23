mod common;

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use xmatr_control_plane::node_channel;
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::tls;

use common::{
    connect_mtls, make_certs, make_foreign_client, read_message, register_message, signed_register,
    signed_register_for, write_message,
};

/// Spawn the mTLS node channel backed by a throwaway Postgres schema. Registration
/// fails closed without a DB (revocation check cannot run), so every channel
/// test needs one. Returns `None` (causing the caller to skip) when
/// `XMATR_TEST_DATABASE_URL` is unset. The caller must call `db.teardown()` to
/// drop the schema.
async fn spawn_channel(
    certs: &common::TestCerts,
    require_client: bool,
    registry: NodeRegistry,
) -> Option<(std::net::SocketAddr, broadcast::Sender<()>, common::TestDb)> {
    let base_url = common::test_database_url()?;
    let db = common::TestDb::new(&base_url).await;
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
    let pool = db.pool.clone();
    tokio::spawn(async move {
        let _ = node_channel::run(listener, tls_config, registry, Some(pool), shutdown_rx).await;
    });
    // Wait until the spawned task is actually accepting connections, instead
    // of a fixed startup sleep.
    wait_until(Duration::from_secs(2), || async move {
        tokio::net::TcpStream::connect(addr).await.is_ok()
    })
    .await;
    Some((addr, shutdown_tx, db))
}

/// Poll `f` until it returns true or the timeout elapses; asserts success.
async fn wait_until<F, Fut>(timeout: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition not met within {timeout:?}");
}

/// Poll `f` for up to `window`; panic immediately if it ever returns true (the
/// forbidden state), and pass once the whole window elapses without it. This
/// replaces a fixed `sleep` + single post-check for "must never happen"
/// assertions (e.g. a rejected peer must not appear in the registry): it fails
/// fast on a real regression and is not racy against the server's processing
/// time the way a single check after a fixed delay is.
async fn assert_never<F, Fut>(window: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    while start.elapsed() < window {
        assert!(!f().await, "forbidden state observed within {window:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn mtls_accepts_valid_client_and_registers_node() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;

    write_message(&mut stream, &register_message(&certs)).await;

    // The server must have recorded the node after NODE_REGISTER.
    wait_until(Duration::from_secs(3), || {
        let registry = registry.clone();
        async move {
            let nodes = registry.list().await;
            nodes.len() == 1 && nodes[0].online
        }
    })
    .await;
    let nodes = registry.list().await;
    assert_eq!(nodes.len(), 1, "node should be registered");
    assert_eq!(nodes[0].id, certs.identity.node_id);
    assert!(nodes[0].online);

    db.teardown().await;
}

/// Assert that a connected peer is rejected: it never registers, and any
/// attempt to use the channel fails. Under TLS 1.3 the server's fatal alert
/// can arrive after the client considers the handshake complete, so `connect`
/// may return `Ok`; the rejection surfaces on the first read instead.
async fn assert_rejected(
    addr: std::net::SocketAddr,
    client_cfg: std::sync::Arc<rustls::ClientConfig>,
    registry: NodeRegistry,
    certs: &common::TestCerts,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let connect = connector.connect(name, tcp).await;

    let mut usable = false;
    if let Ok(mut stream) = connect {
        let msg = register_message(certs);
        let mut line = serde_json::to_string(&msg).unwrap();
        line.push('\n');
        let _ = stream.write_all(line.as_bytes()).await;
        let _ = stream.flush().await;
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
        usable = matches!(read, Ok(Ok(n)) if n > 0);
    }
    assert!(!usable, "rejected peer must not be able to use the channel");

    assert_never(Duration::from_millis(500), || {
        let registry = registry.clone();
        async move { !registry.list().await.is_empty() }
    })
    .await;
    assert!(
        registry.list().await.is_empty(),
        "rejected peer must not appear in the registry"
    );
}

#[tokio::test]
async fn mtls_rejects_client_without_certificate() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config_no_auth(certs.ca_pem.as_bytes()).unwrap();
    assert_rejected(addr, client_cfg, registry, &certs).await;

    db.teardown().await;
}

#[tokio::test]
async fn mtls_rejects_foreign_ca_client() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let (foreign_cert, foreign_key) = make_foreign_client();
    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        foreign_cert.as_bytes(),
        foreign_key.as_bytes(),
    )
    .unwrap();
    assert_rejected(addr, client_cfg, registry, &certs).await;

    db.teardown().await;
}

#[tokio::test]
async fn register_rejects_mismatched_cert_fingerprint() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;

    // Lie about the fingerprint: it must not match the peer cert (B1 check ①).
    write_message(
        &mut stream,
        &signed_register(
            &certs,
            None,
            Some("sha256:00000000000000000000000000000000"),
            None,
            None,
        ),
    )
    .await;

    assert_never(Duration::from_millis(500), || {
        let registry = registry.clone();
        async move { !registry.list().await.is_empty() }
    })
    .await;
    let nodes = registry.list().await;
    assert!(
        nodes.is_empty(),
        "node with mismatched fingerprint must not register"
    );

    db.teardown().await;
}

#[tokio::test]
async fn assigned_lease_is_delivered_over_mtls_channel() {
    use xmatr_control_plane::protocol::MessageBody;

    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;
    let register = register_message(&certs);
    let register_message_id = register.message_id.clone();
    write_message(&mut stream, &register).await;
    let ack = read_message(&mut stream).await;
    match ack.body {
        MessageBody::NodeAck(ack) => {
            assert!(ack.accepted);
            assert_eq!(ack.message_id, register_message_id);
        }
        other => panic!("expected NODE_ACK, got {other:?}"),
    }
    // Wait until the node is registered and online before injecting the lease.
    wait_until(Duration::from_secs(3), || {
        let registry = registry.clone();
        async move { registry.list().await.iter().any(|n| n.online) }
    })
    .await;

    // Inject a lease directly via the registry (as the scheduler would).
    let node_id = certs.identity.node_id.clone();
    let lease = xmatr_control_plane::protocol::LeaseAssign::new("task-abc", node_id.clone());
    let msg =
        xmatr_control_plane::protocol::Message::new(MessageBody::LeaseAssign(Box::new(lease)));
    let delivered = registry.send(&node_id, msg).await;
    assert!(delivered, "registry.send must reach the live channel");

    let received = read_message(&mut stream).await;
    match received.body {
        MessageBody::LeaseAssign(l) => assert_eq!(l.task_id, "task-abc"),
        other => panic!("expected LEASE_ASSIGN, got {other:?}"),
    }

    db.teardown().await;
}

/// A peer with a valid CA-signed certificate (CN bound to its own identity)
/// must not be able to register under a forged `node_id` (B1 check ②).
#[tokio::test]
async fn register_rejects_forged_node_id() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;

    // Declare a different, well-formed node_id than the cert CN.
    let victim = common::NodeIdentity::generate();
    write_message(
        &mut stream,
        &signed_register(&certs, Some(&victim.node_id), None, None, None),
    )
    .await;

    assert_never(Duration::from_millis(500), || {
        let registry = registry.clone();
        async move { !registry.list().await.is_empty() }
    })
    .await;
    assert!(
        registry.list().await.is_empty(),
        "forged node_id must not register"
    );

    db.teardown().await;
}

/// A registration whose ed25519 signature does not verify against the public
/// key embedded in `node_id` must be rejected (B1 check ②).
#[tokio::test]
async fn register_rejects_bad_signature() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;

    write_message(
        &mut stream,
        &signed_register(&certs, None, None, None, Some("not-a-real-signature")),
    )
    .await;

    assert_never(Duration::from_millis(500), || {
        let registry = registry.clone();
        async move { !registry.list().await.is_empty() }
    })
    .await;
    assert!(
        registry.list().await.is_empty(),
        "bad signature must not register"
    );

    db.teardown().await;
}

/// A declared cert serial that does not match the peer cert must be rejected
/// (B1 check ③).
#[tokio::test]
async fn register_rejects_mismatched_cert_serial() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg).await;

    write_message(
        &mut stream,
        &signed_register(&certs, None, None, Some("deadbeefcafebabe"), None),
    )
    .await;

    assert_never(Duration::from_millis(500), || {
        let registry = registry.clone();
        async move { !registry.list().await.is_empty() }
    })
    .await;
    assert!(
        registry.list().await.is_empty(),
        "mismatched cert serial must not register"
    );

    db.teardown().await;
}

/// A different certificate fingerprint must not be able to hijack an already
/// registered `node_id` (B1: registry fingerprint override guard). The second
/// cert is issued from the *same* CA with the same CN, so it passes every
/// node_channel check (EKU/CN/fingerprint/serial/signature) and is rejected
/// only by the registry's same-`node_id` different-fingerprint guard.
#[tokio::test]
async fn register_rejects_different_fingerprint_for_same_node_id() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    // Register the legitimate node first (cert #1).
    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg.clone()).await;
    write_message(&mut stream, &register_message(&certs)).await;
    wait_until(Duration::from_secs(3), || {
        let registry = registry.clone();
        async move {
            let nodes = registry.list().await;
            nodes.len() == 1 && nodes[0].online
        }
    })
    .await;

    // Cert #2: same CA, same CN (== node_id), different key → different
    // fingerprint. It passes all channel checks but the registry must reject
    // it because this node_id is already owned by cert #1's fingerprint.
    let client2 = certs.issue_client(&certs.identity.node_id);
    let client2_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        client2.cert_pem.as_bytes(),
        client2.key_pem.as_bytes(),
    )
    .unwrap();
    let mut astream = connect_mtls(addr, client2_cfg).await;
    write_message(
        &mut astream,
        &signed_register_for(
            &certs.identity,
            &client2.fingerprint,
            &client2.serial_hex,
            None,
        ),
    )
    .await;

    // The original node must remain registered and online; cert #2 is rejected.
    let node_id = certs.identity.node_id.clone();
    assert_never(Duration::from_millis(500), || {
        let registry = registry.clone();
        let node_id = node_id.clone();
        async move {
            let nodes = registry.list().await;
            !(nodes.len() == 1 && nodes[0].id == node_id && nodes[0].online)
        }
    })
    .await;
    let nodes = registry.list().await;
    assert_eq!(nodes.len(), 1, "attacker must not replace the node");
    assert_eq!(nodes[0].id, certs.identity.node_id);
    assert!(nodes[0].online, "original node must stay online");

    db.teardown().await;
}

/// When a node reconnects, the stale connection dropping must not take the
/// node offline while the newer connection owns the entry (S8).
#[tokio::test]
async fn stale_connection_drop_keeps_reconnected_node_online() {
    let certs = make_certs();
    let registry = NodeRegistry::new();
    let Some((addr, _shutdown, db)) = spawn_channel(&certs, true, registry.clone()).await else {
        return;
    };

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();

    // First connection registers.
    let mut s1 = connect_mtls(addr, client_cfg.clone()).await;
    write_message(&mut s1, &register_message(&certs)).await;
    wait_until(Duration::from_secs(3), || {
        let registry = registry.clone();
        async move { registry.list().await.iter().any(|n| n.online) }
    })
    .await;

    // Second connection re-registers the same node_id (same fingerprint) →
    // takes ownership of the registry entry (newer conn_id).
    let mut s2 = connect_mtls(addr, client_cfg).await;
    write_message(&mut s2, &register_message(&certs)).await;
    wait_until(Duration::from_secs(3), || {
        let registry = registry.clone();
        async move { registry.list().await.iter().any(|n| n.online) }
    })
    .await;

    // Close the stale connection's write side so the server sees EOF and runs
    // its disconnect handler; poll to confirm the node stays online (the stale
    // conn_id no longer owns the entry).
    s1.shutdown().await.ok();
    drop(s1);
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(600) {
        let nodes = registry.list().await;
        assert_eq!(nodes.len(), 1, "node entry must persist");
        assert!(
            nodes[0].online,
            "node must stay online after stale connection drops"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Close the owning connection → node must go offline.
    s2.shutdown().await.ok();
    drop(s2);
    wait_until(Duration::from_secs(5), || {
        let registry = registry.clone();
        async move {
            let nodes = registry.list().await;
            !nodes.is_empty() && !nodes[0].online
        }
    })
    .await;

    db.teardown().await;
}
