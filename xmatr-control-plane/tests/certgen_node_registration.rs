//! End-to-end proof that `xmatr-certgen` produces a node certificate + identity
//! key that `NODE_REGISTER` accepts: the control plane's mTLS channel parses
//! the cert, the B1 binding checks (CN == node_id, clientAuth EKU, fingerprint,
//! serial, ed25519 signature) pass, and the node lands in the registry.
//!
//! This is gated on `XMATR_TEST_DATABASE_URL` (the channel fails closed without
//! a DB for the revocation check) and auto-skips when it is unset, exactly like
//! `tests/mtls.rs`.

mod common;

use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use xmatr_control_plane::node_channel;
use xmatr_control_plane::protocol::{Message, MessageBody, NodeRegister};
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::tls;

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

fn temp_dir() -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "xmatr-certgen-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    p
}

#[tokio::test]
async fn certgen_node_cert_registers_end_to_end() {
    let Some(base_url) = common::test_database_url() else {
        eprintln!("XMATR_TEST_DATABASE_URL unset; skipping certgen e2e");
        return;
    };

    // 1. Issue a full set of artifacts with the tool: CA, server cert, and a
    //    node identity + node cert whose CN is the 84-char node_id.
    let out = temp_dir();
    let artifacts = xmatr_certgen::generate(&out, None).expect("certgen generate");
    assert_eq!(artifacts.node_id.len(), "node-ed25519-pubkey-".len() + 64);

    // 2. Load the node identity key (PKCS#8 DER) exactly as xmatr-node does,
    //    re-derive node_id from its public key, and assert it matches the cert
    //    CN the tool issued.
    let identity_der = std::fs::read(&artifacts.node_identity_path).expect("read identity key");
    let kp = Ed25519KeyPair::from_pkcs8(&identity_der).expect("parse identity key");
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(kp.public_key().as_ref());
    let derived_node_id = xmatr_protocol::identity::node_id_from_pubkey(&pubkey);
    assert_eq!(
        derived_node_id, artifacts.node_id,
        "node_id must derive from identity key"
    );

    let ca_pem = std::fs::read(&artifacts.ca_cert_path).expect("read ca");
    let server_cert_pem = std::fs::read(&artifacts.server_cert_path).expect("read server cert");
    let server_key_pem = std::fs::read(&artifacts.server_key_path).expect("read server key");
    let node_cert_pem = std::fs::read(&artifacts.node_cert_path).expect("read node cert");
    let node_key_pem = std::fs::read(&artifacts.node_key_path).expect("read node key");

    // Parse the node cert the way the control plane does, to read the binding
    // fields the registration must declare.
    let node_der = &xmatr_protocol::cert::read_certs(&node_cert_pem).expect("parse node pem")[0];
    let peer = xmatr_protocol::cert::PeerCert::from_der(node_der).expect("parse node cert");
    assert_eq!(peer.common_name.as_deref(), Some(derived_node_id.as_str()));
    assert!(peer.client_auth);

    // 3. Spin up the mTLS channel backed by a throwaway Postgres schema.
    let db = common::TestDb::new(&base_url).await;
    tls::install_default_provider();
    let server_cfg = tls::build_server_config(&ca_pem, &server_cert_pem, &server_key_pem, true)
        .expect("server config");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry = NodeRegistry::new();
    let channel_registry = registry.clone();
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
    let pool = db.pool.clone();
    tokio::spawn(async move {
        let _ = node_channel::run(
            listener,
            server_cfg,
            channel_registry,
            Some(pool),
            shutdown_rx,
        )
        .await;
    });
    wait_until(Duration::from_secs(2), || async move {
        tokio::net::TcpStream::connect(addr).await.is_ok()
    })
    .await;

    // 4. Build a signed NODE_REGISTER from the tool-generated identity + cert.
    let mut reg = NodeRegister {
        node_id: derived_node_id.clone(),
        node_version: "0.1.0".into(),
        hostname: "certgen-e2e".into(),
        os: None,
        hardware_capabilities: None,
        supported_templates: vec![],
        heartbeat_interval_seconds: 30,
        cert_fingerprint: xmatr_protocol::cert::cert_fingerprint_sha256(node_der),
        cert_serial: peer.serial_hex.clone(),
        signature: String::new(),
    };
    reg.signature = B64.encode(kp.sign(&reg.signing_payload()).as_ref());
    let msg = Message::new(MessageBody::NodeRegister(Box::new(reg)));

    // 5. Connect over mTLS presenting the tool-issued node cert and register.
    let client_cfg =
        tls::build_client_config(&ca_pem, &node_cert_pem, &node_key_pem).expect("client config");
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut stream = connector.connect(name, tcp).await.expect("tls handshake");
    let mut line = serde_json::to_string(&msg).expect("serialize");
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .expect("write register");

    // 6. The node must be registered and online, with the tool-derived node_id.
    wait_until(Duration::from_secs(3), || {
        let registry = registry.clone();
        async move {
            let nodes = registry.list().await;
            nodes.len() == 1 && nodes[0].online
        }
    })
    .await;
    let nodes = registry.list().await;
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        nodes[0].id, derived_node_id,
        "registered node_id must match cert CN"
    );

    let _ = shutdown_tx.send(());
    db.teardown().await;
    std::fs::remove_dir_all(&out).ok();
}
