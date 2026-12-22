//! WP-3 integration: a node that passes the full B1 identity-binding checks
//! must persist a row in `nodes` with the cert binding fields
//! (`cert_fingerprint` / `cert_serial` / `cert_not_after`, `revoked_at` NULL),
//! and the stored `node_id` must embed the ed25519 public key the control plane
//! verified the registration signature with.
//!
//! Skipped automatically when `XMATR_TEST_DATABASE_URL` is unset (CI without a
//! Postgres). When set, the test creates an isolated throwaway schema so it
//! never touches real data, and drops it on exit.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use xmatr_control_plane::identity;
use xmatr_control_plane::node_channel;
use xmatr_control_plane::protocol::{Heartbeat, Message, MessageBody};
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::tls;

use common::{connect_mtls, make_certs, read_message, register_message, write_message};

const MIGRATION_SQL: &str =
    include_str!("../../infra/migrations/20261222000000_p0_core_schema.sql");

#[derive(sqlx::FromRow, Debug, Clone)]
struct NodeRow {
    id: String,
    hostname: String,
    cert_fingerprint: String,
    cert_serial: String,
    cert_not_after: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    health_status: String,
    last_heartbeat: Option<DateTime<Utc>>,
}

fn test_database_url() -> Option<String> {
    std::env::var("XMATR_TEST_DATABASE_URL").ok()
}

fn unique_schema() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("xmatr_test_{nanos}")
}

/// Build a connection URL whose `search_path` points at `schema`, so every
/// pooled connection lands in the throwaway schema.
fn url_with_schema(base: &str, schema: &str) -> String {
    // options value: `-c search_path=<schema>`, percent-encoded for the URL.
    let value = format!("-c search_path={schema}");
    let encoded = value.replace(' ', "%20").replace('=', "%3D");
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}options={encoded}")
}

/// A throwaway database: a fresh schema with the core migration applied. Calls
/// `teardown` to drop the schema when done.
struct TestDb {
    pool: Arc<PgPool>,
    base: PgPool,
    schema: String,
}

impl TestDb {
    async fn new(base_url: &str) -> Self {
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
        // Apply the core migration as one batch (simple query protocol) so
        // comments containing semicolons do not fragment the statements.
        use sqlx::Executor;
        (&*pool)
            .execute(MIGRATION_SQL)
            .await
            .expect("apply core migration");
        Self { pool, base, schema }
    }

    async fn teardown(self) {
        sqlx::query(&format!(
            "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
            self.schema
        ))
        .execute(&self.base)
        .await
        .expect("drop test schema");
        self.base.close().await;
    }
}

async fn spawn_channel(
    certs: &common::TestCerts,
    db: Arc<PgPool>,
) -> (std::net::SocketAddr, broadcast::Sender<()>) {
    tls::install_default_provider();
    let tls_config = tls::build_server_config(
        certs.ca_pem.as_bytes(),
        certs.server_cert_pem.as_bytes(),
        certs.server_key_pem.as_bytes(),
        true,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
    tokio::spawn(async move {
        let _ = node_channel::run(
            listener,
            tls_config,
            NodeRegistry::new(),
            Some(db),
            shutdown_rx,
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    (addr, shutdown_tx)
}

async fn wait_for_row(pool: &PgPool, node_id: &str) -> NodeRow {
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if let Ok(row) = sqlx::query_as::<_, NodeRow>(
            "SELECT id, hostname, cert_fingerprint, cert_serial, cert_not_after, \
             revoked_at, health_status, last_heartbeat FROM nodes WHERE id = $1",
        )
        .bind(node_id)
        .fetch_one(pool)
        .await
        {
            return row;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("node row for {node_id} never appeared in nodes table");
}

async fn fetch_row(pool: &PgPool, node_id: &str) -> Option<NodeRow> {
    sqlx::query_as::<_, NodeRow>(
        "SELECT id, hostname, cert_fingerprint, cert_serial, cert_not_after, \
         revoked_at, health_status, last_heartbeat FROM nodes WHERE id = $1",
    )
    .bind(node_id)
    .fetch_optional(pool)
    .await
    .expect("fetch node row")
}

#[tokio::test]
async fn registration_persists_cert_binding_to_nodes_table() {
    let Some(base_url) = test_database_url() else {
        eprintln!("XMATR_TEST_DATABASE_URL not set; skipping node-registration DB test");
        return;
    };
    let db = TestDb::new(&base_url).await;
    let pool = db.pool.clone();

    let certs = make_certs();
    let (addr, _shutdown) = spawn_channel(&certs, pool.clone()).await;

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream = connect_mtls(addr, client_cfg.clone()).await;
    write_message(&mut stream, &register_message(&certs)).await;
    let _ = tokio::time::timeout(Duration::from_millis(500), read_message(&mut stream)).await;

    let row = wait_for_row(&pool, &certs.identity.node_id).await;

    assert_eq!(row.id, certs.identity.node_id);
    assert_eq!(row.hostname, "test-node");
    assert!(
        identity::pubkey_from_node_id(&row.id).is_some(),
        "node_id must embed an ed25519 public key"
    );
    assert_eq!(
        row.cert_fingerprint, certs.client_fingerprint,
        "fingerprint"
    );
    assert_eq!(
        row.cert_serial.to_lowercase(),
        certs.client_serial_hex.to_lowercase(),
        "serial"
    );
    assert!(
        row.cert_not_after.is_some(),
        "cert_not_after must be stored"
    );
    assert!(
        row.revoked_at.is_none(),
        "revoked_at must be NULL on registration"
    );
    assert_eq!(row.health_status, "online");

    // UPSERT idempotency: a second registration refreshes the row, does not
    // duplicate it, and keeps revoked_at NULL.
    let mut stream2 = connect_mtls(addr, client_cfg).await;
    write_message(&mut stream2, &register_message(&certs)).await;
    let _ = tokio::time::timeout(Duration::from_millis(500), read_message(&mut stream2)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM nodes WHERE id = $1")
        .bind(&certs.identity.node_id)
        .fetch_one(&*pool)
        .await
        .expect("count rows");
    assert_eq!(count, 1, "re-registration must not duplicate the node row");

    let row2 = wait_for_row(&pool, &certs.identity.node_id).await;
    assert!(row2.revoked_at.is_none());

    db.teardown().await;
}

/// B-WP3-2 regression: a node that authenticated as A must not be able to mutate
/// node B's `nodes` row by sending `Heartbeat{node_id: B}`. The control plane
/// must reject the mismatched heartbeat and leave B's row untouched.
#[tokio::test]
async fn spoofed_heartbeat_for_other_node_does_not_mutate_its_row() {
    let Some(base_url) = test_database_url() else {
        eprintln!("XMATR_TEST_DATABASE_URL not set; skipping spoofed-heartbeat DB test");
        return;
    };
    let db = TestDb::new(&base_url).await;
    let pool = db.pool.clone();

    let certs = make_certs(); // identity A + its CA
    let (addr, _shutdown) = spawn_channel(&certs, pool.clone()).await;

    // Identity B with a client cert issued from the *same* CA (so the server
    // trusts it) and CN bound to B's node_id.
    let id_b = common::NodeIdentity::generate();
    let b_client = certs.issue_client(&id_b.node_id);

    // Register B over its own authenticated connection.
    let cfg_b = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        b_client.cert_pem.as_bytes(),
        b_client.key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream_b = connect_mtls(addr, cfg_b).await;
    let reg_b =
        common::signed_register_for(&id_b, &b_client.fingerprint, &b_client.serial_hex, None);
    write_message(&mut stream_b, &reg_b).await;
    let _ = tokio::time::timeout(Duration::from_millis(500), read_message(&mut stream_b)).await;
    let row_b_before = wait_for_row(&pool, &id_b.node_id).await;
    assert_eq!(row_b_before.health_status, "online");

    // Register A over its own authenticated connection.
    let cfg_a = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();
    let mut stream_a = connect_mtls(addr, cfg_a).await;
    write_message(&mut stream_a, &register_message(&certs)).await;
    let _ = tokio::time::timeout(Duration::from_millis(500), read_message(&mut stream_a)).await;
    let _row_a = wait_for_row(&pool, &certs.identity.node_id).await;

    // From A's connection, send a heartbeat that claims to be B and reports
    // unhealthy. Under the old (buggy) code this would flip B's health_status
    // to 'unhealthy'; the fix rejects it and must leave B unchanged.
    let spoof = Message::new(MessageBody::Heartbeat(Box::new(Heartbeat {
        node_id: id_b.node_id.clone(),
        healthy: false,
    })));
    write_message(&mut stream_a, &spoof).await;
    // Give the server time to process the (rejected) heartbeat and close A's
    // connection, then re-read B's row.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let row_b_after = fetch_row(&pool, &id_b.node_id)
        .await
        .expect("B row must still exist");
    assert_eq!(
        row_b_after.health_status, "online",
        "B health_status must not change from a spoofed A heartbeat"
    );
    assert_eq!(
        row_b_after.last_heartbeat, row_b_before.last_heartbeat,
        "B last_heartbeat must not be touched by a spoofed A heartbeat"
    );

    // Sanity: the spoof never created a stray row keyed on A's id for B, and A
    // is still online.
    let row_a = fetch_row(&pool, &certs.identity.node_id)
        .await
        .expect("A row must exist");
    assert_eq!(row_a.health_status, "online");

    db.teardown().await;
}

/// B3: a node whose `nodes.revoked_at` was set by an operator must be rejected on
/// re-registration (valid cert notwithstanding), and the rejection must not reset
/// `revoked_at` or flip the node back online. Real-DB only (skipped without
/// XMATR_TEST_DATABASE_URL).
#[tokio::test]
async fn revoked_node_is_rejected_on_reregistration() {
    let Some(base_url) = test_database_url() else {
        eprintln!("XMATR_TEST_DATABASE_URL not set; skipping revoked-node DB test");
        return;
    };
    let db = TestDb::new(&base_url).await;
    let pool = db.pool.clone();

    let certs = make_certs();
    let (addr, _shutdown) = spawn_channel(&certs, pool.clone()).await;

    let client_cfg = tls::build_client_config(
        certs.ca_pem.as_bytes(),
        certs.client_cert_pem.as_bytes(),
        certs.client_key_pem.as_bytes(),
    )
    .unwrap();

    // 1. Register normally -> row exists, revoked_at NULL, online.
    let mut stream = connect_mtls(addr, client_cfg.clone()).await;
    write_message(&mut stream, &register_message(&certs)).await;
    let _ = tokio::time::timeout(Duration::from_millis(500), read_message(&mut stream)).await;
    let row = wait_for_row(&pool, &certs.identity.node_id).await;
    assert!(row.revoked_at.is_none(), "fresh node must not be revoked");
    assert_eq!(row.health_status, "online");

    // 2. Operator revokes the node out-of-band.
    sqlx::query("UPDATE nodes SET revoked_at = now() WHERE id = $1")
        .bind(&certs.identity.node_id)
        .execute(&*pool)
        .await
        .expect("revoke node");

    // 3. Reconnect and re-register -> must be rejected (server drops the conn).
    let mut stream2 = connect_mtls(addr, client_cfg).await;
    write_message(&mut stream2, &register_message(&certs)).await;
    use tokio::io::AsyncReadExt;
    let mut one = [0u8; 1];
    let read_res = tokio::time::timeout(Duration::from_millis(800), stream2.read(&mut one)).await;
    let dropped = matches!(read_res, Ok(Ok(0))) || read_res.is_err();
    assert!(
        dropped,
        "revoked node re-registration must be rejected (connection dropped), got {read_res:?}"
    );

    // 4. The rejected attempt must not reset revoked_at.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = fetch_row(&pool, &certs.identity.node_id)
        .await
        .expect("node row must persist");
    assert!(
        after.revoked_at.is_some(),
        "revoked_at must remain set after a rejected re-registration"
    );

    db.teardown().await;
}
