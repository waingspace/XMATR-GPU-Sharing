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
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::tls;

use common::{connect_mtls, make_certs, read_message, register_message, write_message};

const MIGRATION_SQL: &str =
    include_str!("../../infra/migrations/20261222000000_p0_core_schema.sql");

#[derive(sqlx::FromRow, Debug)]
struct NodeRow {
    id: String,
    hostname: String,
    cert_fingerprint: String,
    cert_serial: String,
    cert_not_after: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    health_status: String,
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
             revoked_at, health_status FROM nodes WHERE id = $1",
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

#[tokio::test]
async fn registration_persists_cert_binding_to_nodes_table() {
    let Some(base_url) = test_database_url() else {
        eprintln!("XMATR_TEST_DATABASE_URL not set; skipping node-registration DB test");
        return;
    };

    let schema = unique_schema();
    // Create the throwaway schema on the base connection (default search_path).
    let base_pool = PgPool::connect(&base_url).await.expect("connect base db");
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&base_pool)
        .await
        .expect("create test schema");

    // Pool scoped to the throwaway schema.
    let pool = Arc::new(
        PgPool::connect(&url_with_schema(&base_url, &schema))
            .await
            .expect("connect test schema"),
    );

    // Apply the core migration inside the throwaway schema. The script is sent
    // as one batch (simple query protocol) so comments containing semicolons do
    // not fragment the statements.
    use sqlx::Executor;
    (&*pool)
        .execute(MIGRATION_SQL)
        .await
        .expect("apply core migration");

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
    // Drain the server-side registration ACK (if any) so the channel stays open
    // long enough for the async DB write to land.
    let _ = tokio::time::timeout(Duration::from_millis(500), read_message(&mut stream)).await;

    let row = wait_for_row(&pool, &certs.identity.node_id).await;

    // Identity binding: the stored node_id embeds the ed25519 public key, and
    // the cert fields match the certificate the node actually presented.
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

    // UPSERT idempotency: a second registration from the same identity must
    // refresh the row, not create a duplicate, and keep revoked_at NULL.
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

    // Cleanup the throwaway schema.
    sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&base_pool)
        .await
        .expect("drop test schema");
    base_pool.close().await;
}
