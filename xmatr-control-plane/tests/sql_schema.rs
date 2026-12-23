//! WP-2 regression suite for the core schema migration. Covers:
//!   - the eight P0 tables are created;
//!   - the migration is idempotent under both a raw `psql -f`-style re-run and
//!     a repeated `db::run_migrations` (the real boot path);
//!   - `uq_attempts_single_active` blocks a second active attempt for a task,
//!     including when the in-flight attempt is in `VERIFYING`;
//!   - terminal attempts do not block a fresh lease.
//!
//! Skipped automatically when `XMATR_TEST_DATABASE_URL` is unset (CI provisions
//! a Postgres service; locally point it at a throwaway database). Each test
//! uses an isolated schema that is dropped on exit.

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::{Executor, PgPool};
use xmatr_control_plane::db;

use common::TestDb;

const CORE_TABLES: &[&str] = &[
    "organizations",
    "users",
    "nodes",
    "tasks",
    "task_attempts",
    "outbox_events",
    "audit_events",
    "usage_records",
];

/// Statuses considered "active" by `uq_attempts_single_active` (matches the
/// partial index predicate in the migration).
const ACTIVE_STATUSES: &[&str] = &["LEASED", "PREPARING", "RUNNING", "UPLOADING", "VERIFYING"];
const TERMINAL_STATUSES: &[&str] = &["SUCCEEDED", "FAILED_PERMANENT", "CANCELLED"];

fn db_url() -> Option<String> {
    std::env::var("XMATR_TEST_DATABASE_URL").ok()
}

fn skip() {
    eprintln!("XMATR_TEST_DATABASE_URL not set; skipping SQL schema regression test");
}

async fn count_core_tables(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_name = ANY($1)",
    )
    .bind(CORE_TABLES)
    .fetch_one(pool)
    .await
    .expect("count core tables")
}

/// Insert the prerequisite org -> user -> task rows and return the new task id.
/// Uses a unique org name per call so it is safe to invoke repeatedly within one
/// schema (the partial-unique tests seed several tasks).
static SEED_SEQ: AtomicU64 = AtomicU64::new(0);

async fn seed_task(pool: &PgPool) -> String {
    let seq = SEED_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!("sql-schema-test-{seq}");
    sqlx::query("INSERT INTO organizations (name) VALUES ($1)")
        .bind(&name)
        .execute(pool)
        .await
        .expect("insert org");
    let user_id: String = sqlx::query_scalar(
        "INSERT INTO users (organization_id, username) \
         SELECT id, 'tester' FROM organizations WHERE name = $1 \
         RETURNING id::text",
    )
    .bind(&name)
    .fetch_one(pool)
    .await
    .expect("insert user");
    let task_id: String = sqlx::query_scalar(
        "INSERT INTO tasks (organization_id, submitter_user_id, template_id, template_version, \
         template_digest, idempotency_key) \
         SELECT id, $2::uuid, 'tmpl', 'v1', 'digest', 'idem' FROM organizations \
         WHERE name = $1 RETURNING id::text",
    )
    .bind(&name)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("insert task");
    task_id
}

fn insert_attempt_sql(attempt_number: i32, status: &str) -> String {
    format!(
        "INSERT INTO task_attempts (task_id, attempt_number, lease_token, lease_expires_at, status) \
         VALUES ($1::uuid, {attempt_number}, 'tok', now() + interval '1 minute', '{status}')"
    )
}

fn is_unique_violation(res: &Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> bool {
    match res {
        Err(sqlx::Error::Database(db_err)) => db_err.code().as_deref() == Some("23505"),
        _ => false,
    }
}

/// The eight P0 tables exist after the migration is applied.
#[tokio::test]
async fn migration_creates_all_eight_core_tables() {
    let Some(url) = db_url() else {
        skip();
        return;
    };
    let db = TestDb::new(&url).await;
    let n = count_core_tables(&db.pool).await;
    assert_eq!(
        n,
        CORE_TABLES.len() as i64,
        "all eight core tables must exist after migration"
    );
    db.teardown().await;
}

/// Re-applying the raw migration SQL is a no-op: no error and the table count
/// is unchanged (every object is `IF NOT EXISTS`).
#[tokio::test]
async fn migration_is_idempotent_under_raw_rerun() {
    let Some(url) = db_url() else {
        skip();
        return;
    };
    let db = TestDb::new(&url).await;
    let before = count_core_tables(&db.pool).await;
    assert_eq!(before, CORE_TABLES.len() as i64);

    (&*db.pool)
        .execute(common::MIGRATION_SQL)
        .await
        .expect("re-applying migration SQL must succeed");

    let after = count_core_tables(&db.pool).await;
    assert_eq!(after, before, "re-run must not create or drop tables");
    db.teardown().await;
}

/// A throwaway schema with no migration applied yet, to exercise the real boot
/// path (`db::run_migrations`) from a clean slate.
struct CleanSchema {
    pool: Arc<PgPool>,
    base: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(1_000_000);

impl CleanSchema {
    async fn new(base_url: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SCHEMA_SEQ.fetch_add(1, Ordering::Relaxed);
        let schema = format!("xmatr_clean_{nanos}_{seq}");
        let base = PgPool::connect(base_url).await.expect("connect base db");
        sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
            .execute(&base)
            .await
            .expect("create clean schema");
        let value = format!("-c search_path={schema}");
        let encoded = value.replace(' ', "%20").replace('=', "%3D");
        let sep = if base_url.contains('?') { '&' } else { '?' };
        let schema_url = format!("{base_url}{sep}options={encoded}");
        let pool = Arc::new(
            PgPool::connect(&schema_url)
                .await
                .expect("connect clean schema"),
        );
        Self { pool, base, schema }
    }

    async fn teardown(self) {
        sqlx::query(&format!(
            "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
            self.schema
        ))
        .execute(&self.base)
        .await
        .expect("drop clean schema");
        self.base.close().await;
    }
}

/// `db::run_migrations` applies cleanly on an empty schema and is a no-op on a
/// second call — the control plane calls it on every boot.
#[tokio::test]
async fn run_migrations_is_idempotent_on_repeated_boot() {
    let Some(url) = db_url() else {
        skip();
        return;
    };
    let clean = CleanSchema::new(&url).await;

    db::run_migrations(&clean.pool)
        .await
        .expect("first run_migrations must apply the schema");
    assert_eq!(
        count_core_tables(&clean.pool).await,
        CORE_TABLES.len() as i64
    );

    // Second boot: sqlx sees the version already applied and skips it.
    db::run_migrations(&clean.pool)
        .await
        .expect("second run_migrations must be a no-op");
    assert_eq!(
        count_core_tables(&clean.pool).await,
        CORE_TABLES.len() as i64
    );

    clean.teardown().await;
}

/// Any active status — including `VERIFYING` — must block a new `LEASED`
/// attempt for the same task via `uq_attempts_single_active`.
#[tokio::test]
async fn active_attempt_blocks_second_lease_including_verifying() {
    let Some(url) = db_url() else {
        skip();
        return;
    };
    let db = TestDb::new(&url).await;
    let pool = &*db.pool;

    for in_flight in ACTIVE_STATUSES {
        let task_id = seed_task(pool).await;

        let first = sqlx::query(&insert_attempt_sql(1, in_flight))
            .bind(&task_id)
            .execute(pool)
            .await;
        assert!(
            first.is_ok(),
            "first {in_flight} attempt must insert: {first:?}"
        );

        let second = sqlx::query(&insert_attempt_sql(2, "LEASED"))
            .bind(&task_id)
            .execute(pool)
            .await;
        assert!(
            is_unique_violation(&second),
            "a {in_flight} attempt must block a second LEASED with a unique violation, got {second:?}"
        );
    }
    db.teardown().await;
}

/// Two concurrent raced inserts of active attempts for the same task must leave
/// exactly one winner — the partial unique index serializes the lease.
#[tokio::test]
async fn concurrent_active_attempts_have_exactly_one_winner() {
    let Some(url) = db_url() else {
        skip();
        return;
    };
    let db = TestDb::new(&url).await;
    let pool_a = db.pool.clone();
    let pool_b = db.pool.clone();
    let task_id = seed_task(&db.pool).await;
    let task_a = task_id.clone();
    let task_b = task_id;

    let (res_a, res_b) = tokio::join!(
        tokio::spawn(async move {
            sqlx::query(&insert_attempt_sql(1, "LEASED"))
                .bind(&task_a)
                .execute(&*pool_a)
                .await
        }),
        tokio::spawn(async move {
            sqlx::query(&insert_attempt_sql(2, "LEASED"))
                .bind(&task_b)
                .execute(&*pool_b)
                .await
        }),
    );
    let res_a = res_a.expect("task a panicked");
    let res_b = res_b.expect("task b panicked");

    let a_ok = res_a.is_ok();
    let b_ok = res_b.is_ok();
    assert_eq!(
        a_ok as u8 + b_ok as u8,
        1,
        "exactly one concurrent active attempt must win; a_ok={a_ok} b_ok={b_ok} (a={res_a:?} b={res_b:?})"
    );
    let loser = if a_ok { &res_b } else { &res_a };
    assert!(
        is_unique_violation(loser),
        "the losing concurrent attempt must fail with a unique violation, got {loser:?}"
    );
    db.teardown().await;
}

/// Terminal attempts are outside the partial index predicate, so a task may
/// have many finished attempts and still take a fresh lease.
#[tokio::test]
async fn terminal_attempts_do_not_block_a_new_lease() {
    let Some(url) = db_url() else {
        skip();
        return;
    };
    let db = TestDb::new(&url).await;
    let pool = &*db.pool;
    let task_id = seed_task(pool).await;

    for (i, status) in TERMINAL_STATUSES.iter().enumerate() {
        let n = (i + 1) as i32;
        let res = sqlx::query(&insert_attempt_sql(n, status))
            .bind(&task_id)
            .execute(pool)
            .await;
        assert!(
            res.is_ok(),
            "terminal {status} attempt must insert: {res:?}"
        );
    }

    let lease = sqlx::query(&insert_attempt_sql(10, "LEASED"))
        .bind(&task_id)
        .execute(pool)
        .await;
    assert!(
        lease.is_ok(),
        "a new LEASED must succeed after terminal attempts: {lease:?}"
    );
    db.teardown().await;
}
