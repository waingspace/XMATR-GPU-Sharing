use std::sync::Arc;

use sqlx::postgres::PgPoolOptions;

use crate::error::{Error, Result};

/// Build a PostgreSQL connection pool.
pub async fn connect_pool(database_url: &str) -> Result<Arc<sqlx::PgPool>> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(database_url)
        .await
        .map_err(|e| Error::Db(e.to_string()))?;
    Ok(Arc::new(pool))
}

/// Apply pending schema migrations from `infra/migrations/`. Migrations are
/// idempotent (each object is `IF NOT EXISTS`) and sqlx records applied
/// versions in `_sqlx_migrations`, so calling this on every boot is safe.
pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<()> {
    sqlx::migrate!("../infra/migrations")
        .run(pool)
        .await
        .map_err(|e| Error::Db(e.to_string()))?;
    Ok(())
}

pub async fn ping(pool: &sqlx::PgPool) -> Result<()> {
    sqlx::query("SELECT 1")
        .execute(pool)
        .await
        .map_err(|e| Error::Db(e.to_string()))?;
    Ok(())
}
