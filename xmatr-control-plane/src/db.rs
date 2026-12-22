use std::sync::Arc;

use sqlx::postgres::PgPoolOptions;

use crate::error::{Error, Result};

/// Build a PostgreSQL connection pool. Schema migrations are delivered by
/// WP-2; WP-1 only requires a live pool reachable from `/health/ready`.
pub async fn connect_pool(database_url: &str) -> Result<Arc<sqlx::PgPool>> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(database_url)
        .await
        .map_err(|e| Error::Db(e.to_string()))?;
    Ok(Arc::new(pool))
}

pub async fn ping(pool: &sqlx::PgPool) -> Result<()> {
    sqlx::query("SELECT 1")
        .execute(pool)
        .await
        .map_err(|e| Error::Db(e.to_string()))?;
    Ok(())
}
