use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::error::{Error, Result};
use crate::protocol::NodeRegister;

/// Persist (or refresh) a node registration in the `nodes` table. Idempotent
/// UPSERT: a reconnect refreshes cert fields and marks the node online without
/// duplicating rows. `cert_not_after` is parsed from the peer certificate by
/// the channel and stored so expiry can be tracked (data model / registration
/// validation).
pub async fn upsert_registration(
    pool: &PgPool,
    reg: &NodeRegister,
    cert_not_after: Option<DateTime<Utc>>,
) -> Result<()> {
    // Skeleton subset: `os_family` is read from the optional `os` payload when
    // present; `capabilities_version` follows `node_version` until WP-3 models
    // the full hardware_capabilities schema.
    let os_family = reg
        .os
        .as_ref()
        .and_then(|v| v.get("family"))
        .and_then(|f| f.as_str())
        .map(|s| s.to_string());
    sqlx::query(
        r#"
        INSERT INTO nodes
            (id, hostname, node_version, os_family, capabilities_version,
             health_status, last_heartbeat, cert_fingerprint, cert_serial,
             cert_not_after, revoked_at)
        VALUES ($1, $2, $3, $4, $5, 'online', now(), $6, $7, $8, NULL)
        ON CONFLICT (id) DO UPDATE SET
            hostname = EXCLUDED.hostname,
            node_version = EXCLUDED.node_version,
            os_family = EXCLUDED.os_family,
            capabilities_version = EXCLUDED.capabilities_version,
            health_status = 'online',
            last_heartbeat = now(),
            cert_fingerprint = EXCLUDED.cert_fingerprint,
            cert_serial = EXCLUDED.cert_serial,
            cert_not_after = EXCLUDED.cert_not_after,
            updated_at = now()
            -- Note: revoked_at is intentionally NOT reset here. Only the initial
            -- INSERT sets it NULL; a reconnect must not silently un-revoke a node
            -- that an operator explicitly revoked (revocation is lifted out of
            -- band by an admin action, tracked separately).
        "#,
    )
    .bind(&reg.node_id)
    .bind(&reg.hostname)
    .bind(&reg.node_version)
    .bind(os_family.as_deref())
    .bind(&reg.node_version)
    .bind(&reg.cert_fingerprint)
    .bind(&reg.cert_serial)
    .bind(cert_not_after)
    .execute(pool)
    .await
    .map_err(|e| Error::Db(e.to_string()))?;
    Ok(())
}

/// Update a node's last heartbeat and health status in the `nodes` table.
pub async fn touch_heartbeat(pool: &PgPool, node_id: &str, healthy: bool) -> Result<()> {
    let status = if healthy { "online" } else { "unhealthy" };
    sqlx::query(
        "UPDATE nodes SET last_heartbeat = now(), health_status = $2, updated_at = now() \
         WHERE id = $1",
    )
    .bind(node_id)
    .bind(status)
    .execute(pool)
    .await
    .map_err(|e| Error::Db(e.to_string()))?;
    Ok(())
}

/// Mark a node offline when its mTLS connection drops. Only flips rows that are
/// not already offline so a racing reconnect is not taken down by a stale
/// disconnect (mirrors the in-memory S8 conn_id guard at the DB layer).
pub async fn mark_offline(pool: &PgPool, node_id: &str) -> Result<()> {
    sqlx::query(
        "UPDATE nodes SET health_status = 'offline', updated_at = now() \
         WHERE id = $1 AND health_status <> 'offline'",
    )
    .bind(node_id)
    .execute(pool)
    .await
    .map_err(|e| Error::Db(e.to_string()))?;
    Ok(())
}

/// Return a node's `revoked_at` timestamp, or `None` if the node is not revoked
/// or has no row yet. The mTLS channel calls this before admitting a
/// registration: a non-null `revoked_at` (set out-of-band by an operator) must
/// reject the node even when its certificate is valid and unexpired.
pub async fn get_revoked_at(pool: &PgPool, node_id: &str) -> Result<Option<DateTime<Utc>>> {
    let revoked: Option<Option<DateTime<Utc>>> =
        sqlx::query_scalar("SELECT revoked_at FROM nodes WHERE id = $1")
            .bind(node_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| Error::Db(e.to_string()))?;
    Ok(revoked.flatten())
}
