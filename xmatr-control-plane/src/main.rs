use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use xmatr_control_plane::config::Config;
use xmatr_control_plane::error::{Error, Result};
use xmatr_control_plane::queue::{MemoryTaskQueue, RedisTaskQueue, TaskQueue};
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::scheduler::Scheduler;
use xmatr_control_plane::state::AppState;
use xmatr_control_plane::{api, db, node_channel, tls};

fn build_tls(cfg: &Config) -> Result<Arc<rustls::ServerConfig>> {
    let ca = cfg
        .ca_cert
        .as_ref()
        .ok_or_else(|| Error::Config("XMATR_CA_CERT is required".into()))?;
    let cert = cfg
        .server_cert
        .as_ref()
        .ok_or_else(|| Error::Config("XMATR_SERVER_CERT is required".into()))?;
    let key = cfg
        .server_key
        .as_ref()
        .ok_or_else(|| Error::Config("XMATR_SERVER_KEY is required".into()))?;
    tls::build_server_config(
        &std::fs::read(ca)?,
        &std::fs::read(cert)?,
        &std::fs::read(key)?,
        cfg.require_client_cert,
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    tls::install_default_provider();

    let cfg = Config::parse();
    let registry = NodeRegistry::new();

    let (queue, queue_degraded): (Arc<dyn TaskQueue>, bool) =
        match RedisTaskQueue::connect(&cfg.redis_url, &cfg.task_queue_key).await {
            Ok(q) => {
                info!("redis task queue connected");
                (Arc::new(q), false)
            }
            Err(e) => {
                if cfg.allow_queue_fallback {
                    error!(
                        error = %e,
                        "redis unavailable; falling back to in-memory queue (degraded)"
                    );
                    (Arc::new(MemoryTaskQueue::new()), true)
                } else {
                    return Err(Error::Config(format!(
                        "redis unavailable at {} and XMATR_ALLOW_QUEUE_FALLBACK is not set",
                        cfg.redis_url
                    )));
                }
            }
        };

    let db = match &cfg.database_url {
        Some(url) => match db::connect_pool(url).await {
            Ok(pool) => {
                info!("postgres pool connected");
                // Fail-fast on a migration error (checksum mismatch / DDL
                // error): the schema would be inconsistent, so continuing with
                // db=None would silently accept tasks that can never be
                // persisted. A *connection* failure (DB temporarily unreachable)
                // is different and degrades gracefully in the arm below.
                db::run_migrations(&pool).await.map_err(|e| {
                    // Do not include `url` in the message: DATABASE_URL carries
                    // the database password and would be written to stderr/logs.
                    Error::Config(format!(
                        "schema migration failed: {e}; refusing to start with an \
                         inconsistent schema (reset _sqlx_migrations or rebuild the database, then restart)"
                    ))
                })?;
                info!("schema migrations applied");
                Some(pool)
            }
            Err(e) => {
                error!(error = %e, "postgres unavailable; db-backed features disabled");
                None
            }
        },
        None => None,
    };

    let templates = xmatr_templates::TemplateCatalog::from_env_or_default();
    info!(
        templates = ?templates.ids(),
        "template catalog loaded (trusted publishers from XMATR_TEMPLATE_PUBLISHER_KEYS or dev default)"
    );
    let state = AppState {
        queue: queue.clone(),
        registry: registry.clone(),
        db,
        templates,
        queue_degraded,
    };

    let (shutdown_tx, _) = broadcast::channel::<()>(1);
    {
        let trigger = shutdown_tx.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = trigger.send(());
        });
    }

    let tls_config = build_tls(&cfg)?;

    // B3 fail-closed: the mTLS node channel must verify nodes.revoked_at before
    // admitting a registration. Without a DB that check cannot run, so 8091 is
    // not started at all when PostgreSQL is unavailable — the API still serves
    // health/readiness, but no node can register until the DB is back and the
    // process is restarted. (handle_connection independently rejects if db is
    // None, as defense in depth.)
    if let Some(nc_db) = state.db.clone() {
        let nc_registry = registry.clone();
        let nc_shutdown = shutdown_tx.subscribe();
        let nc_listener = TcpListener::bind(&cfg.node_channel_addr).await?;
        tokio::spawn(async move {
            if let Err(e) = node_channel::run(
                nc_listener,
                tls_config,
                nc_registry,
                Some(nc_db),
                nc_shutdown,
            )
            .await
            {
                error!(error = %e, "node channel exited");
            }
        });
    } else {
        error!("node channel (8091) not started: PostgreSQL unavailable; revocation checks cannot run (fail-closed). Fix DATABASE_URL and restart.");
    }

    let sched = Scheduler::new(queue, registry.clone());
    let sched_shutdown = shutdown_tx.subscribe();
    tokio::spawn(async move {
        if let Err(e) = sched.run(sched_shutdown).await {
            error!(error = %e, "scheduler exited");
        }
    });

    let api_listener = TcpListener::bind(&cfg.api_addr).await?;
    info!(addr = %cfg.api_addr, "api listening");
    let mut api_shutdown = shutdown_tx.subscribe();
    axum::serve(api_listener, api::router(state))
        .with_graceful_shutdown(async move {
            let _ = api_shutdown.recv().await;
        })
        .await?;

    Ok(())
}
