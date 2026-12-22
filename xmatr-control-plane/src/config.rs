use std::path::PathBuf;

use clap::Parser;

/// XMATR control plane: Task API (8090) + mTLS node channel (8091) + Scheduler.
#[derive(Parser, Clone, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Config {
    /// Address for the public HTTP API.
    #[arg(long, env = "XMATR_API_ADDR", default_value = "0.0.0.0:8090")]
    pub api_addr: String,

    /// Address for the mTLS node control channel.
    #[arg(long, env = "XMATR_NODE_CHANNEL_ADDR", default_value = "0.0.0.0:8091")]
    pub node_channel_addr: String,

    /// PostgreSQL connection string. When unset the control plane starts with
    /// the data plane disabled (DB-backed persistence arrives in WP-2).
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: Option<String>,

    /// Redis connection string backing the task queue.
    #[arg(long, env = "REDIS_URL", default_value = "redis://127.0.0.1:6379")]
    pub redis_url: String,

    /// PEM CA certificate that signs node client certificates (8091 mTLS).
    #[arg(long, env = "XMATR_CA_CERT")]
    pub ca_cert: Option<PathBuf>,

    /// PEM server certificate for the 8091 listener.
    #[arg(long, env = "XMATR_SERVER_CERT")]
    pub server_cert: Option<PathBuf>,

    /// PEM private key for the 8091 server certificate.
    #[arg(long, env = "XMATR_SERVER_KEY")]
    pub server_key: Option<PathBuf>,

    /// Reject 8091 connections that do not present a valid client certificate.
    #[arg(long, env = "XMATR_REQUIRE_CLIENT_CERT", default_value = "true")]
    pub require_client_cert: bool,

    /// When Redis is unreachable, fall back to an in-memory queue instead of
    /// failing startup. Defaults to false: the degraded (non-durable,
    /// non-shared) queue is opt-in and surfaced in `/health/ready` (S9).
    #[arg(long, env = "XMATR_ALLOW_QUEUE_FALLBACK", default_value = "false")]
    pub allow_queue_fallback: bool,

    /// Redis list key the scheduler pops task ids from.
    #[arg(long, env = "XMATR_TASK_QUEUE_KEY", default_value = "xmatr:task:queue")]
    pub task_queue_key: String,
}
