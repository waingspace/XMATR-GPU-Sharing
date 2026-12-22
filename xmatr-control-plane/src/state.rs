use std::sync::Arc;

use sqlx::PgPool;

use crate::queue::TaskQueue;
use crate::registry::NodeRegistry;

#[derive(Clone)]
pub struct AppState {
    pub queue: Arc<dyn TaskQueue>,
    pub registry: NodeRegistry,
    pub db: Option<Arc<PgPool>>,
    /// True when Redis was unreachable at startup and the in-memory queue
    /// fallback was explicitly enabled (S9). Surfaces in `/health/ready`.
    pub queue_degraded: bool,
}
