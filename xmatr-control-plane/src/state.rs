use std::sync::Arc;

use sqlx::PgPool;

use crate::queue::TaskQueue;
use crate::registry::NodeRegistry;

#[derive(Clone)]
pub struct AppState {
    pub queue: Arc<dyn TaskQueue>,
    pub registry: NodeRegistry,
    pub db: Option<Arc<PgPool>>,
}
