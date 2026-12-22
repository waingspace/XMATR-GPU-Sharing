use std::sync::Arc;

use sqlx::PgPool;
use xmatr_templates::TemplateCatalog;

use crate::queue::TaskQueue;
use crate::registry::NodeRegistry;

#[derive(Clone)]
pub struct AppState {
    pub queue: Arc<dyn TaskQueue>,
    pub registry: NodeRegistry,
    pub db: Option<Arc<PgPool>>,
    /// Signed template catalog: every submission's `template_id` is validated
    /// against it (must exist + signature verify + trusted publisher).
    pub templates: Arc<TemplateCatalog>,
    /// True when Redis was unreachable at startup and the in-memory queue
    /// fallback was explicitly enabled (S9). Surfaces in `/health/ready`.
    pub queue_degraded: bool,
}
