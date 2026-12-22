use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::error::Result;
use crate::protocol::{LeaseAssign, Message, MessageBody};
use crate::queue::TaskQueue;
use crate::registry::NodeRegistry;

/// Short backoff when there are tasks but no online node, so the scheduler
/// does not tight-loop requeue/pop against Redis/CPU (S2).
const NO_NODE_BACKOFF: Duration = Duration::from_millis(200);

/// Scheduling loop. Pops a task id from the queue, selects an online node, and
/// delivers a LEASE_ASSIGN over that node's mTLS channel. Task state
/// persistence (PostgreSQL outbox) arrives in WP-2; WP-1 proves the loop,
/// queue drain and node assignment end to end.
pub struct Scheduler {
    queue: Arc<dyn TaskQueue>,
    registry: NodeRegistry,
}

impl Scheduler {
    pub fn new(queue: Arc<dyn TaskQueue>, registry: NodeRegistry) -> Self {
        Self { queue, registry }
    }

    pub async fn run(&self, mut shutdown: broadcast::Receiver<()>) -> Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.recv() => return Ok(()),
                res = self.tick() => {
                    if let Err(e) = res {
                        warn!(error = %e, "scheduler tick failed");
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }

    /// One scheduling pass. Returns the node id a lease was assigned to, or
    /// `None` when no node was available (the task is requeued).
    pub async fn tick(&self) -> Result<Option<String>> {
        let task_id = self.queue.pop().await?;
        let Some(node_id) = self.registry.pick_for(&task_id).await else {
            warn!(task_id, "no online node available; requeue");
            self.queue.push(&task_id).await?;
            tokio::time::sleep(NO_NODE_BACKOFF).await;
            return Ok(None);
        };
        let lease = LeaseAssign::new(&task_id, &node_id);
        let msg = Message::new(MessageBody::LeaseAssign(Box::new(lease)));
        if self.registry.send(&node_id, msg).await {
            info!(task_id, node_id, "lease assigned");
            Ok(Some(node_id))
        } else {
            warn!(task_id, node_id, "node channel gone; requeue");
            self.queue.push(&task_id).await?;
            Ok(None)
        }
    }
}
