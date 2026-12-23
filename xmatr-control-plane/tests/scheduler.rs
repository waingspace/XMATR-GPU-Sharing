use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use xmatr_control_plane::protocol::{Message, MessageBody, NodeRegister};
use xmatr_control_plane::queue::{MemoryTaskQueue, TaskQueue};
use xmatr_control_plane::registry::NodeRegistry;
use xmatr_control_plane::scheduler::Scheduler;

async fn register_dummy(
    registry: &NodeRegistry,
    node_id: &str,
) -> mpsc::UnboundedReceiver<Message> {
    let (tx, rx) = mpsc::unbounded_channel::<Message>();
    registry
        .register(
            NodeRegister {
                node_id: node_id.to_string(),
                node_version: "0.1.0".into(),
                hostname: node_id.to_string(),
                os: None,
                hardware_capabilities: None,
                supported_templates: vec!["gpu.benchmark.v1".into()],
                heartbeat_interval_seconds: 30,
                cert_fingerprint: "sha256:abc".into(),
                cert_serial: "1".into(),
                signature: "dummy".into(),
            },
            tx,
        )
        .await
        .unwrap();
    rx
}

#[tokio::test]
async fn scheduler_pops_task_and_assigns_node() {
    let queue: Arc<dyn TaskQueue> = Arc::new(MemoryTaskQueue::new());
    let registry = NodeRegistry::new();
    let mut node_rx = register_dummy(&registry, "node-1").await;

    let scheduler = Scheduler::new(queue.clone(), registry.clone());

    queue.push("task-001").await.unwrap();

    let assigned = tokio::time::timeout(Duration::from_secs(2), scheduler.tick())
        .await
        .expect("scheduler tick must complete")
        .expect("tick must succeed");
    assert_eq!(assigned.as_deref(), Some("node-1"));

    let msg = tokio::time::timeout(Duration::from_secs(2), node_rx.recv())
        .await
        .expect("node must receive the lease")
        .expect("channel open");
    match msg.body {
        MessageBody::LeaseAssign(lease) => {
            assert_eq!(lease.task_id, "task-001");
            assert!(!lease.attempt_id.is_empty());
            assert!(!lease.lease_token.is_empty());
        }
        other => panic!("expected LEASE_ASSIGN, got {other:?}"),
    }
}

#[tokio::test]
async fn scheduler_requeues_when_no_node_online() {
    let queue: Arc<dyn TaskQueue> = Arc::new(MemoryTaskQueue::new());
    let registry = NodeRegistry::new();
    // No nodes registered.
    let scheduler = Scheduler::new(queue.clone(), registry);

    queue.push("task-orphan").await.unwrap();
    let assigned = scheduler.tick().await.unwrap();
    assert!(assigned.is_none(), "no node → no assignment");

    // Task must be back in the queue for a later attempt.
    let requeued = queue.pop().await.unwrap();
    assert_eq!(requeued, "task-orphan");
}

/// A node can be registered (and therefore picked) while its outbound channel
/// is already gone — e.g. the connection dropped before `mark_offline` ran.
/// `tick` must detect the failed send and requeue the task instead of losing
/// it (the "node channel gone; requeue" branch in `scheduler.rs`).
#[tokio::test]
async fn scheduler_requeues_when_node_channel_is_gone() {
    let queue: Arc<dyn TaskQueue> = Arc::new(MemoryTaskQueue::new());
    let registry = NodeRegistry::new();
    let node_rx = register_dummy(&registry, "node-1").await;
    // Drop the receiver: the registry still lists the node online, so
    // `pick_for` selects it, but `registry.send` must fail.
    drop(node_rx);

    // S1: pin the precondition — node-1 is still picked, so this exercises the
    // dead-channel requeue branch rather than the no-node branch. If pick_for
    // ever returned None for a dead-but-listed channel, this test would silently
    // stop covering the target branch.
    assert_eq!(
        registry.pick_for("task-001").await.as_deref(),
        Some("node-1")
    );

    let scheduler = Scheduler::new(queue.clone(), registry);
    queue.push("task-001").await.unwrap();

    let assigned = scheduler.tick().await.unwrap();
    assert!(assigned.is_none(), "dead channel → no assignment");

    // Task must be back in the queue for a later attempt.
    let requeued = queue.pop().await.unwrap();
    assert_eq!(requeued, "task-001");
}
