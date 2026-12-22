pub mod api;
pub mod config;
pub mod db;
pub mod error;
pub mod node_channel;
pub mod nodes;
pub mod queue;
pub mod registry;
pub mod scheduler;
pub mod state;
pub mod tls;

// Shared wire protocol, node identity, and cert utilities live in
// `xmatr-protocol` so `xmatr-node` can depend on the exact same contract
// without pulling in the control plane's server-only crates.
pub use xmatr_protocol::{identity, protocol};
