//! XMATR node client: ed25519 node identity, mTLS registration against the
//! control plane (port 8091), lease receive, and heartbeat reporting.
//!
//! The wire protocol and identity encoding are shared with the control plane
//! via the `xmatr-protocol` crate (the shared wire-protocol contract).

pub mod cert;
pub mod client;
pub mod error;
pub mod identity;
pub mod register;
pub mod supervisor;

pub use error::{Error, Result};
