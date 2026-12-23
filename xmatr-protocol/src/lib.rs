//! Shared wire protocol and identity contract between the XMATR control plane
//! and `xmatr-node` (the shared wire-protocol contract).
//!
//! Both sides depend on this crate so the message schema, node-id encoding and
//! mTLS cert parsing stay in lockstep.

pub mod cert;
pub mod error;
pub mod identity;
pub mod protocol;
