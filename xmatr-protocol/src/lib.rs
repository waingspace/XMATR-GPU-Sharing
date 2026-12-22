//! Shared wire protocol and identity contract between the XMATR control plane
//! and `xmatr-node` (08-模块边界协议与协作规范).
//!
//! Both sides depend on this crate so the message schema, node-id encoding and
//! mTLS cert parsing stay in lockstep.

pub mod cert;
pub mod error;
pub mod identity;
pub mod protocol;
