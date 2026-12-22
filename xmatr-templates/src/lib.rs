//! Signed task-template manifests: schema, ed25519 sign/verify, and the catalog
//! the control plane validates submissions against (07 模板目录).
//!
//! Only public artifacts live here — no scheme docs or internal parameters.

pub mod catalog;
pub mod error;
pub mod manifest;
pub mod sign;

pub use catalog::{TemplateCatalog, DEV_TEMPLATE_PUBLISHER_KEY};
pub use error::{Error, Result};
pub use manifest::{IODescriptor, RuntimeSpec, TemplateManifest, MANIFEST_SCHEMA_VERSION};
pub use sign::{generate_keypair, verify_signature, TemplateSigningKey};
