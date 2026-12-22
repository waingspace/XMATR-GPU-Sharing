//! The template catalog: the set of signed manifests the control plane accepts
//! on task submission, gated on a trusted set of publisher public keys.

use std::collections::HashSet;
use std::sync::Arc;

use crate::error::Result;
use crate::manifest::TemplateManifest;

/// P0 walking-skeleton publisher key (hex ed25519). It signs the two manifests
/// shipped under `templates/`. Override in production with the
/// `XMATR_TEMPLATE_PUBLISHER_KEYS` env var (comma-separated hex pubkeys).
///
/// This is a PUBLIC key only (the private half is never committed). To rotate
/// or re-sign, generate a fresh key with `xmatr-template generate-key`, sign
/// the manifests with `xmatr-template sign`, and set this constant to the new
/// public key.
pub const DEV_TEMPLATE_PUBLISHER_KEY: &str =
    "d313756bda61c511a5d04588629847ee29fb73f1feac804b98fcf45651fc55ae";

const GPU_BENCHMARK_MANIFEST: &str = include_str!("../../templates/gpu.benchmark.v1/manifest.json");
const IMAGE_TRANSFORM_MANIFEST: &str =
    include_str!("../../templates/image.transform.v1/manifest.json");

/// A validated, signature-verified catalog of task templates.
pub struct TemplateCatalog {
    manifests: Vec<TemplateManifest>,
    trusted: HashSet<String>,
}

impl TemplateCatalog {
    /// Build from the `XMATR_TEMPLATE_PUBLISHER_KEYS` env var (comma-separated
    /// hex ed25519 public keys); falls back to the dev key when unset.
    pub fn from_env_or_default() -> Arc<Self> {
        let trusted = std::env::var("XMATR_TEMPLATE_PUBLISHER_KEYS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty())
                    .collect()
            })
            .unwrap_or_else(|| HashSet::from([DEV_TEMPLATE_PUBLISHER_KEY.to_string()]));
        Arc::new(Self::new(trusted))
    }

    /// Build from an explicit trusted-publisher set. Embedded manifests that fail
    /// to parse or verify against the set are dropped (so a bad ship can't break
    /// startup; the operator sees them as "not found" on submit).
    pub fn new(trusted: HashSet<String>) -> Self {
        let mut manifests = Vec::new();
        for src in [GPU_BENCHMARK_MANIFEST, IMAGE_TRANSFORM_MANIFEST] {
            if let Ok(m) = TemplateManifest::parse(src) {
                if trusted.contains(m.publisher()) && m.verify_signature().is_ok() {
                    manifests.push(m);
                }
            }
        }
        Self { manifests, trusted }
    }

    /// Return the manifest for `id` only if it is present, its signature
    /// verifies, and its publisher is trusted.
    pub fn get(&self, id: &str) -> Option<&TemplateManifest> {
        let m = self.manifests.iter().find(|m| m.template_id() == id)?;
        if !self.trusted.contains(m.publisher()) {
            return None;
        }
        m.verify_signature().ok()?;
        Some(m)
    }

    /// True iff `id` resolves to a valid, trusted template (the check the
    /// control plane runs on every submission).
    pub fn contains(&self, id: &str) -> bool {
        self.get(id).is_some()
    }

    /// All accepted template ids (for listing / diagnostics).
    pub fn ids(&self) -> Vec<&str> {
        self.manifests.iter().map(|m| m.template_id()).collect()
    }

    /// Parse and verify a single manifest against this catalog's trusted set,
    /// without adding it to the embedded catalog. Used by the `verify` CLI.
    pub fn verify_standalone(&self, manifest: &TemplateManifest) -> Result<bool> {
        if !self.trusted.contains(manifest.publisher()) {
            return Ok(false);
        }
        Ok(manifest.verify_signature().is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{self, TemplateSigningKey};

    fn signed_manifest(id: &str, key: &TemplateSigningKey) -> TemplateManifest {
        let doc = serde_json::json!({
            "template_id": id,
            "version": "1.0.0",
            "semver": "MAJOR.MINOR.PATCH",
            "author": "XMATR Official",
            "image": {"runtime": "python", "runtime_version": "3.11", "entrypoint": "main.py"},
            "supported_hardware": {"min_cuda_version": "12.0", "required_vram_mb": 512, "fallback_cpu": true},
            "input_schema": {"type": "object", "properties": {}},
            "output_schema": {"type": "object", "required": []},
            "resource_limits": {"max_duration_seconds": 60},
            "network_policy": {"outbound": "DENY_ALL"},
            "execution": {"can_cancel": false, "can_retry": true, "is_idempotent": true, "can_checkpoint": false, "can_shard": false, "cleanup_on_finish": []},
            "verification": {"strategy": "SCHEMA_ONLY", "rules": []},
            "data_classification": "PUBLIC",
            "result_retention_days": 30,
            "license": "Apache-2.0",
            "publisher": "00".repeat(32),
            "created_at": "2026-01-01T00:00:00Z",
        });
        let mut m = TemplateManifest::from_value(doc).unwrap();
        m.sign(key);
        m
    }

    #[test]
    fn catalog_accepts_trusted_signed_manifest() {
        let (pub_hex, der) = sign::generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        let m = signed_manifest("my.template.v1", &key);
        let catalog = TemplateCatalog {
            manifests: vec![m],
            trusted: HashSet::from([pub_hex]),
        };
        assert!(catalog.contains("my.template.v1"));
        assert!(!catalog.contains("unknown.template"));
    }

    #[test]
    fn catalog_rejects_untrusted_publisher() {
        let (pub_a, der_a) = sign::generate_keypair().unwrap();
        let (pub_b, _) = sign::generate_keypair().unwrap();
        let key_a = TemplateSigningKey::from_pkcs8_der(&der_a).unwrap();
        let m = signed_manifest("t.v1", &key_a);
        // Trust only B: A's correctly-signed manifest must not resolve.
        let catalog = TemplateCatalog {
            manifests: vec![m],
            trusted: HashSet::from([pub_b]),
        };
        assert!(!catalog.contains("t.v1"));
        // Trusting A (the actual signer) resolves it.
        let catalog = TemplateCatalog {
            manifests: catalog.manifests,
            trusted: HashSet::from([pub_a]),
        };
        assert!(catalog.contains("t.v1"));
    }
}
