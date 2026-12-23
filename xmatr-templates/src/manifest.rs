//! Signed task-template manifest schema.
//!
//! A manifest describes a fixed, reviewable unit of work the network will
//! accept. It is published with an ed25519 signature so consumers (the control
//! plane on submit, the node on lease) can verify it has not been tampered
//! with and was produced by a trusted publisher.
//!
//! The manifest is stored as the exact JSON document (a `serde_json::Map`)
//! rather than a hand-maintained typed struct. This guarantees two things the
//! cross-language signing contract depends on:
//!
//! 1. Re-signing never drops a field the 07 schema added (round-trip exact).
//! 2. The canonical payload Rust signs is byte-for-byte identical to what the
//!    Python verifier in `xmatr-sdk` computes, because both operate on the
//!    same document minus the `signature` field, recursively sorted and
//!    compact-separated.
//!
//! Only public artifacts live here. The `replication` block in the 07 examples
//! carries internal parameters (reputation thresholds, recompute rates, cost
//! bearing) and is intentionally NOT part of a public manifest; P0 disables
//! recompute, so public manifests omit it entirely.

use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::sign::{self, TemplateSigningKey};

/// Supported manifest schema version. Optional in the document (07 examples
/// omit it); when present it must equal this value.
pub const MANIFEST_SCHEMA_VERSION: &str = "1.0";

/// Top-level fields every manifest must declare.
const REQUIRED_FIELDS: &[&str] = &[
    "template_id",
    "version",
    "semver",
    "author",
    "image",
    "supported_hardware",
    "input_schema",
    "output_schema",
    "resource_limits",
    "network_policy",
    "execution",
    "verification",
    "data_classification",
    "result_retention_days",
    "license",
    "publisher",
    "created_at",
];

/// A signed task-template manifest, backed by its exact JSON document.
#[derive(Debug, Clone)]
pub struct TemplateManifest {
    doc: Map<String, Value>,
}

impl TemplateManifest {
    /// Parse a manifest JSON document and run structural validation. This does
    /// NOT verify the signature — call [`Self::verify_signature`] (or go through
    /// [`crate::catalog::TemplateCatalog`]) for that.
    pub fn parse(s: &str) -> Result<Self> {
        let value: Value =
            serde_json::from_str(s).map_err(|e| Error::Manifest(format!("parse manifest: {e}")))?;
        let doc = value
            .as_object()
            .ok_or_else(|| Error::Manifest("manifest must be a JSON object".into()))?
            .clone();
        let m = Self { doc };
        m.validate()?;
        Ok(m)
    }

    /// Build from an in-memory document value (used by tests).
    pub fn from_value(value: Value) -> Result<Self> {
        let doc = value
            .as_object()
            .ok_or_else(|| Error::Manifest("manifest must be a JSON object".into()))?
            .clone();
        let m = Self { doc };
        m.validate()?;
        Ok(m)
    }

    /// Structural validation: required 07 fields, `template_id` shape, publisher
    /// key format, and `schema_version` when present.
    pub fn validate(&self) -> Result<()> {
        for field in REQUIRED_FIELDS {
            if !self.doc.contains_key(*field) {
                return Err(Error::Manifest(format!(
                    "manifest missing required field: {field}"
                )));
            }
        }
        if let Some(sv) = self.doc.get("schema_version").and_then(Value::as_str) {
            if sv != MANIFEST_SCHEMA_VERSION {
                return Err(Error::Manifest(format!(
                    "unsupported schema_version {sv} (expected {MANIFEST_SCHEMA_VERSION})"
                )));
            }
        }
        if !is_valid_id(self.template_id()) {
            return Err(Error::Manifest(format!(
                "invalid template_id: {}",
                self.template_id()
            )));
        }
        if self
            .doc
            .get("version")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
        {
            return Err(Error::Manifest("version is required".into()));
        }
        let publisher = self.publisher();
        if publisher.len() != sign::PUBKEY_HEX_LEN || hex::decode(publisher).is_err() {
            return Err(Error::Manifest(
                "publisher must be a 32-byte hex ed25519 public key".into(),
            ));
        }
        Ok(())
    }

    pub fn template_id(&self) -> &str {
        self.doc
            .get("template_id")
            .and_then(Value::as_str)
            .expect("template_id validated present")
    }

    pub fn version(&self) -> &str {
        self.doc
            .get("version")
            .and_then(Value::as_str)
            .expect("version validated present")
    }

    pub fn publisher(&self) -> &str {
        self.doc
            .get("publisher")
            .and_then(Value::as_str)
            .expect("publisher validated present")
    }

    pub fn validate_input(&self, input: &Value) -> Result<()> {
        let schema = self
            .doc
            .get("input_schema")
            .expect("input_schema validated present");
        let validator = jsonschema::options()
            .should_validate_formats(true)
            .build(schema)
            .map_err(|e| Error::Manifest(format!("invalid input_schema: {e}")))?;
        validator
            .validate(input)
            .map_err(|e| Error::InvalidInput(e.to_string()))
    }

    /// Deterministic bytes that are signed: the manifest document with
    /// `signature` removed, canonicalized (recursively sorted object keys,
    /// compact separators).
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut value = Value::Object(self.doc.clone());
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        sign::canonical_payload(&value)
    }

    /// Verify the embedded signature against the manifest's own `publisher`
    /// key. Does NOT check publisher trust — the catalog gates that.
    pub fn verify_signature(&self) -> Result<()> {
        let sig = self
            .doc
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Manifest("manifest is not signed".into()))?;
        sign::verify_signature(self.publisher(), &self.signing_payload(), sig)
    }

    /// Sign in place: sets `publisher` to the key's public key and writes the
    /// base64 `signature` over the canonical payload.
    pub fn sign(&mut self, key: &TemplateSigningKey) {
        self.doc
            .insert("publisher".into(), Value::String(key.public_hex()));
        let payload = self.signing_payload();
        self.doc
            .insert("signature".into(), Value::String(key.sign(&payload)));
    }

    /// Pretty-printed JSON of the full document (what gets written to disk).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&Value::Object(self.doc.clone())).expect("serialize manifest")
    }
}

/// A template id must start with a lowercase letter and contain only lowercase
/// letters, digits, `.`, `_` and `-` (mirrors the 08 `template.id` grammar).
/// Dots separate non-empty segments, so consecutive / leading / trailing dots
/// are rejected.
fn is_valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return false;
    }
    id.split('.').all(|seg| !seg.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A minimal manifest document with every required 07 field, unsigned.
    fn base_doc() -> Value {
        json!({
            "template_id": "gpu.benchmark.v1",
            "version": "1.0.0",
            "semver": "1.0.0",
            "author": "XMATR Official",
            "image": {"runtime": "python", "runtime_version": "3.11", "entrypoint": "benchmark_main.py"},
            "supported_hardware": {"min_cuda_version": "12.0", "required_vram_mb": 1024, "fallback_cpu": true},
            "input_schema": {"type": "object", "properties": {}},
            "output_schema": {"type": "object", "required": ["version"]},
            "resource_limits": {"max_duration_seconds": 300},
            "network_policy": {"outbound": "DENY_ALL"},
            "execution": {"can_cancel": false, "can_retry": true, "is_idempotent": true, "can_checkpoint": false, "can_shard": false, "cleanup_on_finish": []},
            "verification": {"strategy": "SCHEMA_ONLY", "rules": []},
            "data_classification": "PUBLIC",
            "result_retention_days": 30,
            "license": "Apache-2.0",
            "publisher": "00".repeat(32),
            "created_at": "2026-01-01T00:00:00Z",
        })
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let (pub_hex, der) = sign::generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        let mut m = TemplateManifest::from_value(base_doc()).unwrap();
        m.sign(&key);
        assert_eq!(m.publisher(), pub_hex);
        assert!(m.doc.get("signature").is_some());
        m.verify_signature().unwrap();
    }

    #[test]
    fn tampered_manifest_fails_verification() {
        let (_pub_hex, der) = sign::generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        let mut m = TemplateManifest::from_value(base_doc()).unwrap();
        m.sign(&key);
        let payload_before = m.signing_payload();
        m.doc
            .insert("author".into(), Value::String("tampered".into()));
        assert_ne!(m.signing_payload(), payload_before);
        assert!(m.verify_signature().is_err());
    }

    #[test]
    fn unsigned_manifest_fails_verification() {
        let m = TemplateManifest::from_value(base_doc()).unwrap();
        assert!(m.verify_signature().is_err());
    }

    #[test]
    fn rejects_missing_required_fields() {
        let mut doc = base_doc();
        doc.as_object_mut().unwrap().remove("resource_limits");
        assert!(TemplateManifest::from_value(doc).is_err());
    }

    #[test]
    fn rejects_bad_ids() {
        for bad in [
            "",
            "1bad",
            "Bad",
            "gpu benchmark",
            "gpu/bench",
            "gpu:bench",
            "gpu..v1",
        ] {
            assert!(!is_valid_id(bad), "should reject id '{bad}'");
        }
        for good in ["gpu.benchmark.v1", "image.transform.v1", "a", "a-b_c.1"] {
            assert!(is_valid_id(good), "should accept id '{good}'");
        }
    }

    #[test]
    fn parse_rejects_wrong_schema_and_bad_publisher() {
        let (_, der) = sign::generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        let mut m = TemplateManifest::from_value(base_doc()).unwrap();
        m.sign(&key);
        let good = m.to_json();
        assert!(TemplateManifest::parse(&good).is_ok());

        let mut v: Value = serde_json::from_str(&good).unwrap();
        v["schema_version"] = "9.9".into();
        assert!(TemplateManifest::parse(&v.to_string()).is_err());

        let mut v: Value = serde_json::from_str(&good).unwrap();
        v["publisher"] = "not-hex".into();
        assert!(TemplateManifest::parse(&v.to_string()).is_err());
    }
}
