//! Signed task-template manifest schema (07 模板目录).
//!
//! A manifest describes a fixed, reviewable unit of work the network will
//! accept. It is published with an ed25519 signature so consumers (the control
//! plane on submit, the node on lease) can verify it has not been tampered
//! with and was produced by a trusted publisher.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::sign::{self, TemplateSigningKey};

/// Supported manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: &str = "1.0";

/// How the task is launched on a node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSpec {
    /// `process` (a command executed under the supervisor) or `docker`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Command + args for a `process` runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Container image for a `docker` runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Override container entrypoint for a `docker` runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
}

impl Default for RuntimeSpec {
    fn default() -> Self {
        Self {
            kind: "process".to_string(),
            command: Vec::new(),
            image: None,
            entrypoint: None,
        }
    }
}

/// Declared input or output object of a template.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IODescriptor {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub required: bool,
}

/// A signed task-template manifest. `signature` is set by [`TemplateManifest::sign`]
/// and verified by [`TemplateManifest::verify_signature`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateManifest {
    pub schema_version: String,
    pub id: String,
    pub version: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub runtime: RuntimeSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<IODescriptor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<IODescriptor>,
    /// Parameter schema fragment (JSON-schema-ish). `{}` means no parameters.
    #[serde(default)]
    pub params: serde_json::Value,
    /// Immutable content digest of the runtime image/artifact, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Hex-encoded ed25519 public key of the publisher that signed this.
    pub publisher: String,
    /// RFC3339 timestamp of first publication.
    pub created_at: String,
    /// base64( ed25519 signature of `signing_payload()` ). `None` = unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl TemplateManifest {
    /// Parse a manifest JSON document and run structural validation. This does
    /// NOT verify the signature — call [`Self::verify_signature`] (or go through
    /// [`crate::catalog::TemplateCatalog`]) for that.
    pub fn parse(s: &str) -> Result<Self> {
        let m: TemplateManifest =
            serde_json::from_str(s).map_err(|e| Error::Manifest(format!("parse manifest: {e}")))?;
        m.validate()?;
        Ok(m)
    }

    /// Structural validation: schema version, id shape, publisher key format.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(Error::Manifest(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, MANIFEST_SCHEMA_VERSION
            )));
        }
        if !is_valid_id(&self.id) {
            return Err(Error::Manifest(format!("invalid template id: {}", self.id)));
        }
        if self.version.is_empty() {
            return Err(Error::Manifest("version is required".into()));
        }
        if !self.runtime.kind.is_empty()
            && !matches!(self.runtime.kind.as_str(), "process" | "docker")
        {
            return Err(Error::Manifest(format!(
                "runtime type must be 'process' or 'docker', got '{}'",
                self.runtime.kind
            )));
        }
        if self.publisher.len() != sign::PUBKEY_HEX_LEN || hex::decode(&self.publisher).is_err() {
            return Err(Error::Manifest(
                "publisher must be a 32-byte hex ed25519 public key".into(),
            ));
        }
        if self.created_at.is_empty() {
            return Err(Error::Manifest("created_at is required".into()));
        }
        Ok(())
    }

    /// Deterministic bytes that are signed: the manifest JSON with `signature`
    /// removed, canonicalized (sorted object keys, compact separators).
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut value = serde_json::to_value(self).expect("serialize manifest");
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        sign::canonical_payload(&value)
    }

    /// Verify the embedded signature against the manifest's own `publisher`
    /// key. Does NOT check publisher trust — the catalog gates that.
    pub fn verify_signature(&self) -> Result<()> {
        let sig = self
            .signature
            .as_deref()
            .ok_or_else(|| Error::Manifest("manifest is not signed".into()))?;
        sign::verify_signature(&self.publisher, &self.signing_payload(), sig)
    }

    /// Sign in place: sets `publisher` to the key's public key and writes the
    /// base64 `signature` over the canonical payload.
    pub fn sign(&mut self, key: &TemplateSigningKey) {
        self.publisher = key.public_hex();
        self.signature = Some(key.sign(&self.signing_payload()));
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

    fn unsigned_manifest() -> TemplateManifest {
        TemplateManifest {
            schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
            id: "gpu.benchmark.v1".to_string(),
            version: "1.0.0".to_string(),
            name: "GPU Benchmark".to_string(),
            description: String::new(),
            runtime: RuntimeSpec {
                kind: "process".into(),
                command: vec!["python3".into(), "-c".into(), "print(1)".into()],
                ..Default::default()
            },
            inputs: vec![],
            outputs: vec![],
            params: serde_json::json!({}),
            image_digest: None,
            publisher: "00".repeat(32),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            signature: None,
        }
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let (pub_hex, der) = sign::generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        let mut m = unsigned_manifest();
        m.sign(&key);
        assert_eq!(m.publisher, pub_hex);
        assert!(m.signature.is_some());
        m.verify_signature().unwrap();
    }

    #[test]
    fn tampered_manifest_fails_verification() {
        let (_pub_hex, der) = sign::generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        let mut m = unsigned_manifest();
        m.sign(&key);
        let payload_before = m.signing_payload();
        m.description = "tampered".to_string();
        assert_ne!(m.signing_payload(), payload_before);
        assert!(m.verify_signature().is_err());
    }

    #[test]
    fn unsigned_manifest_fails_verification() {
        let m = unsigned_manifest();
        assert!(m.verify_signature().is_err());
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
        let mut m = unsigned_manifest();
        m.sign(&key);
        let good = serde_json::to_string(&m).unwrap();
        assert!(TemplateManifest::parse(&good).is_ok());

        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        v["schema_version"] = "9.9".into();
        assert!(TemplateManifest::parse(&v.to_string()).is_err());

        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        v["publisher"] = "not-hex".into();
        assert!(TemplateManifest::parse(&v.to_string()).is_err());
    }
}
