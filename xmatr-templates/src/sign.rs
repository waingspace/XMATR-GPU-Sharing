//! Ed25519 signing keys and the canonical payload construction shared by
//! template signers and verifiers.
//!
//! The scheme mirrors the node-registration signature in `xmatr-protocol`:
//! the signer serializes the manifest to JSON, removes the `signature` field,
//! canonicalizes it (recursively sorted object keys, compact separators) so the
//! exact same bytes are reproducible in any language, and signs with ed25519.
//! The public key is carried in the manifest's `publisher` field as hex; the
//! verifier checks both the signature and that `publisher` is in a trusted set.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde_json::Value;

use crate::error::{Error, Result};

/// An ed25519 public key is 32 bytes → 64 hex chars.
pub const PUBKEY_HEX_LEN: usize = 64;

/// An ed25519 signing key (private). Signers hold this; only the hex public key
/// is ever written to a manifest.
pub struct TemplateSigningKey {
    key: Ed25519KeyPair,
}

impl TemplateSigningKey {
    /// Generate a fresh ed25519 keypair (PKCS#8 v2 in memory).
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| Error::Signing("failed to generate ed25519 keypair".into()))?;
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|e| Error::Signing(format!("failed to load generated keypair: {e}")))?;
        Ok(Self { key })
    }

    /// Parse a PKCS#8 (v1 or v2) DER private key, e.g. written by `generate-key`.
    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self> {
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(bytes)
            .map_err(|e| Error::Signing(format!("invalid PKCS#8 key: {e}")))?;
        Ok(Self { key })
    }

    /// Hex-encoded ed25519 public key (what goes in `publisher`).
    pub fn public_hex(&self) -> String {
        hex::encode(self.key.public_key().as_ref())
    }

    /// Base64-encoded ed25519 signature over `payload`.
    pub fn sign(&self, payload: &[u8]) -> String {
        B64.encode(self.key.sign(payload).as_ref())
    }
}

/// Generate a fresh keypair and return `(public_hex, pkcs8_der)`. The DER is
/// what callers persist; `public_hex` is published in manifests.
pub fn generate_keypair() -> Result<(String, Vec<u8>)> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| Error::Signing("failed to generate ed25519 keypair".into()))?;
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|e| Error::Signing(format!("failed to load generated keypair: {e}")))?;
    Ok((
        hex::encode(key.public_key().as_ref()),
        pkcs8.as_ref().to_vec(),
    ))
}

/// Verify a base64 ed25519 signature over `payload` against a hex public key.
pub fn verify_signature(pubkey_hex: &str, payload: &[u8], sig_b64: &str) -> Result<()> {
    let pubkey = hex::decode(pubkey_hex)
        .map_err(|_| Error::Signing("publisher public key is not valid hex".into()))?;
    if pubkey.len() != 32 {
        return Err(Error::Signing(
            "publisher public key must be 32 bytes (64 hex chars)".into(),
        ));
    }
    let sig = B64
        .decode(sig_b64)
        .map_err(|_| Error::Signing("signature is not valid base64".into()))?;
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(payload, &sig)
        .map_err(|_| Error::Signing("ed25519 signature verification failed".into()))
}

/// Canonical JSON bytes: recursively sort object keys and use compact
/// separators. Equivalent to Python
/// `json.dumps(v, sort_keys=True, separators=(",", ":"))`, so Rust signers and
/// Python verifiers agree on the signed payload.
pub fn canonical_payload(value: &Value) -> Vec<u8> {
    serde_json::to_vec(&canonicalize(value)).expect("serialize canonical value")
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                out.insert(k.clone(), canonicalize(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_then_verify_round_trip() {
        let (pub_hex, der) = generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(key.public_hex(), pub_hex);
        let payload = b"the quick brown fox";
        let sig = key.sign(payload);
        verify_signature(&pub_hex, payload, &sig).unwrap();
    }

    #[test]
    fn verify_rejects_tampered_payload() {
        let (pub_hex, der) = generate_keypair().unwrap();
        let key = TemplateSigningKey::from_pkcs8_der(&der).unwrap();
        let sig = key.sign(b"payload one");
        assert!(verify_signature(&pub_hex, b"payload two", &sig).is_err());
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let (pub_a, der_a) = generate_keypair().unwrap();
        let (pub_b, _) = generate_keypair().unwrap();
        let key_a = TemplateSigningKey::from_pkcs8_der(&der_a).unwrap();
        let sig = key_a.sign(b"x");
        assert!(verify_signature(&pub_b, b"x", &sig).is_err());
        assert!(verify_signature(&pub_a, b"x", &sig).is_ok());
    }

    #[test]
    fn canonical_payload_is_sorted_and_compact() {
        let v = serde_json::json!({"b": 2, "a": {"z": 1, "y": 0}});
        let bytes = canonical_payload(&v);
        assert_eq!(bytes, br#"{"a":{"y":0,"z":1},"b":2}"#);
    }

    #[test]
    fn canonical_payload_preserves_non_ascii_and_float_format() {
        // Non-ASCII strings are emitted as raw UTF-8 (no \u escaping) and floats
        // keep a stable representation. This must agree byte-for-byte with the
        // Python verifier's canonical_payload (see sdk/tests/test_signing.py).
        let v = serde_json::json!({"z": 1.5, "a": "café", "n": {"b": 2.0, "a": 0.0}});
        let bytes = canonical_payload(&v);
        assert_eq!(
            bytes,
            "{\"a\":\"café\",\"n\":{\"a\":0.0,\"b\":2.0},\"z\":1.5}".as_bytes()
        );
    }
}
