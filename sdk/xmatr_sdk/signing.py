"""Cross-language template manifest signing and verification.

The manifest signing scheme is defined in the Rust crate ``xmatr-templates``
(``xmatr-templates/src/sign.rs``): the signer serializes the manifest to JSON,
removes the ``signature`` field, canonicalizes it (recursively sorted object
keys, compact separators), and signs the resulting bytes with ed25519. The
hex-encoded public key of the signer is carried in the manifest's ``publisher``
field; the base64 signature is stored in ``signature``.

This module reproduces the exact same canonicalization so a Python verifier
agrees byte-for-byte with the Rust signer:

    json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
"""

from __future__ import annotations

import base64
import json
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ManifestError, SignatureError

#: Schema version this verifier accepts.
MANIFEST_SCHEMA_VERSION = "1.0"

#: P0 walking-skeleton publisher key (hex ed25519 public key). Mirrors
#: ``DEV_TEMPLATE_PUBLISHER_KEY`` in the Rust catalog; it signs the two
#: manifests shipped under ``templates/``. Only the public half is here.
DEV_TEMPLATE_PUBLISHER_KEY = (
    "d313756bda61c511a5d04588629847ee29fb73f1feac804b98fcf45651fc55ae"
)

#: Top-level fields every manifest must declare (07 附录 A + 17 §1). Mirrors
#: ``REQUIRED_FIELDS`` in the Rust crate so the two validators agree.
REQUIRED_FIELDS = (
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
)


def canonical_payload(manifest: Mapping[str, Any]) -> bytes:
    """Return the exact bytes that were signed.

    Mirrors ``TemplateManifest::signing_payload`` in Rust: drop the
    ``signature`` field and emit sorted-key, compact-separator JSON (UTF-8, no
    non-ASCII escaping).
    """
    scrubbed = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(
        scrubbed, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _validate_structure(manifest: Mapping[str, Any]) -> None:
    for field in REQUIRED_FIELDS:
        if field not in manifest:
            raise ManifestError(f"manifest missing required field: {field}")
    # schema_version is optional (07 examples omit it); when present it must match.
    sv = manifest.get("schema_version")
    if sv is not None and sv != MANIFEST_SCHEMA_VERSION:
        raise ManifestError(
            f"unsupported schema_version {sv!r} (expected {MANIFEST_SCHEMA_VERSION})"
        )
    publisher = manifest.get("publisher")
    if not isinstance(publisher, str) or len(publisher) != 64:
        raise ManifestError("publisher must be a 32-byte hex ed25519 public key")
    try:
        bytes.fromhex(publisher)
    except ValueError as exc:
        raise ManifestError("publisher must be valid hex") from exc
    if not manifest.get("signature"):
        raise SignatureError("manifest is not signed")


def verify_signature(publisher_hex: str, payload: bytes, signature_b64: str) -> None:
    """Verify a base64 ed25519 signature over ``payload`` against a hex pubkey.

    Raises :class:`SignatureError` on any failure. Mirrors
    ``xmatr_templates::sign::verify_signature``.
    """
    try:
        pubkey_bytes = bytes.fromhex(publisher_hex)
    except ValueError as exc:
        raise SignatureError("publisher public key is not valid hex") from exc
    if len(pubkey_bytes) != 32:
        raise SignatureError("publisher public key must be 32 bytes (64 hex chars)")
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise SignatureError("signature is not valid base64") from exc
    public_key = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
    try:
        public_key.verify(sig_bytes, payload)
    except InvalidSignature as exc:
        raise SignatureError("ed25519 signature verification failed") from exc


def verify_manifest(
    manifest: Mapping[str, Any],
    trusted_publishers: Iterable[str] | None = None,
    *,
    trust_any: bool = False,
) -> None:
    """Validate structure, verify the embedded signature, and assert the
    manifest's publisher is trusted.

    Publisher trust is fail-closed:

    * ``trusted_publishers=None`` (default) trusts the dev publisher key.
    * a non-empty collection trusts exactly those keys.
    * an **empty** collection trusts nobody and is rejected — pass
      ``trust_any=True`` to verify the signature only and skip publisher trust.
    """
    _validate_structure(manifest)
    publisher = manifest["publisher"]
    if trusted_publishers is None:
        trusted = {DEV_TEMPLATE_PUBLISHER_KEY}
    else:
        trusted = set(trusted_publishers)
    if not trust_any:
        if not trusted:
            raise SignatureError(
                "refusing to verify with an empty trusted publisher set "
                "(fail-closed); pass trust_any=True to verify the signature only"
            )
        if publisher not in trusted:
            raise SignatureError(f"publisher {publisher} is not in the trusted set")
    verify_signature(publisher, canonical_payload(manifest), manifest["signature"])
