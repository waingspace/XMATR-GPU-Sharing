"""XMATR control plane client SDK.

Public API:

* :class:`XmatrClient` — submit tasks, check health, verify template manifests.
* :func:`verify_manifest` / :func:`verify_signature` / :func:`canonical_payload`
  — cross-language ed25519 verification of signed template manifests.
* :data:`DEV_TEMPLATE_PUBLISHER_KEY` — the P0 dev publisher public key.
"""

from .client import XMATRClient, XmatrClient, TaskRequest
from .errors import ApiError, ManifestError, SignatureError, TlsConfigError, XmatrError
from .signing import (
    DEV_TEMPLATE_PUBLISHER_KEY,
    MANIFEST_SCHEMA_VERSION,
    canonical_payload,
    verify_manifest,
    verify_signature,
)

__all__ = [
    "XmatrClient",
    "XMATRClient",
    "TaskRequest",
    "XmatrError",
    "TlsConfigError",
    "ApiError",
    "ManifestError",
    "SignatureError",
    "canonical_payload",
    "verify_manifest",
    "verify_signature",
    "DEV_TEMPLATE_PUBLISHER_KEY",
    "MANIFEST_SCHEMA_VERSION",
]

__version__ = "0.1.0"
