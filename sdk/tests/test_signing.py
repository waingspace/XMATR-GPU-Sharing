"""Cross-language signing tests: Python verifies manifests the Rust signer
produced, proving the two implementations agree on the canonical payload."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from xmatr_sdk import (
    DEV_TEMPLATE_PUBLISHER_KEY,
    SignatureError,
    canonical_payload,
    verify_manifest,
    verify_signature,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = REPO_ROOT / "templates"


def _load_manifest(name: str) -> dict:
    with open(TEMPLATES_DIR / name / "manifest.json", encoding="utf-8") as f:
        return json.load(f)


@pytest.mark.parametrize("name", ["gpu.benchmark.v1", "image.transform.v1"])
def test_committed_manifests_verify_against_dev_key(name):
    m = _load_manifest(name)
    verify_manifest(m)  # trusted_publishers defaults to [DEV_TEMPLATE_PUBLISHER_KEY]
    assert m["publisher"] == DEV_TEMPLATE_PUBLISHER_KEY


def test_tampered_manifest_fails_verification():
    m = _load_manifest("gpu.benchmark.v1")
    bad = copy.deepcopy(m)
    bad["description"] = "tampered description"
    with pytest.raises(SignatureError):
        verify_manifest(bad)


def test_unsigned_manifest_fails():
    m = _load_manifest("gpu.benchmark.v1")
    unsigned = copy.deepcopy(m)
    unsigned.pop("signature")
    with pytest.raises(SignatureError):
        verify_manifest(unsigned)


def test_untrusted_publisher_rejected_even_with_valid_signature():
    m = _load_manifest("gpu.benchmark.v1")
    # The signature is valid; only trust must fail.
    with pytest.raises(SignatureError):
        verify_manifest(m, trusted_publishers=["00" * 32])


def test_wrong_publisher_key_rejected():
    m = _load_manifest("gpu.benchmark.v1")
    with pytest.raises(SignatureError):
        verify_signature("11" * 32, canonical_payload(m), m["signature"])


def test_canonical_payload_matches_rust_contract():
    # Rust unit test asserts: {"b":2,"a":{"z":1,"y":0}} -> {"a":{"y":0,"z":1},"b":2}
    payload = canonical_payload({"b": 2, "a": {"z": 1, "y": 0}})
    assert payload == b'{"a":{"y":0,"z":1},"b":2}'


def test_canonical_payload_excludes_signature():
    payload = canonical_payload({"id": "x", "signature": "abc"})
    assert b"signature" not in payload
    assert json.loads(payload) == {"id": "x"}
