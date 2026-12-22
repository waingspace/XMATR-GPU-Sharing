"""Cross-language signing tests: Python verifies manifests the Rust signer
produced, proving the two implementations agree on the canonical payload."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from xmatr_sdk import (
    DEV_TEMPLATE_PUBLISHER_KEY,
    ManifestError,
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


# --- 07/17 schema alignment regressions -------------------------------------

# Internal recompute parameters (reputation thresholds, rates, cost bearing)
# live in the private `replication` block and must never ship in a public
# manifest (07 appendix A + squad boundary rule).
INTERNAL_PARAM_TOKENS = ("replication", "min_reputation", "cost_bearer", "on_mismatch")


@pytest.mark.parametrize("name", ["gpu.benchmark.v1", "image.transform.v1"])
def test_public_manifests_omit_replication_and_internal_params(name):
    raw = (TEMPLATES_DIR / name / "manifest.json").read_text(encoding="utf-8")
    for token in INTERNAL_PARAM_TOKENS:
        assert token not in raw, f"{name} leaks internal param token: {token}"


@pytest.mark.parametrize("name", ["gpu.benchmark.v1", "image.transform.v1"])
def test_manifest_uses_template_id_not_id(name):
    m = _load_manifest(name)
    assert "template_id" in m
    assert "id" not in m


def test_verify_rejects_missing_required_07_field():
    m = _load_manifest("gpu.benchmark.v1")
    bad = copy.deepcopy(m)
    del bad["resource_limits"]
    with pytest.raises(ManifestError):
        verify_manifest(bad)


def test_verify_accepts_missing_optional_schema_version():
    # 07 examples omit schema_version; the verifier must not require it.
    m = _load_manifest("gpu.benchmark.v1")
    no_sv = copy.deepcopy(m)
    no_sv.pop("schema_version", None)
    # signature still verifies (schema_version was part of the signed payload,
    # so removing it invalidates the signature — but structure validation must
    # pass first; re-sign is not the point here, only that the field is optional
    # in the structural check). Confirm structural acceptance by checking the
    # failure (if any) is a SignatureError, not a ManifestError about the field.
    try:
        verify_manifest(no_sv)
    except SignatureError:
        pass  # expected: tampered payload
    except ManifestError as exc:
        pytest.fail(f"schema_version should be optional, got: {exc}")
