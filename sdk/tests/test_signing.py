"""Cross-language signing tests: Python verifies manifests the Rust signer
produced, proving the two implementations agree on the canonical payload."""

from __future__ import annotations

import copy
import hashlib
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


def test_empty_trusted_set_is_fail_closed():
    m = _load_manifest("gpu.benchmark.v1")
    with pytest.raises(SignatureError):
        verify_manifest(m, trusted_publishers=[])


def test_trust_any_skips_publisher_trust_but_still_verifies_signature():
    m = _load_manifest("gpu.benchmark.v1")
    # trust_any=True must accept a correctly-signed manifest with no trusted set.
    verify_manifest(m, trusted_publishers=[], trust_any=True)
    # but a tampered manifest must still fail signature verification.
    bad = copy.deepcopy(m)
    bad["description"] = "tampered"
    with pytest.raises(SignatureError):
        verify_manifest(bad, trusted_publishers=[], trust_any=True)


def test_wrong_publisher_key_rejected():
    m = _load_manifest("gpu.benchmark.v1")
    with pytest.raises(SignatureError):
        verify_signature("11" * 32, canonical_payload(m), m["signature"])


def test_canonical_payload_matches_rust_contract():
    # Rust unit test asserts: {"b":2,"a":{"z":1,"y":0}} -> {"a":{"y":0,"z":1},"b":2}
    payload = canonical_payload({"b": 2, "a": {"z": 1, "y": 0}})
    assert payload == b'{"a":{"y":0,"z":1},"b":2}'


def test_canonical_payload_preserves_non_ascii_and_float_format():
    # Mirrors the Rust test in xmatr-templates/src/sign.rs: non-ASCII stays raw
    # UTF-8 (no \u escaping) and floats keep a stable representation, so the two
    # canonicalizers agree byte-for-byte.
    payload = canonical_payload({"z": 1.5, "a": "café", "n": {"b": 2.0, "a": 0.0}})
    assert payload == b'{"a":"caf\xc3\xa9","n":{"a":0.0,"b":2.0},"z":1.5}'


def test_canonical_payload_excludes_signature():
    payload = canonical_payload({"id": "x", "signature": "abc"})
    assert b"signature" not in payload
    assert json.loads(payload) == {"id": "x"}


# --- public boundary regression ------------------------------------------------
# Platform-side policy tokens (the replication/recompute block and its internal
# fields) must never ship in a public manifest. They are stored here as sha256
# hex constants rather than plaintext, so the internal field names are not
# enumerated in this public source file. The test hashes every manifest key and
# string value and rejects any match.
_FORBIDDEN_TOKEN_HASHES = frozenset(
    {
        "fbe01a3d8ed259080b919baa08aa19645dc13cbc905e6501a5b3d2bb95aea4e6",
        "36707b79925ce48509a290c64c0520216066c9afde20a1c96ae9d5d432e041a9",
        "41e1e73d5586f1b64bf65531f6710a01e83e83ca512345f6f650692510118f8f",
        "99df010b81d7aba9828ac57b30415117443821919df23b0b693049e02648776e",
        "be5243054c964f58b436d3e8cc6100e8c5453cc0f704dba2cb8e460b0731f834",
        "8873ba8e5cd647acf2649c83ada337dc24047fec1037161c59c9ec5bb36e052d",
    }
)


def _collect_strings(value, out: set) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            out.add(k)
            _collect_strings(v, out)
    elif isinstance(value, list):
        for v in value:
            _collect_strings(v, out)
    elif isinstance(value, str):
        out.add(value)


@pytest.mark.parametrize("name", ["gpu.benchmark.v1", "image.transform.v1"])
def test_public_manifests_omit_internal_policy_tokens(name):
    m = _load_manifest(name)
    strings: set = set()
    _collect_strings(m, strings)
    for s in strings:
        digest = hashlib.sha256(s.encode("utf-8")).hexdigest()
        assert digest not in _FORBIDDEN_TOKEN_HASHES, (
            f"{name} contains a forbidden platform-policy token"
        )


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
