"""SDK client TLS-policy tests: verification is mandatory, False is rejected."""

from __future__ import annotations

import pytest

from xmatr_sdk import TlsConfigError, XmatrClient

REPO_ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]


def test_verify_ssl_false_is_rejected():
    with pytest.raises(TlsConfigError):
        XmatrClient("https://api.example.com", verify_ssl=False)


def test_verify_ssl_true_default_accepted():
    client = XmatrClient("https://api.example.com")
    assert client.base_url == "https://api.example.com"
    client.close()


def test_ca_bundle_real_pem_loads():
    # httpx loads the CA bundle at transport construction; a valid PEM must not
    # raise and must enable verification (the client builds successfully).
    ca = REPO_ROOT / "certs" / "ca.crt"
    client = XmatrClient("https://api.example.com", ca_bundle=str(ca))
    client.close()


def test_ca_bundle_nonexistent_rejected_at_construction():
    # If the SDK ignored ca_bundle, httpx would never touch the path and this
    # would not raise. The error proves the bundle is wired into the trust store.
    with pytest.raises(OSError):
        XmatrClient("https://api.example.com", ca_bundle="/no/such/xmatr-ca.pem")


def test_trailing_slash_base_url_normalized():
    client = XmatrClient("https://api.example.com/")
    assert client.base_url == "https://api.example.com"
    client.close()


def test_from_env_defaults(monkeypatch):
    monkeypatch.delenv("XMATR_API_URL", raising=False)
    monkeypatch.delenv("XMATR_CA_BUNDLE", raising=False)
    client = XmatrClient.from_env()
    assert client.base_url == "http://127.0.0.1:8090"
    client.close()
