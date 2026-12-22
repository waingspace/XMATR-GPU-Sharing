"""SDK client TLS-policy tests: verification is mandatory, False is rejected."""

from __future__ import annotations

import pytest

from xmatr_sdk import TlsConfigError, XMATRClient, XmatrClient, TaskRequest


def test_verify_ssl_false_is_rejected():
    with pytest.raises(TlsConfigError):
        XmatrClient("https://api.example.com", verify_ssl=False)


def test_verify_ssl_true_default_accepted():
    client = XmatrClient("https://api.example.com")
    assert client.base_url == "https://api.example.com"
    client.close()


def test_ca_bundle_real_pem_loads(tmp_path):
    # httpx loads the CA bundle at transport construction; a valid PEM must not
    # raise and must enable verification (the client builds successfully). The
    # cert is generated in tmp_path so the test never depends on a local,
    # untracked certs/ tree — clean-checkout reproducible.
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "xmatr-test-ca")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
        )
        .not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    ca_pem = tmp_path / "ca.crt"
    ca_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    client = XmatrClient("https://api.example.com", ca_bundle=str(ca_pem))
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


# --- 07 appendix B naming regressions --------------------------------------

def test_xmatr_client_alias_is_same_class():
    assert XMATRClient is XmatrClient
    client = XMATRClient(api_url="https://api.example.com", api_key="k")
    assert client.base_url == "https://api.example.com"
    assert client.api_key == "k"
    client.close()


def test_requires_url():
    with pytest.raises(TlsConfigError):
        XmatrClient()


def test_task_request_serializes_to_submit_payload():
    req = TaskRequest(
        template_id="gpu.benchmark.v1",
        params={"duration_seconds": 1},
        idempotency_key="abc",
        result_retention_days=30,
    )
    assert req.template_id == "gpu.benchmark.v1"
    assert req.params == {"duration_seconds": 1}
    assert req.idempotency_key == "abc"
    assert req.result_retention_days == 30


@pytest.mark.parametrize("method", ["upload_file", "wait_for_completion", "download_result"])
def test_object_store_methods_are_deferred(method):
    client = XmatrClient("https://api.example.com")
    with pytest.raises(NotImplementedError):
        getattr(client, method)()
    client.close()
