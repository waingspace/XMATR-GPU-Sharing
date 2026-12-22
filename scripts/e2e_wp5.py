#!/usr/bin/env python3
"""WP-5 end-to-end smoke: submit -> verify -> execute -> report.

Starts the control plane locally (in-memory queue fallback, no PG/Redis), uses
the xmatr-sdk to submit a task, verifies the signed template manifests in
Python (cross-language with the Rust signer), executes the gpu.benchmark
template's runtime command, and checks a report is produced.

Run from the repo root:

    python3 scripts/e2e_wp5.py

The script is self-contained: it generates a throwaway CA + server cert in a
temp directory, checks the API port is free before starting, and asserts its
own control-plane process stays alive after the health check passes (so a stale
foreign service answering on the same port can never produce a false PASS).

This proves the parts of the path that run on macOS. The Win32 supervisor
execution path (8091 mTLS, WFP, CUDA) still requires an A2000 node — see
DEV-38; this script does not claim that path passed.
"""

from __future__ import annotations

import datetime
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = REPO_ROOT / "templates"

# Make the in-tree SDK importable without installation.
sys.path.insert(0, str(REPO_ROOT / "sdk"))

from xmatr_sdk import DEV_TEMPLATE_PUBLISHER_KEY, XmatrClient, verify_manifest  # noqa: E402


def _generate_certs(cert_dir: Path) -> dict[str, Path]:
    """Generate a throwaway self-signed CA and a 127.0.0.1 server cert (PEM).

    Uses the SDK's already-installed ``cryptography`` dependency so the e2e
    never depends on a pre-existing ``certs/`` tree or an ``openssl`` binary.
    The files live only for the lifetime of this run.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import ipaddress

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "xmatr-e2e-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "xmatr-control")]
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_crt = cert_dir / "ca.crt"
    server_crt = cert_dir / "server.crt"
    server_key_pem = cert_dir / "server.key"
    ca_crt.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    server_crt.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    server_key_pem.write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return {"ca_crt": ca_crt, "server_crt": server_crt, "server_key": server_key_pem}


def _build_binary() -> Path:
    print("[e2e] building xmatr-control-plane ...")
    subprocess.run(
        ["cargo", "build", "--offline", "-p", "xmatr-control-plane"],
        cwd=REPO_ROOT,
        check=True,
    )
    return REPO_ROOT / "target" / "debug" / "xmatr-control-plane"


def _port_is_free(port: int) -> bool:
    """True if nothing is listening on 127.0.0.1:port right now."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
    except OSError:
        return False
    finally:
        s.close()
    return True


def _free_port() -> int:
    """Reserve and return an ephemeral port the OS guarantees is free."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start_server(
    binary: Path, api_port: int, node_port: int, certs: dict[str, Path]
) -> subprocess.Popen:
    env = dict(os.environ)
    env.update(
        {
            "XMATR_API_ADDR": f"127.0.0.1:{api_port}",
            "XMATR_NODE_CHANNEL_ADDR": f"127.0.0.1:{node_port}",
            "XMATR_ALLOW_QUEUE_FALLBACK": "true",
            "XMATR_CA_CERT": str(certs["ca_crt"]),
            "XMATR_SERVER_CERT": str(certs["server_crt"]),
            "XMATR_SERVER_KEY": str(certs["server_key"]),
            "XMATR_TEMPLATE_PUBLISHER_KEYS": DEV_TEMPLATE_PUBLISHER_KEY,
            "RUST_LOG": "info",
        }
    )
    proc = subprocess.Popen(
        [str(binary)],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc


def _wait_healthy(port: int, proc: subprocess.Popen, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"server exited early (rc={proc.returncode}):\n{out}")
        try:
            import urllib.request  # noqa: PLC0415

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                if r.status == 200:
                    # Guard against a stale foreign service answering /health on
                    # this port: our own process must still be the one alive.
                    if proc.poll() is not None:
                        out = proc.stdout.read() if proc.stdout else ""
                        raise RuntimeError(
                            f"/health answered but our server exited (rc={proc.returncode}); "
                            f"port {port} may be reused by another process:\n{out}"
                        )
                    return
        except Exception as exc:  # noqa: BLE001
            last = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"server did not become healthy in {timeout}s: {last}")


def _verify_templates() -> None:
    for name in ["gpu.benchmark.v1", "image.transform.v1"]:
        with open(TEMPLATES / name / "manifest.json", encoding="utf-8") as f:
            manifest = json.load(f)
        verify_manifest(manifest)  # trusted set defaults to the dev key
        print(f"[e2e] verify OK: {name} (publisher {manifest['publisher'][:12]}...)")


def _submit_task(client: XmatrClient) -> str:
    resp = client.submit_task("gpu.benchmark.v1", params={"duration_seconds": 1})
    assert resp.get("status") == "QUEUED", resp
    assert resp.get("task_id"), resp
    print(f"[e2e] submit OK: task_id={resp['task_id']} status={resp['status']}")
    return resp["task_id"]


def _execute_template() -> Path:
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "out"
        env = dict(os.environ)
        env.update(
            {
                "XMATR_PARAMS": json.dumps({"duration_seconds": 1, "precision": "fp32"}),
                "XMATR_OUTPUT_DIR": str(out),
                "PYTHONPATH": str(TEMPLATES / "gpu.benchmark.v1"),
            }
        )
        proc = subprocess.run(
            [sys.executable, "-m", "xmatr_templates.gpu_benchmark"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"template exited {proc.returncode}: {proc.stderr}"
        report = out / "report.json"
        assert report.exists(), "report.json not produced"
        data = json.loads(report.read_text())
        assert data["template_id"] == "gpu.benchmark.v1"
        print(f"[e2e] execute OK: report={report} gpu_available={data['gpu_available']}")
        return report


def main() -> int:
    api_port = int(os.environ.get("E2E_API_PORT", "18090"))
    if not _port_is_free(api_port):
        raise RuntimeError(
            f"port 127.0.0.1:{api_port} is already in use; refusing to start (a foreign "
            f"service answering here would make this a false PASS). Set E2E_API_PORT "
            f"to a free port."
        )
    node_port = _free_port()
    binary = _build_binary()
    with tempfile.TemporaryDirectory() as cert_dir:
        certs = _generate_certs(Path(cert_dir))
        proc = _start_server(binary, api_port, node_port, certs)
        try:
            _wait_healthy(api_port, proc)
            assert proc.poll() is None, "control-plane process is not alive after health check"
            _verify_templates()
            with XmatrClient(f"http://127.0.0.1:{api_port}") as client:
                assert client.health()["status"] == "ok"
                _submit_task(client)
            _execute_template()
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            print(f"[e2e] server stopped (rc={proc.returncode})")
    print("[e2e] ALL STEPS PASSED (submit -> verify -> execute -> report)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
