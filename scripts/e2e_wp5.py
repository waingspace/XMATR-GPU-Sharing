#!/usr/bin/env python3
"""WP-5 end-to-end smoke: submit -> verify -> execute -> report.

Starts the control plane locally (in-memory queue fallback, no PG/Redis), uses
the xmatr-sdk to submit a task, verifies the signed template manifests in
Python (cross-language with the Rust signer), executes the gpu.benchmark
template's runtime command, and checks a report is produced.

Run from the repo root:

    python3 scripts/e2e_wp5.py

This proves the parts of the path that run on macOS. The Win32 supervisor
execution path (8091 mTLS, WFP, CUDA) still requires an A2000 node — see
DEV-38; this script does not claim that path passed.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CERTS = REPO_ROOT / "certs"
TEMPLATES = REPO_ROOT / "templates"

# Make the in-tree SDK importable without installation.
sys.path.insert(0, str(REPO_ROOT / "sdk"))

from xmatr_sdk import DEV_TEMPLATE_PUBLISHER_KEY, XmatrClient, verify_manifest  # noqa: E402


def _build_binary() -> Path:
    print("[e2e] building xmatr-control-plane ...")
    subprocess.run(
        ["cargo", "build", "--offline", "-p", "xmatr-control-plane"],
        cwd=REPO_ROOT,
        check=True,
    )
    return REPO_ROOT / "target" / "debug" / "xmatr-control-plane"


def _start_server(binary: Path, port: int) -> subprocess.Popen:
    env = dict(os.environ)
    env.update(
        {
            "XMATR_API_ADDR": f"127.0.0.1:{port}",
            "XMATR_NODE_CHANNEL_ADDR": "127.0.0.1:18091",
            "XMATR_ALLOW_QUEUE_FALLBACK": "true",
            "XMATR_CA_CERT": str(CERTS / "ca.crt"),
            "XMATR_SERVER_CERT": str(CERTS / "server.crt"),
            "XMATR_SERVER_KEY": str(CERTS / "server.key"),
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
    port = int(os.environ.get("E2E_API_PORT", "18090"))
    binary = _build_binary()
    proc = _start_server(binary, port)
    try:
        _wait_healthy(port, proc)
        _verify_templates()
        with XmatrClient(f"http://127.0.0.1:{port}") as client:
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
