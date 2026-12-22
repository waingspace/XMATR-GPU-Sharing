"""Runtime for the ``gpu.benchmark.v1`` template.

Reads params from ``XMATR_PARAMS`` (JSON) and writes ``report.json`` into
``XMATR_OUTPUT_DIR`` (default ``./xmatr-output``).

This skeleton runs a CPU throughput probe so the submit→verify→execute→report
path can be exercised on any machine. Real CUDA device metrics require an
A2000-class node supervised by the WP-4 isolation runtime (DEV-38); when a GPU
is unavailable the report sets ``gpu_available: false`` and records a CPU
baseline instead.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

TEMPLATE_ID = "gpu.benchmark.v1"


def _load_params() -> dict:
    raw = os.environ.get("XMATR_PARAMS")
    if not raw:
        return {}
    return json.loads(raw)


def _output_dir() -> Path:
    return Path(os.environ.get("XMATR_OUTPUT_DIR", "./xmatr-output"))


def _cpu_throughput(duration_seconds: float) -> dict:
    # Tight floating-point loop to measure a rough CPU throughput baseline.
    end = time.monotonic() + duration_seconds
    x = 0.0
    iters = 0
    while time.monotonic() < end:
        for _ in range(100000):
            x = (x * 1.0000001) + 0.0000001
        iters += 100000
    elapsed = max(duration_seconds, 1e-9)
    return {
        "iterations": iters,
        "elapsed_seconds": round(elapsed, 4),
        "iterations_per_second": round(iters / elapsed, 1),
    }


def main() -> int:
    params = _load_params()
    duration = float(params.get("duration_seconds", 10))
    precision = str(params.get("precision", "fp32"))

    # Honest probe: real CUDA lives behind the Win32 supervisor on A2000 nodes.
    gpu_available = False
    try:
        gpu_available = _detect_gpu()
    except Exception:
        gpu_available = False

    metrics = _cpu_throughput(min(duration, 5.0))
    report = {
        "template_id": TEMPLATE_ID,
        "precision": precision,
        "duration_seconds": duration,
        "gpu_available": gpu_available,
        "cpu_baseline": metrics,
        "note": (
            "CPU fallback measurement. Real GPU throughput requires an A2000 "
            "node under the WP-4 isolation runtime (DEV-38)."
            if not gpu_available
            else "GPU metrics reported by the node runtime."
        ),
    }

    out = _output_dir()
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[{TEMPLATE_ID}] report written to {out / 'report.json'}")
    return 0


def _detect_gpu() -> bool:
    # Best-effort, dependency-free probe. Returns True only if a CUDA-capable
    # device is actually reachable; never crashes the task on failure.
    try:
        import subprocess  # noqa: PLC0415

        r = subprocess.run(
            ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return r.returncode == 0 and bool(r.stdout.strip())
    except Exception:
        return False


if __name__ == "__main__":
    raise SystemExit(main())
