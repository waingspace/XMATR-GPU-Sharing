"""Runtime for the ``image.transform.v1`` template.

Reads the input image from ``XMATR_INPUT_IMAGE`` and the output path from
``XMATR_OUTPUT_OUTPUT``; params (``format``, ``width``, ``height``) come from
``XMATR_PARAMS`` (JSON). Writes ``report.json`` into ``XMATR_OUTPUT_DIR``.

Uses Pillow when available; otherwise performs a byte copy and reports that
resizing/conversion was skipped (so the template stays runnable without extra
dependencies).
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

TEMPLATE_ID = "image.transform.v1"


def _load_params() -> dict:
    raw = os.environ.get("XMATR_PARAMS")
    if not raw:
        return {}
    return json.loads(raw)


def _output_dir() -> Path:
    return Path(os.environ.get("XMATR_OUTPUT_DIR", "./xmatr-output"))


def main() -> int:
    params = _load_params()
    fmt = str(params.get("format", "png")).lower()
    width = int(params.get("width", 1024))
    height = int(params.get("height", 1024))

    src = os.environ.get("XMATR_INPUT_IMAGE")
    dst = os.environ.get("XMATR_OUTPUT_OUTPUT")
    if not src or not dst:
        raise SystemExit(
            "image.transform.v1 requires XMATR_INPUT_IMAGE and XMATR_OUTPUT_OUTPUT"
        )

    src_path = Path(src)
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "template_id": TEMPLATE_ID,
        "input": str(src_path),
        "output": str(dst_path),
        "requested": {"format": fmt, "width": width, "height": height},
    }

    resized = False
    try:
        from PIL import Image  # noqa: PLC0415

        with Image.open(src_path) as im:
            report["input_size"] = list(im.size)
            report["input_mode"] = im.mode
            out = im.convert("RGB") if fmt in {"jpeg", "jpg"} else im
            out = out.resize((width, height))
            save_fmt = "JPEG" if fmt in {"jpeg", "jpg"} else fmt.upper()
            out.save(dst_path, format=save_fmt)
            resized = True
            report["output_size"] = list(out.size)
    except Exception as exc:  # pragma: no cover - depends on Pillow availability
        shutil.copyfile(src_path, dst_path)
        report["warning"] = f"Pillow unavailable or transform failed ({exc!r}); copied bytes without resize"

    report["resized"] = resized

    out_dir = _output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[{TEMPLATE_ID}] output written to {dst_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
