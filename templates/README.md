# Task Templates

Signed, reviewable units of work the XMATR network will accept. Each template
ships a `manifest.json` (signed by a trusted publisher) and a small runtime
module that the node executes.

## Shipped templates

| Template | Runtime command | Purpose |
| :--- | :--- | :--- |
| `gpu.benchmark.v1` | `python3 -m xmatr_templates.gpu_benchmark` | Reports device throughput; validates a node's GPU execution path end to end. |
| `image.transform.v1` | `python3 -m xmatr_templates.image_transform` | Resizes/converts an input image object and writes a transformed output object. |

## Manifest schema and public boundary

Manifests follow the field set in Private doc 07 (附录 A) and 17 §1:
`template_id`, `version`/`semver`, `author`, `image`, `supported_hardware`,
`input_schema`, `output_schema`, `resource_limits`, `network_policy`,
`execution`, `verification`, `data_classification`, `result_retention_days`,
`license` (and `input_safety` for `image.transform.v1`), plus the signing
metadata `publisher`, `created_at`, `signature`.

The 07 examples also include a `replication` block carrying **internal**
parameters (recompute rates, `min_reputation`, `tolerance`, `cost_bearer`,
`on_mismatch`). Those are platform-side policy and are **not** published here:
P0 disables recompute, so the public manifests omit `replication` entirely. The
recompute strategy is governed by the platform, not by the public template
artifact.

## Signing scheme

Manifests are signed with **ed25519**. The signer serializes the manifest to
JSON, removes the `signature` field, canonicalizes it (recursively sorted object
keys, compact separators — equivalent to
`json.dumps(v, sort_keys=True, separators=(",",":"))`), and signs the resulting
bytes. The hex-encoded public key of the signer is stored in `publisher`; the
base64 signature is stored in `signature`.

The control plane only accepts a template whose signature verifies **and** whose
`publisher` is in the trusted set (the dev key by default; override with the
`XMATR_TEMPLATE_PUBLISHER_KEYS` env var, comma-separated hex keys).

The Rust signer/verifier lives in `xmatr-templates/`; the Python verifier lives
in `sdk/xmatr_sdk/signing.py`. They agree byte-for-byte on the canonical
payload (covered by cross-language tests).

## Sign / verify with the CLI

```sh
# Generate a publisher keypair (writes PKCS#8 DER; keep the private half secret)
cargo run -p xmatr-templates --bin xmatr-template -- generate-key --out dev-key.pkcs8

# Sign a manifest in place (sets publisher + signature)
cargo run -p xmatr-templates --bin xmatr-template -- sign templates/gpu.benchmark.v1/manifest.json --key dev-key.pkcs8

# Verify (against the dev trusted set, or --trusted <hex>...)
cargo run -p xmatr-templates --bin xmatr-template -- verify templates/gpu.benchmark.v1/manifest.json

# List catalog ids
cargo run -p xmatr-templates --bin xmatr-template -- list
```

## Running a template runtime locally

Each template's `command` runs with the template directory on `PYTHONPATH` and
params/input/output paths supplied via environment variables:

```sh
# gpu.benchmark.v1
XMATR_PARAMS='{"duration_seconds":1,"precision":"fp32"}' \
XMATR_OUTPUT_DIR=./out \
PYTHONPATH=templates/gpu.benchmark.v1 \
python3 -m xmatr_templates.gpu_benchmark

# image.transform.v1
XMATR_PARAMS='{"format":"png","width":512,"height":512}' \
XMATR_INPUT_IMAGE=./in.png \
XMATR_OUTPUT_OUTPUT=./out.png \
XMATR_OUTPUT_DIR=./out \
PYTHONPATH=templates/image.transform.v1 \
python3 -m xmatr_templates.image_transform
```

`gpu.benchmark.v1` reports a CPU baseline with `gpu_available: false` when no
CUDA device is reachable; real GPU metrics require an A2000-class node under the
supervisor runtime (see DEV-38).

## Rotating the publisher key

The committed dev public key is `xmatr_templates::catalog::DEV_TEMPLATE_PUBLISHER_KEY`
and also mirrored in `sdk/xmatr_sdk/signing.py`. To rotate: generate a fresh
keypair, re-sign every manifest, update both constants, and set
`XMATR_TEMPLATE_PUBLISHER_KEYS` in production to the new key. The private half is
never committed (`*.pkcs8` is gitignored).
