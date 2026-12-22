# xmatr-sdk

Python client for the XMATR GPU Sharing control plane. Submits tasks and
verifies signed template manifests — including cross-language verification of
manifests produced by the Rust signer in `xmatr-templates/`.

## Install

```sh
pip install -e ./sdk
```

Requires Python ≥ 3.9. Dependencies: `httpx`, `cryptography`, `certifi`.

## Usage

```python
from xmatr_sdk import XmatrClient

with XmatrClient("https://api.example.com", ca_bundle="/etc/xmatr/ca.pem") as client:
    print(client.health())                       # {"status": "ok"}
    task = client.submit_task(
        "gpu.benchmark.v1",
        params={"duration_seconds": 10},
    )
    print(task)                                  # {"task_id": "...", "status": "QUEUED"}
```

Environment-driven construction:

```sh
export XMATR_API_URL=https://api.example.com
export XMATR_CA_BUNDLE=/etc/xmatr/ca.pem
```

```python
client = XmatrClient.from_env()
```

### 07 appendix B style: `XMATRClient` + `TaskRequest`

`XMATRClient` is an alias of `XmatrClient` matching the 07 example spelling, and
`TaskRequest` carries the full submission payload:

```python
from xmatr_sdk import XMATRClient, TaskRequest

client = XMATRClient(
    api_url="https://api.example.com",
    api_key="user-api-key",
    verify_ssl=True,
    ca_bundle="./ca.crt",
)
task = client.submit_task(TaskRequest(
    template_id="image.transform.v1",
    params={"format": "png"},
    idempotency_key="my-task-001",
))
```

### Deferred to WP-6

`upload_file`, `wait_for_completion`, and `download_result` depend on the object
store (presigned URLs) and the task-status read API, which land in WP-6. They are
present on the client but raise `NotImplementedError` until then; the 07 appendix
B call chain is otherwise implemented above.

## TLS policy — verification is mandatory

The SDK **never** disables TLS certificate verification. Passing
`verify_ssl=False` raises `TlsConfigError` immediately rather than silently
opening an insecure connection:

```python
from xmatr_sdk import XmatrClient, TlsConfigError

try:
    XmatrClient("https://api.example.com", verify_ssl=False)
except TlsConfigError:
    ...  # verification cannot be turned off
```

When the control plane uses a private/internal CA, pass its PEM bundle via
`ca_bundle` (or the `XMATR_CA_BUNDLE` env var). The bundle is loaded into the
HTTP transport's trust store at construction time.

`from_env()` defaults `XMATR_API_URL` to `http://127.0.0.1:8090` for local
development only. Plain HTTP is **not** suitable for production — where TLS
verification cannot protect the connection, always point the SDK at an
`https://` endpoint with a real CA bundle.

## Verifying a signed template manifest

```python
import json
from xmatr_sdk import verify_manifest

with open("templates/gpu.benchmark.v1/manifest.json") as f:
    manifest = json.load(f)

verify_manifest(manifest)  # defaults to trusting the dev publisher key
# pass trusted_publishers=[...] to assert a specific publisher set
```

`verify_manifest` checks the schema version, publisher key format, the embedded
ed25519 signature (recomputing the canonical payload the same way the Rust
signer does), and optional publisher trust.

## Tests

```sh
cd sdk
pytest -q
```

Includes cross-language tests that load the two committed manifests and verify
them in Python against the dev publisher key — proving the Rust signer and
Python verifier agree.
