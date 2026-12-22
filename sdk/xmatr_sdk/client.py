"""HTTP client for the XMATR control plane Task API.

The SDK enforces TLS certificate verification: ``verify_ssl`` defaults to
``True`` and passing ``False`` raises :class:`TlsConfigError` instead of
silently accepting an insecure connection. When the control plane is served
over HTTPS with a private/internal CA, pass its PEM bundle via ``ca_bundle``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Union

import httpx

from .errors import ApiError, TlsConfigError
from .signing import DEV_TEMPLATE_PUBLISHER_KEY, verify_manifest


@dataclass
class TaskRequest:
    """A task submission request (07 附录 B).

    Attributes:
        template_id: Signed template id from the catalog.
        params: Template parameters (validated against the manifest's
            ``input_schema`` by the control plane).
        inputs: Named input objects (pre-signed URLs + hashes). Requires the
            object store (WP-6).
        idempotency_key: Deduplication key sent as the ``Idempotency-Key`` header.
        result_retention_days: Override the manifest's default retention.
    """

    template_id: str
    params: Mapping[str, Any] = field(default_factory=dict)
    inputs: Mapping[str, Any] = field(default_factory=dict)
    idempotency_key: Optional[str] = None
    result_retention_days: Optional[int] = None


class XmatrClient:
    """Synchronous client for the XMATR control plane.

    Args:
        base_url: Control plane API base URL, e.g. ``https://api.example.com``.
            May also be passed as ``api_url`` to match the 07 appendix B example.
        api_url: Alias for ``base_url`` (07 naming).
        api_key: User API key, sent as ``Authorization: Bearer <key>``. The P0
            control plane does not yet authenticate requests; the header is sent
            for forward compatibility.
        verify_ssl: Verify the server TLS certificate. Must be ``True``;
            ``False`` is rejected.
        ca_bundle: Optional path to a PEM CA bundle used to verify the server
            certificate. When unset the system/Certifi trust store is used.
        timeout: Request timeout in seconds.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        *,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        verify_ssl: bool = True,
        ca_bundle: Optional[str] = None,
        timeout: float = 30.0,
    ) -> None:
        if not verify_ssl:
            raise TlsConfigError(
                "xmatr-sdk does not support verify_ssl=False; TLS certificate "
                "verification is mandatory. Supply a PEM CA bundle via "
                "ca_bundle if the control plane uses a private CA."
            )
        url = api_url or base_url
        if not url:
            raise TlsConfigError("either base_url or api_url is required")
        self.base_url = url.rstrip("/")
        self.api_key = api_key
        self._ca_bundle = ca_bundle
        verify: Any = ca_bundle if ca_bundle else True
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else None
        self._client = httpx.Client(
            base_url=self.base_url, verify=verify, timeout=timeout, headers=headers
        )

    @classmethod
    def from_env(cls, **overrides: Any) -> "XmatrClient":
        """Build a client from ``XMATR_API_URL`` / ``XMATR_CA_BUNDLE`` env vars."""
        base_url = (
            overrides.pop("base_url", None)
            or overrides.pop("api_url", None)
            or os.environ.get("XMATR_API_URL", "http://127.0.0.1:8090")
        )
        ca_bundle = overrides.pop("ca_bundle", None) or os.environ.get("XMATR_CA_BUNDLE")
        return cls(base_url=base_url, ca_bundle=ca_bundle, **overrides)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "XmatrClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def health(self) -> dict:
        resp = self._client.get("/health")
        return self._parse(resp)

    def submit_task(
        self,
        task: Union[TaskRequest, str],
        params: Optional[Mapping[str, Any]] = None,
    ) -> dict:
        """Submit a task. Returns ``{"task_id": ..., "status": "QUEUED"}``.

        Accepts a :class:`TaskRequest` (07 appendix B) or a bare ``template_id``
        string with optional ``params`` for the simpler call path.
        """
        if isinstance(task, TaskRequest):
            payload: dict[str, Any] = {
                "template_id": task.template_id,
                "params": dict(task.params) if task.params else {},
            }
            if task.inputs:
                payload["inputs"] = dict(task.inputs)
            if task.result_retention_days is not None:
                payload["result_retention_days"] = task.result_retention_days
            headers = (
                {"Idempotency-Key": task.idempotency_key}
                if task.idempotency_key
                else None
            )
            resp = self._client.post("/v1/tasks", json=payload, headers=headers)
        else:
            payload = {"template_id": task, "params": params or {}}
            resp = self._client.post("/v1/tasks", json=payload)
        return self._parse(resp)

    def upload_file(self, *args: Any, **kwargs: Any) -> Any:
        """Upload an input file to object storage.

        Deferred to WP-6 (object store + presigned URLs are not yet wired).
        """
        raise NotImplementedError(
            "upload_file is deferred to WP-6 (object storage not yet available)"
        )

    def wait_for_completion(self, *args: Any, **kwargs: Any) -> Any:
        """Poll a task until it reaches a terminal state.

        Deferred to WP-6 (task status read API lands there).
        """
        raise NotImplementedError(
            "wait_for_completion is deferred to WP-6 (task status read API)"
        )

    def download_result(self, *args: Any, **kwargs: Any) -> Any:
        """Download a task result from object storage.

        Deferred to WP-6 (object store + presigned URLs are not yet wired).
        """
        raise NotImplementedError(
            "download_result is deferred to WP-6 (object storage not yet available)"
        )

    def verify_template_manifest(
        self,
        manifest: Mapping[str, Any],
        trusted_publishers: Optional[list[str]] = None,
    ) -> None:
        """Verify a template manifest's structure + signature + publisher trust.

        Convenience wrapper around :func:`xmatr_sdk.signing.verify_manifest`.
        Defaults the trusted set to the dev publisher key.
        """
        trusted = (
            [DEV_TEMPLATE_PUBLISHER_KEY]
            if trusted_publishers is None
            else trusted_publishers
        )
        verify_manifest(manifest, trusted_publishers=trusted)

    @staticmethod
    def _parse(resp: httpx.Response) -> dict:
        if resp.status_code >= 400:
            try:
                body = resp.json()
            except ValueError:
                body = {"error": resp.text}
            raise ApiError(resp.status_code, body)
        return resp.json()


# 07 appendix B uses the ``XMATRClient`` spelling; expose it as an alias.
XMATRClient = XmatrClient
