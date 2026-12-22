"""HTTP client for the XMATR control plane Task API.

The SDK enforces TLS certificate verification: ``verify_ssl`` defaults to
``True`` and passing ``False`` raises :class:`TlsConfigError` instead of
silently accepting an insecure connection. When the control plane is served
over HTTPS with a private/internal CA, pass its PEM bundle via ``ca_bundle``.
"""

from __future__ import annotations

import os
from typing import Any, Mapping, Optional

import httpx

from .errors import ApiError, TlsConfigError
from .signing import DEV_TEMPLATE_PUBLISHER_KEY, verify_manifest


class XmatrClient:
    """Synchronous client for the XMATR control plane.

    Args:
        base_url: Control plane API base URL, e.g. ``https://api.example.com``.
        verify_ssl: Verify the server TLS certificate. Must be ``True``;
            ``False`` is rejected.
        ca_bundle: Optional path to a PEM CA bundle used to verify the server
            certificate. When unset the system/Certifi trust store is used.
        timeout: Request timeout in seconds.
    """

    def __init__(
        self,
        base_url: str,
        *,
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
        self.base_url = base_url.rstrip("/")
        self._ca_bundle = ca_bundle
        # httpx `verify` accepts a bool or a path to a CA bundle. Passing the
        # bundle path makes httpx load it as the trust store; True falls back
        # to the Certifi/system store.
        verify: Any = ca_bundle if ca_bundle else True
        self._client = httpx.Client(base_url=self.base_url, verify=verify, timeout=timeout)

    @classmethod
    def from_env(cls, **overrides: Any) -> "XmatrClient":
        """Build a client from ``XMATR_API_URL`` / ``XMATR_CA_BUNDLE`` env vars."""
        base_url = overrides.pop("base_url", None) or os.environ.get(
            "XMATR_API_URL", "http://127.0.0.1:8090"
        )
        ca_bundle = overrides.pop("ca_bundle", None) or os.environ.get("XMATR_CA_BUNDLE")
        return cls(base_url, ca_bundle=ca_bundle, **overrides)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "XmatrClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def health(self) -> dict:
        resp = self._client.get("/health")
        return self._parse(resp)

    def submit_task(self, template_id: str, params: Optional[Mapping[str, Any]] = None) -> dict:
        """Submit a task. Returns ``{"task_id": ..., "status": "QUEUED"}``."""
        payload = {"template_id": template_id, "params": params or {}}
        resp = self._client.post("/v1/tasks", json=payload)
        return self._parse(resp)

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
