"""Errors raised by the XMATR SDK."""


class XmatrError(Exception):
    """Base class for all SDK errors."""


class TlsConfigError(XmatrError):
    """Raised when TLS verification is disabled or misconfigured.

    The SDK never allows disabling TLS certificate verification; callers that
    pass ``verify_ssl=False`` get this error rather than silently downgrading
    to an insecure connection.
    """


class ManifestError(XmatrError):
    """Raised when a template manifest fails structural validation."""


class SignatureError(XmatrError):
    """Raised when a template manifest's signature is missing or invalid."""


class ApiError(XmatrError):
    """Raised when the control plane returns a non-success response."""

    def __init__(self, status: int, body: dict) -> None:
        self.status = status
        self.body = body
        super().__init__(f"control plane returned {status}: {body}")
