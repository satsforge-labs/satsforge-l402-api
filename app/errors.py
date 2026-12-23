"""Application error types with stable HTTP mappings."""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    """An expected error that is safe to return to an API client."""

    status_code: int = 400
    error_code: str = "bad_request"

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}
        self.headers = headers or {}


class InvalidURLError(AppError):
    status_code = 400
    error_code = "invalid_url"


class InvalidDomainError(AppError):
    status_code = 400
    error_code = "invalid_domain"


class SSRFBlockedError(AppError):
    status_code = 403
    error_code = "ssrf_blocked"


class FetchError(AppError):
    status_code = 502
    error_code = "upstream_fetch_failed"


class UpstreamTimeoutError(FetchError):
    status_code = 504
    error_code = "upstream_timeout"


class UpstreamTooLargeError(FetchError):
    status_code = 502
    error_code = "upstream_too_large"


class TooManyRedirectsError(FetchError):
    status_code = 502
    error_code = "too_many_redirects"


class UnsupportedContentTypeError(AppError):
    status_code = 422
    error_code = "unsupported_content_type"


class ContentExtractionError(AppError):
    status_code = 422
    error_code = "no_extractable_content"


class RenderError(AppError):
    status_code = 502
    error_code = "render_failed"


class RenderUnavailableError(AppError):
    status_code = 503
    error_code = "render_unavailable"


class RenderBusyError(RenderUnavailableError):
    """The render queue is full; retry shortly."""

    error_code = "render_busy"

    def __init__(self, message: str = "The render queue is busy. Retry shortly.") -> None:
        super().__init__(message, headers={"Retry-After": "5"})


class ExtractionResourceError(AppError):
    """An extraction worker hit its memory limit or stopped unexpectedly."""

    status_code = 422
    error_code = "extraction_resource_limit"


class SearchError(AppError):
    status_code = 502
    error_code = "search_upstream_failed"


class HostResolutionError(Exception):
    """Internal signal that DNS resolution failed."""


class LightningError(Exception):
    """The configured Lightning backend could not create or verify an invoice."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "lightning_unavailable",
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.retry_after_seconds = retry_after_seconds


class LightningTimeoutError(LightningError):
    """The Lightning backend did not answer within its hard timeout."""

    def __init__(self, message: str = "The Lightning backend timed out.") -> None:
        super().__init__(message, reason="lightning_backend_timeout")


class LightningCircuitOpenError(LightningError):
    """Repeated invoice failures opened the backend circuit breaker."""

    def __init__(self, message: str = "The Lightning backend is temporarily paused.") -> None:
        super().__init__(message, reason="lightning_circuit_open", retry_after_seconds=30)


class StateStoreError(Exception):
    """The SQLite state database could not be read or written."""
