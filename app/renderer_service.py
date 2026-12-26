"""Secret-less renderer sidecar service.

This process owns headless Chromium and the validating browser proxy. It has no database,
no wallet settings and no macaroon signing key. The only caller is the API container over
the internal Docker network, authenticated with a shared header token.

Run with ``uvicorn app.renderer_service:app --host 0.0.0.0 --port 8000``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import time
from contextlib import asynccontextmanager
from typing import Any, Callable, Literal

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from . import __version__
from .catalog import RENDERER_RENDER_PATH, RENDERER_SCREENSHOT_PATH, RENDERER_TOKEN_HEADER
from .errors import AppError, RenderUnavailableError
from .models import RenderExtractRequest, ScreenshotPdfRequest
from .renderer import PlaywrightRenderer
from .renderer_auth import (
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    MAX_CLOCK_SKEW_SECONDS,
    verify_render_request,
)
from .request_validation import validation_error_payload
from .security import SafeResolver

logger = logging.getLogger("app.renderer")

MAX_RENDER_REQUEST_BYTES = 65_536
MAX_PENDING_NONCES = 4096


class RendererSettings(BaseSettings):
    """Settings needed by the renderer container only. No API or wallet secrets exist here."""

    model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    app_name: str = "l402-renderer"
    api_version: str = __version__
    renderer_internal_token: SecretStr = SecretStr("")

    fetch_connect_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    render_timeout_seconds: float = Field(default=6.0, ge=1.0, le=6.0)
    render_queue_timeout_seconds: float = Field(default=2.0, ge=0.1, le=2.0)
    render_wait_until: Literal["domcontentloaded", "load", "networkidle"] = "networkidle"
    render_max_html_bytes: int = Field(default=1_500_000, ge=65_536, le=10_000_000)
    render_max_session_bytes: int = Field(default=15_000_000, ge=1, le=200_000_000)
    render_max_outbound_bytes: int = Field(default=262_144, ge=1024, le=10_000_000)
    render_max_concurrency: int = Field(default=2, ge=1, le=2)
    render_max_uses: int = Field(default=25, ge=1, le=25)
    render_upstream_proxy_host: str = ""
    render_upstream_proxy_port: int = Field(default=8888, ge=1, le=65535)
    user_agent: str = ""

    @field_validator("renderer_internal_token")
    @classmethod
    def _strip_token(cls, value: SecretStr) -> SecretStr:
        return SecretStr(value.get_secret_value().strip())

    @field_validator("render_upstream_proxy_host")
    @classmethod
    def _strip_upstream_proxy_host(cls, value: str) -> str:
        return value.strip()

    @field_validator("user_agent")
    @classmethod
    def _strip_user_agent(cls, value: str) -> str:
        return value.strip()

    @property
    def resolved_user_agent(self) -> str:
        return self.user_agent or f"L402-Web-Tools-Renderer/{self.api_version}"


def _error_response(status_code: int, error: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "message": message},
        headers={"Cache-Control": "no-store"},
    )


def create_renderer_app(
    settings: RendererSettings | None = None,
    *,
    renderer: Any | None = None,
    clock: Callable[[], float] | None = None,
) -> FastAPI:
    settings = settings or RendererSettings()
    now_fn = clock or time.time
    service_started_at = float(now_fn())
    used_nonces: dict[str, float] = {}
    resolver = SafeResolver(timeout=settings.fetch_connect_timeout_seconds)
    owned_renderer = renderer is None
    if renderer is None:
        renderer = PlaywrightRenderer(settings, resolver)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        if not settings.renderer_internal_token.get_secret_value():
            logger.error("RENDERER_INTERNAL_TOKEN is empty; /internal/render rejects every request.")
        logger.info("Starting %s v%s", settings.app_name, settings.api_version)
        try:
            yield
        finally:
            if owned_renderer:
                close = getattr(renderer, "close", None)
                if callable(close):
                    try:
                        await close()
                    except Exception:
                        pass
            close_resolver = getattr(resolver, "close", None)
            if callable(close_resolver):
                try:
                    await close_resolver()
                except Exception:
                    pass

    app = FastAPI(
        title=settings.app_name,
        version=settings.api_version,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.renderer = renderer

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
        content: dict[str, Any] = dict(exc.details)
        content["error"] = exc.error_code
        content["message"] = exc.message
        return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers or None)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.api_version,
            "kind": "renderer",
        }

    async def _read_authorized_body(request: Request) -> tuple[bytes | None, JSONResponse | None]:
        expected = settings.renderer_internal_token.get_secret_value()
        provided = request.headers.get(RENDERER_TOKEN_HEADER, "")
        if not expected or not provided or not hmac.compare_digest(provided, expected):
            return None, _error_response(401, "unauthorized", "Invalid internal renderer token.")
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_RENDER_REQUEST_BYTES:
                    return None, _error_response(413, "payload_too_large", "Render request body is too large.")
            except ValueError:
                pass
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > MAX_RENDER_REQUEST_BYTES:
                return None, _error_response(413, "payload_too_large", "Render request body is too large.")
        body = bytes(raw)
        timestamp = request.headers.get(HEADER_TIMESTAMP)
        nonce = request.headers.get(HEADER_NONCE)
        signature = request.headers.get(HEADER_SIGNATURE)
        signature_error = verify_render_request(expected, timestamp, nonce, signature, body)
        if signature_error is not None:
            return None, _error_response(401, "unauthorized", "Invalid internal renderer request signature.")
        try:
            timestamp_value = int(str(timestamp))
        except ValueError:
            return None, _error_response(401, "unauthorized", "Invalid renderer timestamp.")
        if timestamp_value < int(service_started_at) - 1:
            return None, _error_response(401, "unauthorized", "Expired renderer timestamp.")
        now = float(now_fn())
        if abs(now - float(timestamp_value)) > MAX_CLOCK_SKEW_SECONDS:
            return None, _error_response(401, "unauthorized", "Expired renderer timestamp.")
        if nonce is None:
            return None, _error_response(401, "unauthorized", "Invalid internal renderer request signature.")
        for key, expiry in list(used_nonces.items()):
            if expiry <= now:
                used_nonces.pop(key, None)
        if nonce in used_nonces:
            return None, _error_response(401, "unauthorized", "Replayed renderer nonce.")
        if len(used_nonces) >= MAX_PENDING_NONCES:
            oldest = min(used_nonces, key=used_nonces.__getitem__)
            used_nonces.pop(oldest, None)
        used_nonces[nonce] = now + MAX_CLOCK_SKEW_SECONDS * 2.0
        return body, None

    @app.post(RENDERER_RENDER_PATH)
    async def internal_render(request: Request) -> JSONResponse:
        body, error = await _read_authorized_body(request)
        if error is not None:
            return error
        assert body is not None
        try:
            payload = RenderExtractRequest.model_validate_json(body)
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content=validation_error_payload(exc),
                headers={"Cache-Control": "no-store"},
            )
        rendered = await renderer.render(payload.url, payload.selectors)
        return JSONResponse(
            content={
                "requested_url": rendered.requested_url,
                "url": rendered.url,
                "status_code": int(rendered.status_code),
                "html": rendered.html,
                "structured": rendered.structured,
                "render_time_ms": int(rendered.render_time_ms),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(RENDERER_SCREENSHOT_PATH)
    async def internal_screenshot(request: Request) -> JSONResponse:
        body, error = await _read_authorized_body(request)
        if error is not None:
            return error
        assert body is not None
        try:
            payload = ScreenshotPdfRequest.model_validate_json(body)
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content=validation_error_payload(exc),
                headers={"Cache-Control": "no-store"},
            )
        capture = getattr(renderer, "screenshot", None)
        if not callable(capture):
            raise RenderUnavailableError("The rendering engine does not support screenshots.")
        shot = await capture(payload.url, payload.format, payload.full_page)
        content = bytes(shot.content)
        return JSONResponse(
            content={
                "requested_url": shot.requested_url,
                "url": shot.url,
                "status_code": int(shot.status_code),
                "format": shot.format,
                "full_page": bool(shot.full_page),
                "height_px": int(shot.height_px),
                "render_time_ms": int(shot.render_time_ms),
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "content_base64": base64.b64encode(content).decode("ascii"),
            },
            headers={"Cache-Control": "no-store"},
        )

    return app


app = create_renderer_app()
