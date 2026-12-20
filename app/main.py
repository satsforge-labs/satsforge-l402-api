"""FastAPI application factory and routes."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager, suppress
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .catalog import ENDPOINTS, ENDPOINTS_BY_PATH
from .config import Settings
from .discovery import (
    build_ai_plugin,
    build_llms_txt,
    build_mcp_manifest,
    build_root_index,
    openapi_description,
)
from .dns_ssl_service import DnsSslAuditor, SystemDnsClient
from .errors import AppError
from .l402 import L402Service
from .lightning import LightningBackend, create_lightning_backend
from .markdown_service import extract_clean_markdown
from .metadata_service import extract_metadata as extract_page_metadata
from .middleware import (
    SECURITY_HEADERS,
    BodySizeLimitMiddleware,
    L402Middleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
)
from .models import (
    CleanMarkdownResponse,
    DnsSslReport,
    DomainRequest,
    ExtractMetadataResponse,
    UrlRequest,
)
from .request_validation import validation_error_payload
from .revenue import RevenueTracker
from .security import SafeFetcher, SafeResolver

logger = logging.getLogger("app.main")
_logging_configured = False


def _configure_logging() -> None:
    global _logging_configured
    logging.getLogger("app").setLevel(logging.INFO)
    # httpx logs every outbound call at INFO; keep API logs readable.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    if _logging_configured:
        return
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
    _logging_configured = True


def create_app(
    settings: Settings | None = None,
    *,
    lightning_backend: LightningBackend | None = None,
    fetcher: Any | None = None,
    auditor: Any | None = None,
    now_fn: Callable[[], float] | None = None,
) -> FastAPI:
    """Application factory. Dependencies can be injected for tests."""
    _configure_logging()
    settings = settings or Settings()
    revenue = RevenueTracker(settings.revenue_ledger_path, settings.revenue_goal_sats)
    backend: LightningBackend = lightning_backend or create_lightning_backend(settings)

    if fetcher is None:
        fetch_resolver = SafeResolver(timeout=settings.fetch_connect_timeout_seconds)
        fetcher = SafeFetcher(
            max_bytes=settings.fetch_max_bytes,
            max_redirects=settings.fetch_max_redirects,
            timeout_seconds=settings.fetch_timeout_seconds,
            connect_timeout_seconds=settings.fetch_connect_timeout_seconds,
            user_agent=settings.resolved_user_agent,
            resolver=fetch_resolver,
        )
    if auditor is None:
        tls_resolver = SafeResolver(timeout=min(settings.tls_timeout_seconds, settings.fetch_connect_timeout_seconds))
        auditor = DnsSslAuditor(
            dns_client=SystemDnsClient(timeout_seconds=settings.dns_timeout_seconds),
            resolver=tls_resolver,
            tls_timeout_seconds=settings.tls_timeout_seconds,
        )

    l402_service = L402Service(settings, backend, revenue, now_fn=now_fn)
    limiter = SlidingWindowRateLimiter(settings.rate_limit_requests, settings.rate_limit_window_seconds)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        if settings.demo_mode:
            logger.warning(
                "DEMO_MODE is enabled: payments are simulated with a fixed test preimage; no real sats are collected."
            )
        logger.info(
            "Starting %s v%s: provider=%s base_url=%s rate_limit=%d/%ds",
            settings.app_name,
            settings.api_version,
            backend.provider_name,
            settings.public_base_url,
            settings.rate_limit_requests,
            settings.rate_limit_window_seconds,
        )
        if revenue.payment_count:
            logger.info(
                "Loaded %d logged payments from the revenue ledger (total %d sats, goal %d sats).",
                revenue.payment_count,
                revenue.total_sats,
                revenue.goal_sats,
            )
        yield
        close_fetcher = getattr(fetcher, "close", None)
        if callable(close_fetcher):
            with suppress(Exception):
                await close_fetcher()
        close_backend = getattr(backend, "close", None)
        if callable(close_backend):
            with suppress(Exception):
                await close_backend()
        close_auditor = getattr(auditor, "close", None)
        if callable(close_auditor):
            with suppress(Exception):
                await close_auditor()

    app = FastAPI(
        title=settings.app_name,
        version=settings.api_version,
        description=openapi_description(settings),
        openapi_url="/openapi.json",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
        openapi_tags=[
            {"name": "discovery", "description": "Free, self-describing endpoints. No payment required."},
            {
                "name": "paid",
                "description": "Pay-per-call endpoints protected by L402 (HTTP 402). Prices are in satoshis.",
            },
        ],
    )

    app.state.settings = settings
    app.state.revenue = revenue
    app.state.lightning_backend = backend
    app.state.fetcher = fetcher
    app.state.auditor = auditor
    app.state.l402 = l402_service
    app.state.rate_limiter = limiter

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
        content: dict[str, Any] = dict(exc.details)
        content["error"] = exc.error_code
        content["message"] = exc.message
        return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers or None)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content=validation_error_payload(exc))

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error while processing %s %s", request.method, request.url.path)
        # ServerErrorMiddleware sits outside the app middleware stack, so attach the
        # standard headers here as well.
        return JSONResponse(
            status_code=500,
            content={"error": "internal_error", "message": "An internal error occurred."},
            headers={**SECURITY_HEADERS, "Cache-Control": "no-store"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        codes = {
            400: "bad_request",
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            413: "payload_too_large",
            415: "unsupported_media_type",
            422: "validation_error",
            429: "rate_limit_exceeded",
            500: "internal_error",
            503: "service_unavailable",
        }
        detail = exc.detail if isinstance(exc.detail, str) else "Request failed."
        headers = dict(exc.headers) if exc.headers else None
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": codes.get(exc.status_code, "http_error"), "message": detail},
            headers=headers,
        )

    # ------------------------------------------------------------------
    # Discovery endpoints (free)
    # ------------------------------------------------------------------

    @app.get("/", tags=["discovery"], summary="Service index and price list")
    async def root() -> dict[str, Any]:
        return build_root_index(settings)

    @app.get("/healthz", tags=["discovery"], summary="Health check")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.api_version,
            "demo_mode": settings.demo_mode,
        }

    @app.get("/llms.txt", tags=["discovery"], summary="Instructions for LLMs and AI agents")
    async def llms_txt() -> PlainTextResponse:
        return PlainTextResponse(build_llms_txt(settings), media_type="text/plain; charset=utf-8")

    @app.get("/.well-known/ai-plugin.json", tags=["discovery"], summary="AI plugin manifest")
    async def ai_plugin_manifest() -> dict[str, Any]:
        return build_ai_plugin(settings)

    @app.get("/.well-known/mcp.json", tags=["discovery"], summary="MCP server and tool manifest")
    async def mcp_server_manifest() -> dict[str, Any]:
        return build_mcp_manifest(settings)

    # ------------------------------------------------------------------
    # Paid endpoints (protected by L402Middleware)
    # ------------------------------------------------------------------

    clean_spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]

    @app.post(
        clean_spec.path,
        tags=["paid"],
        summary=f"{clean_spec.name} ({clean_spec.price_sats} sats)",
        description=clean_spec.description,
        response_model=CleanMarkdownResponse,
    )
    async def clean_markdown_endpoint(payload: UrlRequest, request: Request) -> CleanMarkdownResponse:
        page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
        extracted = extract_clean_markdown(page.text, page.url)
        markdown = str(extracted["markdown"])
        return CleanMarkdownResponse(
            requested_url=page.requested_url,
            url=page.url,
            title=extracted["title"] if isinstance(extracted["title"], str) else None,
            markdown=markdown,
            word_count=int(extracted["word_count"]),
            markdown_characters=len(markdown),
        )

    metadata_spec = ENDPOINTS_BY_PATH["/v1/extract-metadata"]

    @app.post(
        metadata_spec.path,
        tags=["paid"],
        summary=f"{metadata_spec.name} ({metadata_spec.price_sats} sats)",
        description=metadata_spec.description,
        response_model=ExtractMetadataResponse,
    )
    async def extract_metadata_endpoint(payload: UrlRequest, request: Request) -> ExtractMetadataResponse:
        page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
        extracted = extract_page_metadata(page.text, page.url)
        return ExtractMetadataResponse(
            requested_url=page.requested_url,
            url=page.url,
            title=extracted["title"],
            language=extracted["language"],
            canonical_url=extracted["canonical_url"],
            open_graph=extracted["open_graph"],
            json_ld=extracted["json_ld"],
            external_links=extracted["external_links"],
        )

    audit_spec = ENDPOINTS_BY_PATH["/v1/dns-ssl-audit"]

    @app.post(
        audit_spec.path,
        tags=["paid"],
        summary=f"{audit_spec.name} ({audit_spec.price_sats} sats)",
        description=audit_spec.description,
        response_model=DnsSslReport,
    )
    async def dns_ssl_audit_endpoint(payload: DomainRequest, request: Request) -> DnsSslReport:
        report = await request.app.state.auditor.audit(payload.domain)
        return DnsSslReport.model_validate(report)

    # ------------------------------------------------------------------
    # OpenAPI customisation: public server URL, L402 scheme, 402 metadata
    # ------------------------------------------------------------------

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=openapi_description(settings),
            routes=app.routes,
            tags=app.openapi_tags,
        )
        schema["servers"] = [{"url": settings.public_base_url, "description": "Public base URL"}]
        components = schema.setdefault("components", {})
        components["securitySchemes"] = {
            "L402": {
                "type": "apiKey",
                "in": "header",
                "name": "Authorization",
                "description": (
                    "L402 token in the form 'L402 <macaroon>:<preimage>'. "
                    "Call the endpoint without Authorization to receive an HTTP 402 challenge."
                ),
            }
        }
        payment_required_schema = {
            "type": "object",
            "required": [
                "error", "reason", "message", "endpoint", "method", "price_sats", "currency",
                "payment_hash", "invoice", "macaroon", "expires_at", "expires_in_seconds",
                "demo_mode", "discovery", "instructions",
            ],
            "properties": {
                "error": {"type": "string", "example": "payment_required"},
                "reason": {
                    "type": "string",
                    "example": "missing_authorization",
                    "description": "Why the request was challenged, e.g. missing_authorization, token_expired or token_already_used.",
                },
                "message": {"type": "string"},
                "endpoint": {"type": "string"},
                "method": {"type": "string"},
                "price_sats": {"type": "integer"},
                "currency": {"type": "string", "example": "sat"},
                "payment_hash": {"type": "string"},
                "invoice": {"type": "string"},
                "macaroon": {"type": "string"},
                "expires_at": {"type": "string", "format": "date-time"},
                "expires_in_seconds": {"type": "integer"},
                "demo_mode": {"type": "boolean"},
                "discovery": {
                    "type": "object",
                    "properties": {
                        "llms_txt": {"type": "string"},
                        "openapi": {"type": "string"},
                        "mcp_manifest": {"type": "string"},
                    },
                },
                "demo_preimage": {"type": "string", "description": "Only present when DEMO_MODE=true."},
                "instructions": {"type": "array", "items": {"type": "string"}},
            },
        }
        paths = schema.get("paths", {})
        for spec in ENDPOINTS:
            operation = paths.get(spec.path, {}).get(spec.method.lower())
            if not isinstance(operation, dict):
                continue
            operation["x-price-sats"] = spec.price_sats
            operation["security"] = [{"L402": []}]
            responses = operation.setdefault("responses", {})
            responses["402"] = {
                "description": (
                    f"Payment required: pay {spec.price_sats} sats via L402 and retry with "
                    "Authorization: L402 <macaroon>:<preimage>."
                ),
                "headers": {
                    "WWW-Authenticate": {
                        "description": 'L402 macaroon="...", invoice="..."',
                        "schema": {"type": "string"},
                    }
                },
                "content": {"application/json": {"schema": payment_required_schema}},
            }
            responses["503"] = {
                "description": "Lightning backend or revenue ledger temporarily unavailable.",
            }
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]

    # Starlette runs the last added middleware first:
    # SecurityHeaders -> RateLimit -> BodySizeLimit -> L402 -> ExceptionMiddleware -> router.
    app.add_middleware(L402Middleware, service=l402_service)
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_payload_bytes)
    app.add_middleware(RateLimitMiddleware, limiter=limiter, trust_proxy_headers=settings.trust_proxy_headers)
    app.add_middleware(SecurityHeadersMiddleware)

    return app


app = create_app()
