"""FastAPI application factory and routes."""

from __future__ import annotations

import asyncio
import hmac
import inspect
import logging
import math
import os
import re
import threading
import time
import uuid
import warnings
from contextlib import asynccontextmanager, suppress
from copy import deepcopy
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic_core import PydanticSerializationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from .a2a import (
    A2A_METHODS,
    A2A_MESSAGE_SEND_PATH,
    A2A_PATH,
    A2A_PATHS,
    build_a2a_payment_error_openapi_schema,
    build_a2a_request_openapi_schema,
)
from .catalog import (
    ENDPOINTS,
    ENDPOINTS_BY_PATH,
    HERO_TOPUP_SATS,
    PREPAID_BALANCE_PATH,
    PREPAID_BALANCE_SPEC,
    RENDER_SELECTORS_SCHEMA,
    TOPUP_AMOUNTS,
    TOPUP_PAGE_PATH,
    TOPUP_PATH,
    TOPUP_QR_PATH,
    TOPUP_SPEC,
    TOPUP_STATUS_PATH,
    format_topup_amounts,
)
from .config import Settings
from .discovery import (
    _discovery_links,
    ABOUT_PATH,
    AGENT_CARD_ALIAS_PATH,
    AGENT_CARD_PATH,
    CONTACT_PATH,
    ECONOMICS_PATH,
    L402_DISCOVERY_PATH,
    LEGAL_PATH,
    LLMS_FULL_PATH,
    MCP_CARD_PATH,
    MCP_DOT_PATH,
    MCP_DOT_SUFFIX_PATH,
    MODELS_PATH,
    PLAYGROUND_PAGE_PATH,
    PRICING_PATH,
    PRIVACY_PATH,
    ROBOTS_PATH,
    SECURITY_TXT_PATH,
    SECURITY_TXT_ROOT_PATH,
    SERVER_CARD_PATH,
    SITEMAP_PATH,
    TERMS_PATH,
    X402_DISCOVERY_JSON_PATH,
    X402_DISCOVERY_PATH,
    build_a2a_descriptor,
    build_about,
    build_agent_card,
    build_ai_plugin,
    build_contact,
    build_economics,
    build_legal,
    build_llms_full_txt,
    build_llms_txt,
    build_mcp_manifest,
    build_mcp_server_card,
    build_models_catalog,
    build_payment_discovery,
    build_pricing,
    build_privacy,
    build_robots_txt,
    build_root_index,
    build_security_txt,
    build_sitemap,
    build_terms,
    build_topup_info,
    openapi_description,
    prefers_html,
)
from .dns_ssl_service import DnsSslAuditor, SystemDnsClient
from .errors import AppError
from .extraction import (
    ExtractionTimeoutError,
    prewarm_extraction_pool,
    run_clean_markdown,
    run_extract_metadata,
)
from .l402 import L402Service
from .lightning import LightningBackend, create_lightning_backend
from .eur import SatsEurConverter, SatsUsdConverter
from .integrity import verify_integrity
from .http_guards import (
    API_CSP,
    HSTS_HEADER,
    SECURITY_HEADERS,
    BodySizeLimitMiddleware,
    HostValidationMiddleware,
    RateLimitMiddleware,
    READ_RATE_LIMIT_REQUESTS,
    RequestLogMiddleware,
    SecurityHeadersMiddleware,
    SqliteRateLimiter,
    get_client_ip,
    normalize_network_ip,
)
from .page_security import (
    document_page_csp,
    landing_page_csp,
    strict_page_csp,
    topup_page_csp,
)
from .pages import (
    build_document_page,
    build_landing_page,
    build_pricing_page,
    build_topup_page,
    topup_script_sha256,
)
from .playground import build_playground_page, playground_script_sha256
from .prepaid_balance import check_prepaid_balance
from .qr import invoice_qr_svg
from .receipts import (
    RECEIPT_HEADER,
    VERIFY_RECEIPT_PATH,
    ReceiptService,
    VerifyReceiptRequest,
    VerifyReceiptResponse,
    receipt_matches_record,
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TRANSIENT_CLEANUP_INTERVAL_SECONDS = 60.0
BACKUP_INTERVAL_SECONDS = 6 * 3600.0
INTEGRITY_INTERVAL_SECONDS = 60.0
QUICK_CHECK_INTERVAL_SECONDS = 600.0
FUNNEL_CACHE_TTL_SECONDS = 20.0
HOT_BACKUP_KEEP = 50
LEADER_LEASE_TTL_SECONDS = 30.0
LEADER_HEARTBEAT_INTERVAL_SECONDS = 10.0
VERIFY_RECEIPT_RATE_LIMIT = 15
VERIFY_RECEIPT_RATE_WINDOW_SECONDS = 60.0

from .middleware import L402Middleware
from .models import (
    CleanMarkdownResponse,
    DnsSslReport,
    DomainRequest,
    ExtractMetadataResponse,
    PageMetadata,
    RenderExtractRequest,
    RenderExtractResponse,
    SearchResult,
    TopupRequest,
    TopupResponse,
    UrlRequest,
    WebSearchRequest,
    WebSearchResponse,
)
from .alerts import AlertNotifier
from .badge import BADGE_CSP, build_sustainability_svg
from .drill import drill_summary, run_recovery_drill
from .remote_renderer import RemoteRenderer
from .renderer import PlaywrightRenderer
from .request_validation import validation_error_payload
from .search_service import WebSearchService
from .state_store import StateStore, StateStoreError
from .security import SafeFetcher, SafeResolver
from .topup_status import (
    TopupStatusRateLimitedError,
    TopupStatusService,
    TopupStatusUnavailableError,
    UnknownPaymentHashError,
)

logger = logging.getLogger("app.main")
_logging_configured = False


def _configure_logging() -> None:
    global _logging_configured
    # urllib3 emits a cosmetic DependencyWarning for its optional SOCKS extra at import time.
    warnings.filterwarnings("ignore", message=r".*SOCKS support in urllib3.*", category=Warning)
    warnings.filterwarnings("ignore", category=Warning, module=r"urllib3\.contrib\.socks")
    logging.getLogger("app").setLevel(logging.INFO)
    # httpx logs every outbound call at INFO; keep API logs readable.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    # Structured RequestLogMiddleware lines replace Uvicorn access logs everywhere.
    logging.getLogger("uvicorn.access").disabled = True
    if _logging_configured:
        return
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
    _logging_configured = True


def _request_log_path(request: Request) -> str:
    return str(request.scope.get("a2a_original_path") or request.url.path)


async def _close_component(component: Any) -> None:
    """Close one app component, awaiting its closer only when it is awaitable."""
    closer = getattr(component, "close", None)
    if not callable(closer):
        return
    with suppress(Exception):
        result = closer()
        if inspect.isawaitable(result):
            await result


def create_app(
    settings: Settings | None = None,
    *,
    lightning_backend: LightningBackend | None = None,
    fetcher: Any | None = None,
    auditor: Any | None = None,
    renderer: Any | None = None,
    search_service: Any | None = None,
    eur_converter: SatsEurConverter | None = None,
    usd_converter: SatsUsdConverter | None = None,
    now_fn: Callable[[], float] | None = None,
    alert_notifier: AlertNotifier | None = None,
) -> FastAPI:
    """Application factory. Dependencies can be injected for tests."""
    _configure_logging()
    settings = settings or Settings()
    verify_integrity(
        secret=settings.resolved_integrity_secret,
        enforce=settings.integrity_enforce or not settings.demo_mode,
    )
    notifier = alert_notifier or AlertNotifier(settings.alert_webhook_url)
    store = StateStore(
        settings.state_db_path,
        settings.revenue_goal_eur,
        fallback_btc_eur_rate=settings.fallback_btc_eur_rate,
        clock=now_fn,
        free_calls_per_window=settings.free_calls_per_window,
        free_tier_window_seconds=settings.free_tier_window_seconds,
        free_global_daily_limit=settings.free_global_daily_limit,
        free_web_search_daily_limit=settings.free_web_search_daily_limit,
        free_domain_hourly_limit=settings.free_domain_hourly_limit,
        prepaid_expiry_seconds=settings.prepaid_macaroon_expiry_seconds,
        alert_callback=notifier.emit,
        ledger_hmac_key=settings.l402_secret_key.get_secret_value(),
        ledger_previous_hmac_keys=tuple(
            key for key in settings.l402_previous_secret_keys.split(",") if key
        ),
        invoice_global_burst=settings.max_invoices_global_burst,
        invoice_global_refill_per_hour=settings.max_invoices_global_per_hour,
        invoice_paying_reserve_fraction=settings.invoice_paying_reserve_percent / 100.0,
    )
    converter = eur_converter or SatsEurConverter(
        settings.fallback_btc_eur_rate,
        cache_ttl_seconds=settings.btc_eur_cache_seconds,
        timeout_seconds=settings.btc_eur_ticker_timeout_seconds,
    )
    usd_converter = usd_converter or SatsUsdConverter(
        settings.fallback_btc_usd_rate,
        cache_ttl_seconds=settings.btc_eur_cache_seconds,
        timeout_seconds=settings.btc_eur_ticker_timeout_seconds,
    )
    backend: LightningBackend = lightning_backend or create_lightning_backend(
        settings, alert_callback=notifier.emit
    )
    if lightning_backend is not None:
        for candidate in (lightning_backend, getattr(lightning_backend, "_primary", None)):
            setter = getattr(candidate, "set_alert_callback", None)
            if callable(setter):
                setter(notifier.emit)

    fetch_resolver = SafeResolver(timeout=settings.fetch_connect_timeout_seconds)
    if fetcher is None:
        fetcher = SafeFetcher(
            max_bytes=settings.fetch_max_bytes,
            max_redirects=min(settings.fetch_max_redirects, 3),
            timeout_seconds=settings.fetch_timeout_seconds,
            connect_timeout_seconds=settings.fetch_connect_timeout_seconds,
            user_agent=settings.resolved_user_agent,
            resolver=fetch_resolver,
        )
    if renderer is None:
        if settings.renderer_url.strip():
            renderer = RemoteRenderer(settings)
        else:
            renderer = PlaywrightRenderer(settings, fetch_resolver)
    if isinstance(renderer, RemoteRenderer):
        renderer.set_alert_callback(notifier.emit)
    if search_service is None:
        search_service = WebSearchService(
            fetcher,
            backend=settings.search_backend,
            brave_api_key=settings.resolved_brave_api_key,
            tavily_api_key=settings.tavily_api_key.get_secret_value(),
        )
    if auditor is None:
        tls_resolver = SafeResolver(timeout=min(settings.tls_timeout_seconds, settings.fetch_connect_timeout_seconds))
        auditor = DnsSslAuditor(
            dns_client=SystemDnsClient(timeout_seconds=settings.dns_timeout_seconds),
            resolver=tls_resolver,
            tls_timeout_seconds=settings.tls_timeout_seconds,
        )

    l402_service = L402Service(settings, backend, now_fn=now_fn)
    receipts_service = ReceiptService(settings)
    limiter = SqliteRateLimiter(store, settings.rate_limit_requests, settings.rate_limit_window_seconds)
    read_limiter = SqliteRateLimiter(
        store,
        max(settings.rate_limit_requests, READ_RATE_LIMIT_REQUESTS),
        settings.rate_limit_window_seconds,
        bucket_prefix="read",
    )
    topup_status_service = TopupStatusService(store, backend, alert_callback=notifier.emit)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        loop = asyncio.get_running_loop()
        notifier.bind_loop(loop)
        try:
            await asyncio.to_thread(store.initialize)
        except StateStoreError:
            # A PRAGMA quick_check failure schedules a webhook alert; give it a
            # short chance to leave before startup aborts.
            await notifier.flush()
            await notifier.aclose()
            raise
        integrity = await asyncio.to_thread(store.run_integrity_check)
        if not integrity.get("ok"):
            logger.error(
                "Startup integrity verification failed (%s); /healthz will report 503.",
                integrity.get("reason"),
            )
        lease_owner = f"worker-{uuid.uuid4().hex}"
        lease_state = {"active": False}
        try:
            lease_state["active"] = bool(
                await asyncio.to_thread(
                    store.try_acquire_leader_lease, lease_owner, LEADER_LEASE_TTL_SECONDS
                )
            )
        except StateStoreError as exc:
            logger.warning("Could not acquire the leader lease on startup: %s", exc)
        if lease_state["active"]:
            try:
                await asyncio.to_thread(store.run_maintenance)
            except StateStoreError as exc:
                logger.warning("Transient data cleanup and maintenance failed on startup: %s", exc)
            try:
                await asyncio.to_thread(store.backup_database, keep=HOT_BACKUP_KEEP)
            except StateStoreError as exc:
                logger.warning("Startup SQLite hot backup failed: %s", exc)
        else:
            logger.info("Another worker holds the maintenance leader lease; skipping startup maintenance and backup.")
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
        logger.info(
            "Free tier: %d free light calls per %d seconds per client network (IPv4 /24, IPv6 /48; "
            "render always paid); prepaid top-ups: %s sats; revenue goal: EUR %.2f.",
            settings.free_calls_per_window,
            settings.free_tier_window_seconds,
            ", ".join(str(amount) for amount in TOPUP_AMOUNTS),
            settings.revenue_goal_eur,
        )

        def _payment_summary() -> tuple[int, int]:
            return store.payment_count, store.total_sats

        payment_count, total_sats = await asyncio.to_thread(_payment_summary)
        if payment_count:
            logger.info(
                "Loaded %d logged payments from the state database (total %d sats, goal EUR %.2f).",
                payment_count,
                total_sats,
                store.goal_eur,
            )

        async def _leader_heartbeat() -> None:
            while True:
                await asyncio.sleep(LEADER_HEARTBEAT_INTERVAL_SECONDS)
                try:
                    lease_state["active"] = bool(
                        await asyncio.to_thread(
                            store.try_acquire_leader_lease,
                            lease_owner,
                            LEADER_LEASE_TTL_SECONDS,
                        )
                    )
                except StateStoreError as exc:
                    logger.warning("Leader lease renewal failed: %s", exc)
                    lease_state["active"] = False
                except Exception as exc:  # pragma: no cover - defensive background task
                    logger.warning("Leader lease renewal error: %s", type(exc).__name__)
                    lease_state["active"] = False

        async def _integrity_loop() -> None:
            last_quick_check = time.monotonic()
            while True:
                await asyncio.sleep(INTEGRITY_INTERVAL_SECONDS)
                if not lease_state["active"]:
                    continue
                try:
                    now_mono = time.monotonic()
                    include_quick = (now_mono - last_quick_check) >= QUICK_CHECK_INTERVAL_SECONDS
                    state = await asyncio.to_thread(
                        store.run_integrity_check, include_quick_check=include_quick
                    )
                    if include_quick:
                        last_quick_check = now_mono
                    if not state.get("ok"):
                        logger.error(
                            "Periodic integrity verification failed: %s", state.get("reason")
                        )
                except StateStoreError as exc:
                    logger.warning("Periodic integrity verification failed: %s", exc)
                except Exception as exc:  # pragma: no cover - defensive background task
                    logger.warning("Periodic integrity verification error: %s", type(exc).__name__)

        async def _maintenance_loop() -> None:
            while True:
                await asyncio.sleep(TRANSIENT_CLEANUP_INTERVAL_SECONDS)
                if not lease_state["active"]:
                    continue
                try:
                    await asyncio.to_thread(store.run_maintenance)
                except StateStoreError as exc:
                    logger.warning("Periodic SQLite maintenance failed: %s", exc)
                except Exception as exc:  # pragma: no cover - defensive background task
                    logger.warning("Periodic SQLite maintenance error: %s", type(exc).__name__)

        async def _backup_loop() -> None:
            while True:
                await asyncio.sleep(BACKUP_INTERVAL_SECONDS)
                if not lease_state["active"]:
                    continue
                try:
                    await asyncio.to_thread(store.backup_database, keep=HOT_BACKUP_KEEP)
                except StateStoreError as exc:
                    logger.warning("Periodic SQLite hot backup failed: %s", exc)
                    continue
                except Exception as exc:  # pragma: no cover - defensive background task
                    logger.warning("Periodic SQLite hot backup error: %s", type(exc).__name__)
                    continue
                try:
                    drill = await asyncio.to_thread(
                        run_recovery_drill,
                        settings.state_db_path,
                        backups_dir=settings.state_db_path.parent / "backups",
                        ledger_secret=settings.l402_secret_key.get_secret_value(),
                        ledger_previous_secrets=tuple(
                            key
                            for key in str(getattr(settings, "l402_previous_secret_keys", "") or "").split(",")
                            if key
                        ),
                    )
                    summary = drill_summary(drill)
                    if not drill.get("ok"):
                        logger.error("Periodic SQLite recovery drill failed: %s", drill.get("errors"))
                        notifier.emit(
                            "recovery_drill_failed",
                            "The periodic SQLite recovery drill failed.",
                            {
                                "errors": drill.get("errors", []),
                                "backup": drill.get("backup"),
                                "drill_summary": summary,
                            },
                        )
                    elif float(drill.get("duration_ms", 0.0)) > 1000.0:
                        notifier.emit(
                            "slow_operation",
                            "The periodic SQLite recovery drill exceeded its threshold.",
                            {
                                "operation": "recovery_drill",
                                "duration_ms": drill.get("duration_ms"),
                                "drill_summary": summary,
                            },
                        )
                except Exception as exc:  # pragma: no cover - defensive background task
                    logger.warning("Periodic SQLite recovery drill error: %s", type(exc).__name__)

        await prewarm_extraction_pool()

        background_tasks = [
            asyncio.create_task(_leader_heartbeat()),
            asyncio.create_task(_integrity_loop()),
            asyncio.create_task(_maintenance_loop()),
            asyncio.create_task(_backup_loop()),
        ]
        try:
            yield
        finally:
            for task in background_tasks:
                task.cancel()
            await asyncio.gather(*background_tasks, return_exceptions=True)
            with suppress(Exception):
                await asyncio.to_thread(store.release_leader_lease, lease_owner)
            await _close_component(fetcher)
            await _close_component(backend)
            await _close_component(auditor)
            await _close_component(renderer)
            # The shared fetch resolver is closed only after fetcher and renderer stop.
            await _close_component(fetch_resolver)
            close_store = getattr(store, "close", None)
            if callable(close_store):
                with suppress(Exception):
                    await asyncio.to_thread(close_store)
            await notifier.aclose()

    docs_enabled = settings.demo_mode or settings.enable_api_docs
    app = FastAPI(
        title=f"{settings.app_name}: L402 M2M API for AI Agents",
        summary=(
            "L402 Lightning micropayments, web metadata extraction, clean markdown scraping "
            "and autonomous agent tools"
        ),
        version=settings.api_version,
        description=openapi_description(settings),
        openapi_url="/openapi.json",
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        redirect_slashes=False,
        lifespan=lifespan,
        openapi_tags=[
            {
                "name": "discovery",
                "description": (
                    "Free discovery, OpenAPI, LLM, MCP and A2A endpoints for autonomous agent tools. "
                    "No payment required."
                ),
            },
            {
                "name": "paid",
                "description": (
                    "L402 Lightning micropayments pay-per-call endpoints for web metadata extraction, "
                    "clean markdown scraping, JavaScript rendering, web search and DNS/TLS audits for "
                    "autonomous AI agents. Prices are in satoshis; each client network (IPv4 /24, IPv6 /48) "
                    "gets a free tier before payment starts, and render is always paid."
                ),
            },
        ],
    )

    app.state.settings = settings
    app.state.store = store
    app.state.eur_converter = converter
    app.state.usd_converter = usd_converter
    app.state.lightning_backend = backend
    app.state.fetcher = fetcher
    app.state.auditor = auditor
    app.state.renderer = renderer
    app.state.search = search_service
    app.state.l402 = l402_service
    app.state.receipts = receipts_service
    app.state.rate_limiter = limiter
    app.state.read_rate_limiter = read_limiter
    app.state.notifier = notifier
    app.state.topup_status = topup_status_service

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
        if getattr(exc, "error_code", None) == "render_busy":
            try:
                await asyncio.to_thread(store.record_metric, "render_busy", _request_log_path(request))
            except StateStoreError:
                pass
        content: dict[str, Any] = dict(exc.details)
        content["error"] = exc.error_code
        content["message"] = exc.message
        return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers or None)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content=validation_error_payload(exc))

    @app.exception_handler(RecursionError)
    async def recursion_error_handler(request: Request, exc: RecursionError) -> JSONResponse:
        logger.warning("RecursionError while processing %s %s", request.method, _request_log_path(request))
        return JSONResponse(
            status_code=422,
            content={
                "error": "validation_error",
                "message": "The document is too deeply nested to process.",
            },
            headers={**SECURITY_HEADERS, "Cache-Control": "no-store"},
        )

    @app.exception_handler(PydanticSerializationError)
    async def serialization_error_handler(request: Request, exc: PydanticSerializationError) -> JSONResponse:
        logger.warning("Serialization error while processing %s %s", request.method, _request_log_path(request))
        return JSONResponse(
            status_code=422,
            content={
                "error": "serialization_error",
                "message": "The result could not be serialized.",
            },
            headers={**SECURITY_HEADERS, "Cache-Control": "no-store"},
        )

    @app.exception_handler(ExtractionTimeoutError)
    async def extraction_timeout_handler(request: Request, exc: ExtractionTimeoutError) -> JSONResponse:
        logger.warning("Extraction deadline exceeded on %s %s", request.method, _request_log_path(request))
        return JSONResponse(
            status_code=502,
            content={
                "error": "extraction_timeout",
                "message": "HTML parsing exceeded the 2.0 second deadline.",
            },
            headers={**SECURITY_HEADERS, "Cache-Control": "no-store"},
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = uuid.uuid4().hex[:12]
        logger.error(
            "Unhandled error request_id=%s while processing %s %s: %s",
            request_id,
            request.method,
            _request_log_path(request),
            type(exc).__name__,
            exc_info=True,
        )
        # ServerErrorMiddleware sits outside the app middleware stack, so attach the
        # standard headers (and HSTS on HTTPS requests) here as well.
        headers = {
            **SECURITY_HEADERS,
            "Content-Security-Policy": API_CSP,
            "Cache-Control": "no-store",
        }
        forwarded_proto = request.headers.get("x-forwarded-proto", "")
        if settings.public_base_url.lower().startswith("https://") or (
            forwarded_proto.split(",")[-1].strip().lower() == "https"
        ):
            headers["Strict-Transport-Security"] = HSTS_HEADER
        return JSONResponse(
            status_code=500,
            content={"error": "internal_error", "request_id": request_id},
            headers=headers,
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

    funnel_cache: dict[str, Any] = {"version": None, "expires_at": 0.0, "value": None}
    funnel_cache_lock = threading.Lock()

    async def _cached_funnel() -> dict[str, Any]:
        """TTL cache with immediate invalidation through the state-store mutation counter."""
        version = store.mutation_version
        now = time.monotonic()
        with funnel_cache_lock:
            cached_value = funnel_cache["value"]
            if (
                cached_value is not None
                and funnel_cache["version"] == version
                and now < float(funnel_cache["expires_at"])
            ):
                return cached_value
        snapshot = converter.snapshot()
        value = await asyncio.to_thread(
            store.funnel_report, btc_eur_rate=snapshot.rate, rate_source=snapshot.source
        )
        with funnel_cache_lock:
            funnel_cache["value"] = value
            funnel_cache["version"] = version
            funnel_cache["expires_at"] = time.monotonic() + FUNNEL_CACHE_TTL_SECONDS
        return value

    async def _root_response(request: Request) -> Response:
        funnel = await _cached_funnel()
        usd_snapshot = await usd_converter.refresh()
        document = build_root_index(
            settings,
            funnel,
            btc_usd_rate=usd_snapshot.rate,
            usd_rate_source=usd_snapshot.source,
        )
        headers = {"Vary": "Accept", "Cache-Control": "no-store"}
        if prefers_html(request.headers.get("accept")):
            content = build_landing_page(settings, funnel, btc_usd_rate=usd_snapshot.rate)
            headers["Content-Security-Policy"] = landing_page_csp(content)
            return Response(
                content=content,
                media_type="text/html; charset=utf-8",
                headers=headers,
            )
        return JSONResponse(content=document, headers=headers)

    @app.get(
        "/",
        tags=["discovery"],
        summary="L402 M2M API service index, prices and autonomous agent tools",
    )
    async def root(request: Request) -> Response:
        return await _root_response(request)

    # HEAD returns the same headers as GET with an empty body (Starlette suppresses the body).
    @app.api_route("/", methods=["HEAD"], include_in_schema=False)
    async def root_head(request: Request) -> Response:
        return await _root_response(request)

    favicon_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">'
        '<rect width="64" height="64" rx="14" fill="#121212"/>'
        '<path d="M36 6 14 36h14l-4 22 26-32H35z" fill="#f7931a"/>'
        "</svg>"
    )

    @app.get("/favicon.ico", tags=["discovery"], summary="Service icon", include_in_schema=False)
    async def favicon() -> Response:
        return Response(
            content=favicon_svg,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    async def _badge_response(*, include_body: bool = True) -> Response:
        funnel = await _cached_funnel()
        body = build_sustainability_svg(settings, funnel).encode("utf-8")
        headers = {"Cache-Control": "no-store", "Content-Security-Policy": BADGE_CSP}
        if not include_body:
            headers["Content-Length"] = str(len(body))
        return Response(
            content=body if include_body else b"",
            media_type="image/svg+xml",
            headers=headers,
        )

    @app.get(
        "/badge/sustainability.svg",
        tags=["discovery"],
        summary="Live L402 sustainability badge for autonomous agent tools",
    )
    async def sustainability_badge() -> Response:
        return await _badge_response()

    @app.api_route("/badge/sustainability.svg", methods=["HEAD"], include_in_schema=False)
    async def sustainability_badge_head() -> Response:
        return await _badge_response(include_body=False)

    @app.get("/healthz", tags=["discovery"], summary="Liveness check for the L402 M2M API")
    async def healthz() -> Response:
        # O(1), DB-free liveness: only the cached result of the background integrity worker.
        state = store.integrity_state()
        healthy = bool(state.get("ok")) and state.get("checked_at") is not None
        payload = {
            "status": "ok" if healthy else "error",
            "service": settings.app_name,
            "version": settings.api_version,
            "demo_mode": settings.demo_mode,
            "integrity": {
                "ok": healthy,
                "quick_check": bool(state.get("quick_check")),
                "audit_chain": bool(state.get("audit_chain")),
                "checked_at": state.get("checked_at"),
            },
        }
        if not healthy:
            return JSONResponse(status_code=503, content=payload)
        return JSONResponse(status_code=200, content=payload)

    @app.get("/llms.txt", tags=["discovery"], summary="L402 M2M API instructions, Lightning micropayments and autonomous agent tools for LLMs")
    async def llms_txt() -> PlainTextResponse:
        return PlainTextResponse(build_llms_txt(settings), media_type="text/plain; charset=utf-8")

    @app.get(
        LLMS_FULL_PATH,
        tags=["discovery"],
        summary="Complete L402 M2M API guide with request and response examples for AI agents",
    )
    async def llms_full_txt() -> PlainTextResponse:
        return PlainTextResponse(
            build_llms_full_txt(settings), media_type="text/plain; charset=utf-8"
        )

    @app.get("/.well-known/ai-plugin.json", tags=["discovery"], summary="AI plugin manifest for L402 Lightning micropayments and autonomous agent tools")
    async def ai_plugin_manifest() -> dict[str, Any]:
        return build_ai_plugin(settings)

    @app.get("/.well-known/mcp.json", tags=["discovery"], summary="MCP server manifest for L402 M2M API and autonomous agent tools")
    @app.get(
        MCP_CARD_PATH,
        tags=["discovery"],
        summary="MCP server manifest for the L402 M2M API and autonomous agent tools (alias)",
    )
    @app.get(
        MCP_DOT_PATH,
        tags=["discovery"],
        summary="MCP server manifest for the L402 M2M API and autonomous agent tools (alias)",
    )
    @app.get(
        MCP_DOT_SUFFIX_PATH,
        tags=["discovery"],
        summary="MCP server manifest for the L402 M2M API and autonomous agent tools (alias)",
    )
    @app.api_route(MCP_CARD_PATH, methods=["HEAD"], include_in_schema=False)
    @app.api_route(MCP_DOT_PATH, methods=["HEAD"], include_in_schema=False)
    @app.api_route(MCP_DOT_SUFFIX_PATH, methods=["HEAD"], include_in_schema=False)
    @app.api_route("/.well-known/mcp.json", methods=["HEAD"], include_in_schema=False)
    async def mcp_server_manifest() -> dict[str, Any]:
        return build_mcp_manifest(settings)

    @app.get(SERVER_CARD_PATH, tags=["discovery"], summary="MCP server card for L402 Lightning micropayments and autonomous agent tools")
    @app.api_route(SERVER_CARD_PATH, methods=["HEAD"], include_in_schema=False)
    async def mcp_server_card() -> dict[str, Any]:
        return build_mcp_server_card(settings)

    @app.get(
        ABOUT_PATH,
        tags=["discovery"],
        summary="About the L402 M2M API, prices and public counters for autonomous agent tools",
    )
    @app.api_route(ABOUT_PATH, methods=["HEAD"], include_in_schema=False)
    async def about(request: Request) -> Any:
        document = build_about(settings, await _cached_funnel())
        return _document_response(request, "About", document, path=ABOUT_PATH)

    def _document_response(
        request: Request, title: str, document: dict[str, Any], *, path: str = ""
    ) -> Response:
        headers = {"Vary": "Accept", "Cache-Control": "no-store"}
        if prefers_html(request.headers.get("accept")):
            headers["Content-Security-Policy"] = document_page_csp()
            return Response(
                content=build_document_page(settings, title, document, path=path),
                media_type="text/html; charset=utf-8",
                headers=headers,
            )
        return JSONResponse(content=document, headers=headers)

    @app.get(
        ECONOMICS_PATH,
        tags=["discovery"],
        summary="L402 Lightning micropayments cost model, cash rule and revenue counters",
    )
    @app.api_route(ECONOMICS_PATH, methods=["HEAD"], include_in_schema=False)
    async def economics(request: Request) -> Any:
        snapshot = converter.snapshot()
        usd_snapshot = await usd_converter.refresh()
        funnel = await _cached_funnel()
        document = build_economics(
            settings,
            snapshot.rate,
            snapshot.source,
            funnel,
            btc_usd_rate=usd_snapshot.rate,
            usd_rate_source=usd_snapshot.source,
        )
        return _document_response(request, "Economics", document, path=ECONOMICS_PATH)

    @app.get(
        TERMS_PATH,
        tags=["discovery"],
        summary="Terms of service for the L402 M2M API and autonomous agent tools",
    )
    @app.api_route(TERMS_PATH, methods=["HEAD"], include_in_schema=False)
    async def terms(request: Request) -> Any:
        return _document_response(request, "Terms of service", build_terms(settings), path=TERMS_PATH)

    @app.get(
        PRIVACY_PATH,
        tags=["discovery"],
        summary="Privacy statement for the L402 M2M API and autonomous agent tools",
    )
    @app.api_route(PRIVACY_PATH, methods=["HEAD"], include_in_schema=False)
    async def privacy(request: Request) -> Any:
        return _document_response(request, "Privacy statement", build_privacy(settings), path=PRIVACY_PATH)

    @app.get(
        LEGAL_PATH,
        tags=["discovery"],
        summary="L402 Lightning micropayments fair billing and refund policy",
    )
    @app.api_route(LEGAL_PATH, methods=["HEAD"], include_in_schema=False)
    async def legal(request: Request) -> Any:
        return _document_response(request, "Fair billing and refund policy", build_legal(settings), path=LEGAL_PATH)

    @app.get(
        CONTACT_PATH,
        tags=["discovery"],
        summary="Contact, security reporting and discovery links for autonomous agent tools",
    )
    @app.api_route(CONTACT_PATH, methods=["HEAD"], include_in_schema=False)
    async def contact(request: Request) -> Any:
        return _document_response(request, "Contact", build_contact(settings), path=CONTACT_PATH)

    @app.get(
        TOPUP_PAGE_PATH,
        tags=["discovery"],
        summary="Prepaid L402 top-up page with Lightning QR code for autonomous agent tools",
    )
    @app.api_route(TOPUP_PAGE_PATH, methods=["HEAD"], include_in_schema=False)
    async def topup_page() -> Response:
        csp = topup_page_csp(topup_script_sha256(settings))
        usd_snapshot = await usd_converter.refresh()
        return Response(
            content=build_topup_page(settings, btc_usd_rate=usd_snapshot.rate),
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": csp,
                "Referrer-Policy": "no-referrer",
            },
        )

    def _playground_response(*, include_body: bool = True) -> Response:
        csp = strict_page_csp(playground_script_sha256(settings), form_action="self")
        body = build_playground_page(settings).encode("utf-8")
        headers = {
            "Cache-Control": "no-store",
            "Content-Security-Policy": csp,
            "Referrer-Policy": "no-referrer",
        }
        if not include_body:
            headers["Content-Length"] = str(len(body))
        return Response(
            content=body if include_body else b"",
            media_type="text/html; charset=utf-8",
            headers=headers,
        )

    @app.get(
        PLAYGROUND_PAGE_PATH,
        tags=["discovery"],
        summary="Live L402 browser test page for web metadata extraction and DNS/TLS calls",
    )
    async def playground_page() -> Response:
        return _playground_response()

    @app.api_route(PLAYGROUND_PAGE_PATH, methods=["HEAD"], include_in_schema=False)
    async def playground_page_head() -> Response:
        return _playground_response(include_body=False)

    @app.get(TOPUP_QR_PATH, tags=["discovery"], summary="QR code for a BOLT-11 invoice", include_in_schema=False)
    async def topup_qr(invoice: str, request: Request) -> Response:
        normalized = invoice.strip()
        try:
            svg = invoice_qr_svg(normalized)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid BOLT-11 invoice.") from exc
        active = await asyncio.to_thread(request.app.state.store.active_invoice_exists, normalized)
        if not active:
            raise HTTPException(status_code=404, detail="Unknown or inactive invoice.")
        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            },
        )

    @app.get(TOPUP_STATUS_PATH, tags=["discovery"], summary="Settlement status of a top-up invoice", include_in_schema=False)
    async def topup_status(payment_hash: str, request: Request, response: Response) -> dict[str, Any]:
        normalized = payment_hash.strip().lower()
        if not _HEX64_RE.fullmatch(normalized):
            raise HTTPException(status_code=400, detail="payment_hash must be 64 hexadecimal characters.")
        client_ip = get_client_ip(
            request.scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
            ipv6_prefix=64,
        )
        service: TopupStatusService = request.app.state.topup_status
        response.headers["Cache-Control"] = "no-store"
        try:
            paid = await service.check(normalized, client_ip)
        except UnknownPaymentHashError as exc:
            raise HTTPException(status_code=404, detail="Unknown payment_hash.") from exc
        except TopupStatusRateLimitedError as exc:
            raise HTTPException(
                status_code=429,
                detail="Too many status polls from this client IP address. Retry later.",
                headers={"Retry-After": str(exc.retry_after)},
            ) from exc
        except TopupStatusUnavailableError as exc:
            raise HTTPException(
                status_code=503,
                detail="Payment status is temporarily unavailable.",
                headers={"Retry-After": str(exc.retry_after)},
            ) from exc
        return {"payment_hash": normalized, "paid": paid}

    @app.get(X402_DISCOVERY_PATH, tags=["discovery"], summary="HTTP 402 L402 Lightning micropayments and pricing discovery")
    @app.get(X402_DISCOVERY_JSON_PATH, tags=["discovery"], summary="HTTP 402 L402 Lightning micropayments discovery (JSON alias)")
    @app.get(L402_DISCOVERY_PATH, tags=["discovery"], summary="L402 Lightning micropayments, pricing and agent tools discovery")
    async def payment_discovery_document() -> dict[str, Any]:
        snapshot = await converter.refresh()
        usd_snapshot = await usd_converter.refresh()
        return build_payment_discovery(
            settings,
            snapshot.rate,
            snapshot.source,
            btc_usd_rate=usd_snapshot.rate,
            usd_rate_source=usd_snapshot.source,
        )

    @app.get(ROBOTS_PATH, tags=["discovery"], summary="Crawler policy for AI crawlers and autonomous agent tools")
    async def robots_txt() -> PlainTextResponse:
        return PlainTextResponse(build_robots_txt(settings), media_type="text/plain; charset=utf-8")

    @app.get(
        SECURITY_TXT_PATH,
        tags=["discovery"],
        summary="Security contact information (RFC 9116) for L402 Lightning micropayments and autonomous agent tools",
    )
    @app.get(
        SECURITY_TXT_ROOT_PATH,
        tags=["discovery"],
        summary="Security contact information (RFC 9116) for L402 Lightning micropayments and autonomous agent tools (alias)",
        include_in_schema=False,
    )
    @app.api_route(SECURITY_TXT_PATH, methods=["HEAD"], include_in_schema=False)
    @app.api_route(SECURITY_TXT_ROOT_PATH, methods=["HEAD"], include_in_schema=False)
    async def security_txt() -> PlainTextResponse:
        return PlainTextResponse(
            build_security_txt(settings),
            media_type="text/plain; charset=utf-8",
            headers={"Cache-Control": "public, max-age=3600"},
        )

    def _sitemap_response(*, include_body: bool = True) -> Response:
        body = build_sitemap(settings).encode("utf-8")
        headers = {"Cache-Control": "public, max-age=300"}
        if not include_body:
            headers["Content-Length"] = str(len(body))
        return Response(
            content=body if include_body else b"",
            media_type="application/xml; charset=utf-8",
            headers=headers,
        )

    @app.get(SITEMAP_PATH, tags=["discovery"], summary="XML sitemap of L402 M2M discovery and documentation URLs")
    async def sitemap_xml() -> Response:
        return _sitemap_response()

    @app.api_route(SITEMAP_PATH, methods=["HEAD"], include_in_schema=False)
    async def sitemap_xml_head() -> Response:
        return _sitemap_response(include_body=False)

    @app.get(
        A2A_PATH,
        tags=["discovery"],
        summary="A2A JSON-RPC 2.0 bridge descriptor for L402 Lightning micropayments and autonomous agent tools",
    )
    @app.api_route(A2A_PATH, methods=["HEAD"], include_in_schema=False)
    async def a2a_descriptor() -> dict[str, Any]:
        return build_a2a_descriptor(settings)

    @app.get(AGENT_CARD_PATH, tags=["discovery"], summary="A2A Agent Card for L402 Lightning micropayments and autonomous agent tools")
    @app.get(
        AGENT_CARD_ALIAS_PATH,
        tags=["discovery"],
        summary="A2A Agent Card for L402 Lightning micropayments and autonomous agent tools (alias)",
    )
    async def agent_card() -> dict[str, Any]:
        return build_agent_card(settings)

    async def _pricing_document() -> dict[str, Any]:
        snapshot = await converter.refresh()
        usd_snapshot = await usd_converter.refresh()
        return build_pricing(
            settings,
            snapshot.rate,
            snapshot.source,
            btc_usd_rate=usd_snapshot.rate,
            usd_rate_source=usd_snapshot.source,
        )

    @app.get(PRICING_PATH, tags=["discovery"], summary="L402 Lightning micropayments pricing sheet in satoshis, euro and US dollars")
    @app.get(
        "/api/pricing",
        tags=["discovery"],
        summary="L402 Lightning micropayments pricing sheet for autonomous agent tools (alias)",
    )
    async def pricing(request: Request) -> Any:
        document = await _pricing_document()
        if prefers_html(request.headers.get("accept")):
            headers = {
                "Vary": "Accept",
                "Cache-Control": "no-store",
                "Content-Security-Policy": document_page_csp(),
            }
            return Response(
                content=build_pricing_page(settings, document),
                media_type="text/html; charset=utf-8",
                headers=headers,
            )
        return JSONResponse(content=document, headers={"Vary": "Accept", "Cache-Control": "no-store"})

    @app.get(MODELS_PATH, tags=["discovery"], summary="OpenAI-compatible L402 M2M capability catalog for autonomous agent tools")
    @app.get(
        "/api/models",
        tags=["discovery"],
        summary="OpenAI-compatible L402 M2M capability catalog for autonomous agent tools (alias)",
    )
    async def models_catalog() -> dict[str, Any]:
        usd_snapshot = await usd_converter.refresh()
        return build_models_catalog(
            settings,
            btc_usd_rate=usd_snapshot.rate,
            usd_rate_source=usd_snapshot.source,
        )

    @app.get(
        TOPUP_PATH,
        tags=["discovery"],
        summary="Prepaid L402 credit top-up information for autonomous agent tools",
    )
    async def topup_info() -> dict[str, Any]:
        snapshot = await converter.refresh()
        usd_snapshot = await usd_converter.refresh()
        return build_topup_info(
            settings,
            snapshot.rate,
            snapshot.source,
            btc_usd_rate=usd_snapshot.rate,
            usd_rate_source=usd_snapshot.source,
        )

    @app.post(
        VERIFY_RECEIPT_PATH,
        tags=["discovery"],
        summary="Verify a signed L402 execution receipt for autonomous agent tools (free)",
        description=(
            "Checks the HMAC-SHA256 signature, key id status and optional response SHA-256 of an "
            "X-L402-Receipt token, reads the cached background integrity state and recomputes the "
            "HMAC of the indexed ledger row in O(1). Returns HTTP 400 with a uniform error for "
            "tampered, revoked or unknown receipts and HTTP 429 when the 15/min per-network, "
            "per-receipt limit is exceeded."
        ),
        response_model=VerifyReceiptResponse,
        responses={
            400: {"description": "Invalid, tampered, revoked or unknown receipt."},
            422: {"description": "Malformed request body."},
            429: {"description": "Too many verification requests for this network and receipt id."},
            503: {"description": "State database temporarily unavailable."},
        },
    )
    async def verify_receipt_endpoint(payload: VerifyReceiptRequest, request: Request) -> Any:
        receipts: ReceiptService = request.app.state.receipts
        invalid = JSONResponse(
            status_code=400,
            content={
                "error": "invalid_receipt",
                "message": "The receipt is invalid or unknown.",
            },
        )
        verified = receipts.verify(payload.receipt)
        if verified is None:
            return invalid
        if payload.response_sha256 is not None and not hmac.compare_digest(
            str(verified["response_sha256"]), payload.response_sha256
        ):
            return invalid
        client_ip = get_client_ip(
            request.scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
        )
        network = normalize_network_ip(client_ip) or client_ip
        receipt_id = str(verified["receipt_id"])
        try:
            rate_result = await asyncio.to_thread(
                request.app.state.store.check_rate_limit,
                f"verify_receipt:{network}:{receipt_id}",
                limit=VERIFY_RECEIPT_RATE_LIMIT,
                window_seconds=VERIFY_RECEIPT_RATE_WINDOW_SECONDS,
            )
            if not rate_result.allowed:
                retry_after = max(1, math.ceil(rate_result.retry_after_seconds))
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "rate_limit_exceeded",
                        "message": "Too many receipt verification requests. Retry later.",
                        "retry_after_seconds": retry_after,
                    },
                    headers={"Retry-After": str(retry_after)},
                )
            record = await asyncio.to_thread(
                request.app.state.store.receipt_lookup, receipt_id
            )
        except StateStoreError as exc:
            logger.error("Receipt lookup failed: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "state_unavailable",
                    "message": "Receipt verification is temporarily unavailable.",
                    "retry_after_seconds": 5,
                },
                headers={"Retry-After": "5"},
            )
        if not receipt_matches_record(verified, record):
            return invalid
        return {
            "valid": True,
            "receipt_id": str(verified["receipt_id"]),
            "endpoint": str(verified["endpoint"]),
            "sats_charged": int(verified["sats_charged"]),
            "ts": int(verified["ts"]),
            "ledger_anchored": True,
        }

    @app.post(
        PREPAID_BALANCE_PATH,
        tags=["discovery"],
        summary="Check prepaid L402 balance for autonomous agent tools (free, read-only)",
        description=PREPAID_BALANCE_SPEC.description,
    )
    async def prepaid_balance_endpoint(request: Request) -> Any:
        result = await check_prepaid_balance(
            scope=request.scope,
            authorization=request.headers.get("authorization"),
            settings=settings,
            l402_service=request.app.state.l402,
            store=store,
        )
        if result.status_code == 200:
            request.scope["l402_auth"] = "prepaid"
            request.scope["l402_context"] = "balance_check"
        return JSONResponse(
            content=result.content,
            status_code=result.status_code,
            headers=result.headers,
        )

    # ------------------------------------------------------------------
    # Paid endpoints (protected by L402Middleware)
    # ------------------------------------------------------------------

    clean_spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]

    @app.post(
        clean_spec.path,
        tags=["paid"],
        summary=(
            f"{clean_spec.name} ({clean_spec.price_sats} sats): L402 clean markdown scraping "
            "for autonomous agent tools"
        ),
        description=(
            f"{clean_spec.description} L402 Lightning micropayments or the free tier; "
            "autonomous agent tools receive LLM-ready Markdown."
        ),
        response_model=CleanMarkdownResponse,
    )
    async def clean_markdown_endpoint(
        payload: UrlRequest, request: Request, response: Response
    ) -> CleanMarkdownResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
        extracted = await run_clean_markdown(page.text, page.url)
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
        summary=(
            f"{metadata_spec.name} ({metadata_spec.price_sats} sats): L402 web metadata extraction "
            "for autonomous agent tools"
        ),
        description=(
            f"{metadata_spec.description} L402 Lightning micropayments or the free tier for "
            "autonomous agent tools."
        ),
        response_model=ExtractMetadataResponse,
    )
    async def extract_metadata_endpoint(
        payload: UrlRequest, request: Request, response: Response
    ) -> ExtractMetadataResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
        extracted = await run_extract_metadata(page.text, page.url)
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

    render_spec = ENDPOINTS_BY_PATH["/v1/render-extract"]

    @app.post(
        render_spec.path,
        tags=["paid"],
        summary=(
            f"{render_spec.name} ({render_spec.price_sats} sats): L402 JavaScript rendering and "
            "clean markdown scraping for autonomous agent tools"
        ),
        description=(
            f"{render_spec.description} L402 Lightning micropayments for autonomous agent tools; "
            "clean Markdown scraping and web metadata extraction in sandboxed Chromium."
        ),
        response_model=RenderExtractResponse,
    )
    async def render_extract_endpoint(
        payload: RenderExtractRequest, request: Request, response: Response
    ) -> RenderExtractResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        rendered = await request.app.state.renderer.render(payload.url, payload.selectors)
        extracted = await run_clean_markdown(rendered.html, rendered.url)
        metadata = await run_extract_metadata(rendered.html, rendered.url)
        markdown = str(extracted["markdown"])
        return RenderExtractResponse(
            requested_url=rendered.requested_url,
            url=rendered.url,
            title=extracted["title"] if isinstance(extracted["title"], str) else None,
            markdown=markdown,
            word_count=int(extracted["word_count"]),
            markdown_characters=len(markdown),
            metadata=PageMetadata(
                title=metadata["title"],
                language=metadata["language"],
                canonical_url=metadata["canonical_url"],
                open_graph=metadata["open_graph"],
                json_ld=metadata["json_ld"],
                external_links=metadata["external_links"],
            ),
            structured=rendered.structured,
            wait_until=settings.render_wait_until,
            render_time_ms=int(rendered.render_time_ms),
        )

    search_spec = ENDPOINTS_BY_PATH["/v1/web-search"]

    @app.post(
        search_spec.path,
        tags=["paid"],
        summary=(
            f"{search_spec.name} ({search_spec.price_sats} sats): L402 live web search for "
            "autonomous agent tools"
        ),
        description=(
            f"{search_spec.description} L402 Lightning micropayments or the free tier for "
            "autonomous agent tools."
        ),
        response_model=WebSearchResponse,
    )
    async def web_search_endpoint(
        payload: WebSearchRequest, request: Request, response: Response
    ) -> WebSearchResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        service = request.app.state.search
        allow_paid_providers = request.scope.get("l402_auth") != "free"
        hits, backend_used = await service.search_with_backend(
            payload.query, payload.max_results, allow_paid_providers=allow_paid_providers
        )
        results = [
            SearchResult(title=hit.title, url=hit.url, snippet=hit.snippet, rank=hit.rank)
            for hit in hits
        ]
        return WebSearchResponse(
            query=payload.query,
            backend=backend_used,
            results=results,
            result_count=len(results),
        )

    audit_spec = ENDPOINTS_BY_PATH["/v1/dns-ssl-audit"]

    @app.post(
        audit_spec.path,
        tags=["paid"],
        summary=(
            f"{audit_spec.name} ({audit_spec.price_sats} sats): L402 DNS and TLS audit for "
            "autonomous agent tools"
        ),
        description=(
            f"{audit_spec.description} L402 Lightning micropayments or the free tier for "
            "autonomous agent tools."
        ),
        response_model=DnsSslReport,
    )
    async def dns_ssl_audit_endpoint(
        payload: DomainRequest, request: Request, response: Response
    ) -> DnsSslReport:
        response.headers["X-Content-Trust"] = "untrusted"
        report = await request.app.state.auditor.audit(payload.domain)
        return DnsSslReport.model_validate(report)

    @app.post(
        A2A_PATH,
        tags=["paid"],
        summary="A2A JSON-RPC 2.0 bridge for L402 M2M API and autonomous agent tools",
        description=(
            "JSON-RPC 2.0 bridge for A2A agents. Accepts message/send, tasks/send, tools/call or a direct "
            "tool name with DataPart or TextPart input and runs the same five L402 tools, free tier and "
            "Fair Billing rules as /v1/*. HTTP 402 carries a JSON-RPC -32002 error with L402 fields."
        ),
    )
    @app.post(
        A2A_MESSAGE_SEND_PATH,
        tags=["paid"],
        summary="A2A message/send bridge for L402 M2M API and autonomous agent tools",
        description="Alias of POST /a2a for A2A message/send JSON-RPC 2.0 L402 agent requests.",
    )
    async def a2a_endpoint(payload: dict[str, Any]) -> dict[str, Any]:
        # L402Middleware handles /a2a and /v1/message:send before routing. The route exists
        # so the endpoints and L402 security requirement appear in the OpenAPI schema.
        raise HTTPException(status_code=500, detail="A2A requests are handled by the payment layer.")

    @app.post(
        TOPUP_PATH,
        tags=["paid"],
        summary=(
            f"Prepaid credit top-up for L402 Lightning micropayments and autonomous agent tools "
            f"({format_topup_amounts()} sats)"
        ),
        description=TOPUP_SPEC.description,
        response_model=TopupResponse,
    )
    async def topup_endpoint(payload: TopupRequest) -> TopupResponse:
        # Every POST /v1/topup request is answered by L402Middleware before it reaches this
        # route. The route exists so the endpoint and its models appear in the OpenAPI schema.
        raise HTTPException(status_code=500, detail="Top-up requests are handled by the payment layer.")

    # ------------------------------------------------------------------
    # OpenAPI customisation: public server URL, L402 scheme, 402 metadata
    # ------------------------------------------------------------------

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            summary=app.summary,
            description=openapi_description(settings),
            routes=app.routes,
            tags=app.openapi_tags,
        )
        schema["info"]["summary"] = app.summary
        schema["servers"] = [{"url": settings.public_base_url, "description": "Public base URL"}]
        components = schema.setdefault("components", {})
        # Keep the generated selectors schema identical to the catalog schema served to agents.
        component_schemas = components.setdefault("schemas", {})
        render_request_schema = component_schemas.get("RenderExtractRequest")
        if isinstance(render_request_schema, dict):
            render_properties = render_request_schema.get("properties")
            if isinstance(render_properties, dict):
                render_properties["selectors"] = deepcopy(RENDER_SELECTORS_SCHEMA)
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
                "demo_mode", "discovery", "topup", "quick_topup", "instructions",
            ],
            "properties": {
                "error": {"type": "string", "example": "payment_required"},
                "reason": {
                    "type": "string",
                    "example": "missing_authorization",
                    "description": (
                        "Why the request was challenged, e.g. missing_authorization, free_tier_exhausted, "
                        "duplicate_target_cooldown, token_expired, token_already_used, token_in_use, "
                        "prepaid_not_activated or prepaid_insufficient_balance."
                    ),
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
                "no_account_required": {"type": "boolean"},
                "no_credit_card_required": {"type": "boolean"},
                "no_kyc_required": {"type": "boolean"},
                "mcp_command": {"type": "string"},
                "topup_page": {"type": "string", "format": "uri"},
                "discovery": {
                    "type": "object",
                    "description": "Canonical discovery links shared by GET /, the payment discovery document and HTTP 402 responses.",
                    "properties": {key: {"type": "string"} for key in _discovery_links(settings)},
                },
                "quick_topup": {
                    "type": "object",
                    "description": "Direct prepaid top-up request that avoids one Lightning invoice per call.",
                    "required": ["method", "url", "body", "description"],
                    "properties": {
                        "method": {"type": "string", "example": "POST"},
                        "url": {"type": "string", "format": "uri"},
                        "body": {
                            "type": "object",
                            "properties": {"amount_sats": {"type": "integer", "example": 5000}},
                            "required": ["amount_sats"],
                        },
                        "description": {"type": "string"},
                    },
                },
                "topup": {
                    "type": "object",
                    "description": "Prepaid top-up endpoint and allowed amounts in sats.",
                    "properties": {
                        "endpoint": {"type": "string"},
                        "amounts_sats": {"type": "array", "items": {"type": "integer"}},
                        "recommended_sats": {"type": "integer"},
                        "hero_bundle": {"type": "object"},
                        "balance_header": {"type": "string"},
                    },
                },
                "token_kind": {"type": "string", "enum": ["single", "prepaid"]},
                "invoice_expires_at": {"type": "string", "format": "date-time"},
                "invoice_expires_in_seconds": {"type": "integer"},
                "token_expires_at": {"type": "string", "format": "date-time"},
                "token_expires_in_seconds": {"type": "integer"},
                "prepaid_balance_sats": {"type": "integer"},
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
                    },
                    "X-L402-Price-Sats": {
                        "description": "Price of this challenge in satoshis.",
                        "schema": {"type": "integer"},
                    },
                    "X-L402-Topup-Url": {
                        "description": "URL of the prepaid credit top-up endpoint.",
                        "schema": {"type": "string", "format": "uri"},
                    },
                },
                "content": {"application/json": {"schema": payment_required_schema}},
            }
            responses["503"] = {
                "description": "Lightning backend or state database temporarily unavailable.",
            }
            ok_response = responses.setdefault("200", {})
            if isinstance(ok_response, dict):
                ok_headers = ok_response.setdefault("headers", {})
                ok_headers[RECEIPT_HEADER] = {
                    "description": (
                        "Signed execution receipt for this successful 2xx call: "
                        "<base64url(payload)>.<base64url(hmac-sha256)>. Verify free at "
                        f"POST {VERIFY_RECEIPT_PATH}."
                    ),
                    "schema": {"type": "string"},
                }

        a2a_error_schema = build_a2a_payment_error_openapi_schema(payment_required_schema["properties"])
        for a2a_path in A2A_PATHS:
            a2a_operation = paths.get(a2a_path, {}).get("post")
            if not isinstance(a2a_operation, dict):
                continue
            a2a_operation["security"] = [{"L402": []}]
            a2a_operation["x-a2a-protocol"] = "JSON-RPC 2.0"
            a2a_operation["x-a2a-methods"] = list(A2A_METHODS)
            a2a_operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": build_a2a_request_openapi_schema()}},
            }
            a2a_responses = a2a_operation.setdefault("responses", {})
            a2a_responses["402"] = {
                "description": "Payment required: pay via L402 and retry the same A2A request with Authorization.",
                "headers": {
                    "WWW-Authenticate": {
                        "description": 'L402 macaroon="...", invoice="..."',
                        "schema": {"type": "string"},
                    },
                    "X-L402-Price-Sats": {"schema": {"type": "integer"}},
                    "X-L402-Topup-Url": {"schema": {"type": "string", "format": "uri"}},
                },
                "content": {"application/json": {"schema": a2a_error_schema}},
            }
            a2a_responses["503"] = {"description": "Lightning backend or state database temporarily unavailable."}
            a2a_ok = a2a_responses.setdefault("200", {})
            if isinstance(a2a_ok, dict):
                a2a_ok.setdefault("headers", {})[RECEIPT_HEADER] = {
                    "description": "Signed execution receipt for this successful 2xx paid A2A call.",
                    "schema": {"type": "string"},
                }

        topup_operation = paths.get(TOPUP_PATH, {}).get("post")
        if isinstance(topup_operation, dict):
            topup_operation["x-topup-amounts-sats"] = list(TOPUP_AMOUNTS)
            topup_operation["x-recommended-topup-sats"] = HERO_TOPUP_SATS
            topup_operation["security"] = [{"L402": []}]
            topup_responses = topup_operation.setdefault("responses", {})
            topup_responses["402"] = {
                "description": (
                    "Payment required: pay the top-up invoice and repeat the request with "
                    "Authorization: L402 <macaroon>:<preimage> to activate the prepaid balance."
                ),
                "headers": {
                    "WWW-Authenticate": {
                        "description": 'L402 macaroon="...", invoice="..."',
                        "schema": {"type": "string"},
                    },
                    "X-L402-Price-Sats": {
                        "description": "Top-up amount of this challenge in satoshis.",
                        "schema": {"type": "integer"},
                    },
                    "X-L402-Topup-Url": {
                        "description": "URL of the prepaid credit top-up endpoint.",
                        "schema": {"type": "string", "format": "uri"},
                    },
                },
                "content": {"application/json": {"schema": payment_required_schema}},
            }
            topup_responses["503"] = {
                "description": "Lightning backend or state database temporarily unavailable.",
            }
            topup_ok = topup_responses.setdefault("200", {})
            if isinstance(topup_ok, dict):
                topup_ok.setdefault("headers", {})[RECEIPT_HEADER] = {
                    "description": "Signed receipt for this top-up activation.",
                    "schema": {"type": "string"},
                }
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]

    # Starlette runs the last added middleware first:
    # RequestLog -> SecurityHeaders -> HostValidation -> RateLimit -> BodySizeLimit -> L402
    # -> ExceptionMiddleware -> router.
    app.add_middleware(
        L402Middleware,
        service=l402_service,
        store=store,
        converter=converter,
        receipts=receipts_service,
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_payload_bytes)
    app.add_middleware(
        RateLimitMiddleware,
        limiter=limiter,
        read_limiter=read_limiter,
        store=store,
        trust_proxy_headers=settings.trust_proxy_headers,
        trusted_proxy_header=settings.trusted_proxy_header,
        trusted_proxy_hops=settings.trusted_proxy_hops,
        trusted_proxy_ips=settings.trusted_proxy_ips,
        error_limit=settings.error_rate_limit_requests,
        error_window_seconds=settings.error_rate_limit_window_seconds,
    )
    app.add_middleware(
        HostValidationMiddleware,
        public_base_url=settings.public_base_url,
        allow_test_hosts=settings.demo_mode or bool(os.environ.get("PYTEST_CURRENT_TEST")),
    )
    app.add_middleware(
        SecurityHeadersMiddleware,
        hsts=settings.public_base_url.lower().startswith("https://"),
        docs_enabled=docs_enabled,
    )
    app.add_middleware(
        RequestLogMiddleware,
        trust_proxy_headers=settings.trust_proxy_headers,
        trusted_proxy_header=settings.trusted_proxy_header,
        trusted_proxy_hops=settings.trusted_proxy_hops,
        trusted_proxy_ips=settings.trusted_proxy_ips,
    )

    return app


app = create_app()
