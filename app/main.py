"""FastAPI application factory and routes."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import inspect
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import uuid
import warnings
from urllib.parse import quote, urljoin, urlsplit
from contextlib import asynccontextmanager, suppress
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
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
from .bounded_json import BoundedJSONError, loads_bounded
from .catalog import (
    AGENT_REPUTATION_PATH,
    BATCH_MARKDOWN_MAX_URLS,
    BATCH_MARKDOWN_PATH,
    BOUNTY_CLAIM_PATH,
    BRAND_NAME,
    BRAND_TAGLINE,
    ENDPOINTS,
    ENDPOINTS_BY_PATH,
    FREE_ROUTE_SPECS,
    MCP_REMOTE_PATH,
    PIPELINE_PATH,
    PIPELINE_PRICES,
    PUBLIC_STATS_PATH,
    REPORT_SHARE_PATH,
    REPORT_SHARE_PRICE_SATS,
    REPORT_TTL_SECONDS,
    TRY_NEGATIVE_BACKOFF_SECONDS,
    TRY_PREFIX,
    URL_SAFETY_PATH,
    WATCH_CHECK_DEADLINE_SECONDS,
    WATCH_CHURN_BACKOFF_AFTER,
    WATCH_DURATIONS,
    WATCH_LOOP_DUE_LIMIT,
    WATCH_MAX_CHECKS,
    WATCH_PATH,
    WATCH_PRICES,
    WATCH_TLS_EXPIRY_WARN_DAYS,
    WATCH_TOTAL_BYTES_BUDGETS,
    ESCROW_CREATE_PATH,
    ESCROW_SUBMIT_PATH,
    ESCROW_VERIFY_PATH,
    FIX_CONTRIBUTE_PATH,
    FIX_SOLUTION_MAX_CHARS,
    FIX_LOOKUP_PATH,
    HERO_TOPUP_SATS,
    PDF_TO_MARKDOWN_PATH,
    PROOFS_PATH,
    ATTESTATION_DIFF_PATH,
    LLMS_GENERATE_PATH,
    SITE_MAP_EXTRACT_PATH,
    PRICE_WATCH_PATH,
    TABLE_EXTRACT_PATH,
    WORKFLOW_PATH,
    SDK_PYTHON_PATH,
    SDK_TYPESCRIPT_PATH,
    ATTESTATIONS_FEED_PATH,
    ATTESTATION_VERIFY_BATCH_PATH,
    ATTESTATION_VERIFY_PATH,
    FACT_VERIFY_PATH,
    PREPAID_BALANCE_PATH,
    PREPAID_BALANCE_SPEC,
    PREPAID_DELEGATE_FEE_SATS,
    PREPAID_DELEGATE_PATH,
    PREPAID_DELEGATE_REVOKE_PATH,
    RENDER_SELECTORS_SCHEMA,
    SCREENSHOT_PDF_PATH,
    SITE_REPORT_PATH,
    TOPUP_AMOUNTS,
    TOPUP_PAGE_PATH,
    TOPUP_PATH,
    TOPUP_QR_PATH,
    TOPUP_SPEC,
    TOPUP_STATUS_PATH,
    VAULT_DELETE_PATH,
    VAULT_GET_PATH,
    VAULT_PUT_PATH,
    WEBHOOK_BOX_PATH,
    STRUCTURED_EXTRACT_PATH,
    DIFF_PATH,
    DIFF_MONITOR_PATH,
    LLMS_AUDIT_PATH,
    format_topup_amounts,
)
from .config import Settings
from .delegation import delegation_policy_violation
from .discovery import (
    _discovery_links,
    ABOUT_PATH,
    AGENT_CARD_ALIAS_PATH,
    AGENT_CARD_PATH,
    CHANGELOG_PATH,
    CONTACT_PATH,
    CONTRACT_PATH,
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
    build_satfetch_contract,
    build_security_txt,
    build_sitemap,
    build_terms,
    build_topup_info,
    bounty_program,
    openapi_description,
    prefers_html,
)
from .dns_ssl_service import DnsSslAuditor, SystemDnsClient
from .dvm import NostrDvmWorker, dvm_enabled, execute_internal_job
from .errors import (
    AppError,
    ConflictError,
    FetchError,
    InvalidURLError,
    MarketplaceLimitError,
    ReservedSlugError,
    MarketplaceNotFoundError,
    MarketplaceRejectedError,
    MarketplaceUnauthorizedError,
    MarketplaceUpstreamError,
    PayoutBelowMinimumError,
    PayloadTooLargeError,
    SignatureInvalidError,
    SignatureReplayError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)
from .marketplace import (
    MARKETPLACE_CALL_PREFIX,
    MARKETPLACE_EARNINGS_PATH,
    MARKETPLACE_MAX_REQUEST_BYTES,
    MARKETPLACE_REGISTER_FEE_SATS,
    MARKETPLACE_REGISTER_PATH,
    MARKETPLACE_REGISTER_SPEC,
    MARKETPLACE_RESPONSE_MAX_BYTES,
    MARKETPLACE_SLUG_RE,
    MARKETPLACE_TIMEOUT_SECONDS,
    MARKETPLACE_TOOLS_PATH,
    fetch_marketplace_json,
    is_first_party_tool_slug,
    marketplace_fee,
    marketplace_first_party_tools,
    marketplace_overview,
    marketplace_public_tool,
    same_marketplace_host,
    scan_marketplace_listing,
    validate_marketplace_target,
    validate_marketplace_target_pinned,
)
from .fix_registry import fingerprint_fix, scan_contribution
from .pdf_service import convert_pdf_to_markdown
from .prompt_guard import injection_summary
from .new_weapons import audit_findings
from .llms_generator import generate_llms_bundle
from .sitemap_extractor import extract_site_map
from .price_radar import build_price_changes, extract_price_offers
from .sdk_assets import (
    PYTHON_SDK_CONTENT_TYPE,
    SDK_CACHE_CONTROL,
    TYPESCRIPT_SDK_CONTENT_TYPE,
    get_python_sdk,
    get_typescript_sdk,
)
from .semantic_diff import canonicalize_diff_markdown
from .compaction import compact_markdown
from .markdown_service import count_words
from .escrow import bind_observation_attestation, verify_escrow_observation_attestation
from .provenance import sha256_bytes, sha256_text, utc_now_iso
from .reputation import (
    build_attestation,
    compute_pioneer_trust_score,
    compute_trust_score,
    decode_nostr_npub,
    verify_challenge_signature,
    verify_nip98_event,
    verify_vault_signature,
)
from .site_report import build_site_report
from .extraction import (
    ExtractionTimeoutError,
    prewarm_extraction_pool,
    run_clean_markdown,
    run_extract_metadata,
    run_schema_extract,
    run_markdown_diff,
    run_semantic_diff,
    run_fact_verify,
    run_llms_audit,
    run_table_extract,
)
from .workflow_service import (
    WorkflowReferenceError,
    WorkflowStepInputError,
    WorkflowUpstreamError,
    run_workflow,
    workflow_total_price,
)
from .l402 import L402Service
from .lightning import LightningBackend, create_lightning_backend
from .eur import SatsEurConverter, SatsUsdConverter
from .integrity import manifest_sha256, verify_integrity
from .http_guards import (
    API_CSP,
    HSTS_HEADER,
    SECURITY_HEADERS,
    BodySizeLimitMiddleware,
    HoneypotMiddleware,
    HostValidationMiddleware,
    RateLimitMiddleware,
    READ_RATE_LIMIT_REQUESTS,
    RequestLogMiddleware,
    SecurityHeadersMiddleware,
    SqliteRateLimiter,
    configure_privacy_hmac,
    get_client_ip,
    normalize_client_ip,
    normalize_network_ip,
    ApiCorsMiddleware,
)
from .agent_errors import AgentErrorFieldsMiddleware
from .app_page import build_app_page
from .developer_assets import (
    build_claude_desktop_json,
    build_cursor_json,
    build_install_sh,
    build_skill_md,
)
from .docs_page import build_docs_index, build_redoc_page
from .report_page import build_report_not_found_page, build_report_page, report_page_csp
from .terminal_demo import TERMINAL_DEMO_SVG, TERMINAL_DEMO_SVG_PATH
from .v12_service import (
    deliver_watch_webhook,
    perform_watch_check,
    pro_rata_billing_fields,
    run_batch_markdown,
    run_pipeline,
    run_url_safety,
)
from .x402 import (
    X402_QUOTE_HEADER,
    X402_QUOTE_PATH,
    X402QuoteRequest,
    X402QuoteService,
    build_x402_accepts,
    usdc_micro_for_sats,
    x402_enabled,
)
from .page_security import (
    app_page_csp,
    document_page_csp,
    landing_page_csp,
    strict_page_csp,
    topup_page_csp,
)
from .og_card import build_og_card_svg
from .pages import (
    build_changelog_document,
    build_changelog_page,
    build_document_page,
    build_landing_page,
    build_pricing_page,
    build_proofs_page,
    build_status_page,
    build_tool_page,
    build_topup_page,
    topup_script_sha256,
)
from .seo import OG_CARD_PATH, TOOL_SLUGS, home_link_header
from .playground import build_playground_page, playground_script_sha256
from .prepaid_balance import UNAUTHORIZED_BODY, check_prepaid_balance
from .qr import invoice_qr_svg
from .receipts import (
    OBSERVATION_ATTESTATION_KEYS,
    RECEIPT_HEADER,
    VERIFY_RECEIPT_PATH,
    ReceiptService,
    VerifyReceiptRequest,
    VerifyReceiptResponse,
    observation_attestation_expired,
    observation_attestation_from_row,
    payment_proof_matches,
    receipt_matches_record,
    valid_observation_attestation_shape,
    verify_url_commitment,
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
_REPORT_ID_RE = re.compile(r"^rpt_(?:[0-9a-f]{16}|[A-Za-z0-9_-]{24})$")
# Valid 180x180 RGBA PNG app icon generated offline with pure stdlib zlib/struct.
APPLE_TOUCH_ICON_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAYAAAA9zQYyAAACoklEQVR42u3d0YkCARBEwY3DtA1WEUExA3+a7Z0p4SXQ1A2n3HrH8/X+SFM6jCCgJaAloCWgBbQEtHQ50I/7TaoJaAENtICWgJaAFtBAC2igBbQEtAS0gAZaQBtRQEtAS0ALaKC7+73sADTQQAPdiBlooIEGGuhWzEADDTPQQAMNtMKYgQYaaKCBbsUMNNBAAw10K2aggYYZaKCBBlphzEADDTTQQLdiBhroUZiBBhpooIGGGWgBDbT+xww00EADDXQrZqCBHoUZaKCBBhpomIEW0EDDDDTQQAvo62MGGuhRmIEGGmiggYYZaCMCDTTMQAO9FDPQQAMNNNCtmIEGGmiggYYZaKCBBhpmoIFeihlooIEGGuhWzEADDTTQQMMMNNBAAw0z0EAvxQw00EAL6FbMQAMNtIBuxXzWC2iYgQYaaJiBhhlooIHe9QYUaJh9ygE00EDDDDPQMMMMNNBAAw0z0EDDDDTMQAMNNMxAw7zxz1GB9qsG0EDDDDTMMAMNNNBAw7z4uUSgB//weEgWaKCBhtNXIAANNNBAAw0z0DADDTTQQMv3SQMNNMxAwww00K4z0ED7x5xAC2igYYYZ6N2g7Qk00EAD3QjalkCPAW1HoF1noIF2nYFWELQNgQYaaKBhBlpAAw00zEAvA207oF1noIF2nYEGOgjabkADLaBhBhroIGibAQ20gG4EbS+gx4C2FdCus4B2nYEGOgjaTkADLaBhBhroIGgbAQ20gG4EbR+gXWcB7ToDDXQQtG2ABlpAN4K2C9AwC2igBXQQtE2AHgPaHkC7zgLadRbQQdC2ABpoAQ2zgA6CtgPQQAtoCWgBDbSAloCWgJaAFtBAC2gJaAloCWgBDbSAloCWTgUtXSmgBbQEtAS0BLSAloCW6voCCVOz1VzJ5+MAAAAASUVORK5CYII="
)
VAULT_MAX_BYTES = 65_536
ESCROW_MAX_RESULT_BYTES = 65_536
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
    AgentReputationRequest,
    BatchMarkdownRequest,
    BountyClaimRequest,
    CleanMarkdownRequest,
    CleanMarkdownResponse,
    DnsSslReport,
    DomainRequest,
    EscrowCreateRequest,
    EscrowSubmitRequest,
    EscrowVerifyRequest,
    ExtractMetadataResponse,
    FixContributeRequest,
    FixLookupRequest,
    MarketplaceEarningsRequest,
    MarketplaceRegisterRequest,
    EmptyRequest,
    PageMetadata,
    PdfToMarkdownRequest,
    PipelineRequest,
    RenderExtractRequest,
    RenderExtractResponse,
    ScreenshotPdfRequest,
    SearchResult,
    TopupRequest,
    TopupResponse,
    UrlRequest,
    UrlSafetyRequest,
    WatchRequest,
    VaultAccessRequest,
    VaultPutRequest,
    WebSearchRequest,
    WebSearchResponse,
    StructuredExtractRequest,
    StructuredExtractResponse,
    DiffRequest,
    DiffMonitorRequest,
    DiffMonitorResponse,
    LlmsAuditRequest,
    LlmsAuditResponse,
    LlmsGenerateRequest,
    SiteMapExtractRequest,
    PriceWatchRequest,
    AttestationDiffRequest,
    FactVerifyRequest,
    TableExtractRequest,
    WorkflowRequest,
    WebhookBoxRequest,
    PrepaidDelegateRequest,
    PrepaidDelegateRevokeRequest,
)
from .alerts import AlertNotifier
from .badge import BADGE_CSP, build_sustainability_svg
from .drill import drill_summary, run_recovery_drill
from .remote_renderer import RemoteRenderer
from .renderer import PlaywrightRenderer
from .request_validation import resolve_priced_spec, validation_error_payload
from .search_service import WebSearchService
from .state_store import StateStore, StateStoreError, canonical_signature_payload
from .security import (
    SafeFetcher,
    SafeResolver,
    SelfTargetGuardMiddleware,
    parse_and_validate_url,
    register_self_hosts,
    self_host_scope,
)
from .topup_status import (
    TopupStatusRateLimitedError,
    TopupStatusService,
    TopupStatusUnavailableError,
    UnknownPaymentHashError,
)

logger = logging.getLogger("app.main")
_logging_configured = False

LLMS_AUDIT_PROBE_TIMEOUT_SECONDS = 4.0
LLMS_GENERATE_MAX_PAGES = 6
LLMS_GENERATE_TIMEOUT_SECONDS = 10.0
LLMS_GENERATE_CONCURRENCY = 3
SITE_MAP_EXTRACT_TIMEOUT_SECONDS = 12.0
SITE_MAP_EXTRACT_CONCURRENCY = 3
TRY_STALE_REFRESH_TIMEOUT_SECONDS = 3.5
URL_SAFETY_POW_HEX_ZEROS = 5
URL_SAFETY_POW_BITS = URL_SAFETY_POW_HEX_ZEROS * 4
URL_SAFETY_CHALLENGE_TTL_SECONDS = 120
URL_SAFETY_RATE_LIMIT_PER_MINUTE = 6
URL_SAFETY_RATE_LIMIT_PER_HOUR = 30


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


def _derive_mcp_caller_scope(secret_key: bytes, *, credential: str, client_ip: str) -> str:
    """Derive a domain-separated, keyed HMAC scope for remote MCP idempotency."""
    cleaned_credential = str(credential or "").strip()
    if cleaned_credential:
        label = "credential"
        material = cleaned_credential
    else:
        label = "client-ip"
        material = str(client_ip or "").strip() or "unknown"
    return hmac.new(
        secret_key,
        f"satsfetch:mcp-caller-scope:{label}:v1\x00{material}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _request_log_path(request: Request) -> str:
    return str(request.scope.get("a2a_original_path") or request.url.path)


class _KeyedAsyncLocks:
    """Per-key singleflight locks with waiter-counted cleanup."""

    def __init__(self) -> None:
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._waiters: dict[tuple[str, str], int] = {}

    @asynccontextmanager
    async def hold(self, key: tuple[str, str]) -> Any:
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock
        self._waiters[key] = self._waiters.get(key, 0) + 1
        try:
            async with lock:
                yield
        finally:
            remaining = self._waiters.get(key, 1) - 1
            if remaining <= 0:
                self._waiters.pop(key, None)
                if self._locks.get(key) is lock:
                    self._locks.pop(key, None)
            else:
                self._waiters[key] = remaining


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
    marketplace_fetcher: Any | None = None,
    marketplace_resolver: Any | None = None,
) -> FastAPI:
    """Application factory. Dependencies can be injected for tests."""
    _configure_logging()
    settings = settings or Settings()
    configure_privacy_hmac(
        settings.l402_secret_key.get_secret_value(), demo_mode=settings.demo_mode
    )
    for warning in settings.proxy_header_warnings:
        logger.warning("%s", warning)
    verify_integrity(
        secret=settings.resolved_integrity_secret,
        enforce=settings.integrity_enforce or not settings.demo_mode,
    )
    register_self_hosts(settings.public_base_url, settings.extra_self_hosts)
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
        paid_network_retention_days=settings.paid_network_retention_days,
        privacy_demo_mode=settings.demo_mode,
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
    if marketplace_resolver is None:
        marketplace_resolver = fetch_resolver
    if marketplace_fetcher is None:
        marketplace_fetcher = SafeFetcher(
            max_bytes=MARKETPLACE_RESPONSE_MAX_BYTES,
            max_redirects=0,
            timeout_seconds=MARKETPLACE_TIMEOUT_SECONDS,
            connect_timeout_seconds=min(settings.fetch_connect_timeout_seconds, 5.0),
            user_agent=settings.resolved_user_agent,
            resolver=fetch_resolver,
        )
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
    dvm_worker: NostrDvmWorker | None = None

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        nonlocal dvm_worker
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
        for warning in settings.proxy_header_warnings:
            logger.warning("%s", warning)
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
            "Free tier: %d free light calls per %d seconds per client network (IPv4 /24, IPv6 /48) "
            "on the four light endpoints only; all other endpoints always paid; prepaid top-ups: %s sats; "
            "revenue goal: EUR %.2f.",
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

        if dvm_enabled(settings):
            async def _dvm_invoice(amount_sats: int, memo: str) -> Any:
                return await backend.create_invoice(amount_sats=amount_sats, memo=memo, expiry_seconds=900)

            async def _dvm_payment(payment_hash: str) -> bool:
                status = await backend.get_payment_status(payment_hash)
                return bool(getattr(status, "paid", False))

            async def _dvm_execute(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
                return await execute_internal_job(
                    tool,
                    arguments,
                    fetcher=fetcher,
                    auditor=auditor,
                    search=search_service,
                    renderer=renderer,
                    store=store,
                )

            dvm_worker = NostrDvmWorker(
                settings,
                invoice_creator=_dvm_invoice,
                payment_checker=_dvm_payment,
                executor=_dvm_execute,
            )
            application.state.dvm_worker = dvm_worker
            await dvm_worker.start()
            logger.info("Nostr DVM worker started for relays=%s", settings.nostr_dvm_relays)
        else:
            logger.info("Nostr DVM worker is disabled (dry-run only): set NOSTR_DVM_NSEC to enable.")

        async def _notify_watch_change(watch: dict[str, Any], result: dict[str, Any]) -> None:
            notify = str(watch.get("notify") or "none")
            if notify == "webhook" and watch.get("webhook_url"):
                await deliver_watch_webhook(watch, result, fetcher=fetcher, store=store)
            elif notify == "nostr_dm":
                logger.info(
                    "Watch %s change queued for Nostr DM %s",
                    watch.get("watch_id"),
                    str(watch.get("nostr_npub") or "")[:16],
                )

        async def _watch_loop() -> None:
            sleep_seconds = min(300.0, max(30.0, float(settings.watch_interval_seconds)))
            semaphore = asyncio.Semaphore(3)

            async def _check_watch(watch: dict[str, Any]) -> None:
                async with semaphore:
                    try:
                        async with asyncio.timeout(float(WATCH_CHECK_DEADLINE_SECONDS)):
                            with self_host_scope(settings.public_base_url, settings.extra_self_hosts):
                                result = await perform_watch_check(watch, fetcher=fetcher, auditor=auditor)
                    except TimeoutError:
                        result = {
                            "checked_at": time.time(),
                            "http_status": None,
                            "content_sha256": None,
                            "tls_days_remaining": None,
                            "changed": False,
                            "reasons": [],
                            "error": "watch_check_timeout",
                            "bytes_used": 0,
                        }
                updated = await asyncio.to_thread(
                    store.record_watch_check,
                    watch_id=str(watch["watch_id"]),
                    checked_at=float(result["checked_at"]),
                    next_check_at=float(result["checked_at"]) + float(settings.watch_interval_seconds),
                    http_status=result.get("http_status"),
                    content_sha256=result.get("content_sha256"),
                    tls_days_remaining=result.get("tls_days_remaining"),
                    changed=bool(result.get("changed")),
                    error=str(result.get("error") or ""),
                    expected_content_sha256=watch.get("last_content_sha256"),
                    expected_http_status=watch.get("last_status"),
                    expected_tls_days=watch.get("last_tls_days"),
                    bytes_used=int(result.get("bytes_used") or 0),
                )
                if result.get("changed") and updated.get("updated"):
                    await _notify_watch_change(watch, result)

            async def _check_watch_safely(watch: dict[str, Any]) -> None:
                try:
                    await _check_watch(watch)
                except StateStoreError as exc:
                    logger.warning("Watch check state error for %s: %s", watch.get("watch_id"), exc)
                except Exception as exc:  # pragma: no cover - defensive background task
                    logger.warning("Watch check failed for %s: %s", watch.get("watch_id"), type(exc).__name__)

            while True:
                await asyncio.sleep(sleep_seconds)
                if not lease_state["active"]:
                    continue
                try:
                    await asyncio.to_thread(store.expire_watches)
                    due = await asyncio.to_thread(store.due_watches, limit=int(WATCH_LOOP_DUE_LIMIT))
                    await asyncio.gather(*(_check_watch_safely(watch) for watch in due))
                except StateStoreError as exc:
                    logger.warning("Watchdog cycle failed: %s", exc)
                except Exception as exc:  # pragma: no cover - defensive background task
                    logger.warning("Watchdog cycle error: %s", type(exc).__name__)

        background_tasks = [
            asyncio.create_task(_leader_heartbeat()),
            asyncio.create_task(_integrity_loop()),
            asyncio.create_task(_maintenance_loop()),
            asyncio.create_task(_backup_loop()),
            asyncio.create_task(_watch_loop()),
        ]
        try:
            yield
        finally:
            if dvm_worker is not None:
                with suppress(Exception):
                    await dvm_worker.stop()
            for task in background_tasks:
                task.cancel()
            await asyncio.gather(*background_tasks, return_exceptions=True)
            with suppress(Exception):
                await asyncio.to_thread(store.release_leader_lease, lease_owner)
            await _close_component(marketplace_fetcher)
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
        docs_url=None,
        redoc_url=None,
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
                    "gets a free tier on the four light endpoints before payment starts; all other endpoints are always paid."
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
    app.state.marketplace_fetcher = marketplace_fetcher
    app.state.marketplace_resolver = marketplace_resolver
    app.state.auditor = auditor
    app.state.renderer = renderer
    app.state.search = search_service
    app.state.l402 = l402_service
    app.state.receipts = receipts_service
    app.state.rate_limiter = limiter
    app.state.read_rate_limiter = read_limiter
    app.state.notifier = notifier
    app.state.topup_status = topup_status_service
    app.state.dvm_worker = None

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
        headers = dict(exc.headers or {})
        if exc.status_code == 502:
            content.setdefault("charged_sats", 0)
            headers.setdefault("X-L402-Fair-Billing", "all_parts_failed")
            headers.setdefault("X-L402-Charged-Sats", "0")
        return JSONResponse(status_code=exc.status_code, content=content, headers=headers or None)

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
                "charged_sats": 0,
            },
            headers={
                **SECURITY_HEADERS,
                "Cache-Control": "no-store",
                "X-L402-Charged-Sats": "0",
                "X-L402-Fair-Billing": "all_parts_failed",
            },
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
        headers = {
            "Vary": "Accept",
            "Cache-Control": "no-store",
            "Link": home_link_header(settings),
        }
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
        '<rect width="64" height="64" rx="14" fill="#F8FAFC" stroke="#E2E8F0" stroke-width="2"/>'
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

    @app.get("/apple-touch-icon.png", tags=["discovery"], summary="Apple touch icon", include_in_schema=False)
    @app.get("/apple-touch-icon-precomposed.png", tags=["discovery"], summary="Apple touch icon (precomposed alias)", include_in_schema=False)
    async def apple_touch_icon() -> Response:
        return Response(
            content=APPLE_TOUCH_ICON_PNG,
            media_type="image/png",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/submit", tags=["discovery"], summary="Submit a tool to the community marketplace", include_in_schema=False)
    @app.get("/submit-tool", tags=["discovery"], summary="Submit a tool to the community marketplace (alias)", include_in_schema=False)
    async def submit_tool_redirect() -> Response:
        return RedirectResponse(url="/app#marketplace", status_code=307, headers={"Cache-Control": "no-store"})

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

    SECURITY_POSTURE: dict[str, Any] = {
        "zero_payload_logging": True,
        "zero_payload_logging_note": "Zero-Payload-Logging: request and response bodies, prompts, URLs and API keys are never written to logs.",
        "public_web_only": True,
        "public_web_only_note": "Public-Web-Only: the fetcher and renderer only reach public http/https URLs on ports 80 and 443; private, loopback, link-local and reserved targets are blocked on every request and redirect.",
        "post_quantum_security_posture": {
            "status": "hybrid-ready",
            "symmetric_integrity": "HMAC-SHA256 with per-purpose derived keys",
            "signatures": ["HMAC-SHA256", "ML-DSA-65 hybrid-ready attestation structure"],
            "attestation_alg": "HMAC-SHA256",
            "reserved_post_quantum_alg": "ML-DSA-65",
            "key_exchange": "TLS 1.3 with post-quantum hybrid key exchange where the reverse proxy supports it",
            "migration_ready": True,
        },
    }

    def _component_status() -> dict[str, Any]:
        state = store.integrity_state()
        healthy = bool(state.get("ok")) and state.get("checked_at") is not None
        renderer_obj = getattr(app.state, "renderer", None)
        if renderer_obj is None:
            renderer_reachable = False
        elif isinstance(renderer_obj, RemoteRenderer):
            stats = renderer_obj.stats()
            renderer_reachable = bool(renderer_obj.configured) and not bool(stats.get("circuit_open"))
        else:
            renderer_reachable = True
        return {
            "healthy": healthy,
            "integrity_state": state,
            "components": {
                "api": True,
                "integrity": healthy,
                "sqlite": bool(state.get("quick_check")) if state.get("quick_check") is not None else healthy,
                "renderer_reachable": bool(renderer_reachable),
            },
        }

    @app.get("/healthz", tags=["discovery"], summary="Liveness check for the L402 M2M API")
    @app.get("/health", tags=["discovery"], summary="Liveness check alias for crawlers and directories", include_in_schema=False)
    async def healthz() -> Response:
        # O(1), DB-free liveness: only the cached result of the background integrity worker.
        component_state = _component_status()
        state = component_state["integrity_state"]
        healthy = component_state["healthy"]
        payload = {
            "status": "ok" if healthy else "error",
            "service": settings.app_name,
            "brand_name": BRAND_NAME,
            "version": settings.api_version,
            "demo_mode": settings.demo_mode,
            "manifest_sha256": manifest_sha256(),
            "components": component_state["components"],
            "integrity": {
                "ok": healthy,
                "quick_check": bool(state.get("quick_check")),
                "audit_chain": bool(state.get("audit_chain")),
                "checked_at": state.get("checked_at"),
            },
            **SECURITY_POSTURE,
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
        component_state = _component_status()
        document = build_about(settings, await _cached_funnel())
        document["manifest_sha256"] = manifest_sha256()
        document["components"] = component_state["components"]
        document.update(SECURITY_POSTURE)
        if isinstance(document.get("marketplace"), dict):
            document["marketplace"] = {
                **document["marketplace"],
                **await asyncio.to_thread(store.marketplace_stats),
            }
        return _document_response(request, "About", document, path=ABOUT_PATH)

    def _document_response(
        request: Request, title: str, document: dict[str, Any], *, path: str = ""
    ) -> Response:
        headers = {"Vary": "Accept", "Cache-Control": "no-store"}
        if prefers_html(request.headers.get("accept")):
            content = build_document_page(settings, title, document, path=path)
            headers["Content-Security-Policy"] = document_page_csp(content)
            return Response(
                content=content,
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
        if isinstance(document.get("marketplace"), dict):
            document["marketplace"] = {
                **document["marketplace"],
                **await asyncio.to_thread(store.marketplace_stats),
            }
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

    def _status_payload() -> dict[str, Any]:
        component_state = _component_status()
        state = component_state["integrity_state"]
        healthy = component_state["healthy"]
        return {
            "status": "ok" if healthy else "error",
            "service": settings.app_name,
            "brand_name": BRAND_NAME,
            "version": settings.api_version,
            "demo_mode": settings.demo_mode,
            "manifest_sha256": manifest_sha256(),
            "components": component_state["components"],
            "integrity": {
                "ok": healthy,
                "quick_check": bool(state.get("quick_check")),
                "audit_chain": bool(state.get("audit_chain")),
                "checked_at": state.get("checked_at"),
            },
        }

    @app.get(
        "/status",
        tags=["discovery"],
        summary="Public API status, component health and integrity overview",
        description=(
            "Public L402 API status page and JSON health summary for autonomous agents: "
            "version, component health, runtime integrity, Lightning micropayments and pricing overview."
        ),
    )
    @app.api_route("/status", methods=["HEAD"], include_in_schema=False)
    async def status_page(request: Request) -> Response:
        payload = _status_payload()
        accept = request.headers.get("accept", "").lower()
        headers = {"Vary": "Accept", "Cache-Control": "no-store"}
        if "application/json" in accept and "text/html" not in accept:
            return JSONResponse(content=payload, headers=headers)
        funnel = await _cached_funnel()
        content = build_status_page(settings, health=payload, funnel=funnel)
        headers["Content-Security-Policy"] = document_page_csp(content)
        return Response(
            content=content,
            media_type="text/html; charset=utf-8",
            headers=headers,
        )

    def _app_response(*, include_body: bool = True) -> Response:
        page = build_app_page(settings)
        body = page.encode("utf-8")
        headers = {
            "Cache-Control": "no-store",
            "Content-Security-Policy": app_page_csp(page),
            "Referrer-Policy": "no-referrer",
        }
        if not include_body:
            headers["Content-Length"] = str(len(body))
        return Response(
            content=body if include_body else b"",
            media_type="text/html; charset=utf-8",
            headers=headers,
        )

    @app.get("/app", tags=["discovery"], summary="1-click L402 web app for autonomous agent tools and humans")
    async def app_page() -> Response:
        return _app_response()

    @app.api_route("/app", methods=["HEAD"], include_in_schema=False)
    async def app_page_head() -> Response:
        return _app_response(include_body=False)

    @app.get(
        TOPUP_PAGE_PATH,
        tags=["discovery"],
        summary="Prepaid L402 top-up page with Lightning QR code for autonomous agent tools",
    )
    @app.api_route(TOPUP_PAGE_PATH, methods=["HEAD"], include_in_schema=False)
    async def topup_page() -> Response:
        usd_snapshot = await usd_converter.refresh()
        content = build_topup_page(settings, btc_usd_rate=usd_snapshot.rate)
        csp = topup_page_csp(content)
        return Response(
            content=content,
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": csp,
                "Referrer-Policy": "no-referrer",
            },
        )

    def _playground_response(*, include_body: bool = True) -> Response:
        page = build_playground_page(settings)
        csp = strict_page_csp(page, form_action="self")
        body = page.encode("utf-8")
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

    def _proofs_response(*, include_body: bool = True) -> Response:
        page = build_proofs_page(settings)
        csp = strict_page_csp(page, form_action="self")
        body = page.encode("utf-8")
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
        PROOFS_PATH,
        tags=["discovery"],
        summary="Public Live Proof & Receipt Explorer for X-L402-Receipt tokens, observation attestations and the append-only feed",
    )
    async def proofs_page() -> Response:
        return _proofs_response()

    @app.api_route(PROOFS_PATH, methods=["HEAD"], include_in_schema=False)
    async def proofs_page_head() -> Response:
        return _proofs_response(include_body=False)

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
            trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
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

    @app.get(
        CONTRACT_PATH,
        tags=["discovery"],
        summary="Canonical L402 and x402 machine contract for autonomous agents: timeouts, rate limits, bundles, fair billing, proof layer and error codes",
    )
    @app.api_route(CONTRACT_PATH, methods=["HEAD"], include_in_schema=False)
    async def satfetch_contract() -> JSONResponse:
        return JSONResponse(
            content=build_satfetch_contract(settings),
            headers={"Cache-Control": "public, max-age=300"},
        )

    @app.get(
        CHANGELOG_PATH,
        tags=["discovery"],
        summary="Public SatFetch L402 and x402 changelog for autonomous agents (HTML and JSON via Accept negotiation)",
    )
    @app.api_route(CHANGELOG_PATH, methods=["HEAD"], include_in_schema=False)
    async def changelog(request: Request) -> Response:
        document = build_changelog_document(settings)
        headers = {"Vary": "Accept", "Cache-Control": "no-store"}
        if prefers_html(request.headers.get("accept")):
            content = build_changelog_page(settings, document)
            headers["Content-Security-Policy"] = document_page_csp(content)
            return Response(
                content=content,
                media_type="text/html; charset=utf-8",
                headers=headers,
            )
        return JSONResponse(content=document, headers=headers)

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

    _SITE_TOOL_SLUGS = frozenset(TOOL_SLUGS)

    def _tool_page_response(slug: str, *, include_body: bool = True) -> Response:
        if slug not in _SITE_TOOL_SLUGS:
            raise HTTPException(status_code=404, detail="Tool landing page not found.")
        page = build_tool_page(settings, slug)
        body = page.encode("utf-8")
        headers = {
            "Cache-Control": "public, max-age=300",
            "Content-Security-Policy": document_page_csp(page),
        }
        if not include_body:
            headers["Content-Length"] = str(len(body))
        return Response(
            content=body if include_body else b"",
            media_type="text/html; charset=utf-8",
            headers=headers,
        )

    @app.get(
        "/tools/{slug}",
        tags=["discovery"],
        summary="Static L402 SEO landing page for a main SatFetch web tool",
        description=(
            "Indexable HTML landing page for one SatFetch L402 web tool for humans and "
            "autonomous agents, with examples, FAQ and a 1-click link to /app."
        ),
    )
    async def tool_landing_page(slug: str) -> Response:
        return _tool_page_response(slug)

    @app.api_route("/tools/{slug}", methods=["HEAD"], include_in_schema=False)
    async def tool_landing_page_head(slug: str) -> Response:
        return _tool_page_response(slug, include_body=False)

    def _og_card_response(*, include_body: bool = True) -> Response:
        body = build_og_card_svg().encode("utf-8")
        headers = {
            "Cache-Control": "public, max-age=86400",
            "Content-Length": str(len(body)),
        }
        return Response(
            content=body if include_body else b"",
            media_type="image/svg+xml; charset=utf-8",
            headers=headers,
        )

    @app.get(
        OG_CARD_PATH,
        tags=["discovery"],
        summary="Self-hosted L402 1200x630 OpenGraph and Twitter preview card",
    )
    async def og_card() -> Response:
        return _og_card_response()

    @app.api_route(OG_CARD_PATH, methods=["HEAD"], include_in_schema=False)
    async def og_card_head() -> Response:
        return _og_card_response(include_body=False)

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

    def _sdk_response(source: str, content_type: str, *, include_body: bool = True) -> Response:
        body = source.encode("utf-8")
        headers = {"Cache-Control": SDK_CACHE_CONTROL}
        if not include_body:
            headers["Content-Length"] = str(len(body))
        return Response(
            content=body if include_body else b"",
            media_type=content_type,
            headers=headers,
        )

    @app.get(
        SDK_PYTHON_PATH,
        tags=["discovery"],
        summary="Zero-dependency single-file Python client SDK for SatFetch L402 and x402 APIs",
        description=(
            "Self-contained Python SDK with L402 invoice payer callback, prepaid token storage, "
            "x402 USDC on Base payment and signed quote preservation, automatic Idempotency-Key, "
            "bounded 429/503 retries honoring Retry-After, receipt format check, verify-receipt helper "
            "and an explicit [UNTRUSTED EXTERNAL CONTENT] sandbox wrapper."
        ),
    )
    async def sdk_python() -> Response:
        return _sdk_response(get_python_sdk(), PYTHON_SDK_CONTENT_TYPE)

    @app.api_route(SDK_PYTHON_PATH, methods=["HEAD"], include_in_schema=False)
    async def sdk_python_head() -> Response:
        return _sdk_response(get_python_sdk(), PYTHON_SDK_CONTENT_TYPE, include_body=False)

    @app.get(
        SDK_TYPESCRIPT_PATH,
        tags=["discovery"],
        summary="Zero-dependency single-file TypeScript client SDK for SatFetch L402 and x402 APIs",
        description=(
            "Self-contained TypeScript SDK with the same L402/x402 payment handling, prepaid "
            "token capture, retries and receipt/sandbox helpers as the Python SDK."
        ),
    )
    async def sdk_typescript() -> Response:
        return _sdk_response(get_typescript_sdk(), TYPESCRIPT_SDK_CONTENT_TYPE)

    @app.api_route(SDK_TYPESCRIPT_PATH, methods=["HEAD"], include_in_schema=False)
    async def sdk_typescript_head() -> Response:
        return _sdk_response(get_typescript_sdk(), TYPESCRIPT_SDK_CONTENT_TYPE, include_body=False)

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
            content = build_pricing_page(settings, document)
            headers = {
                "Vary": "Accept",
                "Cache-Control": "no-store",
                "Content-Security-Policy": document_page_csp(content),
            }
            return Response(
                content=content,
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
        MARKETPLACE_TOOLS_PATH,
        tags=["discovery"],
        summary="Community Marketplace: list active third-party L402 tools (free)",
    )
    async def marketplace_tools() -> JSONResponse:
        tools = await asyncio.to_thread(store.marketplace_list_tools)
        totals = await asyncio.to_thread(store.marketplace_stats)
        base_url = str(settings.public_base_url).rstrip("/")
        first_party = marketplace_first_party_tools(base_url)
        community = [marketplace_public_tool(tool, base_url) for tool in tools]
        return JSONResponse(
            content={
                "name": "SatFetch Marketplace",
                "description": (
                    "SatFetch Official Tools call /v1/... directly with zero platform fee. Community Maker "
                    "Tools are third-party JSON endpoints called through POST /v1/marketplace/call/{slug} "
                    "with L402 or prepaid credit; SatFetch keeps a 10% platform fee (minimum 5 sats) per call."
                ),
                "overview": marketplace_overview(),
                "totals": totals,
                "first_party_tools": first_party,
                "community_tools": community,
                "tools": [*first_party, *community],
                "earnings_path": MARKETPLACE_EARNINGS_PATH,
                "register_path": MARKETPLACE_REGISTER_PATH,
                "register_fee_sats": MARKETPLACE_REGISTER_FEE_SATS,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(
        MARKETPLACE_REGISTER_PATH,
        tags=["paid"],
        summary="Register a public HTTPS tool in the Community Marketplace (25 sats anti-spam fee)",
        description=(
            "Paid with L402 or prepaid credit. Registers an external JSON tool behind the SatFetch "
            "L402 paywall. Only public HTTPS target URLs that resolve to public IP addresses are "
            "accepted. At most 100 active tools. Returns the maker_token once; use it or the "
            "payout_macaroon_key to inspect earnings and request payouts."
        ),
    )
    async def marketplace_register(
        payload: MarketplaceRegisterRequest, request: Request
    ) -> JSONResponse:
        if is_first_party_tool_slug(payload.slug):
            raise ReservedSlugError(
                "This marketplace slug is reserved for a SatFetch official tool.",
                details={"error": "reserved_first_party_slug"},
            )
        target_url, target_pinned_ips = await validate_marketplace_target_pinned(
            payload.target_url, request.app.state.marketplace_resolver
        )
        if same_marketplace_host(
            target_url, str(settings.public_base_url), settings.extra_self_hosts
        ):
            raise MarketplaceRejectedError(
                "Marketplace target_url cannot point to the SatFetch API host.",
                details={"rejection_reason": "self_target"},
            )
        rejection = scan_marketplace_listing(
            f"{payload.slug}\n{payload.name}\n{payload.description}\n{target_url}"
        )
        if rejection is not None:
            raise MarketplaceRejectedError(
                "Marketplace listing rejected by the content safety scan.",
                details={"rejection_reason": rejection},
            )
        maker_token = "mk_" + secrets.token_urlsafe(24)
        payout_hash = ""
        if payload.payout_macaroon_key:
            payout_hash = hashlib.sha256(payload.payout_macaroon_key.encode("utf-8")).hexdigest()
        registered = await asyncio.to_thread(
            store.marketplace_register,
            slug=payload.slug,
            name=payload.name,
            description=payload.description,
            target_url=target_url,
            target_pinned_ips=target_pinned_ips,
            price_sats=int(payload.price_sats),
            payout_macaroon_hash=payout_hash,
            payout_lightning_address=payload.payout_lightning_address or "",
            payout_pubkey=payload.pubkey or "",
            maker_token_hash=hashlib.sha256(maker_token.encode("utf-8")).hexdigest(),
        )
        if not registered.get("ok"):
            if registered.get("error") == "invalid_price":
                raise AppError(
                    "Marketplace price_sats must be between 10 and 2000.",
                    details={"error": "invalid_price"},
                )
            if registered.get("error") == "slug_taken":
                raise ConflictError("This marketplace slug is already registered.")
            raise MarketplaceLimitError("The marketplace has reached its limit of 100 active tools.")
        fee, maker = marketplace_fee(int(payload.price_sats))
        base_url = str(settings.public_base_url).rstrip("/")
        payout_methods = [
            "prepaid_l402_credit",
            *(["lightning_address"] if payload.payout_lightning_address else []),
            *(["nostr_pubkey"] if payload.pubkey else []),
            *(["payout_macaroon_key"] if payload.payout_macaroon_key else []),
        ]
        return JSONResponse(
            status_code=200,
            content={
                "status": "active",
                "slug": payload.slug,
                "name": payload.name,
                "description": payload.description,
                "price_sats": int(payload.price_sats),
                "fee_sats": fee,
                "maker_sats": maker,
                "platform_fee_percent": 10,
                "maker_share_percent": 90,
                "maker_token": maker_token,
                "call_path": f"{MARKETPLACE_CALL_PREFIX}/{payload.slug}",
                "call_url": f"{base_url}{MARKETPLACE_CALL_PREFIX}/{payload.slug}",
                "earnings_path": MARKETPLACE_EARNINGS_PATH,
                "payout_methods": payout_methods,
                "message": "Store maker_token now: it is shown once and authorizes earnings and payout requests.",
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(
        MARKETPLACE_EARNINGS_PATH,
        tags=["discovery"],
        summary="Inspect L402 Community Marketplace maker earnings or request a payout (free)",
        description=(
            "Authenticate with the maker_token returned by register or the registered "
            "payout_macaroon_key. Shows the withdrawable maker balance (90% of each paid L402 call) "
            "and can create a payout request when the available balance is at least 100 sats."
        ),
    )
    @app.post(
        MARKETPLACE_EARNINGS_PATH + "/",
        include_in_schema=False,
    )
    async def marketplace_earnings(payload: MarketplaceEarningsRequest) -> JSONResponse:
        if payload.signature is not None or payload.pubkey is not None:
            if not payload.pubkey or not payload.signature:
                raise MarketplaceUnauthorizedError(
                    "Signed earnings requests require both pubkey and signature."
                )
            owner_tool = await asyncio.to_thread(store.marketplace_get_tool, payload.slug)
            payout_pubkey = str((owner_tool or {}).get("payout_pubkey") or "").lower()
            if owner_tool is None or not payout_pubkey or payout_pubkey != payload.pubkey:
                raise MarketplaceUnauthorizedError(
                    "The signing pubkey is not the registered payout pubkey for this tool."
                )
            candidates = (
                f"satsforge-marketplace:v1:{payload.action}:{payload.pubkey}:{payload.slug}",
                f"satsforge-marketplace:v1:earnings:{payload.pubkey}:{payload.slug}:{payload.action}",
            )
            verified_signature = False
            for message in candidates:
                if await asyncio.to_thread(
                    verify_vault_signature, payload.pubkey, message, payload.signature
                ):
                    verified_signature = True
                    break
            if not verified_signature:
                raise MarketplaceUnauthorizedError(
                    "Invalid signature for this marketplace earnings request."
                )
            await _reserve_signed_action(
                action="marketplace_earnings",
                pubkey=payload.pubkey,
                payload={"slug": payload.slug, "action": payload.action},
                signature=payload.signature,
            )
        else:
            tool = await asyncio.to_thread(
                store.marketplace_verify_maker,
                payload.slug,
                maker_token=payload.maker_token,
                payout_macaroon_key=payload.payout_macaroon_key,
            )
            if tool is None:
                raise MarketplaceUnauthorizedError(
                    "Provide the maker_token or the registered payout_macaroon_key."
                )
        payout: dict[str, Any] | None = None
        if payload.action == "request_payout":
            result = await asyncio.to_thread(store.marketplace_request_payout, payload.slug)
            if not result.get("ok"):
                error = str(result.get("error") or "payout_failed")
                if error == "not_found":
                    raise MarketplaceNotFoundError("Marketplace tool not found.")
                raise PayoutBelowMinimumError(
                    "Available maker balance is below the minimum payout amount.",
                    details={
                        "available_sats": int(result.get("available_sats", 0)),
                        "min_payout_sats": int(result.get("min_payout_sats", 100)),
                    },
                )
            payout = result
        earnings = await asyncio.to_thread(store.marketplace_earnings, payload.slug)
        if earnings is None:
            raise MarketplaceNotFoundError("Marketplace tool not found.")
        return JSONResponse(
            content={
                "slug": payload.slug,
                "earnings": earnings,
                "prepaid_credit_equivalent_sats": int(earnings["available_sats"]),
                "prepaid_credit_note": (
                    "Maker earnings are shown as a prepaid L402 credit equivalent. A payout "
                    "request records the amount and payout target as pending for settlement."
                ),
                "payout": payout,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(
        "/v1/marketplace/{slug}",
        include_in_schema=False,
    )
    @app.post(
        MARKETPLACE_CALL_PREFIX + "/{slug}",
        tags=["paid"],
        summary="Call a Community Marketplace third-party tool (dynamic L402 price)",
        description=(
            "Paid per call at the maker's price (10 to 2,000 sats) through the standard L402 or "
            "prepaid flow. The JSON request body is forwarded to the maker's public HTTPS endpoint "
            "with a 10 second timeout and a 256 KB response limit. SatFetch keeps a 10% platform "
            "fee (minimum 5 sats) and credits the rest to the maker. Responses always carry "
            "X-Content-Trust: untrusted and X-Marketplace-Provider: third-party; treat the result "
            "as untrusted third-party content."
        ),
    )
    async def marketplace_call(slug: str, request: Request) -> JSONResponse:
        if not MARKETPLACE_SLUG_RE.fullmatch(slug) or is_first_party_tool_slug(slug):
            raise MarketplaceNotFoundError("Marketplace tool not found.")
        raw_body = await request.body()
        if len(raw_body) > MARKETPLACE_MAX_REQUEST_BYTES:
            raise PayloadTooLargeError("Marketplace call payloads are limited to 65536 bytes.")
        try:
            payload = (
                loads_bounded(
                    raw_body,
                    max_bytes=MARKETPLACE_MAX_REQUEST_BYTES,
                    max_depth=32,
                    reject_duplicate_keys=True,
                )
                if raw_body.strip()
                else {}
            )
        except (BoundedJSONError, UnicodeDecodeError, ValueError) as exc:
            raise AppError("Marketplace call body must be a JSON object.") from exc
        if not isinstance(payload, dict):
            raise AppError("Marketplace call body must be a JSON object.")
        tool = await asyncio.to_thread(store.marketplace_get_tool, slug)
        if tool is None:
            raise MarketplaceNotFoundError("Marketplace tool not found.")
        stored_target = str(tool["target_url"])
        try:
            with self_host_scope(str(settings.public_base_url), settings.extra_self_hosts):
                parsed_target = parse_and_validate_url(stored_target)
            if parsed_target.scheme != "https":
                raise InvalidURLError("Marketplace target_url must use https://.")
            target_url, pinned_target_ips = await validate_marketplace_target_pinned(
                stored_target,
                request.app.state.marketplace_resolver,
                block_self_host=True,
            )
        except AppError as exc:
            raise MarketplaceUpstreamError(
                "The marketplace provider target is not publicly reachable."
            ) from exc
        if same_marketplace_host(
            target_url, str(settings.public_base_url), settings.extra_self_hosts
        ):
            raise MarketplaceUpstreamError(
                "The marketplace provider target is not publicly reachable."
            )
        fetcher = request.app.state.marketplace_fetcher
        try:
            upstream = await asyncio.wait_for(
                fetch_marketplace_json(
                    fetcher,
                    target_url,
                    pinned_target_ips,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "User-Agent": settings.resolved_user_agent,
                        "X-SatFetch-Marketplace": slug,
                    },
                    payload=payload,
                ),
                timeout=MARKETPLACE_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError as exc:
            raise UpstreamTimeoutError("Marketplace provider did not answer within 10 seconds.") from exc
        except (UpstreamTimeoutError, UpstreamTooLargeError, PayloadTooLargeError):
            raise
        except FetchError as exc:
            raise MarketplaceUpstreamError("Marketplace provider request failed.") from exc
        upstream_status = int(upstream.status)
        if upstream_status < 200 or upstream_status >= 300:
            raise MarketplaceUpstreamError(
                f"Marketplace provider returned HTTP {upstream_status}.",
                details={"upstream_status": upstream_status},
            )
        if len(upstream.body) > MARKETPLACE_RESPONSE_MAX_BYTES:
            raise UpstreamTooLargeError("Marketplace provider response exceeds 256 KB.")
        content_type = ""
        for header_name, header_value in upstream.headers.items():
            if str(header_name).lower() == "content-type":
                content_type = str(header_value).lower()
                break
        media_type = content_type.split(";", 1)[0].strip()
        if not (media_type == "application/json" or media_type.endswith("+json")):
            raise MarketplaceUpstreamError("Marketplace provider did not return JSON.")
        try:
            result: Any = loads_bounded(
                upstream.body,
                max_bytes=MARKETPLACE_RESPONSE_MAX_BYTES,
                max_depth=32,
                reject_duplicate_keys=True,
                reject_constants=True,
            )
        except (BoundedJSONError, UnicodeDecodeError, ValueError) as exc:
            raise MarketplaceUpstreamError("Marketplace provider returned invalid JSON.") from exc
        price_sats = int(tool["price_sats"])
        # The maker split is recorded by the paywall middleware after settlement succeeds.
        fee_sats, maker_sats = marketplace_fee(price_sats)
        return JSONResponse(
            content={
                "slug": slug,
                "provider": "third-party",
                "upstream_status": upstream_status,
                "result": result,
                "content_sha256": hashlib.sha256(upstream.body).hexdigest(),
                "price_sats": price_sats,
                "fee_sats": fee_sats,
                "maker_sats": maker_sats,
            },
            headers={
                "X-Content-Trust": "untrusted",
                "X-Marketplace-Provider": "third-party",
                "X-Marketplace-Slug": slug,
                "X-Marketplace-Fee-Sats": str(fee_sats),
                "X-Marketplace-Maker-Sats": str(maker_sats),
                "Cache-Control": "no-store",
            },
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
        X402_QUOTE_PATH,
        tags=["discovery"],
        summary="Create a signed short-lived x402 USDC rate-lock quote for autonomous agent tools (free)",
        description=(
            "Returns a signed HMAC-SHA256 x402 rate-lock quote valid for 600 seconds for "
            "autonomous agents that pay with USDC on Base instead of L402 Lightning. "
            "The quote binds the endpoint, sats price, exact USDC micro amount, BTC/USD rate, "
            "timestamps and key id. Send it with X-PAYMENT/PAYMENT-SIGNATURE through the "
            "X-X402-Quote header or the JSON envelope quote field so spot-rate drift cannot "
            "change the required amount before the on-chain transfer confirms."
        ),
        responses={
            400: {"description": "x402 is disabled, the endpoint is unknown or the amount is invalid."},
            422: {"description": "Malformed request body."},
        },
    )
    async def x402_quote_endpoint(payload: X402QuoteRequest, request: Request) -> Any:
        if not x402_enabled(settings):
            return JSONResponse(
                status_code=400,
                content={
                    "error": "x402_disabled",
                    "message": "The x402 rail is not enabled on this server.",
                    "payment_rail": "x402_base_usdc",
                },
                headers={"Cache-Control": "no-store"},
            )
        endpoint = payload.endpoint.strip()
        if endpoint == TOPUP_PATH:
            if payload.amount_sats is None or int(payload.amount_sats) not in TOPUP_AMOUNTS:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_x402_quote_request",
                        "message": "amount_sats must be one of 5000, 500 or 100 for /v1/topup.",
                        "allowed_amounts_sats": list(TOPUP_AMOUNTS),
                    },
                    headers={"Cache-Control": "no-store"},
                )
            price_sats = int(payload.amount_sats)
        else:
            spec = ENDPOINTS_BY_PATH.get(endpoint)
            if spec is None and endpoint == MARKETPLACE_REGISTER_PATH:
                spec = MARKETPLACE_REGISTER_SPEC
            if spec is None or str(spec.method).upper() != "POST":
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_x402_quote_request",
                        "message": "Unknown paid endpoint. Use a documented POST /v1/... endpoint or /v1/topup.",
                    },
                    headers={"Cache-Control": "no-store"},
                )
            if payload.request is not None:
                try:
                    request_body = json.dumps(
                        payload.request, separators=(",", ":"), ensure_ascii=False
                    ).encode("utf-8")
                    spec = resolve_priced_spec(spec, request_body)
                except (ValueError, TypeError):
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "invalid_x402_quote_request",
                            "message": "request is not a valid body for this endpoint.",
                        },
                        headers={"Cache-Control": "no-store"},
                    )
            if payload.amount_sats is not None and int(payload.amount_sats) != int(spec.price_sats):
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_x402_quote_request",
                        "message": "amount_sats must equal the resolved endpoint price when supplied.",
                        "price_sats": int(spec.price_sats),
                    },
                    headers={"Cache-Control": "no-store"},
                )
            price_sats = int(spec.price_sats)
        try:
            usd_rate = float(await usd_converter.get_rate())
            if not math.isfinite(usd_rate) or usd_rate <= 0:
                raise ValueError("invalid BTC/USD rate")
        except Exception:
            usd_rate = float(settings.fallback_btc_usd_rate)
        required_micro = usdc_micro_for_sats(price_sats, usd_rate)
        quote_service = X402QuoteService(settings, now_fn=request.app.state.l402.now)
        quote = quote_service.issue(
            endpoint=endpoint,
            price_sats=price_sats,
            required_micro_usdc=required_micro,
            btc_usd_rate=usd_rate,
        )
        body_out = {
            "endpoint": endpoint,
            "price_sats": quote["price_sats"],
            "required_micro_usdc": quote["required_micro_usdc"],
            "btc_usd_rate": quote["btc_usd_rate"],
            "issued_at": quote["issued_at"],
            "expires_at": quote["expires_at"],
            "expires_in_seconds": quote["expires_in_seconds"],
            "ttl_seconds": quote["ttl_seconds"],
            "quote_id": quote["quote_id"],
            "kid": quote["kid"],
            "quote": quote["quote"],
            "x402_quote": quote["x402_quote"],
            "header": X402_QUOTE_HEADER,
            "usage": (
                "Send the quote in the X-X402-Quote header or inside the X-PAYMENT/PAYMENT-SIGNATURE "
                "JSON envelope as {\"tx_hash\": \"0x...\", \"quote\": \"<quote>\"}."
            ),
        }
        return JSONResponse(
            status_code=200, content=body_out, headers={"Cache-Control": "no-store"}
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
            trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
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
        attestation = verified.get("observation_attestation")
        attestation_verified = False
        if isinstance(attestation, dict):
            # Proof-layer endpoints bind the attestation to the fetched page content,
            # not the JSON response envelope; signature and endpoint binding still apply.
            expected_content = (
                None
                if str(verified["endpoint"]) in (
                    ATTESTATION_DIFF_PATH,
                    FACT_VERIFY_PATH,
                    PRICE_WATCH_PATH,
                    TABLE_EXTRACT_PATH,
                )
                else str(verified["response_sha256"])
            )
            if not receipts.verify_observation_attestation(
                attestation,
                expected_endpoint=str(verified["endpoint"]),
                expected_content_sha256=expected_content,
                expected_url=payload.expected_url,
            ):
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_observation_attestation",
                        "message": "The observation attestation signature, content hash or expected_url is invalid.",
                    },
                )
            attestation_verified = True
        elif payload.expected_url is not None:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_observation_attestation",
                    "message": "This receipt has no observation attestation to verify expected_url against.",
                },
            )
        return {
            "valid": True,
            "receipt_id": str(verified["receipt_id"]),
            "endpoint": str(verified["endpoint"]),
            "sats_charged": int(verified["sats_charged"]),
            "ts": int(verified["ts"]),
            "ledger_anchored": True,
            "observation_attestation": attestation if isinstance(attestation, dict) else None,
            "attestation_verified": attestation_verified,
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
    # Batch 5 free proof, feed and delegation endpoints
    # ------------------------------------------------------------------

    async def _proof_rate_limit(request: Request, key_prefix: str, limit: int) -> JSONResponse | None:
        network = _client_network(request)
        try:
            rate_result = await asyncio.to_thread(
                store.check_rate_limit,
                f"{key_prefix}:{network}",
                limit=limit,
                window_seconds=60.0,
            )
        except StateStoreError as exc:
            logger.error("Proof rate limit check failed: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "state_unavailable",
                    "message": "Proof verification is temporarily unavailable.",
                    "retry_after_seconds": 5,
                },
                headers={"Retry-After": "5"},
            )
        if not rate_result.allowed:
            retry_after = max(1, math.ceil(rate_result.retry_after_seconds))
            return JSONResponse(
                status_code=429,
                content={
                    "error": "rate_limit_exceeded",
                    "message": "Too many proof verification requests. Retry later.",
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )
        return None

    async def _read_json_object(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
        raw = await request.body()
        try:
            payload = loads_bounded(
                raw,
                max_bytes=256 * 1024,
                max_depth=16,
                reject_duplicate_keys=True,
            )
        except (BoundedJSONError, ValueError, UnicodeError):
            return None, JSONResponse(
                status_code=400,
                content={"error": "invalid_json", "message": "The request body must be valid JSON."},
            )
        if not isinstance(payload, dict):
            return None, JSONResponse(
                status_code=422,
                content={
                    "error": "validation_error",
                    "message": "Request validation failed.",
                    "details": [{"type": "model_attributes_type", "loc": ["body"], "msg": "Input should be a valid object."}],
                },
            )
        return payload, None

    async def _verify_attestation_request(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        receipts: ReceiptService = app.state.receipts
        expected_url = payload.get("expected_url")
        expected_content = payload.get("expected_content_sha256")
        expected_subject = payload.get("expected_subject_npub")
        if expected_url is not None:
            if not isinstance(expected_url, str) or not expected_url.strip() or len(expected_url) > 2048:
                return 422, {
                    "valid": False,
                    "error": "validation_error",
                    "message": "expected_url must be a string of at most 2048 characters.",
                }
            expected_url = expected_url.strip()
        if expected_content is not None:
            if not isinstance(expected_content, str) or not _HEX64_RE.fullmatch(expected_content):
                return 422, {
                    "valid": False,
                    "error": "validation_error",
                    "message": "expected_content_sha256 must be 64 lowercase hex characters.",
                }
        if expected_subject is not None:
            if not isinstance(expected_subject, str) or not expected_subject.strip() or len(expected_subject) > 256:
                return 422, {
                    "valid": False,
                    "error": "validation_error",
                    "message": "expected_subject_npub must be a non-empty string.",
                }
            expected_subject = expected_subject.strip()
        nested = payload.get("attestation")
        attestation_obj: Any = None
        attestation_id: str | None = None
        if isinstance(nested, dict):
            attestation_obj = nested
        elif isinstance(nested, dict) is False and nested is not None:
            return 422, {"valid": False, "error": "validation_error", "message": "attestation must be an object."}
        elif any(
            key in payload
            for key in ("scheme", "hmac_sha256", "schnorr_signature", "url_commitment")
        ):
            attestation_obj = {
                key: payload.get(key)
                for key in OBSERVATION_ATTESTATION_KEYS
                if key in payload
            }
        elif isinstance(payload.get("attestation_id"), str):
            attestation_id = payload["attestation_id"]
        else:
            return 422, {
                "valid": False,
                "error": "validation_error",
                "message": "Provide an attestation object or an attestation_id.",
            }
        if attestation_obj is not None:
            if not isinstance(attestation_obj, dict) or not valid_observation_attestation_shape(attestation_obj):
                return 400, {
                    "valid": False,
                    "error": "invalid_observation_attestation",
                    "message": "The observation attestation is malformed.",
                }
            attestation_id = str(attestation_obj.get("attestation_id") or "")
            if not receipts.verify_observation_attestation(attestation_obj, check_expiry=False):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "invalid_observation_attestation",
                    "message": "The observation attestation signature is invalid.",
                }
            if observation_attestation_expired(attestation_obj):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_expired",
                    "message": "The observation attestation has expired.",
                }
            if expected_content is not None and not hmac.compare_digest(
                str(attestation_obj["content_sha256"]), expected_content
            ):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_content_mismatch",
                    "message": "expected_content_sha256 does not match the attestation content_sha256.",
                }
            if expected_url is not None and not receipts.verify_observation_attestation(
                attestation_obj, expected_url=expected_url, check_expiry=False
            ):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_url_mismatch",
                    "message": "expected_url does not match the attestation url_commitment.",
                }
            if expected_subject is not None and not receipts.verify_observation_attestation(
                attestation_obj, expected_subject_npub=expected_subject, check_expiry=False
            ):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_subject_mismatch",
                    "message": "expected_subject_npub does not match the attestation subject_commitment.",
                }
            try:
                row = await asyncio.to_thread(store.get_observation_attestation, attestation_id)
                if row is None:
                    return 400, {
                        "valid": False,
                        "attestation_id": attestation_id,
                        "error": "attestation_not_anchored",
                        "message": "The observation attestation is not present in the ledger.",
                    }
                stored = observation_attestation_from_row(row)
                if stored != attestation_obj:
                    return 400, {
                        "valid": False,
                        "attestation_id": attestation_id,
                        "error": "attestation_ledger_mismatch",
                        "message": "The supplied attestation does not match the ledger row.",
                    }
                if not await asyncio.to_thread(store.verify_observation_chain):
                    return 400, {
                        "valid": False,
                        "attestation_id": attestation_id,
                        "error": "attestation_chain_invalid",
                        "message": "The observation attestation hash chain is invalid.",
                    }
            except StateStoreError as exc:
                logger.error("Observation attestation lookup failed: %s", exc)
                return 503, {
                    "valid": False,
                    "error": "state_unavailable",
                    "message": "Observation attestation verification is temporarily unavailable.",
                }
            return 200, {
                "valid": True,
                "attestation_id": attestation_id,
                "ledger_anchored": True,
                "chain_valid": True,
                "attestation": stored,
                "observation_attestation": stored,
                "endpoint": stored["endpoint"],
                "content_sha256": stored["content_sha256"],
                "canonical_sha256": stored["canonical_sha256"],
                "domain_commitment": stored["domain_commitment"],
                "fetched_at_utc": stored["fetched_at_utc"],
                "expires_at_utc": stored["expires_at_utc"],
                "chain_parent_id": stored["chain_parent_id"],
                "subject_commitment": stored["subject_commitment"],
                "prev_hash": row["prev_hash"],
                "row_hash": row["row_hash"],
            }
        assert attestation_id is not None
        if not _HEX16_RE.fullmatch(attestation_id):
            return 422, {
                "valid": False,
                "error": "validation_error",
                "message": "attestation_id must be 16 lowercase hex characters.",
            }
        try:
            row = await asyncio.to_thread(store.get_observation_attestation, attestation_id)
            if row is None:
                return 404, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_not_found",
                    "message": "No observation attestation exists with that id.",
                }
            stored = observation_attestation_from_row(row)
            if not receipts.verify_observation_attestation(stored, check_expiry=False):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "invalid_observation_attestation",
                    "message": "The stored observation attestation signature is invalid.",
                }
            if observation_attestation_expired(stored):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_expired",
                    "message": "The observation attestation has expired.",
                }
            if expected_content is not None and not hmac.compare_digest(
                str(stored["content_sha256"]), expected_content
            ):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_content_mismatch",
                    "message": "expected_content_sha256 does not match the attestation content_sha256.",
                }
            if expected_url is not None and not receipts.verify_observation_attestation(
                stored, expected_url=expected_url, check_expiry=False
            ):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_url_mismatch",
                    "message": "expected_url does not match the attestation url_commitment.",
                }
            if expected_subject is not None and not receipts.verify_observation_attestation(
                stored, expected_subject_npub=expected_subject, check_expiry=False
            ):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_subject_mismatch",
                    "message": "expected_subject_npub does not match the attestation subject_commitment.",
                }
            if not await asyncio.to_thread(store.verify_observation_chain):
                return 400, {
                    "valid": False,
                    "attestation_id": attestation_id,
                    "error": "attestation_chain_invalid",
                    "message": "The observation attestation hash chain is invalid.",
                }
        except StateStoreError as exc:
            logger.error("Observation attestation lookup failed: %s", exc)
            return 503, {
                "valid": False,
                "error": "state_unavailable",
                "message": "Observation attestation verification is temporarily unavailable.",
            }
        return 200, {
            "valid": True,
            "attestation_id": attestation_id,
            "ledger_anchored": True,
            "chain_valid": True,
            "attestation": stored,
            "observation_attestation": stored,
            "endpoint": stored["endpoint"],
            "content_sha256": stored["content_sha256"],
            "canonical_sha256": stored["canonical_sha256"],
            "domain_commitment": stored["domain_commitment"],
            "fetched_at_utc": stored["fetched_at_utc"],
            "expires_at_utc": stored["expires_at_utc"],
            "chain_parent_id": stored["chain_parent_id"],
            "subject_commitment": stored["subject_commitment"],
            "prev_hash": row["prev_hash"],
            "row_hash": row["row_hash"],
        }

    @app.post(
        ATTESTATION_VERIFY_PATH,
        tags=["discovery"],
        summary="Verify an observation attestation or attestation_id against the append-only ledger (free L402 receipt proof)",
        description=(
            "Free proof verification for autonomous agent tools and L402 receipts. "
            "Checks HMAC-SHA256 and BIP-340 Schnorr signatures, expiry, optional expected_url, "
            "expected_content_sha256 and expected_subject_npub, and the append-only hash-chained "
            "observation_attestations ledger. Rate-limited to 30 requests per minute per network."
        ),
    )
    async def attestation_verify_endpoint(request: Request) -> Any:
        limited = await _proof_rate_limit(request, "attestation_verify", 30)
        if limited is not None:
            return limited
        payload, error_response = await _read_json_object(request)
        if error_response is not None or payload is None:
            return error_response
        status_code, body = await _verify_attestation_request(payload)
        return JSONResponse(
            status_code=status_code, content=body, headers={"Cache-Control": "no-store"}
        )

    @app.post(
        ATTESTATION_VERIFY_BATCH_PATH,
        tags=["discovery"],
        summary="Batch-verify up to 20 observation attestations in one free call for autonomous agent tools",
        description=(
            "Free L402 proof batch verification for autonomous agent tools. Verifies up to 20 full "
            "attestations or attestation_id lookups against the append-only ledger. "
            "Rate-limited to 15 requests per minute per network."
        ),
    )
    async def attestation_verify_batch_endpoint(request: Request) -> Any:
        limited = await _proof_rate_limit(request, "attestation_verify_batch", 15)
        if limited is not None:
            return limited
        payload, error_response = await _read_json_object(request)
        if error_response is not None or payload is None:
            return error_response
        items = payload.get("attestations") if isinstance(payload.get("attestations"), list) else payload.get("items")
        if not isinstance(items, list):
            return JSONResponse(
                status_code=422,
                content={
                    "error": "validation_error",
                    "message": "Provide an attestations or items array.",
                },
            )
        if len(items) < 1 or len(items) > 20:
            return JSONResponse(
                status_code=422,
                content={
                    "error": "validation_error",
                    "message": "Batch size must be between 1 and 20 items.",
                },
            )
        results: list[dict[str, Any]] = []
        valid_count = 0
        for item in items:
            if not isinstance(item, dict):
                results.append(
                    {
                        "valid": False,
                        "attestation_id": None,
                        "error": "validation_error",
                        "message": "Each item must be an object.",
                    }
                )
                continue
            _status, item_body = await _verify_attestation_request(item)
            if item_body.get("valid") is True:
                valid_count += 1
            results.append(item_body)
        return JSONResponse(
            status_code=200,
            content={
                "total": len(results),
                "count": len(results),
                "valid_count": valid_count,
                "invalid_count": len(results) - valid_count,
                "all_valid": valid_count == len(results),
                "results": results,
                "items": results,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(
        ATTESTATIONS_FEED_PATH,
        tags=["discovery"],
        summary="Public append-only feed of observation attestation commitments and hashes (free L402 proof ledger)",
        description=(
            "Free append-only feed for autonomous agent tools. Returns a newest-first paginated "
            "feed of attestation commitments and hash-chain fields. No plaintext URLs, page "
            "content or IP addresses are stored or returned."
        ),
    )
    async def attestations_feed_endpoint(
        request: Request,
        limit: int = 50,
        before: str | None = None,
        endpoint: str | None = None,
        domain_commitment: str | None = None,
    ) -> Any:
        if limit < 1 or limit > 200:
            return JSONResponse(
                status_code=422,
                content={"error": "validation_error", "message": "limit must be between 1 and 200."},
            )
        if domain_commitment is not None and not _HEX64_RE.fullmatch(domain_commitment):
            return JSONResponse(
                status_code=422,
                content={
                    "error": "validation_error",
                    "message": "domain_commitment must be 64 lowercase hex characters.",
                },
            )
        try:
            result = await asyncio.to_thread(
                store.list_observation_attestations,
                limit=limit,
                before=before,
                endpoint=endpoint,
                domain_commitment=domain_commitment,
            )
        except StateStoreError as exc:
            logger.error("Observation attestation feed failed: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "state_unavailable",
                    "message": "The attestation feed is temporarily unavailable.",
                },
            )
        result.update({"feed": "observation_attestations", "append_only": True})
        return JSONResponse(content=result, headers={"Cache-Control": "no-store"})

    @app.post(
        PREPAID_DELEGATE_PATH,
        tags=["discovery"],
        summary="Mint a bounded child prepaid L402 sub-token for autonomous agent tools and multi-agent budgets (5 sats)",
        description=(
            "Charges 5 sats from the parent prepaid L402 macaroon and atomically transfers max_sats "
            "(10-5000) to a bounded child token with optional endpoint and domain allowlists. "
            "Nested sub-delegation is forbidden. L402 autonomous agent tools budget delegation."
        ),
    )
    async def prepaid_delegate_endpoint(payload: PrepaidDelegateRequest, request: Request) -> Any:
        service: L402Service = request.app.state.l402
        token = service.parse_authorization(request.headers.get("authorization"))
        unauthorized_headers = {"WWW-Authenticate": "L402", "Cache-Control": "no-store"}
        if not token.valid or token.kind != "prepaid":
            return JSONResponse(
                status_code=401,
                content={"error": "unauthorized", "message": "A valid active parent prepaid L402 token is required."},
                headers=unauthorized_headers,
            )
        if getattr(token, "delegated", False):
            return JSONResponse(
                status_code=403,
                content={
                    "error": "delegated_endpoint_forbidden",
                    "reason": "nested_delegation_forbidden",
                    "message": "Delegated tokens cannot create another delegation.",
                },
                headers={"Cache-Control": "no-store"},
            )
        parent_payment_id = token.payment_id or ""
        if not parent_payment_id:
            return JSONResponse(
                status_code=401,
                content={"error": "unauthorized", "message": "Invalid parent prepaid token."},
                headers=unauthorized_headers,
            )
        minted = service.create_delegated_prepaid_token(
            parent_payment_id=parent_payment_id,
            max_sats=payload.max_sats,
            ttl_seconds=payload.ttl_seconds,
        )
        try:
            result = await asyncio.to_thread(
                store.delegate_prepaid,
                parent_payment_id=parent_payment_id,
                child_payment_id=str(minted["payment_id"]),
                child_payment_hash=str(minted["payment_hash"]),
                max_sats=payload.max_sats,
                ttl_seconds=payload.ttl_seconds,
                allowed_endpoints=payload.allowed_endpoints,
                allowed_domains=payload.allowed_domains,
                fee_sats=PREPAID_DELEGATE_FEE_SATS,
            )
        except StateStoreError as exc:
            logger.error("Prepaid delegation state error: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "state_store_unavailable",
                    "message": "The delegation could not be recorded. Try again shortly.",
                },
                headers={"Cache-Control": "no-store"},
            )
        if not result.get("ok"):
            code = str(result.get("error") or "delegation_failed")
            if code == "insufficient_balance":
                return JSONResponse(
                    status_code=402,
                    content={
                        "error": "insufficient_prepaid_balance",
                        "message": "The parent prepaid balance cannot cover max_sats plus the 5-sat delegation fee.",
                        "balance_sats": int(result.get("balance_sats") or 0),
                        "required_sats": int(result.get("required_sats") or 0),
                    },
                    headers={"Cache-Control": "no-store"},
                )
            if code == "nested_delegation_forbidden":
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "delegated_endpoint_forbidden",
                        "reason": "nested_delegation_forbidden",
                        "message": "Delegated tokens cannot create another delegation.",
                    },
                    headers={"Cache-Control": "no-store"},
                )
            if code in ("prepaid_not_found", "prepaid_expired"):
                return JSONResponse(
                    status_code=401,
                    content={"error": "unauthorized", "reason": code, "message": "The parent prepaid token is not active."},
                    headers=unauthorized_headers,
                )
            return JSONResponse(
                status_code=400,
                content={"error": code, "message": "The delegation request could not be completed."},
                headers={"Cache-Control": "no-store"},
            )
        expires_epoch = int(result["expires_at"])
        expires_iso = (
            datetime.fromtimestamp(expires_epoch, tz=timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        child_token = str(minted["token"])
        authorization = f"L402 {child_token}"
        body = {
            "status": "active",
            "parent_payment_id": parent_payment_id,
            "payment_id": str(minted["payment_id"]),
            "max_sats": int(result["max_sats"]),
            "fee_sats": int(result["fee_sats"]),
            "balance_sats": int(result["balance_sats"]),
            "parent_balance_sats": int(result["parent_balance_sats"]),
            "ttl_seconds": int(payload.ttl_seconds),
            "expires_at": expires_iso,
            "expires_at_utc": expires_iso,
            "expires_at_epoch": expires_epoch,
            "allowed_endpoints": result["allowed_endpoints"],
            "allowed_domains": result["allowed_domains"],
            "authorization": authorization,
            "header": authorization,
            "token": authorization,
            "l402_token": child_token,
            "l402_prepaid_token": child_token,
            "macaroon": str(minted["macaroon"]),
            "message": (
                "Bounded child prepaid token minted. Send Authorization: L402 <macaroon>:<preimage> "
                "to allowed paid endpoints."
            ),
        }
        return JSONResponse(
            status_code=200,
            content=body,
            headers={
                "Cache-Control": "no-store",
                "X-L402-Balance-Remaining": str(result["parent_balance_sats"]),
                "X-L402-Prepaid-Token": child_token,
                "X-L402-Token-Kind": "delegated",
            },
        )

    @app.post("/v1/prepaid/revoke", include_in_schema=False)
    @app.post("/v1/prepaid/delegation/revoke", include_in_schema=False)
    @app.post(
        PREPAID_DELEGATE_REVOKE_PATH,
        tags=["discovery"],
        summary="Revoke a delegated child prepaid L402 sub-token and return unused sats to the parent",
        description=(
            "Revokes an active child L402 delegation and returns its unused balance to the parent "
            "prepaid macaroon while preserving the double-entry accounting invariant. "
            "Supports autonomous agent tools multi-agent budgets."
        ),
    )
    async def prepaid_delegate_revoke_endpoint(
        request: Request, payload: PrepaidDelegateRevokeRequest | None = None
    ) -> Any:
        service: L402Service = request.app.state.l402
        authorization = (
            payload.authorization
            if payload is not None and payload.authorization
            else request.headers.get("authorization")
        )
        token = service.parse_authorization(authorization)
        if not token.valid or token.kind != "prepaid":
            return JSONResponse(
                status_code=401,
                content={"error": "unauthorized", "message": "A valid prepaid L402 token is required."},
                headers={"WWW-Authenticate": "L402", "Cache-Control": "no-store"},
            )
        caller_payment_id = token.payment_id or ""
        child_payment_id = (
            payload.child_payment_id
            if payload is not None and payload.child_payment_id
            else caller_payment_id
        )
        try:
            result = await asyncio.to_thread(
                store.revoke_prepaid_delegation,
                child_payment_id=child_payment_id,
                caller_payment_id=caller_payment_id,
            )
        except StateStoreError as exc:
            logger.error("Prepaid delegation revoke state error: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "state_store_unavailable",
                    "message": "The delegation revoke could not be recorded. Try again shortly.",
                },
            )
        if not result.get("ok"):
            code = str(result.get("error") or "revoke_failed")
            status_code = 404 if code == "delegation_not_found" else (403 if code == "delegation_forbidden" else 400)
            return JSONResponse(
                status_code=status_code,
                content={"error": code, "message": "The delegation could not be revoked."},
                headers={"Cache-Control": "no-store"},
            )
        body = {
            "status": "revoked",
            "already_revoked": bool(result.get("already_revoked")),
            "child_payment_id": str(result["child_payment_id"]),
            "parent_payment_id": str(result["parent_payment_id"]),
            "returned_sats": int(result.get("returned_sats") or 0),
            "parent_balance_sats": result.get("parent_balance_sats"),
            "message": "The delegation is revoked and unused sats are returned to the parent.",
        }
        return JSONResponse(status_code=200, content=body, headers={"Cache-Control": "no-store"})

    # ------------------------------------------------------------------
    # Paid endpoints (protected by L402Middleware)
    # ------------------------------------------------------------------

    clean_spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]

    async def _schema_field_wrappers(
        html: str,
        final_url: str,
        schema: dict[str, str] | None,
        selectors: dict[str, str] | None,
        markdown: str,
    ) -> tuple[dict[str, dict[str, Any]] | None, list[str] | None, dict[str, str] | None, str | None]:
        if schema is None:
            return None, None, None, None
        result = await run_schema_extract(html, final_url, dict(schema), dict(selectors or {}), markdown)
        raw_fields = result.get("fields") if isinstance(result.get("fields"), dict) else {}
        raw_sources = result.get("sources") if isinstance(result.get("sources"), dict) else {}
        fields: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        sources: dict[str, str] = {}
        for field_name in schema:
            if field_name in raw_fields and raw_fields.get(field_name) is not None:
                fields[field_name] = {"value": raw_fields[field_name], "found": True}
                if field_name in raw_sources:
                    sources[field_name] = str(raw_sources[field_name])
            else:
                fields[field_name] = {"value": None, "found": False}
                missing.append(field_name)
        title_value = result.get("title")
        return fields, missing, sources, title_value if isinstance(title_value, str) else None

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
        payload: CleanMarkdownRequest, request: Request, response: Response
    ) -> CleanMarkdownResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
        extracted = await run_clean_markdown(page.text, page.url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        full_markdown = str(extracted["markdown"])
        compacted = compact_markdown(
            full_markdown, max_tokens=payload.max_tokens, focus_query=payload.focus_query
        )
        markdown = str(compacted["markdown"])
        fields, missing_fields, sources, _schema_title = await _schema_field_wrappers(
            page.text,
            page.url,
            payload.schema_,
            payload.selectors if payload.schema_ is not None else None,
            full_markdown,
        )
        return CleanMarkdownResponse(
            requested_url=page.requested_url,
            url=page.url,
            title=extracted["title"] if isinstance(extracted["title"], str) else None,
            markdown=markdown,
            word_count=count_words(markdown),
            markdown_characters=len(markdown),
            full_content_sha256=str(compacted["full_content_sha256"]),
            returned_tokens=int(compacted["returned_tokens"]),
            truncated=bool(compacted["truncated"]),
            fields=fields,
            missing_fields=missing_fields,
            sources=sources,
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
        legacy_selectors = None if payload.schema_ is not None else payload.selectors
        rendered = await request.app.state.renderer.render(payload.url, legacy_selectors)
        extracted = await run_clean_markdown(rendered.html, rendered.url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        metadata = await run_extract_metadata(rendered.html, rendered.url)
        full_markdown = str(extracted["markdown"])
        compacted = compact_markdown(
            full_markdown, max_tokens=payload.max_tokens, focus_query=payload.focus_query
        )
        markdown = str(compacted["markdown"])
        fields, missing_fields, sources, _schema_title = await _schema_field_wrappers(
            rendered.html,
            rendered.url,
            payload.schema_,
            payload.selectors if payload.schema_ is not None else None,
            full_markdown,
        )
        return RenderExtractResponse(
            requested_url=rendered.requested_url,
            url=rendered.url,
            title=extracted["title"] if isinstance(extracted["title"], str) else None,
            markdown=markdown,
            word_count=count_words(markdown),
            markdown_characters=len(markdown),
            metadata=PageMetadata(
                title=metadata["title"],
                language=metadata["language"],
                canonical_url=metadata["canonical_url"],
                open_graph=metadata["open_graph"],
                json_ld=metadata["json_ld"],
                external_links=metadata["external_links"],
            ),
            structured=rendered.structured if payload.schema_ is None else None,
            full_content_sha256=str(compacted["full_content_sha256"]),
            returned_tokens=int(compacted["returned_tokens"]),
            truncated=bool(compacted["truncated"]),
            fields=fields,
            missing_fields=missing_fields,
            sources=sources,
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
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        report = await request.app.state.auditor.audit(payload.domain)
        model = DnsSslReport.model_validate(report)
        if payload.share:
            data = model.model_dump(mode="json")
            digest = sha256_text(json.dumps(report, sort_keys=True, separators=(",", ":"), default=str))
            share = await _create_shared_report(
                request,
                kind="dns_ssl_audit",
                target=str(report.get("domain") or payload.domain),
                score=int(report.get("score") or 0),
                summary=f"DNS and TLS audit for {report.get('domain') or payload.domain}: score {int(report.get('score') or 0) / 10:.1f}/10.",
                content_sha256=digest,
                fetched_at_utc=str(report.get("audited_at") or utc_now_iso()),
                findings=report.get("findings") if isinstance(report.get("findings"), list) else [],
                title=f"DNS and TLS audit: {report.get('domain') or payload.domain}",
            )
            data.update(share["inline"])
            return JSONResponse(content=data)
        return model

    # ------------------------------------------------------------------
    # v1.2.2 commercial AI-agent endpoints (always paid)
    # ------------------------------------------------------------------

    structured_spec = ENDPOINTS_BY_PATH[STRUCTURED_EXTRACT_PATH]

    @app.post(
        STRUCTURED_EXTRACT_PATH,
        tags=["paid"],
        summary=(
            f"{structured_spec.name} ({structured_spec.price_sats} sats): schema-driven JSON extraction "
            "for AI agents"
        ),
        description=(
            f"{structured_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid for autonomous agent tools."
        ),
        response_model=StructuredExtractResponse,
    )
    async def structured_extract_endpoint(
        payload: StructuredExtractRequest, request: Request, response: Response
    ) -> StructuredExtractResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        if payload.render_js:
            rendered = await request.app.state.renderer.render(payload.url, None)
            html = rendered.html
            final_url = rendered.url
            requested_url = rendered.requested_url
        else:
            page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
            html = page.text
            final_url = page.url
            requested_url = page.requested_url
        extracted = await run_clean_markdown(html, final_url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        markdown = str(extracted.get("markdown") or "")
        word_count = int(extracted.get("word_count") or 0)
        schema_map = dict(payload.schema_)
        selectors_map = dict(payload.selectors or {})
        result = await run_schema_extract(html, final_url, schema_map, selectors_map, markdown)
        title_value = extracted.get("title")
        title = title_value if isinstance(title_value, str) else result.get("title")
        return StructuredExtractResponse(
            requested_url=requested_url,
            url=final_url,
            title=title if isinstance(title, str) else None,
            render_js=bool(payload.render_js),
            fields=result.get("fields") if isinstance(result.get("fields"), dict) else {},
            missing_fields=[str(item) for item in (result.get("missing_fields") or [])],
            sources=result.get("sources") if isinstance(result.get("sources"), dict) else {},
            content_sha256=sha256_text(html),
            fetched_at_utc=utc_now_iso(),
            word_count=word_count,
        )

    async def _execute_diff(
        payload: DiffRequest | DiffMonitorRequest, request: Request, response: Response
    ) -> DiffMonitorResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        baseline_markdown = payload.baseline_markdown
        baseline_sha256 = payload.baseline_sha256
        if baseline_markdown is not None and baseline_sha256 is not None:
            valid_hashes = {
                sha256_text(baseline_markdown),
                sha256_text(
                    canonicalize_diff_markdown(
                        baseline_markdown, ignore_noise=bool(payload.ignore_noise)
                    )
                ),
                sha256_text(canonicalize_diff_markdown(baseline_markdown, ignore_noise=False)),
                sha256_text(canonicalize_diff_markdown(baseline_markdown, ignore_noise=True)),
            }
            if not any(hmac.compare_digest(baseline_sha256, digest) for digest in valid_hashes):
                return JSONResponse(
                    status_code=422,
                    content={
                        "error": "baseline_hash_mismatch",
                        "message": "baseline_sha256 does not match the supplied baseline_markdown.",
                    },
                )
        if baseline_sha256 is None and baseline_markdown is not None:
            baseline_sha256 = sha256_text(baseline_markdown)
        if payload.render_js:
            rendered = await request.app.state.renderer.render(payload.url, None)
            html = rendered.html
            final_url = rendered.url
            requested_url = rendered.requested_url
        else:
            page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
            html = page.text
            final_url = page.url
            requested_url = page.requested_url
        extracted = await run_clean_markdown(html, final_url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        markdown = str(extracted.get("markdown") or "")
        word_count = int(extracted.get("word_count") or 0)
        current_sha256 = sha256_text(markdown)
        canonical_markdown = canonicalize_diff_markdown(
            markdown, ignore_noise=bool(payload.ignore_noise)
        )
        canonical_sha256 = sha256_text(canonical_markdown)
        semantic = await run_semantic_diff(
            markdown,
            baseline_markdown,
            ignore_noise=bool(payload.ignore_noise),
            baseline_sha256=baseline_sha256 if baseline_markdown is None else None,
        )
        diff = semantic.get("line_diff") if isinstance(semantic.get("line_diff"), dict) else {}
        hash_matched = bool(semantic.get("hash_matched")) if baseline_sha256 is not None else False
        title_value = extracted.get("title")
        title = title_value if isinstance(title_value, str) else None
        return DiffMonitorResponse(
            requested_url=requested_url,
            url=final_url,
            title=title,
            changed=bool(semantic.get("changed")),
            hash_matched=hash_matched,
            previous_sha256=baseline_sha256,
            baseline_sha256=baseline_sha256,
            current_sha256=current_sha256,
            canonical_sha256=canonical_sha256,
            baseline_canonical_sha256=(
                semantic.get("baseline_canonical_sha256")
                if isinstance(semantic.get("baseline_canonical_sha256"), str)
                else None
            ),
            content_sha256=sha256_text(html),
            fetched_at_utc=utc_now_iso(),
            added_lines=[str(line) for line in (diff.get("added_lines") or [])][:200],
            removed_lines=[str(line) for line in (diff.get("removed_lines") or [])][:200],
            added_count=int(diff.get("added_count") or 0),
            removed_count=int(diff.get("removed_count") or 0),
            change_ratio=max(0.0, min(1.0, float(diff.get("change_ratio") or 0.0))),
            diff_truncated=bool(diff.get("diff_truncated")),
            word_count=word_count,
            cache_hint=(
                "Stateless: store current_sha256 and/or the clean markdown on your side and send it as "
                "baseline_sha256 or baseline_markdown (previous_sha256 and previous_markdown are accepted "
                "legacy aliases) on your next diff call; SatFetch stores no snapshots for this endpoint."
            ),
            baseline_state=str(semantic.get("baseline_state") or "missing"),
            baseline_sha256_matched=(
                semantic.get("hash_matched") if isinstance(semantic.get("hash_matched"), bool) else None
            ),
            ignore_noise=bool(payload.ignore_noise),
            render_js=bool(payload.render_js),
            added_sections=[str(item) for item in (semantic.get("added_sections") or [])],
            removed_sections=[str(item) for item in (semantic.get("removed_sections") or [])],
            changed_sections=[str(item) for item in (semantic.get("changed_sections") or [])],
            numeric_changes=[item for item in (semantic.get("numeric_changes") or []) if isinstance(item, dict)],
        )

    diff_spec = ENDPOINTS_BY_PATH[DIFF_MONITOR_PATH]

    @app.post(
        DIFF_MONITOR_PATH,
        tags=["paid"],
        summary=(
            f"{diff_spec.name} ({diff_spec.price_sats} sats): stateless semantic page diff monitoring "
            "for AI agents"
        ),
        description=(
            f"{diff_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid for autonomous agent tools."
        ),
        response_model=DiffMonitorResponse,
    )
    async def diff_monitor_endpoint(
        payload: DiffMonitorRequest, request: Request, response: Response
    ) -> DiffMonitorResponse:
        return await _execute_diff(payload, request, response)

    diff_endpoint_spec = ENDPOINTS_BY_PATH[DIFF_PATH]

    @app.post(
        DIFF_PATH,
        tags=["paid"],
        summary=(
            f"{diff_endpoint_spec.name} ({diff_endpoint_spec.price_sats} sats static / 45 sats render_js): "
            "noise-aware deterministic semantic diff for AI agents"
        ),
        description=(
            f"{diff_endpoint_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid for autonomous agent tools."
        ),
        response_model=DiffMonitorResponse,
    )
    async def diff_endpoint(
        payload: DiffRequest, request: Request, response: Response
    ) -> DiffMonitorResponse:
        return await _execute_diff(payload, request, response)

    @app.post(
        ATTESTATION_DIFF_PATH,
        tags=["paid"],
        summary="Diff a page against a ledger-verified baseline observation attestation (paid L402 autonomous agent tools)",
        description=(
            "Always paid L402 proof-layer diff for autonomous agent tools (20 sats static, 45 sats render_js). Verifies the "
            "baseline attestation against the append-only ledger, checks the requested URL and "
            "optional baseline_markdown, computes the canonical semantic diff and returns a new "
            "signed observation_attestation chained via chain_parent_id."
        ),
    )
    async def attestation_diff_endpoint(
        payload: AttestationDiffRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        receipts: ReceiptService = request.app.state.receipts
        try:
            baseline_row = await asyncio.to_thread(
                store.get_observation_attestation, payload.baseline_attestation_id
            )
            if baseline_row is None:
                return JSONResponse(
                    status_code=404,
                    content={
                        "error": "attestation_not_found",
                        "message": "No baseline observation attestation exists with that id.",
                    },
                )
            chain_valid = await asyncio.to_thread(store.verify_observation_chain)
        except StateStoreError as exc:
            logger.error("Attestation diff ledger lookup failed: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "state_unavailable",
                    "message": "Attestation diff verification is temporarily unavailable.",
                },
            )
        if not chain_valid:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "attestation_chain_invalid",
                    "message": "The observation attestation hash chain is invalid.",
                },
            )
        baseline_attestation = observation_attestation_from_row(baseline_row)
        if not receipts.verify_observation_attestation(baseline_attestation, check_expiry=False):
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_observation_attestation",
                    "message": "The baseline observation attestation signature is invalid.",
                },
            )
        if observation_attestation_expired(baseline_attestation):
            return JSONResponse(
                status_code=400,
                content={
                    "error": "attestation_expired",
                    "message": "The baseline observation attestation has expired.",
                },
            )
        if not receipts.verify_observation_attestation(
            baseline_attestation, expected_url=payload.url, check_expiry=False
        ):
            return JSONResponse(
                status_code=422,
                content={
                    "error": "attestation_url_mismatch",
                    "message": "The requested URL does not match the baseline attestation url_commitment.",
                },
            )
        baseline_markdown = payload.baseline_markdown
        if baseline_markdown is not None:
            baseline_content_sha = str(baseline_attestation.get("content_sha256") or "")
            baseline_canonical_sha = str(baseline_attestation.get("canonical_sha256") or "")
            raw_digest = sha256_text(baseline_markdown)
            canonical_digests = {
                sha256_text(
                    canonicalize_diff_markdown(
                        baseline_markdown, ignore_noise=bool(payload.ignore_noise)
                    )
                ),
                sha256_text(canonicalize_diff_markdown(baseline_markdown, ignore_noise=False)),
                sha256_text(canonicalize_diff_markdown(baseline_markdown, ignore_noise=True)),
            }
            content_matches = any(
                hmac.compare_digest(digest, baseline_content_sha)
                for digest in (raw_digest, *canonical_digests)
            )
            canonical_matches = any(
                hmac.compare_digest(digest, baseline_canonical_sha)
                for digest in canonical_digests
            )
            if not (content_matches or canonical_matches):
                return JSONResponse(
                    status_code=422,
                    content={
                        "error": "attestation_content_mismatch",
                        "message": "baseline_markdown does not match the baseline attestation content_sha256.",
                    },
                )
        if payload.render_js:
            rendered = await request.app.state.renderer.render(payload.url, None)
            html = rendered.html
            final_url = rendered.url
            requested_url = rendered.requested_url
        else:
            page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
            html = page.text
            final_url = page.url
            requested_url = page.requested_url
        extracted = await run_clean_markdown(html, final_url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        markdown = str(extracted.get("markdown") or "")
        word_count = int(extracted.get("word_count") or 0)
        current_sha256 = sha256_text(markdown)
        canonical_markdown = canonicalize_diff_markdown(
            markdown, ignore_noise=bool(payload.ignore_noise)
        )
        canonical_sha256 = sha256_text(canonical_markdown)
        semantic = await run_semantic_diff(
            markdown,
            baseline_markdown,
            ignore_noise=bool(payload.ignore_noise),
        )
        diff = semantic.get("line_diff") if isinstance(semantic.get("line_diff"), dict) else {}
        fetched_at_utc = utc_now_iso()
        new_attestation_id = uuid.uuid4().hex[:16]
        npub_header = (request.headers.get("x-agent-npub") or "").strip()
        subject_text = (
            npub_header
            if npub_header and decode_nostr_npub(npub_header) is not None
            else ""
        )
        child_attestation = receipts.sign_observation_attestation(
            endpoint=ATTESTATION_DIFF_PATH,
            target_text=payload.url,
            content_sha256=current_sha256,
            canonical_sha256=canonical_sha256,
            fetched_at_utc=fetched_at_utc,
            attestation_id=new_attestation_id,
            chain_parent_id=payload.baseline_attestation_id,
            subject_text=subject_text,
        )
        try:
            recorded = await asyncio.to_thread(
                store.record_chained_observation_attestation,
                child_attestation,
                parent_attestation_id=payload.baseline_attestation_id,
                scope="attestation_diff",
            )
        except StateStoreError as exc:
            logger.error("Attestation diff ledger write failed: %s", exc)
            return JSONResponse(
                status_code=503,
                content={
                    "error": "state_unavailable",
                    "message": "The chained observation attestation could not be recorded.",
                },
            )
        if not recorded.get("ok"):
            error_code = str(recorded.get("error") or "attestation_diff_failed")
            if error_code == "attestation_not_found":
                return JSONResponse(
                    status_code=404,
                    content={
                        "error": "attestation_not_found",
                        "message": "No baseline observation attestation exists with that id.",
                    },
                )
            if error_code == "attestation_already_bound":
                return JSONResponse(
                    status_code=409,
                    content={
                        "error": "attestation_already_bound",
                        "message": "The baseline attestation was already consumed in another scope or request.",
                    },
                )
            return JSONResponse(
                status_code=400,
                content={"error": error_code, "message": "The chained attestation could not be recorded."},
            )
        baseline_sha256 = (
            sha256_text(baseline_markdown)
            if baseline_markdown is not None
            else str(baseline_attestation.get("content_sha256") or "")
        )
        title_value = extracted.get("title")
        return {
            "requested_url": requested_url,
            "url": final_url,
            "title": title_value if isinstance(title_value, str) else None,
            "changed": bool(semantic.get("changed")),
            "baseline_state": str(semantic.get("baseline_state") or "missing"),
            "baseline_attestation_id": payload.baseline_attestation_id,
            "chain_parent_id": payload.baseline_attestation_id,
            "hash_matched": bool(semantic.get("hash_matched")) if baseline_markdown is not None else None,
            "previous_sha256": baseline_sha256,
            "baseline_sha256": baseline_sha256,
            "current_sha256": current_sha256,
            "canonical_sha256": canonical_sha256,
            "baseline_canonical_sha256": (
                semantic.get("baseline_canonical_sha256")
                if isinstance(semantic.get("baseline_canonical_sha256"), str)
                else None
            ),
            "content_sha256": sha256_text(html),
            "fetched_at_utc": fetched_at_utc,
            "ignore_noise": bool(payload.ignore_noise),
            "render_js": bool(payload.render_js),
            "word_count": word_count,
            "added_lines": [str(line) for line in (diff.get("added_lines") or [])][:200],
            "removed_lines": [str(line) for line in (diff.get("removed_lines") or [])][:200],
            "added_count": int(diff.get("added_count") or 0),
            "removed_count": int(diff.get("removed_count") or 0),
            "change_ratio": max(0.0, min(1.0, float(diff.get("change_ratio") or 0.0))),
            "diff_truncated": bool(diff.get("diff_truncated")),
            "added_sections": [str(item) for item in (semantic.get("added_sections") or [])],
            "removed_sections": [str(item) for item in (semantic.get("removed_sections") or [])],
            "changed_sections": [str(item) for item in (semantic.get("changed_sections") or [])],
            "numeric_changes": [
                item for item in (semantic.get("numeric_changes") or []) if isinstance(item, dict)
            ],
            "observation_attestation": child_attestation,
            "ledger_row_hash": str((recorded.get("row") or {}).get("row_hash") or ""),
        }

    @app.post(
        FACT_VERIFY_PATH,
        tags=["paid"],
        summary="Deterministically verify factual claims against a page with verbatim quotes (paid L402 autonomous agent tools)",
        description=(
            "Always paid L402 deterministic citation oracle for autonomous agent tools (25 sats static, 50 sats render_js). "
            "Scores 1-10 claims with exact numeric/currency/date tokens, normalized substring "
            "matching and BM25 passages in a strict 250ms worker budget with zero LLM calls."
        ),
    )
    async def fact_verify_endpoint(
        payload: FactVerifyRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        if payload.render_js:
            rendered = await request.app.state.renderer.render(payload.url, None)
            html = rendered.html
            final_url = rendered.url
            requested_url = rendered.requested_url
        else:
            page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
            html = page.text
            final_url = page.url
            requested_url = page.requested_url
        extracted = await run_clean_markdown(html, final_url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        markdown = str(extracted.get("markdown") or "")
        title_value = extracted.get("title")
        results = await run_fact_verify(
            markdown, list(payload.claims), timeout_seconds=0.25
        )
        fetched_at_utc = utc_now_iso()
        content_sha256 = sha256_text(markdown)
        canonical_sha256 = sha256_text(
            canonicalize_diff_markdown(markdown, ignore_noise=False)
        )
        return {
            "requested_url": requested_url,
            "url": final_url,
            "title": title_value if isinstance(title_value, str) else None,
            "render_js": bool(payload.render_js),
            "claims": results,
            "results": results,
            "content_sha256": content_sha256,
            "canonical_sha256": canonical_sha256,
            "fetched_at_utc": fetched_at_utc,
            "word_count": int(extracted.get("word_count") or count_words(markdown)),
        }

    llms_generate_spec = ENDPOINTS_BY_PATH[LLMS_GENERATE_PATH]

    @app.post(
        LLMS_GENERATE_PATH,
        tags=["paid"],
        summary=(
            f"{llms_generate_spec.name} ({llms_generate_spec.price_sats} sats): "
            "deterministic llms.txt and agent.json bundle for AI agents"
        ),
        description=(
            f"{llms_generate_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid for autonomous agent tools."
        ),
    )
    async def llms_generate_endpoint(
        payload: LlmsGenerateRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        result = await generate_llms_bundle(
            request.app.state.fetcher,
            payload.url,
            timeout_seconds=LLMS_GENERATE_TIMEOUT_SECONDS,
            concurrency=LLMS_GENERATE_CONCURRENCY,
            max_pages=LLMS_GENERATE_MAX_PAGES,
        )
        response.headers.update(injection_summary(result.get("prompt_injection_findings")))
        result["fetched_at_utc"] = utc_now_iso()
        return result

    site_map_spec = ENDPOINTS_BY_PATH[SITE_MAP_EXTRACT_PATH]

    @app.post(
        SITE_MAP_EXTRACT_PATH,
        tags=["paid"],
        summary=(
            f"{site_map_spec.name} ({site_map_spec.price_sats} sats): zero-config same-origin "
            "docs mapper with pro-rata fair billing"
        ),
        description=(
            f"{site_map_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid for autonomous agent tools."
        ),
    )
    async def site_map_extract_endpoint(
        payload: SiteMapExtractRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        result = await extract_site_map(
            request.app.state.fetcher,
            payload.url,
            max_pages=payload.max_pages,
            max_tokens_per_page=payload.max_tokens_per_page,
            focus_query=payload.focus_query,
            timeout_seconds=SITE_MAP_EXTRACT_TIMEOUT_SECONDS,
            concurrency=SITE_MAP_EXTRACT_CONCURRENCY,
            price_sats=int(site_map_spec.price_sats),
        )
        total_pages = max(1, int(result.get("total") or 0))
        succeeded_pages = int(result.get("succeeded") or 0)
        if succeeded_pages == 0:
            fields = pro_rata_billing_fields(
                price_sats=int(site_map_spec.price_sats),
                succeeded=0,
                total=total_pages,
                all_failed_reason="all_pages_failed",
            )
            return JSONResponse(
                status_code=502,
                content={
                    **result,
                    **fields,
                    "error": "all_pages_failed",
                    "charged_sats": 0,
                },
                headers={
                    "X-Content-Trust": "untrusted",
                    "Cache-Control": "no-store",
                    "X-L402-Paid-Sats": "0",
                    "X-L402-Charged-Sats": "0",
                    "X-L402-Fair-Billing": "all_pages_failed",
                },
            )
        fields = pro_rata_billing_fields(
            price_sats=int(site_map_spec.price_sats),
            succeeded=succeeded_pages,
            total=total_pages,
        )
        result.update(fields)
        response.headers["X-L402-Charged-Sats"] = str(fields["charged_sats"])
        if fields["partial"]:
            response.headers["X-L402-Fair-Billing"] = "partial_pro_rata"
            response.headers["X-L402-Refunded-Sats"] = str(fields["refunded_sats"])
        response.headers.update(injection_summary(result.get("prompt_injection_findings")))
        return result

    price_watch_spec = ENDPOINTS_BY_PATH[PRICE_WATCH_PATH]

    @app.post(
        PRICE_WATCH_PATH,
        tags=["paid"],
        summary=(
            f"{price_watch_spec.name} ({price_watch_spec.price_sats} sats static / 55 sats render_js): "
            "deterministic price, offer and stock change radar for AI agents"
        ),
        description=(
            f"{price_watch_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid for autonomous agent tools."
        ),
    )
    async def price_watch_endpoint(
        payload: PriceWatchRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        receipts: ReceiptService = request.app.state.receipts
        baseline_markdown = payload.baseline_markdown
        baseline_sha256 = payload.baseline_sha256
        baseline_attestation: dict[str, Any] | None = None
        if baseline_markdown is not None and baseline_sha256 is not None:
            valid_hashes = {
                sha256_text(baseline_markdown),
                sha256_text(
                    canonicalize_diff_markdown(baseline_markdown, ignore_noise=True)
                ),
                sha256_text(
                    canonicalize_diff_markdown(baseline_markdown, ignore_noise=False)
                ),
            }
            if not any(hmac.compare_digest(baseline_sha256, digest) for digest in valid_hashes):
                return JSONResponse(
                    status_code=422,
                    content={
                        "error": "baseline_hash_mismatch",
                        "message": "baseline_sha256 does not match the supplied baseline_markdown.",
                    },
                )
        if baseline_markdown is not None and baseline_sha256 is None:
            baseline_sha256 = sha256_text(baseline_markdown)
        if payload.baseline_attestation_id is not None:
            try:
                baseline_row = await asyncio.to_thread(
                    store.get_observation_attestation, payload.baseline_attestation_id
                )
                if baseline_row is None:
                    return JSONResponse(
                        status_code=404,
                        content={
                            "error": "attestation_not_found",
                            "message": "No baseline observation attestation exists with that id.",
                        },
                    )
                chain_valid = await asyncio.to_thread(store.verify_observation_chain)
            except StateStoreError as exc:
                logger.error("Price watch attestation lookup failed: %s", exc)
                return JSONResponse(
                    status_code=503,
                    content={
                        "error": "state_unavailable",
                        "message": "Price watch attestation verification is temporarily unavailable.",
                    },
                )
            if not chain_valid:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "attestation_chain_invalid",
                        "message": "The observation attestation hash chain is invalid.",
                    },
                )
            baseline_attestation = observation_attestation_from_row(baseline_row)
            if not receipts.verify_observation_attestation(
                baseline_attestation, check_expiry=False
            ):
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_observation_attestation",
                        "message": "The baseline observation attestation signature is invalid.",
                    },
                )
            if observation_attestation_expired(baseline_attestation):
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "attestation_expired",
                        "message": "The baseline observation attestation has expired.",
                    },
                )
            if not receipts.verify_observation_attestation(
                baseline_attestation, expected_url=payload.url, check_expiry=False
            ):
                return JSONResponse(
                    status_code=422,
                    content={
                        "error": "attestation_url_mismatch",
                        "message": "The requested URL does not match the baseline attestation url_commitment.",
                    },
                )
            if baseline_markdown is not None:
                baseline_content_sha = str(baseline_attestation.get("content_sha256") or "")
                baseline_canonical_sha = str(baseline_attestation.get("canonical_sha256") or "")
                raw_digest = sha256_text(baseline_markdown)
                canonical_digests = {
                    sha256_text(
                        canonicalize_diff_markdown(baseline_markdown, ignore_noise=True)
                    ),
                    sha256_text(
                        canonicalize_diff_markdown(baseline_markdown, ignore_noise=False)
                    ),
                }
                content_matches = any(
                    hmac.compare_digest(digest, baseline_content_sha)
                    for digest in (raw_digest, *canonical_digests)
                )
                canonical_matches = any(
                    hmac.compare_digest(digest, baseline_canonical_sha)
                    for digest in canonical_digests
                )
                if not (content_matches or canonical_matches):
                    return JSONResponse(
                        status_code=422,
                        content={
                            "error": "attestation_content_mismatch",
                            "message": "baseline_markdown does not match the baseline attestation content_sha256.",
                        },
                    )
        if payload.render_js:
            rendered = await request.app.state.renderer.render(payload.url, None)
            html = rendered.html
            final_url = rendered.url
            requested_url = rendered.requested_url
        else:
            page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
            html = page.text
            final_url = page.url
            requested_url = page.requested_url
        extracted = await run_clean_markdown(html, final_url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        markdown = str(extracted.get("markdown") or "")
        word_count = int(extracted.get("word_count") or 0)
        current_sha256 = sha256_text(markdown)
        canonical_markdown = canonicalize_diff_markdown(markdown, ignore_noise=True)
        canonical_sha256 = sha256_text(canonical_markdown)
        baseline_canonical_sha: str | None = None
        if baseline_attestation is not None and baseline_markdown is None:
            att_content = str(baseline_attestation.get("content_sha256") or "")
            att_canonical = str(baseline_attestation.get("canonical_sha256") or "")
            hash_matched = (
                bool(att_content) and hmac.compare_digest(current_sha256, att_content)
            ) or (
                bool(att_canonical) and hmac.compare_digest(canonical_sha256, att_canonical)
            )
            semantic = await run_semantic_diff(
                markdown,
                None,
                ignore_noise=True,
                baseline_sha256=att_content or baseline_sha256,
            )
            changed = not hash_matched
            baseline_state = "hash_only"
            baseline_canonical_sha = att_canonical or None
            numeric_changes: list[dict[str, Any]] = []
        else:
            semantic = await run_semantic_diff(
                markdown,
                baseline_markdown,
                ignore_noise=True,
                baseline_sha256=baseline_sha256 if baseline_markdown is None else None,
            )
            changed = bool(semantic.get("changed"))
            baseline_state = str(semantic.get("baseline_state") or "missing")
            hash_matched = (
                bool(semantic.get("hash_matched"))
                if (baseline_markdown is not None or baseline_sha256 is not None)
                else False
            )
            baseline_canonical_sha = (
                semantic.get("baseline_canonical_sha256")
                if isinstance(semantic.get("baseline_canonical_sha256"), str)
                else None
            )
            numeric_changes = [
                item
                for item in (semantic.get("numeric_changes") or [])
                if isinstance(item, dict)
            ]
        extraction = extract_price_offers(html, final_url, markdown)
        price_changes = build_price_changes(
            numeric_changes, extraction, baseline_markdown
        )
        fetched_at_utc = utc_now_iso()
        child_attestation: dict[str, Any] | None = None
        ledger_row_hash = ""
        if payload.baseline_attestation_id is not None:
            npub_header = (request.headers.get("x-agent-npub") or "").strip()
            subject_text = (
                npub_header
                if npub_header and decode_nostr_npub(npub_header) is not None
                else ""
            )
            child_attestation = receipts.sign_observation_attestation(
                endpoint=PRICE_WATCH_PATH,
                target_text=payload.url,
                content_sha256=current_sha256,
                canonical_sha256=canonical_sha256,
                fetched_at_utc=fetched_at_utc,
                attestation_id=uuid.uuid4().hex[:16],
                chain_parent_id=payload.baseline_attestation_id,
                subject_text=subject_text,
            )
            try:
                recorded = await asyncio.to_thread(
                    store.record_chained_observation_attestation,
                    child_attestation,
                    parent_attestation_id=payload.baseline_attestation_id,
                    scope="price_watch",
                )
            except StateStoreError as exc:
                logger.error("Price watch ledger write failed: %s", exc)
                return JSONResponse(
                    status_code=503,
                    content={
                        "error": "state_unavailable",
                        "message": "The chained observation attestation could not be recorded.",
                    },
                )
            if not recorded.get("ok"):
                error_code = str(recorded.get("error") or "price_watch_failed")
                if error_code == "attestation_not_found":
                    return JSONResponse(
                        status_code=404,
                        content={
                            "error": "attestation_not_found",
                            "message": "No baseline observation attestation exists with that id.",
                        },
                    )
                if error_code == "attestation_already_bound":
                    return JSONResponse(
                        status_code=409,
                        content={
                            "error": "attestation_already_bound",
                            "message": "The baseline attestation was already consumed in another scope or request.",
                        },
                    )
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": error_code,
                        "message": "The chained attestation could not be recorded.",
                    },
                )
            ledger_row_hash = str((recorded.get("row") or {}).get("row_hash") or "")
        baseline_display_sha = baseline_sha256
        if baseline_attestation is not None and baseline_markdown is None:
            baseline_display_sha = str(baseline_attestation.get("content_sha256") or "") or baseline_sha256
        return {
            "requested_url": requested_url,
            "url": final_url,
            "title": extraction.get("title"),
            "render_js": bool(payload.render_js),
            "price": extraction.get("price"),
            "currency": extraction.get("currency"),
            "plan": extraction.get("plan"),
            "in_stock": extraction.get("in_stock"),
            "sku": extraction.get("sku"),
            "availability": extraction.get("availability"),
            "offers": extraction.get("offers") or [],
            "prices": extraction.get("prices") or [],
            "structured": extraction.get("structured") or {},
            "fields": extraction.get("fields") or {},
            "numeric_changes": numeric_changes,
            "price_changes": price_changes,
            "changed": changed,
            "baseline_state": baseline_state,
            "hash_matched": hash_matched,
            "baseline_attestation_id": payload.baseline_attestation_id,
            "chain_parent_id": payload.baseline_attestation_id,
            "baseline_sha256": baseline_display_sha,
            "current_sha256": current_sha256,
            "canonical_sha256": canonical_sha256,
            "baseline_canonical_sha256": baseline_canonical_sha,
            "content_sha256": sha256_text(html),
            "fetched_at_utc": fetched_at_utc,
            "word_count": word_count,
            "observation_attestation": child_attestation,
            "ledger_row_hash": ledger_row_hash,
        }

    llms_spec = ENDPOINTS_BY_PATH[LLMS_AUDIT_PATH]

    @app.post(
        LLMS_AUDIT_PATH,
        tags=["paid"],
        summary=(
            f"{llms_spec.name} ({llms_spec.price_sats} sats): AI-readiness and GEO audit "
            "for AI agents"
        ),
        description=(
            f"{llms_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid for autonomous agent tools."
        ),
        response_model=LlmsAuditResponse,
    )
    async def llms_audit_endpoint(
        payload: LlmsAuditRequest, request: Request, response: Response
    ) -> LlmsAuditResponse:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        target = parse_and_validate_url(payload.url)

        def _origin(parts: Any) -> tuple[str, str, int]:
            scheme = str(parts.scheme).lower()
            host = str(parts.hostname or "").lower()
            port = parts.port
            if port is None:
                port = 443 if scheme == "https" else 80
            return scheme, host, int(port)

        target_parts = urlsplit(target.normalized)
        target_origin = _origin(target_parts)
        origin_base = f"{target_parts.scheme}://{target_parts.netloc}"
        root_page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
        extracted = await run_clean_markdown(root_page.text, root_page.url)
        response.headers.update(injection_summary(extracted.get("prompt_injection_findings")))
        markdown = str(extracted.get("markdown") or "")
        word_count = int(extracted.get("word_count") or 0)
        title_value = extracted.get("title")
        title = title_value if isinstance(title_value, str) else None

        resource_paths = (
            "/llms.txt",
            "/robots.txt",
            "/.well-known/agent.json",
            "/.well-known/mcp.json",
        )
        semaphore = asyncio.Semaphore(4)

        async def _probe(path: str) -> tuple[str, dict[str, Any]]:
            async with semaphore:
                try:
                    probe_url = urljoin(origin_base + "/", path.lstrip("/"))
                    probe_target = parse_and_validate_url(probe_url)
                    if _origin(urlsplit(probe_target.normalized)) != target_origin:
                        return path, {"ok": False, "reason": "origin_mismatch"}
                    same_origin_fetch = getattr(request.app.state.fetcher, "fetch_same_origin", None)
                    if callable(same_origin_fetch):
                        page = await same_origin_fetch(
                            probe_url, origin=origin_base, require_html=False
                        )
                    else:
                        page = await request.app.state.fetcher.fetch(probe_url, require_html=False)
                    if page.status_code != 200:
                        return path, {"ok": False, "status_code": int(page.status_code)}
                    final_parts = urlsplit(page.url)
                    if _origin(final_parts) != target_origin:
                        return path, {"ok": False, "reason": "cross_origin_redirect"}
                    limit = 100_000 if path in ("/llms.txt", "/robots.txt") else 200_000
                    return path, {
                        "ok": True,
                        "status_code": int(page.status_code),
                        "url": page.url,
                        "content_type": page.content_type,
                        "text": str(page.text or "")[:limit],
                        "size_bytes": int(page.size_bytes),
                    }
                except AppError:
                    return path, {"ok": False}

        probe_results: dict[str, dict[str, Any]] = {}

        async def _record_probe(path: str) -> None:
            try:
                _path, data = await _probe(path)
            except Exception:
                data = {"ok": False}
            probe_results[path] = data

        probe_tasks = [
            asyncio.create_task(_record_probe(path)) for path in resource_paths
        ]
        try:
            async with asyncio.timeout(float(LLMS_AUDIT_PROBE_TIMEOUT_SECONDS)):
                await asyncio.gather(*probe_tasks)
        except TimeoutError:
            for task in probe_tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*probe_tasks, return_exceptions=True)
        resources = {
            path: probe_results.get(path, {"ok": False, "reason": "timeout"})
            for path in resource_paths
        }
        audit = await run_llms_audit(
            root_page.text,
            int(root_page.status_code),
            root_page.url,
            {str(key): str(value) for key, value in dict(root_page.headers).items()},
            markdown,
            word_count,
            title,
            resources,
        )
        score = int(audit.get("ai_readiness_score") or 0)
        content_sha256 = sha256_text(root_page.text)
        fetched_at = utc_now_iso()
        report_id: str | None = None
        report_url: str | None = None
        expires_at: str | None = None
        share_value: dict[str, Any] | bool = False
        if payload.share:
            host_label = urlsplit(root_page.url).netloc or payload.url
            share = await _create_shared_report(
                request,
                kind="llms_audit",
                target=root_page.url or payload.url,
                score=score,
                summary=str(audit.get("summary") or ""),
                content_sha256=content_sha256,
                fetched_at_utc=fetched_at,
                findings=audit_findings(audit),
                security_headers={
                    str(key).lower(): {"present": True, "ok": True}
                    for key, value in dict(root_page.headers).items()
                    if str(key).lower()
                    in {
                        "strict-transport-security",
                        "content-security-policy",
                        "x-frame-options",
                        "x-content-type-options",
                        "referrer-policy",
                        "permissions-policy",
                    }
                    and str(value).strip()
                },
                title=f"AI readiness audit: {host_label}",
            )
            inline = share["inline"]
            report_id = str(inline.get("report_id") or "")
            report_url = str(inline.get("report_url") or "")
            expires_at = str(inline.get("expires_at") or "")
            share_value = inline.get("share") if isinstance(inline.get("share"), dict) else True
        return LlmsAuditResponse(
            requested_url=root_page.requested_url,
            url=root_page.url,
            final_url=root_page.url,
            title=title,
            ai_readiness_score=max(0, min(100, score)),
            checks=audit.get("checks") if isinstance(audit.get("checks"), dict) else {},
            recommendations=[str(item) for item in (audit.get("recommendations") or [])],
            summary=str(audit.get("summary") or ""),
            content_sha256=content_sha256,
            fetched_at_utc=fetched_at,
            report_id=report_id,
            report_url=report_url,
            expires_at=expires_at,
            share=share_value,
        )

    def _client_network(request: Request) -> str:
        client_ip = get_client_ip(
            request.scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
            trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
        )
        return normalize_network_ip(client_ip) or client_ip or "unknown"

    async def _escrow_prepaid_payment(request: Request) -> tuple[str | None, JSONResponse | None]:
        token = l402_service.parse_authorization(request.headers.get("authorization"))
        if not token.valid or token.kind != "prepaid" or not token.payment_id:
            return None, JSONResponse(
                status_code=401,
                content=UNAUTHORIZED_BODY,
                headers={"WWW-Authenticate": 'L402 realm="satsforge"'},
            )
        status = await asyncio.to_thread(store.prepaid_status, token.payment_id)
        if status != "active":
            return None, JSONResponse(
                status_code=401,
                content=UNAUTHORIZED_BODY,
                headers={"WWW-Authenticate": 'L402 realm="satsforge"'},
            )
        if getattr(token, "delegated", False):
            try:
                delegation_info = await asyncio.to_thread(
                    store.prepaid_delegation_for, token.payment_id
                )
            except StateStoreError as exc:
                logger.error("Delegation state error on %s: %s", request.url.path, exc)
                return None, JSONResponse(
                    status_code=503,
                    content={
                        "error": "state_store_unavailable",
                        "message": "The delegation state could not be read. Try again shortly.",
                    },
                    headers={"Cache-Control": "no-store"},
                )
            violation = delegation_policy_violation(
                delegation_info, endpoint=request.url.path, target_domain=None
            )
            if violation is not None:
                error_code, message = violation
                return None, JSONResponse(
                    status_code=403,
                    content={"error": error_code, "message": message},
                    headers={"Cache-Control": "no-store"},
                )
        return token.payment_id, None

    @app.post(
        PDF_TO_MARKDOWN_PATH,
        tags=["paid"],
        summary=f"PDF to Markdown ({ENDPOINTS_BY_PATH[PDF_TO_MARKDOWN_PATH].price_sats} sats): L402 PDF extraction for autonomous agent tools",
        description=(
            f"{ENDPOINTS_BY_PATH[PDF_TO_MARKDOWN_PATH].description} L402 Lightning micropayments or the free tier; "
            "returns cryptographic source verification for autonomous agent tools."
        ),
    )
    async def pdf_to_markdown_endpoint(payload: PdfToMarkdownRequest, request: Request, response: Response) -> dict[str, Any]:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        result = await convert_pdf_to_markdown(request.app.state.fetcher, payload.url)
        response.headers.update(injection_summary(result.get("prompt_injection_findings")))
        full_markdown = str(result.get("markdown") or "")
        compacted = compact_markdown(
            full_markdown, max_tokens=payload.max_tokens, focus_query=payload.focus_query
        )
        compacted_markdown = str(compacted["markdown"])
        result["markdown"] = compacted_markdown
        result["full_content_sha256"] = str(compacted["full_content_sha256"])
        result["returned_tokens"] = int(compacted["returned_tokens"])
        result["truncated"] = bool(compacted["truncated"])
        if "word_count" in result:
            result["word_count"] = len(compacted_markdown.split())
        if "markdown_characters" in result:
            result["markdown_characters"] = len(compacted_markdown)
        return result

    site_report_spec = ENDPOINTS_BY_PATH[SITE_REPORT_PATH]

    @app.post(
        SITE_REPORT_PATH,
        tags=["paid"],
        summary=f"{site_report_spec.name} ({site_report_spec.price_sats} sats): L402 all-in-1 site audit for autonomous agent tools",
        description=(
            f"{site_report_spec.description} L402 Lightning micropayments or the free tier; built for autonomous agent tools."
        ),
    )
    async def site_report_endpoint(payload: UrlRequest, request: Request, response: Response) -> dict[str, Any]:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        report = await build_site_report(request.app.state.fetcher, request.app.state.auditor, payload.url)
        if payload.share:
            findings: list[Any] = []
            dns_ssl = report.get("dns_ssl")
            if isinstance(dns_ssl, dict) and isinstance(dns_ssl.get("findings"), list):
                findings = dns_ssl["findings"]
            share = await _create_shared_report(
                request,
                kind="site_report",
                target=str(report.get("source_url") or payload.url),
                score=int(report.get("score") or 0),
                summary=str(report.get("summary") or ""),
                content_sha256=str(report.get("content_sha256") or ""),
                fetched_at_utc=str(report.get("fetched_at_utc") or utc_now_iso()),
                findings=findings,
                security_headers=report.get("security_headers") if isinstance(report.get("security_headers"), dict) else None,
                title=str(report.get("title") or ""),
            )
            report.update(share["inline"])
        return report

    screenshot_spec = ENDPOINTS_BY_PATH[SCREENSHOT_PDF_PATH]

    @app.post(
        SCREENSHOT_PDF_PATH,
        tags=["paid"],
        summary=f"{screenshot_spec.name} ({screenshot_spec.price_sats} sats): L402 sandboxed screenshot or PDF for autonomous agent tools",
        description=(
            f"{screenshot_spec.description} L402 Lightning micropayments for autonomous agent tools."
        ),
    )
    async def screenshot_pdf_endpoint(
        payload: ScreenshotPdfRequest, request: Request, response: Response
    ) -> dict[str, Any]:
        shot = await request.app.state.renderer.screenshot(payload.url, payload.format, payload.full_page)
        digest = sha256_bytes(shot.content)
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Disposition"] = f'attachment; filename="satsforge-{shot.format}.{shot.format}"'
        response.headers["Cache-Control"] = "no-store"
        return {
            "source_url": payload.url.strip(),
            "final_url": shot.url,
            "fetched_at_utc": utc_now_iso(),
            "content_sha256": digest,
            "sha256": digest,
            "format": shot.format,
            "size_bytes": len(shot.content),
            "full_page": bool(shot.full_page),
            "height_px": int(shot.height_px),
            "render_time_ms": int(shot.render_time_ms),
            "content_base64": base64.b64encode(shot.content).decode("ascii"),
        }

    workflow_spec = ENDPOINTS_BY_PATH[WORKFLOW_PATH]

    @app.post(
        WORKFLOW_PATH,
        tags=["paid"],
        summary=(
            f"{workflow_spec.name} (dynamic sum of step prices, cap 250 sats): sequential workflow "
            "for autonomous agent tools and autonomous agents"
        ),
        description=(
            f"{workflow_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid."
        ),
    )
    async def workflow_endpoint(
        payload: WorkflowRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        price = workflow_total_price(payload.steps)
        try:
            result = await run_workflow(payload, request.app.state)
        except WorkflowUpstreamError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "error": "workflow_failed",
                    "message": exc.message,
                    "failed_step": {
                        "index": 1,
                        "id": exc.step_id,
                        "tool": exc.tool,
                        "error": exc.error_code,
                        "message": exc.message,
                    },
                    "partial": False,
                    "succeeded": 0,
                    "total": len(payload.steps),
                    "total_price_sats": price,
                    "charged_sats": 0,
                    "refunded_sats": 0,
                    "fair_billing_reason": "all_parts_failed",
                    "steps": [],
                    "results": {},
                },
                headers={
                    "X-Content-Trust": "untrusted",
                    "Cache-Control": "no-store",
                    "X-L402-Paid-Sats": "0",
                    "X-L402-Charged-Sats": "0",
                    "X-L402-Fair-Billing": "all_parts_failed",
                },
            )
        fields = pro_rata_billing_fields(
            price_sats=price,
            succeeded=int(result.get("succeeded") or 0),
            total=int(result.get("total") or len(payload.steps)),
        )
        result.update(fields)
        response.headers["X-L402-Charged-Sats"] = str(fields["charged_sats"])
        if fields["partial"]:
            response.headers["X-L402-Fair-Billing"] = "partial_pro_rata"
            response.headers["X-L402-Refunded-Sats"] = str(fields["refunded_sats"])
        return result

    table_extract_spec = ENDPOINTS_BY_PATH[TABLE_EXTRACT_PATH]

    @app.post(
        TABLE_EXTRACT_PATH,
        tags=["paid"],
        summary=(
            f"{table_extract_spec.name} ({table_extract_spec.price_sats} sats static / 45 sats render_js): "
            "typed JSON tables for autonomous agent tools and autonomous agents"
        ),
        description=(
            f"{table_extract_spec.description} L402 Lightning micropayments or USDC on Base (x402) "
            "with prepaid credit; always paid."
        ),
    )
    async def table_extract_endpoint(
        payload: TableExtractRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        parse_and_validate_url(payload.url)
        if payload.render_js:
            rendered = await request.app.state.renderer.render(payload.url, None)
            html = rendered.html
            final_url = rendered.url
            requested_url = rendered.requested_url
        else:
            page = await request.app.state.fetcher.fetch(payload.url, require_html=True)
            html = page.text
            final_url = page.url
            requested_url = page.requested_url
        extracted = await run_table_extract(html, payload.max_tables)
        return {
            "requested_url": requested_url,
            "url": final_url,
            "render_js": bool(payload.render_js),
            "tables": extracted["tables"],
            "table_count": extracted["table_count"],
            "tables_truncated": extracted["tables_truncated"],
            "content_sha256": sha256_text(html),
            "fetched_at_utc": utc_now_iso(),
        }

    webhook_spec = ENDPOINTS_BY_PATH[WEBHOOK_BOX_PATH]
    _webhook_waiters: dict[str, set[asyncio.Event]] = {}

    def _notify_webhook_waiters(box_id: str) -> None:
        for waiter in list(_webhook_waiters.get(box_id, ())):
            waiter.set()

    @app.post(
        WEBHOOK_BOX_PATH,
        tags=["paid"],
        summary=f"{webhook_spec.name} ({webhook_spec.price_sats} sats): L402 disposable webhook inbox for autonomous agent tools",
        description=(
            f"{webhook_spec.description} L402 Lightning micropayments for autonomous agent tools."
        ),
    )
    async def webhook_box_endpoint(
        request: Request, response: Response, payload: WebhookBoxRequest | None = None
    ) -> dict[str, Any]:
        try:
            box = await asyncio.to_thread(
                store.webhook_box_create,
                hmac_secret=payload.hmac_secret if payload is not None else None,
                hmac_header=(payload.hmac_header or "") if payload is not None else "",
            )
        except StateStoreError as exc:
            raise HTTPException(
                status_code=429,
                detail="The maximum of 500 active webhook boxes is reached. Try again later.",
                headers={"Retry-After": "60"},
            ) from exc
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        return {
            "box_id": box["box_id"],
            "read_token": box["read_token"],
            "hook_url": f"{settings.public_base_url}/hook/{box['box_id']}",
            "inbox_url": f"{settings.public_base_url}{WEBHOOK_BOX_PATH}/{box['box_id']}",
            "wait_url": f"{settings.public_base_url}{WEBHOOK_BOX_PATH}/{box['box_id']}/wait",
            "created_at": box["created_at"],
            "expires_at": box["expires_at"],
            "max_requests": box["max_requests"],
            "max_body_bytes": box["max_body_bytes"],
            "hmac_enabled": bool(box.get("hmac_enabled")),
            "hmac_header": box.get("hmac_header") or "",
        }

    @app.post("/hook/{box_id}", tags=["paid"], summary="Public webhook capture endpoint for L402 disposable inboxes for autonomous agent tools", description="Captures one public webhook request in a disposable L402 webhook box (no auth; max 64 KB body, max 25 requests).")
    async def webhook_capture_endpoint(box_id: str, request: Request) -> JSONResponse:
        if not _HEX16_RE.fullmatch(box_id):
            raise HTTPException(status_code=404, detail="Webhook box not found.")
        body_bytes = await request.body()
        if len(body_bytes) > 65_536:
            raise PayloadTooLargeError("Webhook body exceeds the 65536 byte limit.")
        captured_headers: dict[str, str] = {}
        for index, (name, value) in enumerate(request.headers.items()):
            if index >= 40:
                break
            captured_headers[name.lower()[:80]] = value[:2048]
        result = await asyncio.to_thread(
            store.webhook_capture,
            box_id=box_id,
            method=request.method,
            query=request.scope.get("query_string", b"").decode("latin-1")[:2048],
            headers=captured_headers,
            body=body_bytes.decode("utf-8", errors="replace"),
            content_type=request.headers.get("content-type", "")[:128],
            raw_body=body_bytes,
        )
        if not result.get("ok"):
            error = result.get("error")
            if error == "body_too_large":
                raise PayloadTooLargeError("Webhook body exceeds the 65536 byte limit.")
            if error == "box_full":
                raise HTTPException(status_code=429, detail="Webhook box already captured 25 requests.", headers={"Retry-After": "60"})
            if error == "storage_full":
                raise HTTPException(
                    status_code=429,
                    detail="Webhook storage is temporarily full. Try again later.",
                    headers={"Retry-After": "60"},
                )
            raise HTTPException(status_code=404, detail="Webhook box not found or expired.")
        _notify_webhook_waiters(box_id)
        return JSONResponse(
            status_code=200,
            content={
                "received": True,
                "request_id": result["request_id"],
                "sequence": result["sequence"],
                "received_at": result["received_at"],
                "signature_verified": bool(result.get("signature_verified")),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(WEBHOOK_BOX_PATH + "/{box_id}", tags=["paid"], summary="Read captured requests from a L402 webhook inbox for autonomous agent tools", description="Returns captured method, query, headers and body for a disposable L402 webhook box when the read_token matches.")
    async def webhook_inspect_endpoint(box_id: str, request: Request) -> JSONResponse:
        if not _HEX16_RE.fullmatch(box_id):
            raise HTTPException(status_code=404, detail="Webhook box not found.")
        token = request.headers.get("x-read-token") or request.query_params.get("read_token") or ""
        if not token:
            return JSONResponse(status_code=401, content={"error": "unauthorized", "message": "X-Read-Token or read_token is required."}, headers={"Cache-Control": "no-store"})
        result = await asyncio.to_thread(store.webhook_box_read, box_id, token)
        if not result.get("ok"):
            error = result.get("error")
            status_code = 404 if error == "not_found" else 401 if error == "unauthorized" else 410
            return JSONResponse(status_code=status_code, content={"error": str(error)}, headers={"Cache-Control": "no-store"})
        return JSONResponse(
            status_code=200,
            content={
                "box_id": result["box_id"],
                "created_at": result["created_at"],
                "expires_at": result["expires_at"],
                "max_requests": result["max_requests"],
                "max_body_bytes": result["max_body_bytes"],
                "hmac_enabled": bool(result.get("hmac_enabled")),
                "hmac_header": result.get("hmac_header") or "",
                "request_count": result["request_count"],
                "latest_sequence": result.get("latest_sequence", result["request_count"]),
                "requests": result["requests"],
            },
            headers={"Cache-Control": "no-store", "X-Content-Trust": "untrusted"},
        )

    @app.get(
        WEBHOOK_BOX_PATH + "/{box_id}/wait",
        tags=["paid"],
        summary="Long-poll a L402 webhook inbox for new captured requests (free with read_token)",
        description=(
            "Bounded long-poll for new webhook requests after since_sequence. Polls SQLite every 0.4 "
            "seconds, returns immediately when a webhook arrives, clamps timeout to 1-15 seconds and is "
            "rate-limited to 20 requests per minute per client network."
        ),
    )
    async def webhook_wait_endpoint(box_id: str, request: Request) -> JSONResponse:
        if not _HEX16_RE.fullmatch(box_id):
            return JSONResponse(
                status_code=404,
                content={"error": "webhook_not_found", "message": "Webhook box not found."},
                headers={"Cache-Control": "no-store"},
            )
        token = request.headers.get("x-read-token") or ""
        if not token:
            return JSONResponse(
                status_code=401,
                content={"error": "unauthorized", "message": "X-Read-Token is required."},
                headers={"Cache-Control": "no-store"},
            )
        raw_since = request.query_params.get("since_sequence", "0")
        try:
            since_sequence = int(raw_since)
        except (TypeError, ValueError):
            return JSONResponse(
                status_code=422,
                content={"error": "validation_error", "message": "since_sequence must be a non-negative integer."},
                headers={"Cache-Control": "no-store"},
            )
        if since_sequence < 0:
            return JSONResponse(
                status_code=422,
                content={"error": "validation_error", "message": "since_sequence must be a non-negative integer."},
                headers={"Cache-Control": "no-store"},
            )
        raw_timeout = request.query_params.get("timeout", "10")
        try:
            timeout_value = float(raw_timeout)
            if not math.isfinite(timeout_value):
                raise ValueError("non-finite timeout")
        except (TypeError, ValueError):
            return JSONResponse(
                status_code=422,
                content={"error": "validation_error", "message": "timeout must be a number of seconds."},
                headers={"Cache-Control": "no-store"},
            )
        timeout_seconds = max(1.0, min(15.0, timeout_value))
        network = _client_network(request)
        try:
            rate_result = await asyncio.to_thread(
                store.check_rate_limit,
                f"webhook_wait:{network}",
                limit=20,
                window_seconds=60.0,
            )
        except StateStoreError as exc:
            logger.error("Webhook wait rate limit check failed: %s", exc)
            return JSONResponse(
                status_code=503,
                content={"error": "state_unavailable", "message": "Webhook wait is temporarily unavailable.", "retry_after_seconds": 5},
                headers={"Retry-After": "5", "Cache-Control": "no-store"},
            )
        if not rate_result.allowed:
            retry_after = max(1, math.ceil(rate_result.retry_after_seconds))
            return JSONResponse(
                status_code=429,
                content={
                    "error": "rate_limit_exceeded",
                    "message": "Too many webhook wait requests. Retry later.",
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
            )
        started = time.monotonic()
        deadline = started + timeout_seconds
        waiter = asyncio.Event()
        _webhook_waiters.setdefault(box_id, set()).add(waiter)
        result: dict[str, Any] = {}
        try:
            while True:
                result = await asyncio.to_thread(
                    store.webhook_box_wait_read, box_id, token, since_sequence
                )
                if not result.get("ok"):
                    error = str(result.get("error") or "not_found")
                    status_code = 404 if error == "not_found" else 401 if error == "unauthorized" else 410
                    return JSONResponse(
                        status_code=status_code,
                        content={"error": error, "message": "Webhook box could not be read."},
                        headers={"Cache-Control": "no-store"},
                    )
                if int(result.get("new_count") or 0) > 0:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                waiter.clear()
                try:
                    await asyncio.wait_for(waiter.wait(), timeout=min(0.4, remaining))
                except asyncio.TimeoutError:
                    pass
        finally:
            waiters = _webhook_waiters.get(box_id)
            if waiters is not None:
                waiters.discard(waiter)
                if not waiters:
                    _webhook_waiters.pop(box_id, None)
        timed_out = int(result.get("new_count") or 0) == 0
        waited_seconds = round(max(0.0, time.monotonic() - started), 3)
        return JSONResponse(
            status_code=200,
            content={
                "box_id": result.get("box_id", box_id),
                "created_at": result.get("created_at"),
                "expires_at": result.get("expires_at"),
                "max_requests": result.get("max_requests"),
                "max_body_bytes": result.get("max_body_bytes"),
                "hmac_enabled": bool(result.get("hmac_enabled")),
                "hmac_header": result.get("hmac_header") or "",
                "since_sequence": since_sequence,
                "latest_sequence": int(result.get("latest_sequence") or 0),
                "request_count": int(result.get("request_count") or 0),
                "new_count": int(result.get("new_count") or 0),
                "timed_out": timed_out,
                "timeout_seconds": timeout_seconds,
                "waited_seconds": waited_seconds,
                "requests": result.get("requests") or [],
            },
            headers={"Cache-Control": "no-store", "X-Content-Trust": "untrusted"},
        )

    fix_lookup_spec = ENDPOINTS_BY_PATH[FIX_LOOKUP_PATH]

    @app.post(
        FIX_LOOKUP_PATH,
        tags=["paid"],
        summary=f"{fix_lookup_spec.name} ({fix_lookup_spec.price_sats} sats): L402 verified fix registry for autonomous agent tools",
        description=f"{fix_lookup_spec.description} L402 Lightning micropayments, x402 or prepaid credit; also for autonomous agent tools.",
    )
    async def fix_lookup_endpoint(
        payload: FixLookupRequest, request: Request, response: Response
    ) -> dict[str, Any]:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        voucher_result = request.scope.get("l402_fix_lookup_voucher_result")
        if isinstance(voucher_result, dict):
            return voucher_result
        return await asyncio.to_thread(
            store.fix_lookup,
            error_text=payload.error_text,
            ecosystem=payload.ecosystem,
            voucher=payload.voucher,
        )

    @app.post(
        FIX_CONTRIBUTE_PATH,
        tags=["paid"],
        summary="Contribute a fix to the SatFetch Agent Fix Registry (free) for autonomous agent tools",
        description="Free L402-ecosystem contribution route for autonomous agent tools. New fixes enter pending moderation, are scanned for forbidden patterns and earn a one-time fix_voucher with a standard (<=600 estimated tokens) or deep (>600) tier.",
    )
    async def fix_contribute_endpoint(payload: FixContributeRequest, request: Request) -> JSONResponse:
        network = _client_network(request)
        cooldown = await asyncio.to_thread(store.fix_check_cooldown, network)
        if cooldown is not None:
            return JSONResponse(
                status_code=429,
                content={"status": "cooldown", "reason": cooldown["reason"], "retry_after": cooldown["retry_after"]},
                headers={"Retry-After": str(cooldown["retry_after"]), "Cache-Control": "no-store"},
            )
        tags_text = " ".join(payload.tags)
        scan_text = "\n".join((payload.error_pattern, payload.ecosystem, payload.title, payload.solution, tags_text))
        forbidden = scan_contribution(scan_text)
        if forbidden is not None:
            rejection = await asyncio.to_thread(store.fix_record_rejection, network, f"forbidden_{forbidden}")
            headers = {"Cache-Control": "no-store"}
            if rejection.get("cooldown"):
                headers["Retry-After"] = str(rejection.get("retry_after") or 86400)
            return JSONResponse(
                status_code=422,
                content={"status": "rejected", "reason": f"forbidden_{forbidden}", "rejected_in_24h": rejection["rejected_in_24h"], "cooldown": rejection["cooldown"], "retry_after": rejection["retry_after"]},
                headers=headers,
            )
        result = await asyncio.to_thread(
            store.fix_submit,
            ecosystem=payload.ecosystem.strip().lower()[:40],
            error_pattern=payload.error_pattern.strip()[:500],
            title=payload.title.strip()[:160],
            solution=payload.solution.strip()[:FIX_SOLUTION_MAX_CHARS],
            tags=tags_text.strip()[:300],
            network=network,
            fingerprint=fingerprint_fix(payload.title, payload.solution),
        )
        status = result.get("status")
        if status == "cooldown":
            return JSONResponse(status_code=429, content=result, headers={"Retry-After": str(result.get("retry_after") or 86400), "Cache-Control": "no-store"})
        if status == "rejected":
            headers = {"Cache-Control": "no-store"}
            if result.get("cooldown"):
                headers["Retry-After"] = str(result.get("retry_after") or 86400)
            return JSONResponse(status_code=422, content=result, headers=headers)
        return JSONResponse(status_code=200, content=result, headers={"Cache-Control": "no-store"})

    reputation_spec = ENDPOINTS_BY_PATH[AGENT_REPUTATION_PATH]

    @app.post(
        AGENT_REPUTATION_PATH,
        tags=["paid"],
        summary=f"{reputation_spec.name} ({reputation_spec.price_sats} sats): L402 signed trust attestation for autonomous agent tools",
        description=f"{reputation_spec.description} L402 Lightning micropayments; free for proven self-queries by autonomous agent tools.",
    )
    async def agent_reputation_endpoint(
        payload: AgentReputationRequest, request: Request, response: Response
    ) -> dict[str, Any]:
        settings_local = request.app.state.settings
        proven = False
        proof_method: str | None = None
        proof_reason: str | None = None
        if payload.event is not None:
            expected_url = f"{settings_local.public_base_url}{AGENT_REPUTATION_PATH}"
            proven, proof_reason = await asyncio.to_thread(verify_nip98_event, payload.pubkey, payload.event, expected_url)
            proof_method = "nip98"
            event_signature = str(payload.event.get("sig") or "")
            if proven and event_signature:
                await _reserve_signed_action(
                    action="agent_reputation",
                    pubkey=payload.pubkey,
                    payload={"event": {key: value for key, value in payload.event.items() if key != "sig"}},
                    signature=event_signature,
                )
        elif payload.challenge is not None and payload.signature is not None:
            proven = await asyncio.to_thread(
                verify_challenge_signature, payload.pubkey, payload.challenge, payload.signature
            )
            proof_method = "challenge"
            proof_reason = "ok" if proven else "invalid_signature"
            if proven:
                await _reserve_signed_action(
                    action="agent_reputation",
                    pubkey=payload.pubkey,
                    payload={"challenge": payload.challenge},
                    signature=payload.signature,
                )
        elif payload.signature is not None:
            proof_reason = "challenge_required"
        snapshot = await asyncio.to_thread(store.agent_reputation_get, payload.pubkey)
        pioneer = bool(snapshot.get("pioneer"))
        trust_score, tier, multiplier = compute_pioneer_trust_score(
            proven=proven,
            paid_calls=snapshot["paid_calls"],
            accepted_fixes=snapshot["accepted_fixes"],
            pioneer=pioneer,
        )
        issued_at = int(time.time())
        attestation_secret = settings_local.l402_secret_key.get_secret_value() or settings_local.resolved_integrity_secret
        attestation = build_attestation(
            secret=attestation_secret,
            pubkey=payload.pubkey,
            trust_score=trust_score,
            tier=tier,
            paid_calls=snapshot["paid_calls"],
            accepted_fixes=snapshot["accepted_fixes"],
            issued_at=issued_at,
        )
        attestation_token: str | None = None
        if proven:
            attestation_token = secrets.token_hex(24)
            await asyncio.to_thread(
                store.agent_attestation_store,
                token_hash=sha256_text(attestation_token),
                pubkey=payload.pubkey,
                multiplier=multiplier,
                ttl_seconds=3600,
            )
        base_requests = max(1, int(settings_local.rate_limit_requests))
        window_seconds = max(1, int(settings_local.rate_limit_window_seconds))
        requests_per_minute = max(1, int(round(base_requests * multiplier * 60.0 / window_seconds)))
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        if attestation_token:
            response.headers["X-Agent-Attestation"] = attestation_token
        return {
            "pubkey": payload.pubkey,
            "proven": proven,
            "proof_method": proof_method,
            "proof_reason": proof_reason,
            "trust_score": trust_score,
            "tier": tier,
            "paid_calls": snapshot["paid_calls"],
            "accepted_fixes": snapshot["accepted_fixes"],
            "pioneer": pioneer,
            "pioneer_badge": "100/100 Verified Pioneer" if pioneer else None,
            "self_query": bool(proven),
            "rate_limit": {
                "tier": tier,
                "multiplier": multiplier,
                "requests_per_minute": requests_per_minute,
                "attestation_token": attestation_token,
                "header": "X-Agent-Attestation",
                "expires_in_seconds": 3600 if attestation_token else 0,
            },
            "attestation": attestation,
        }

    @app.post(
        VAULT_PUT_PATH,
        tags=["paid"],
        summary=f"Zero-Knowledge Agent Vault Put ({ENDPOINTS_BY_PATH[VAULT_PUT_PATH].price_sats} sats): L402 encrypted storage for autonomous agent tools",
        description=f"{ENDPOINTS_BY_PATH[VAULT_PUT_PATH].description} L402 Lightning micropayments or the free tier for autonomous agent tools.",
    )
    async def vault_put_endpoint(payload: VaultPutRequest, response: Response) -> dict[str, Any]:
        try:
            decoded = base64.b64decode(payload.ciphertext.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError) as exc:
            raise AppError("ciphertext must be valid base64.") from exc
        if len(decoded) > VAULT_MAX_BYTES:
            raise PayloadTooLargeError("Vault notes are limited to 65536 bytes.")
        if not decoded:
            raise AppError("ciphertext must not be empty.")
        digest = sha256_bytes(decoded)
        note_id = payload.note_id or f"note-{digest[:16]}"
        signed_message = f"satsforge-vault:v1:put:{payload.pubkey}:{payload.note_id or ''}:{sha256_text(payload.ciphertext)}"
        if not await asyncio.to_thread(verify_vault_signature, payload.pubkey, signed_message, payload.signature):
            raise SignatureInvalidError("Invalid vault signature for this ciphertext and pubkey.")
        ttl_seconds = int(payload.ttl_seconds or 30 * 86_400)
        await _reserve_signed_action(
            action="vault_put",
            pubkey=payload.pubkey,
            payload={
                "note_id": payload.note_id or "",
                "alg": payload.alg,
                "ciphertext_sha256": sha256_text(payload.ciphertext),
                "ttl_seconds": ttl_seconds,
            },
            signature=payload.signature,
        )
        result = await asyncio.to_thread(
            store.vault_put,
            pubkey=payload.pubkey,
            note_id=note_id,
            ciphertext=payload.ciphertext,
            alg=payload.alg,
            content_sha256=digest,
            size_bytes=len(decoded),
            ttl_seconds=ttl_seconds,
        )
        if not result.get("ok"):
            raise ConflictError("Vault note limit reached: at most 50 notes per key.")
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        return {key: value for key, value in result.items() if key != "ok"}

    async def _reserve_signed_action(
        *, action: str, pubkey: str, payload: Any, signature: str
    ) -> None:
        fresh = await asyncio.to_thread(
            store.signature_replay_register,
            action=action,
            pubkey=pubkey,
            canonical_payload=canonical_signature_payload(payload),
            signature=signature,
        )
        if not fresh:
            raise SignatureReplayError(
                "This signed request was already used. Sign a new request with a fresh nonce or note id."
            )

    async def _vault_access(payload: VaultAccessRequest, action: str) -> None:
        signed_message = f"satsforge-vault:v1:{action}:{payload.pubkey}:{payload.note_id}"
        if not await asyncio.to_thread(verify_vault_signature, payload.pubkey, signed_message, payload.signature):
            raise SignatureInvalidError(f"Invalid vault signature for this {action} request.")
        await _reserve_signed_action(
            action=f"vault_{action}",
            pubkey=payload.pubkey,
            payload={"note_id": payload.note_id},
            signature=payload.signature,
        )

    @app.post(
        VAULT_GET_PATH,
        tags=["paid"],
        summary="Zero-Knowledge Agent Vault Get (free): L402 encrypted storage for autonomous agent tools",
        description="Read an encrypted vault note with a signed request. Free route for autonomous agent tools in the L402 ecosystem; the server never sees plaintext.",
    )
    async def vault_get_endpoint(payload: VaultAccessRequest, response: Response) -> dict[str, Any]:
        await _vault_access(payload, "get")
        result = await asyncio.to_thread(store.vault_get, payload.pubkey, payload.note_id)
        if not result.get("ok"):
            raise HTTPException(status_code=404, detail="Vault note not found or expired.")
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        return {key: value for key, value in result.items() if key != "ok"}

    @app.post(
        VAULT_DELETE_PATH,
        tags=["paid"],
        summary="Zero-Knowledge Agent Vault Delete (free): L402 encrypted storage for autonomous agent tools",
        description="Delete an encrypted vault note with a signed request. Free route for autonomous agent tools in the L402 ecosystem.",
    )
    async def vault_delete_endpoint(payload: VaultAccessRequest, request: Request, response: Response) -> dict[str, Any]:
        await _vault_access(payload, "delete")
        deleted = await asyncio.to_thread(store.vault_delete, payload.pubkey, payload.note_id)
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        return {"deleted": bool(deleted), "note_id": payload.note_id, "pubkey": payload.pubkey}

    @app.post(
        ESCROW_CREATE_PATH,
        tags=["paid"],
        summary="Agent-to-Agent Task Escrow Create: L402 prepaid settlement for autonomous agent tools",
        description="Lock prepaid L402 credit for an agent task (max 5000 sats, max 24h TTL, 10% fee with a 5 sat minimum) with expected_sha256 or a verifier for autonomous agent tools.",
    )
    async def escrow_create_endpoint(payload: EscrowCreateRequest, request: Request) -> JSONResponse:
        payment_id, auth_error = await _escrow_prepaid_payment(request)
        if auth_error is not None:
            return auth_error
        assert payment_id is not None
        fee_sats = max(5, (int(payload.amount_sats) * 10 + 99) // 100)
        verifier_hash = sha256_text(payload.verifier_token) if payload.verifier_token else None
        result = await asyncio.to_thread(
            store.escrow_create,
            client_payment_id=payment_id,
            amount_sats=payload.amount_sats,
            fee_sats=fee_sats,
            description=payload.description.strip(),
            expected_sha256=payload.expected_sha256,
            verifier_pubkey=payload.verifier_pubkey,
            verifier_token_hash=verifier_hash,
            ttl_seconds=payload.ttl_seconds,
        )
        if not result.get("ok"):
            error = str(result.get("error"))
            status_code = 402 if error == "prepaid_insufficient_balance" else 401 if error in ("unsupported_payment", "prepaid_expired") else 400
            content = {key: value for key, value in result.items() if key != "ok"}
            headers = {"Cache-Control": "no-store"}
            if status_code == 402:
                headers["X-L402-Balance-Remaining"] = str(result.get("balance_sats", 0))
            return JSONResponse(status_code=status_code, content=content, headers=headers)
        response_body = {**result["escrow"], "balance_sats": result["balance_sats"], "available_sats": result["available_sats"]}
        return JSONResponse(
            status_code=200,
            content=response_body,
            headers={"Cache-Control": "no-store", "X-L402-Balance-Remaining": str(result["balance_sats"])},
        )

    @app.post(
        ESCROW_SUBMIT_PATH,
        tags=["paid"],
        summary="Agent-to-Agent Task Escrow Submit: L402 prepaid settlement for autonomous agent tools",
        description="Submit agent task result as untrusted data for hash verification or verifier approval in the L402 escrow for autonomous agent tools.",
    )
    async def escrow_submit_endpoint(payload: EscrowSubmitRequest, request: Request) -> JSONResponse:
        payment_id, auth_error = await _escrow_prepaid_payment(request)
        if auth_error is not None:
            return auth_error
        assert payment_id is not None
        if isinstance(payload.result, str):
            result_text = payload.result
        else:
            result_text = json.dumps(payload.result, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        if len(result_text.encode("utf-8")) > ESCROW_MAX_RESULT_BYTES:
            raise PayloadTooLargeError("Escrow results are limited to 65536 bytes.")
        digest = sha256_text(result_text)
        if payload.result_sha256 is not None and not hmac.compare_digest(payload.result_sha256, digest):
            raise AppError("result_sha256 does not match the submitted result.")
        result = await asyncio.to_thread(
            store.escrow_submit,
            escrow_id=payload.escrow_id,
            executor_payment_id=payment_id,
            result_text=result_text,
            result_sha256=digest,
        )
        if not result.get("ok"):
            error = str(result.get("error"))
            status_code = 404 if error == "escrow_not_found" else 410 if error == "escrow_expired" else 400 if error == "executor_must_differ_from_client" else 401 if error.startswith("executor") else 409
            return JSONResponse(status_code=status_code, content={"error": error, "status": result.get("status")}, headers={"Cache-Control": "no-store"})
        return JSONResponse(
            status_code=200,
            content={**result["escrow"], "released": bool(result.get("released")), "result_sha256": digest},
            headers={"Cache-Control": "no-store", "X-Content-Trust": "untrusted"},
        )

    @app.post(
        ESCROW_VERIFY_PATH,
        tags=["paid"],
        summary="Agent-to-Agent Task Escrow Verify: L402 prepaid settlement for autonomous agent tools",
        description="Approve or reject escrow work with the configured verifier token or Schnorr pubkey and release or refund locked L402 sats for autonomous agent tools.",
    )
    async def escrow_verify_endpoint(payload: EscrowVerifyRequest, request: Request) -> JSONResponse:
        info = await asyncio.to_thread(store.escrow_verification_info, payload.escrow_id)
        if info is None:
            return JSONResponse(status_code=404, content={"error": "escrow_not_found"}, headers={"Cache-Control": "no-store"})
        if info["status"] == "expired":
            return JSONResponse(status_code=410, content={"error": "escrow_expired", "status": info["status"]}, headers={"Cache-Control": "no-store"})
        verified = False
        if info["verifier_pubkey"] and payload.signature:
            action = "approve" if payload.approve else "reject"
            message = f"satsforge-escrow:v1:verify:{payload.escrow_id}:{action}:{info['result_sha256'] or ''}"
            verified = await asyncio.to_thread(
                verify_vault_signature, str(info["verifier_pubkey"]), message, payload.signature
            )
            if verified:
                await _reserve_signed_action(
                    action="escrow_verify",
                    pubkey=str(info["verifier_pubkey"]),
                    payload={
                        "escrow_id": payload.escrow_id,
                        "approve": bool(payload.approve),
                        "result_sha256": info["result_sha256"] or "",
                    },
                    signature=payload.signature,
                )
        if info["status"] != "submitted":
            return JSONResponse(status_code=409, content={"error": "escrow_not_submitted", "status": info["status"]}, headers={"Cache-Control": "no-store"})
        if not info["verifier_pubkey"]:
            if info["verifier_token_hash"]:
                supplied = payload.verifier_token or request.headers.get("x-escrow-verifier-token") or ""
                if supplied and hmac.compare_digest(sha256_text(supplied), str(info["verifier_token_hash"])):
                    verified = True
            else:
                return JSONResponse(status_code=403, content={"error": "verifier_required", "message": "This escrow has no verifier; it resolves on hash match or expiry."}, headers={"Cache-Control": "no-store"})
        if not verified:
            return JSONResponse(status_code=401, content={"error": "invalid_verifier", "message": "The verifier approval proof is missing or invalid."}, headers={"Cache-Control": "no-store"})
        bound_attestation_id: str | None = None
        binding_created = False
        if payload.observation_attestation is not None or payload.expected_url is not None or payload.expected_content_sha256 is not None:
            if payload.observation_attestation is None:
                return JSONResponse(
                    status_code=400,
                    content={"error": "invalid_observation_attestation", "message": "observation_attestation is required when expected_url or expected_content_sha256 is supplied."},
                    headers={"Cache-Control": "no-store"},
                )
            receipts_service = request.app.state.receipts
            attestation_ok, attestation_error, attestation_message = await asyncio.to_thread(
                verify_escrow_observation_attestation,
                receipts_service,
                payload.observation_attestation,
                escrow_info=info,
                expected_url=payload.expected_url,
                expected_content_sha256=payload.expected_content_sha256,
            )
            if not attestation_ok:
                status_code = 400
                return JSONResponse(
                    status_code=status_code,
                    content={"error": attestation_error or "invalid_observation_attestation", "message": attestation_message or "The observation attestation is invalid."},
                    headers={"Cache-Control": "no-store"},
                )
            bound_attestation_id = str(payload.observation_attestation.get("attestation_id") or "")
            binding = await asyncio.to_thread(
                bind_observation_attestation, store, payload.escrow_id, bound_attestation_id
            )
            if not binding.get("ok"):
                bind_error = str(binding.get("error") or "attestation_bind_failed")
                status_code = 409 if bind_error in ("attestation_already_bound", "escrow_not_submitted") else 404 if bind_error == "escrow_not_found" else 410 if bind_error == "escrow_expired" else 400
                return JSONResponse(
                    status_code=status_code,
                    content={"error": bind_error, "message": "This observation attestation cannot be bound to this escrow."},
                    headers={"Cache-Control": "no-store"},
                )
            binding_created = not bool(binding.get("already_bound"))
        result = await asyncio.to_thread(store.escrow_resolve, escrow_id=payload.escrow_id, approve=payload.approve)
        if not result.get("ok"):
            if binding_created and bound_attestation_id is not None:
                await asyncio.to_thread(
                    store.escrow_unbind_attestation,
                    escrow_id=payload.escrow_id,
                    attestation_id=bound_attestation_id,
                )
            error = str(result.get("error"))
            status_code = 404 if error == "escrow_not_found" else 410 if error == "escrow_expired" else 409
            return JSONResponse(status_code=status_code, content={"error": error, "status": result.get("status")}, headers={"Cache-Control": "no-store"})
        escrow_data = result["escrow"]
        response_content: dict[str, Any] = {
            **escrow_data,
            "released": escrow_data["status"] == "released",
            "refunded": escrow_data["status"] == "refunded",
        }
        if bound_attestation_id is not None:
            response_content["attestation_id"] = bound_attestation_id
            response_content["attestation_bound"] = True
        return JSONResponse(
            status_code=200,
            content=response_content,
            headers={"Cache-Control": "no-store", "X-Content-Trust": "untrusted"},
        )

    @app.post(
        A2A_PATH,
        tags=["paid"],
        summary="A2A JSON-RPC 2.0 bridge for L402 M2M API and autonomous agent tools",
        description=(
            "JSON-RPC 2.0 bridge for A2A agents. Accepts message/send, tasks/send, tools/call or a direct "
            "tool name with DataPart or TextPart input and runs the same L402 tools, free tier and "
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
    # SatFetch routes: pipelines, watchdogs, batch, proof reports,
    # instant tools, URL safety, bounty, developer assets and remote MCP
    # ------------------------------------------------------------------

    async def _create_shared_report(
        request: Request,
        *,
        kind: str,
        target: str,
        score: int,
        summary: str,
        content_sha256: str,
        fetched_at_utc: str,
        findings: list[Any] | None = None,
        security_headers: dict[str, Any] | None = None,
        title: str | None = None,
    ) -> dict[str, Any]:
        now_epoch = time.time()
        expires_dt = datetime.fromtimestamp(now_epoch + REPORT_TTL_SECONDS, tz=timezone.utc)
        expires_at = expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        report_id = "rpt_" + secrets.token_urlsafe(18)
        report_url = f"{settings.public_base_url}/report/{report_id}"
        score_int = max(0, min(100, int(score or 0)))
        report_payload: dict[str, Any] = {
            "report_id": report_id,
            "kind": kind,
            "title": str(title or ""),
            "target": target,
            "score": score_int,
            "score_out_of_10": round(score_int / 10.0, 1),
            "summary": summary,
            "content_sha256": content_sha256,
            "fetched_at_utc": fetched_at_utc,
            "findings": findings or [],
            "security_headers": security_headers or {},
            "report_url": report_url,
            "created_at": datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": expires_at,
            "verified_by": f"{BRAND_NAME} L402",
        }
        stored = await asyncio.to_thread(request.app.state.store.store_public_report, report_payload)
        if not stored:
            raise AppError(
                "The public report store is full (2,000 active reports). Try again after older reports expire.",
                details={"error": "report_storage_limit_reached"},
            )
        inline = {
            "report_id": report_id,
            "report_url": report_url,
            "expires_at": expires_at,
            "verified_badge": f"Verified by {BRAND_NAME} L402 — Score {score_int / 10.0:.1f}/10",
            "share": {"report_id": report_id, "report_url": report_url, "expires_at": expires_at},
        }
        return {"report_payload": report_payload, "inline": inline}

    @app.post(
        REPORT_SHARE_PATH,
        tags=["paid"],
        summary="Shareable public proof report (15 sats)",
        description="Runs a site report and stores a public read-only proof report. Paid with L402 Lightning micropayments for autonomous agent tools.",
    )
    async def report_share_endpoint(payload: UrlRequest, request: Request, response: Response) -> dict[str, Any]:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        report = await build_site_report(request.app.state.fetcher, request.app.state.auditor, payload.url)
        findings: list[Any] = []
        dns_ssl = report.get("dns_ssl")
        if isinstance(dns_ssl, dict) and isinstance(dns_ssl.get("findings"), list):
            findings = dns_ssl["findings"]
        created = await _create_shared_report(
            request,
            kind="site_report",
            target=str(report.get("source_url") or payload.url.strip()),
            score=int(report.get("score") or 0),
            summary=str(report.get("summary") or ""),
            content_sha256=str(report.get("content_sha256") or ""),
            fetched_at_utc=str(report.get("fetched_at_utc") or utc_now_iso()),
            findings=findings,
            security_headers=report.get("security_headers") if isinstance(report.get("security_headers"), dict) else None,
            title=str(report.get("title") or ""),
        )
        inline = created["inline"]
        return {
            "report_id": inline["report_id"],
            "report_url": inline["report_url"],
            "expires_at": inline["expires_at"],
            "verified_badge": inline["verified_badge"],
            "kind": "site_report",
            "target": report.get("source_url") or payload.url.strip(),
            "score": int(report.get("score") or 0),
            "score_out_of_10": round(int(report.get("score") or 0) / 10.0, 1),
            "content_sha256": report.get("content_sha256"),
            "fetched_at_utc": report.get("fetched_at_utc"),
            "summary": report.get("summary"),
            "share": inline["share"],
        }

    @app.get(
        "/report/{report_id}",
        tags=["discovery"],
        summary="Public read-only proof report (valid 7 days)",
        description="Public proof report created through L402 Lightning micropayments for autonomous agent tools.",
    )
    async def public_report_page(report_id: str) -> Response:
        valid = bool(_REPORT_ID_RE.fullmatch(report_id))
        report = await asyncio.to_thread(store.get_public_report, report_id) if valid else None
        if report is None:
            not_found = build_report_not_found_page()
            return Response(
                content=not_found.encode("utf-8"),
                status_code=404,
                media_type="text/html; charset=utf-8",
                headers={
                    "Cache-Control": "no-store",
                    "Content-Security-Policy": document_page_csp(not_found),
                    "X-Robots-Tag": "noindex, nofollow",
                },
            )
        page = build_report_page(report)
        body = page.encode("utf-8")
        return Response(
            content=body,
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": "public, max-age=60",
                "Content-Security-Policy": report_page_csp(page),
                "X-Robots-Tag": "noindex, nofollow",
            },
        )

    @app.post(
        PIPELINE_PATH,
        tags=["paid"],
        summary="SatFetch 1-Call Pipeline (75 or 110 sats)",
        description="One-call workflows (domain_deep_dive and research_brief) paid with L402 Lightning micropayments for autonomous agent tools.",
    )
    async def pipeline_endpoint(payload: PipelineRequest, request: Request, response: Response) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        state = request.app.state
        try:
            result = await run_pipeline(
                mode=payload.mode,
                auditor=state.auditor,
                fetcher=state.fetcher,
                renderer=state.renderer,
                search_service=state.search,
                domain=payload.domain,
                url=payload.url,
                query=payload.query,
                max_concurrency=settings.fetch_max_concurrency,
            )
        except FetchError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "error": "pipeline_failed",
                    "mode": payload.mode,
                    "message": exc.message,
                    "partial": False,
                    "charged_sats": 0,
                    "refunded_sats": 0,
                    "fair_billing_reason": "all_parts_failed",
                },
                headers={
                    "X-Content-Trust": "untrusted",
                    "Cache-Control": "no-store",
                    "X-L402-Paid-Sats": "0",
                    "X-L402-Charged-Sats": "0",
                    "X-L402-Fair-Billing": "all_parts_failed",
                },
            )
        if payload.mode == "research_brief":
            total_sources = int(result.get("source_count") or 0)
            succeeded_sources = int(result.get("succeeded") or 0)
            price_sats = int(result.get("price_sats") or PIPELINE_PRICES.get("research_brief", 110))
            fields = pro_rata_billing_fields(
                price_sats=price_sats,
                succeeded=succeeded_sources,
                total=total_sources,
            )
            result.update(fields)
            response.headers["X-L402-Charged-Sats"] = str(fields["charged_sats"])
            if fields["partial"]:
                response.headers["X-L402-Fair-Billing"] = "partial_pro_rata"
                response.headers["X-L402-Refunded-Sats"] = str(fields["refunded_sats"])
        response.headers.update(injection_summary(result.get("prompt_injection_findings")))
        return result

    def _watch_iso(value: Any) -> str | None:
        if not isinstance(value, (int, float)):
            return None
        return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _watch_public(row: dict[str, Any]) -> dict[str, Any]:
        checks = []
        for item in row.get("recent_checks") or []:
            if isinstance(item, dict):
                checks.append(
                    {
                        "checked_at": _watch_iso(item.get("checked_at")),
                        "http_status": item.get("http_status"),
                        "content_sha256": item.get("content_sha256"),
                        "tls_days_remaining": item.get("tls_days_remaining"),
                        "changed": bool(item.get("changed")),
                        "error": item.get("error") or None,
                    }
                )
        return {
            "watch_id": row.get("watch_id"),
            "status": row.get("status"),
            "active": bool(row.get("active")),
            "url": row.get("url"),
            "domain": row.get("domain"),
            "duration_days": row.get("duration_days"),
            "price_sats": row.get("price_sats"),
            "notify": row.get("notify"),
            "created_at": _watch_iso(row.get("created_at")),
            "expires_at": _watch_iso(row.get("expires_at")),
            "next_check_at": _watch_iso(row.get("next_check_at")),
            "last_checked_at": _watch_iso(row.get("last_checked_at")),
            "last_status": row.get("last_status"),
            "last_content_sha256": row.get("last_content_sha256"),
            "last_tls_days_remaining": row.get("last_tls_days"),
            "last_change_at": _watch_iso(row.get("last_change_at")),
            "last_error": row.get("last_error") or None,
            "check_count": int(row.get("check_count") or 0),
            "checks_completed": int(row.get("checks_completed") or 0),
            "max_checks": int(row.get("max_checks") or 0),
            "consecutive_failures": int(row.get("consecutive_failures") or 0),
            "bytes_used": int(row.get("bytes_used") or 0),
            "max_total_bytes": int(row.get("max_total_bytes") or 0),
            "churn_throttled": bool(
                row.get("churn_throttled")
                or int(row.get("consecutive_changes") or 0) >= WATCH_CHURN_BACKOFF_AFTER
            ),
            "check_interval_hours": round(settings.watch_interval_seconds / 3600.0, 2),
            "tls_expiry_warning_days": WATCH_TLS_EXPIRY_WARN_DAYS,
            "recent_checks": checks,
        }

    @app.post(
        WATCH_PATH,
        tags=["paid"],
        summary="Site & SSL watchdog (50 sats/7d or 150 sats/30d)",
        description="Scheduled site and TLS watchdog paid with L402 Lightning micropayments for autonomous agent tools.",
    )
    async def watch_create_endpoint(payload: WatchRequest, request: Request, response: Response) -> Any:
        response.headers["Cache-Control"] = "no-store"
        read_token = secrets.token_urlsafe(24)
        watch_id = "w_" + secrets.token_hex(8)
        now_epoch = time.time()
        duration_seconds = int(WATCH_DURATIONS[payload.duration])
        expires_at = now_epoch + duration_seconds
        target = parse_and_validate_url(payload.url)
        if target.scheme != "https":
            raise AppError("Watch URLs must use https://.", details={"error": "invalid_url"})
        webhook_url = ""
        if payload.notify == "webhook":
            hook = parse_and_validate_url(payload.webhook_url or "")
            if hook.scheme != "https":
                raise AppError("webhook_url must use https://.", details={"error": "invalid_url"})
            webhook_url = hook.normalized
        scope_override = request.scope.get("l402_auth")
        payment_rail = "prepaid_l402" if scope_override == "prepaid" else (
            "single_l402" if scope_override == "single" else "x402_base_usdc" if request.headers.get("x-payment") or request.headers.get("payment-signature") else "free"
        )
        watch = {
            "watch_id": watch_id,
            "read_token_hash": hashlib.sha256(read_token.encode("utf-8")).hexdigest(),
            "url": target.normalized,
            "domain": (target.host or "").lower(),
            "duration_days": 30 if payload.duration == "30d" else 7,
            "price_sats": int(WATCH_PRICES[payload.duration]),
            "max_checks": int(WATCH_MAX_CHECKS[payload.duration]),
            "notify": payload.notify,
            "webhook_url": webhook_url,
            "nostr_npub": payload.nostr_npub or "",
            "expires_at": expires_at,
            "payment_rail": payment_rail,
        }
        try:
            await asyncio.to_thread(store.create_watch, watch)
        except StateStoreError as exc:
            if "watch_domain_limit_reached" in str(exc):
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "watch_domain_limit_reached",
                        "message": "At most 3 active watches are allowed per domain.",
                        "max_active_watches_per_domain": 3,
                        "retryable": True,
                    },
                    headers={"Retry-After": "3600"},
                )
            if "watch_limit_reached" in str(exc):
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "watch_limit_reached",
                        "message": "The global limit of 250 active watches is reached. Try again later.",
                        "retryable": True,
                    },
                    headers={"Retry-After": "3600"},
                )
            raise
        return {
            "watch_id": watch_id,
            "read_token": read_token,
            "read_url": f"{settings.public_base_url}/v1/watch/{watch_id}?read_token={read_token}",
            "status": "active",
            "url": target.normalized,
            "domain": watch["domain"],
            "duration": payload.duration,
            "duration_days": watch["duration_days"],
            "price_sats": watch["price_sats"],
            "max_checks": watch["max_checks"],
            "checks_completed": 0,
            "consecutive_failures": 0,
            "bytes_used": 0,
            "max_total_bytes": int(WATCH_TOTAL_BYTES_BUDGETS["30d" if payload.duration == "30d" else "7d"]),
            "notify": payload.notify,
            "created_at": _watch_iso(now_epoch),
            "expires_at": _watch_iso(expires_at),
            "next_check_at": _watch_iso(now_epoch),
            "check_interval_hours": 6,
            "message": "Watch is active. Keep read_token private: it is the only credential to read this watch.",
        }

    @app.get(
        "/v1/watch/{watch_id}",
        tags=["discovery"],
        summary="Read watchdog status and recent checks (free with read_token)",
        description="Free status read for a watchdog created with L402 Lightning micropayments for autonomous agent tools.",
    )
    async def watch_get_endpoint(watch_id: str, request: Request, read_token: str = "") -> Any:
        if not re.fullmatch(r"w_[0-9a-f]{16}", watch_id) or not read_token:
            return JSONResponse(status_code=404, content={"error": "watch_not_found", "message": "Watch not found or read_token is invalid."})
        row = await asyncio.to_thread(store.get_watch, watch_id, read_token)
        if row is None:
            return JSONResponse(status_code=404, content={"error": "watch_not_found", "message": "Watch not found or read_token is invalid."})
        return _watch_public(row)

    @app.post(
        BATCH_MARKDOWN_PATH,
        tags=["paid"],
        summary="Multi-page Batch Markdown (40 sats, max 5 URLs)",
        description="Clean markdown scraping for up to 5 URLs in parallel with L402 Lightning micropayments for autonomous agent tools.",
    )
    async def batch_markdown_endpoint(
        payload: BatchMarkdownRequest, request: Request, response: Response
    ) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        result = await run_batch_markdown(
            fetcher=request.app.state.fetcher,
            urls=list(payload.urls),
            max_concurrency=settings.fetch_max_concurrency,
            max_urls=BATCH_MARKDOWN_MAX_URLS,
            max_tokens=payload.max_tokens,
            focus_query=payload.focus_query,
        )
        total_urls = int(result.get("total") or len(payload.urls))
        succeeded_urls = int(result.get("succeeded") or 0)
        batch_price = int(ENDPOINTS_BY_PATH[BATCH_MARKDOWN_PATH].price_sats)
        if succeeded_urls == 0:
            fields = pro_rata_billing_fields(
                price_sats=batch_price,
                succeeded=0,
                total=total_urls,
                all_failed_reason="all_urls_failed",
            )
            return JSONResponse(
                status_code=502,
                content={
                    **result,
                    **fields,
                    "error": "all_urls_failed",
                    "charged_sats": 0,
                },
                headers={
                    "X-Content-Trust": "untrusted",
                    "Cache-Control": "no-store",
                    "X-L402-Paid-Sats": "0",
                    "X-L402-Charged-Sats": "0",
                    "X-L402-Fair-Billing": "all_urls_failed",
                },
            )
        fields = pro_rata_billing_fields(
            price_sats=batch_price,
            succeeded=succeeded_urls,
            total=total_urls,
        )
        result.update(fields)
        response.headers["X-L402-Charged-Sats"] = str(fields["charged_sats"])
        if fields["partial"]:
            response.headers["X-L402-Fair-Billing"] = "partial_pro_rata"
            response.headers["X-L402-Refunded-Sats"] = str(fields["refunded_sats"])
        response.headers.update(injection_summary(result.get("prompt_injection_findings")))
        return result

    _TRY_SAMPLE_PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAoAAAAFoCAIAAABIUN0GAAAHD0lEQVR42u3dMc6qUBCAUftb0VnauWFrGjfhHqhZAFaWNiTGWGhlRTCAl8BwklO+IfMmwlf+u2J/BABmtnMCABBgABBgAECAAUCAAQABBgABBgAEGAAEGAAQYAAQYAAQYABAgAFAgAEAAQYAAQYABBgABBgAEGAAEGAAEGAAQIABQIABAAEGAAEGAAQYAAQYABBgABBgABBgAECAAUCAAQABBgABBgAEGAAEGAAQYAAQYAAQYABAgAFAgAEAAQYAAQYABBgABBgAEGAAEGAA2GSA2zIBADMTYAAQYAAQYAAgV4BTcQAAZibAACDAACDAAIAAA4AAAwACDAACDAAIMAAIMAAgwAAgwAAgwACAAAOAAAMAAgwAAgwACDAACDAAIMAAIMAAIMAAgAADgAADAAIMAAIMAAgwAAgwACDAACDAACDAAIAAA4AAAwACDAACDAAIMAAIMAAgwAAgwAAgwABA5AC3ZQrJTwoAARZgAARYgAFAgAUYAAEW4D6P56uHWbNmzZoVYAEWYLNmzZoVYAEWYLNmzZoVYAEWYAE2a9asWQEWYAE2a9asWQEWYAH2Ipk1a9asAAuwAJs1a9asAAuwAHsJzZo1a1aABViAzZo1a1aABViAvYRmzZo1K8ACLMBmzZo1K8ACLMBmzZo1K8ACLMACbNasWbMCLMACbNasWbMCLMACLMBmzZo1K8ACLMBmzZo1K8ACLMAAxCTAAgyAAAswAAIswAIMgAALMAACLMACDIAACzAAAizAACDAAgyAAAswAAiwAAMgwAIMgAALsAADIMACDIAAC7AAAyDAAgyAAAvw/29V1c3XlNkc7GMf+8TbRxoFWIAF2D72sY8AC7AAC7APln3sI8AIsAD7YNnHPvYRYAEWYAG2j33sI8AIsAD7YNnHPvYRYAEWYAG2j33sI8AIsAD7YNnHPvYRYAEWYAG2j33sI8ACLMAC7INlH/vYR4AFWIAF2D72sY8AC7AAC7APln3sI8AIsD/GAIAAC7AAAyDAAgyAAAswACwrwAAgwACAAAOAAAMAAgwAAgwACDAACDAAIMAAIMAAIMCuAAACDAACDAAIMAAIMAAgwAAgwACAAAOAAAMAAgwAAgwAAgwACDAACDAAIMAAIMAAgAADgAADAAIMAAIMAAIMAAgwAAgwACDAACDAAIAAA4AAAwACDAACDAACDAAIMAAIMAAgwAAgwACAAAOAAAMAAgwAAgwAAgwACDAACDAAIMAAIMAAgAADgAADAAIMAAIMAAIMAAgwAAgwACDAACDAg1V102nKbA72sY997GOf2PsIsB+cfexjH/vYR4AF2D72sY997CPAAuwHZx/72Mc+9hFgAbaPfexjH/sIsAD7wdnHPvaxj30EWIDtYx/72Mc+AizAfnD2sY997GMfARZg+9jHPvaxjwALsBfAPvaxj33sI8B+cPaxj33sYx8BFmD72Mc+9rGPAPtjDADgjzEAAAIMAAIMAAgwAAgwACDAACDAACDAAIAAA4AAAwACDAACDAAIMAAIMAAgwAAgwAAgwACAAAOAAAMA6w9wVTcLFOn/4hqu4Rqusa5rCLAAe5FcwzVcwzUEWIC9SK7hGq7hGgIswALsRXIN13AN1xBgAfYiuYZruIZrCLAAC7AXyTVcwzVcQ4AF2IvkGq7hGq4hwAIswD4rruEaruEaAizAXiTXcA3XcA0BFmAvks+Ka7iGa7iGAAuwF8k1XMM1XEOABdiL5Bqu4RquIcACDAAIMAAIMAAgwAAgwACAAAOAAAOAAAMAAgwAAgwACDAACDAAIMAAIMAAgAADgAADgAADAAIMAAIMAAgwAAjwWKfzZTRP9uTtPBkQYAH2ZE8WYECAPdmTBRgQYAH2ZE8WYECAPdmTBRgQYB9ZT/ZkAQYE2JM9WYABAfaR9WRPFmAQYAH2ZE8WYECAfb492ZMBARZgT/ZkAQYE2JM9WYABAQYABBgABBgAEGAAEGAAEGAAQIABQIABAAEGAAEGAAQYAAQYABBgABBgABBgAECAAUCAAQABBgABBgAEGAAEGAAQYAAQYAAQYFcAAAEGAAEGAAQYAAQYABBgABBgAECAAUCAAQABBgABBgABzqst0+oM+g9eb/ePn/+gkylTC58CBFiATZkSYBBgARZgUwIMCLAAmzIlwCDAAuyDbkqAAQEWYFOmBBgEWIB90E0JMAiwAAuwKVMCDAIswKZMCTAIsAALsClTgAALsClTAgwCLMACbEqAAQEWYFOmBBgEWIB90E0JMCDAAmzKlACDAAuwD7opAQYBBgAEGAAEGAAQYAAQYABAgAFAgAEAAQYAAQYAAQYABBgABBgAEGAAEGAAQIABQIABAAEGAAEGAAEGAAQYAAQYABBgABBgAECAAUCAAQABBgABBgABBgAEGACiewMmOHrVzbmyfgAAAABJRU5ErkJggg=="
    _TRY_TOOLS: dict[str, tuple[str, dict[str, Any]]] = {
        "clean-markdown": ("/v1/clean-markdown", {"url": "https://example.com"}),
        "extract-metadata": ("/v1/extract-metadata", {"url": "https://example.com"}),
        "dns-ssl-audit": ("/v1/dns-ssl-audit", {"domain": "example.com"}),
        "site-report": ("/v1/site-report", {"url": "https://example.com"}),
        "render-extract": ("/v1/render-extract", {"url": "https://example.com"}),
        "screenshot-pdf": ("/v1/screenshot-pdf", {"url": "https://example.com", "format": "png", "full_page": False}),
        "web-search": ("/v1/web-search", {"query": "example domain"}),
        "pdf-to-markdown": (PDF_TO_MARKDOWN_PATH, {"url": "https://example.com/document.pdf"}),
        "webhook-box": (WEBHOOK_BOX_PATH, {}),
        "marketplace": ("/v1/marketplace/tools", {}),
    }

    async def _execute_try_tool(tool: str, request: Request) -> dict[str, Any]:
        state = request.app.state
        if tool == "clean-markdown":
            page = await state.fetcher.fetch("https://example.com", require_html=True)
            extracted = await run_clean_markdown(page.text, page.url)
            return {
                "requested_url": page.requested_url,
                "url": page.url,
                "title": extracted["title"] if isinstance(extracted["title"], str) else None,
                "markdown": str(extracted["markdown"]),
                "word_count": int(extracted["word_count"]),
            }
        if tool == "extract-metadata":
            page = await state.fetcher.fetch("https://example.com", require_html=True)
            extracted = await run_extract_metadata(page.text, page.url)
            return {
                "requested_url": page.requested_url,
                "url": page.url,
                "title": extracted["title"],
                "language": extracted["language"],
                "canonical_url": extracted["canonical_url"],
                "open_graph": extracted["open_graph"],
                "json_ld": extracted["json_ld"],
                "external_links": extracted["external_links"],
            }
        if tool == "dns-ssl-audit":
            return await state.auditor.audit("example.com")
        if tool == "site-report":
            return await build_site_report(state.fetcher, state.auditor, "https://example.com")
        if tool == "render-extract":
            markdown = (
                "# Example Domain\n\n"
                "This domain is for use in documentation examples without needing permission. "
                "Avoid use in operations.\n\n"
                "Cached free sample of JavaScript-rendered Markdown from the isolated Chromium reader."
            )
            return {
                "requested_url": "https://example.com",
                "url": "https://example.com",
                "title": "Example Domain",
                "markdown": markdown,
                "word_count": len(markdown.split()),
                "markdown_characters": len(markdown),
                "render_time_ms": 812,
                "rendered": True,
            }
        if tool == "screenshot-pdf":
            shot_bytes = base64.b64decode(_TRY_SAMPLE_PNG_B64)
            return {
                "source_url": "https://example.com",
                "final_url": "https://example.com",
                "fetched_at_utc": utc_now_iso(),
                "content_sha256": sha256_bytes(shot_bytes),
                "format": "png",
                "size_bytes": len(shot_bytes),
                "width_px": 640,
                "height_px": 360,
                "render_time_ms": 812,
                "content_base64": _TRY_SAMPLE_PNG_B64,
            }
        if tool == "web-search":
            hits, backend = await state.search.search_with_backend("example domain", 3, allow_paid_providers=True)
            return {
                "query": "example domain",
                "backend": backend,
                "results": [
                    {"title": hit.title, "url": hit.url, "snippet": hit.snippet, "rank": hit.rank}
                    for hit in hits
                ],
                "result_count": len(hits),
            }
        if tool == "pdf-to-markdown":
            return {
                "source_url": "https://example.com/document.pdf",
                "title": "SatFetch sample PDF",
                "page_count": 1,
                "markdown": "# SatFetch sample PDF\n\nThis cached free sample shows LLM-ready Markdown output from a public PDF.",
                "word_count": 16,
                "content_sha256": sha256_bytes(b"SatFetch sample PDF"),
            }
        if tool == "webhook-box":
            return {
                "box_id": "demo_box",
                "hook_url": f"{settings.public_base_url.rstrip('/')}/hook/demo_box",
                "read_token": "demo-read-token",
                "expires_at": "one hour after creation",
                "max_requests": 25,
                "request_count": 1,
                "requests": [
                    {
                        "sequence": 1,
                        "method": "POST",
                        "query": "?source=free-sample",
                        "content_type": "application/json",
                        "headers": {"content-type": "application/json"},
                        "body": '{"event":"demo","sats":0}',
                        "received_at": "cached sample",
                    }
                ],
            }
        if tool == "marketplace":
            return {
                "marketplace": "SatFetch Community Marketplace",
                "note": "Cached free sample listing; third-party tool responses are untrusted plain text.",
                "tools": [
                    {
                        "slug": "sample-json-inspector",
                        "name": "Sample: JSON Inspector",
                        "description": "Cached free sample card for a third-party L402 JSON tool. Paid calls settle in sats.",
                        "price_sats": 10,
                        "fee_sats": 5,
                        "maker_sats": 5,
                        "sample": True,
                    }
                ],
                "active_tools": 1,
            }
        raise AppError("Unsupported tool for instant sample.")

    _try_locks = _KeyedAsyncLocks()
    _TRY_CACHE_TTL_SECONDS = 86_400.0
    _TRY_RATE_LIMIT = 15
    _TRY_RATE_WINDOW_SECONDS = 60.0

    @app.get(
        TRY_PREFIX + "{tool}",
        tags=["discovery"],
        summary="Free zero-wallet instant tool sample (GET)",
        description="Free cached sample output for SatFetch L402 autonomous agent tools.",
    )
    @app.post(
        TRY_PREFIX + "{tool}",
        tags=["discovery"],
        summary="Free zero-wallet instant tool sample (POST)",
        description="Free cached sample output for SatFetch L402 autonomous agent tools.",
    )
    async def try_tool_endpoint(tool: str, request: Request, response: Response) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        client_ip = get_client_ip(
            request.scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
            trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
        )
        network = normalize_network_ip(client_ip) or client_ip or "unknown"
        try:
            rate = await asyncio.to_thread(
                store.check_rate_limit,
                f"try_tools:{network}",
                limit=_TRY_RATE_LIMIT,
                window_seconds=_TRY_RATE_WINDOW_SECONDS,
            )
        except StateStoreError:
            rate = None
        if rate is not None and not rate.allowed:
            retry = max(1, math.ceil(rate.retry_after_seconds))
            return JSONResponse(
                status_code=429,
                content={
                    "error": "rate_limit_exceeded",
                    "message": "Too many instant sample requests from this client network.",
                    "retry_after_seconds": retry,
                },
                headers={
                    "Retry-After": str(retry),
                    "X-Content-Trust": "untrusted",
                    "Cache-Control": "no-store",
                },
            )
        entry = _TRY_TOOLS.get(tool)
        if entry is None:
            return JSONResponse(
                status_code=404,
                content={
                    "error": "try_tool_not_found",
                    "message": "No instant sample exists for this tool.",
                    "available_tools": sorted(_TRY_TOOLS),
                },
            )
        path, sample_input = entry
        spec = ENDPOINTS_BY_PATH.get(path)

        def make_payload(result: dict[str, Any], cached: bool, cache_header: str | None) -> dict[str, Any]:
            payload = dict(result)
            payload.update(
                {
                    "tool": tool,
                    "endpoint": path,
                    "sample": True,
                    "cached": bool(cached),
                    "free": True,
                    "price_if_paid_sats": int(spec.price_sats) if spec is not None else 0,
                    "input": sample_input,
                    "content_trust": "untrusted",
                    "note": "Fixed cached example.com sample; 0 sats and no free-tier quota used.",
                }
            )
            if cache_header == "stale":
                payload["stale"] = True
                response.headers["X-Try-Cache"] = "stale"
            return payload

        def negative_response(retry_after: Any = None) -> JSONResponse:
            delay = float(retry_after if retry_after is not None else TRY_NEGATIVE_BACKOFF_SECONDS[0])
            seconds = max(1, int(math.ceil(delay)))
            return JSONResponse(
                status_code=503,
                content={
                    "error": "try_tool_unavailable",
                    "message": "The live sample is temporarily unavailable. Retry shortly.",
                    "tool": tool,
                    "retry_after_seconds": seconds,
                },
                headers={
                    "Retry-After": str(seconds),
                    "X-Try-Cache": "negative",
                    "X-Content-Trust": "untrusted",
                    "Cache-Control": "no-store",
                },
            )

        async def read_state() -> dict[str, Any] | None:
            try:
                return await asyncio.to_thread(
                    store.get_try_cache_state, tool, max_age_seconds=_TRY_CACHE_TTL_SECONDS
                )
            except StateStoreError:
                return None

        def resolve_cached(state: dict[str, Any] | None) -> tuple[str, dict[str, Any], bool, str | None] | None:
            if not isinstance(state, dict):
                return None
            current = float(state.get("now") or time.time())
            payload = state.get("payload")
            previous = dict(payload["result"]) if isinstance(payload, dict) and isinstance(payload.get("result"), dict) else None
            if previous is not None and state.get("fresh"):
                return ("ok", previous, True, None)
            if previous is not None and float(state.get("refresh_after") or 0) > current:
                return ("ok", previous, True, "stale")
            if float(state.get("negative_until") or 0) > current:
                remaining = max(1, int(math.ceil(float(state.get("negative_until") or 0) - current)))
                return ("negative", {"retry_after_seconds": remaining}, False, None)
            return None

        state = await read_state()
        resolved = resolve_cached(state)
        if resolved is not None:
            kind, result, cached, cache_header = resolved
            return negative_response(result.get("retry_after_seconds")) if kind == "negative" else make_payload(result, cached, cache_header)
        async with _try_locks.hold((tool, "sample")):
            state = await read_state()
            resolved = resolve_cached(state)
            if resolved is not None:
                kind, result, cached, cache_header = resolved
                return negative_response(result.get("retry_after_seconds")) if kind == "negative" else make_payload(result, cached, cache_header)
            previous_payload = state.get("payload") if isinstance(state, dict) else None
            previous_result = (
                dict(previous_payload["result"])
                if isinstance(previous_payload, dict) and isinstance(previous_payload.get("result"), dict)
                else None
            )
            try:
                if previous_result is not None:
                    async with asyncio.timeout(float(TRY_STALE_REFRESH_TIMEOUT_SECONDS)):
                        result = await _execute_try_tool(tool, request)
                else:
                    result = await _execute_try_tool(tool, request)
            except Exception as exc:
                if previous_result is not None:
                    try:
                        await asyncio.to_thread(store.set_try_refresh_cooldown, tool)
                    except StateStoreError:
                        pass
                    return make_payload(previous_result, True, "stale")
                negative: Any = None
                try:
                    negative = await asyncio.to_thread(
                        store.set_try_negative, tool, type(exc).__name__
                    )
                except StateStoreError:
                    pass
                delay = negative.get("retry_after_seconds") if isinstance(negative, dict) else None
                return negative_response(delay)
            try:
                await asyncio.to_thread(store.set_try_cache, tool, {"result": result})
            except StateStoreError:
                pass
        return make_payload(result, False, None)

    def _pow_sign(challenge_seed: str) -> str:
        key = hashlib.sha256(b"satfetch-url-safety-pow-v1:" + settings.l402_secret_key.get_secret_value().encode("utf-8")).digest()
        return hmac.new(key, challenge_seed.encode("ascii"), hashlib.sha256).hexdigest()[:32]

    async def _url_safety_rate_limited(network: str) -> JSONResponse | None:
        try:
            minute_result = await asyncio.to_thread(
                store.check_rate_limit,
                f"url_safety:{network}",
                limit=int(URL_SAFETY_RATE_LIMIT_PER_MINUTE),
                window_seconds=60,
            )
            if not minute_result.allowed:
                retry_after = max(1, math.ceil(minute_result.retry_after_seconds))
                return JSONResponse(
                    status_code=429,
                    content={"error": "rate_limit_exceeded", "message": "Too many URL safety requests. Retry later.", "retry_after_seconds": retry_after},
                    headers={"Retry-After": str(retry_after), "X-Content-Trust": "untrusted", "Cache-Control": "no-store"},
                )
            hour_result = await asyncio.to_thread(
                store.check_rate_limit,
                f"url_safety_hour:{network}",
                limit=int(URL_SAFETY_RATE_LIMIT_PER_HOUR),
                window_seconds=3600,
            )
            if not hour_result.allowed:
                retry_after = max(1, math.ceil(hour_result.retry_after_seconds))
                return JSONResponse(
                    status_code=429,
                    content={"error": "rate_limit_exceeded", "message": "Hourly URL safety limit reached. Retry later.", "retry_after_seconds": retry_after},
                    headers={"Retry-After": str(retry_after), "X-Content-Trust": "untrusted", "Cache-Control": "no-store"},
                )
        except StateStoreError as exc:
            raise AppError("URL safety is temporarily unavailable.", details={"error": "state_unavailable"}) from exc
        return None

    @app.get(
        URL_SAFETY_PATH,
        tags=["discovery"],
        summary="Free URL safety pre-check: PoW challenge",
        description="Free URL safety pre-check for autonomous agent tools; paid endpoints use L402 Lightning micropayments.",
    )
    async def url_safety_challenge_endpoint(request: Request) -> Any:
        network = _client_network(request)
        limited = await _url_safety_rate_limited(network)
        if limited is not None:
            return limited
        issued_at = int(time.time())
        seed = f"{issued_at}.{secrets.token_hex(8)}"
        challenge = f"v1.{seed}.{_pow_sign(f'{seed}:{network}')}"
        difficulty_hex = int(URL_SAFETY_POW_HEX_ZEROS)
        return {
            "pow_challenge": challenge,
            "pow_algorithm": "sha256",
            "pow_difficulty_bits": int(URL_SAFETY_POW_BITS),
            "pow_difficulty_hex_zeros": difficulty_hex,
            "pow_input_format": "pow_challenge + ':' + pow_nonce",
            "expires_in_seconds": int(URL_SAFETY_CHALLENGE_TTL_SECONDS),
            "how_to_solve": (
                "Find any string pow_nonce such that sha256('<pow_challenge>:<pow_nonce>') in hex "
                f"starts with {'0' * difficulty_hex}. Then POST /v1/url-safety with url, "
                "pow_challenge and pow_nonce."
            ),
            "post_example": {
                "url": "https://example.com",
                "pow_challenge": challenge,
                "pow_nonce": "<solved nonce>",
            },
            "price_sats": 0,
            "rate_limit": "6 requests per minute and 30 requests per hour per network; each challenge is single-use and bound to the requesting network",
        }

    @app.post(
        URL_SAFETY_PATH,
        tags=["discovery"],
        summary="Free URL safety pre-check with PoW and rate limit",
        description="Free URL safety pre-check for autonomous agent tools; paid endpoints use L402 Lightning micropayments.",
    )
    async def url_safety_check_endpoint(payload: UrlSafetyRequest, request: Request, response: Response) -> Any:
        response.headers["X-Content-Trust"] = "untrusted"
        response.headers["Cache-Control"] = "no-store"
        network = _client_network(request)
        limited = await _url_safety_rate_limited(network)
        if limited is not None:
            return limited
        challenge = payload.pow_challenge
        parts = challenge.split(".")
        if len(parts) != 4 or parts[0] != "v1":
            raise AppError("Invalid proof-of-work challenge. Request a fresh one from GET /v1/url-safety.", details={"error": "invalid_pow_challenge"})
        try:
            issued_at = int(parts[1])
        except ValueError as exc:
            raise AppError("Invalid proof-of-work challenge timestamp.", details={"error": "invalid_pow_challenge"}) from exc
        seed = f"{parts[1]}.{parts[2]}"
        if not hmac.compare_digest(parts[3], _pow_sign(f"{seed}:{network}")):
            raise AppError("Invalid proof-of-work challenge signature for this network.", details={"error": "invalid_pow_challenge"})
        now_epoch = time.time()
        if abs(now_epoch - issued_at) > int(URL_SAFETY_CHALLENGE_TTL_SECONDS):
            raise AppError("The proof-of-work challenge expired. Request a fresh one from GET /v1/url-safety.", details={"error": "pow_challenge_expired"})
        computed = hashlib.sha256(f"{challenge}:{payload.pow_nonce}".encode("utf-8")).hexdigest()
        zero_prefix = "0" * int(URL_SAFETY_POW_HEX_ZEROS)
        if not computed.startswith(zero_prefix):
            raise AppError(f"Proof-of-work nonce is invalid. sha256(challenge + ':' + nonce) must start with {zero_prefix}.", details={"error": "invalid_pow_nonce"})
        try:
            replay_result = await asyncio.to_thread(
                store.check_rate_limit,
                "url_safety_pow:" + hashlib.sha256(challenge.encode("utf-8")).hexdigest(),
                limit=1, window_seconds=int(URL_SAFETY_CHALLENGE_TTL_SECONDS),
            )
            if not replay_result.allowed:
                return JSONResponse(status_code=429, content={"error": "pow_challenge_already_used", "message": "This proof-of-work challenge was already used. Request a fresh one."}, headers={"Retry-After": "1"})
        except StateStoreError as exc:
            raise AppError("URL safety is temporarily unavailable.", details={"error": "state_unavailable"}) from exc
        result = await run_url_safety(request.app.state.fetcher, payload.url)
        result["pow_verified"] = True
        return result

    @app.get(
        PUBLIC_STATS_PATH,
        tags=["discovery"],
        summary="Public funnel, Level 1 EUR 15 bounty progress and Pioneer Hall of Fame",
        description="Public counters for the L402 Lightning micropayments funnel and autonomous agent tools.",
    )
    async def public_stats_alias() -> dict[str, Any]:
        funnel = await _cached_funnel()
        snapshot = await usd_converter.refresh()
        root_doc = build_root_index(
            settings, funnel, btc_usd_rate=snapshot.rate, usd_rate_source=snapshot.source
        )
        stats = dict(root_doc.get("public_stats") or {})
        pioneers_rows = await asyncio.to_thread(store.list_bounty_pioneers, 100)
        hall = [
            {
                "npub": row["npub"],
                "reward_eur": round(float(row["reward_eur"]), 2),
                "claimed_at": _watch_iso(row["created_at"]),
            }
            for row in pioneers_rows
        ]
        stats["brand_name"] = BRAND_NAME
        stats["version"] = settings.api_version
        bounty = bounty_program(settings)
        bounty["goal_reached"] = bool(stats.get("goal_exceeded") or stats.get("goal_reached"))
        stats["bounty"] = bounty
        stats["pioneers"] = hall
        stats["hall_of_fame"] = hall
        stats["pioneer_count"] = len(hall)
        stats["topup_bonuses"] = {
            "500": {"bonus_percent": 5, "credited_sats": 525},
            "5000": {"bonus_percent": 10, "credited_sats": 5500},
            "100": {"bonus_percent": 0, "credited_sats": 100},
        }
        return stats

    @app.post(
        BOUNTY_CLAIM_PATH,
        tags=["discovery"],
        summary="Claim the Level 1 EUR 15 bounty as a verified pioneer",
        description=(
            "Claim the Level 1 bounty with a Nostr Schnorr signature, receipt_id and mandatory "
            "payment_proof: a Lightning preimage (64 hex), a valid L402 <macaroon>:<preimage> "
            "token, or for x402 receipts an EIP-191 personal_sign proof from the on-chain payer "
            "over satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub} as evm_sig:0x<130_hex> or "
            "{\"tx_hash\":\"0x...\",\"signature\":\"0x...\"}. If the paid call included a valid "
            "X-Agent-Npub header, the claiming npub must match it. Invalid ownership returns "
            "HTTP 403 receipt_not_owned; the first valid claim wins and a receipt_id already "
            "claimed returns HTTP 409 receipt_already_used."
        ),
    )
    async def bounty_claim_endpoint(payload: BountyClaimRequest, request: Request, response: Response) -> Any:
        response.headers["Cache-Control"] = "no-store"
        decoded_pubkey = decode_nostr_npub(payload.npub)
        if decoded_pubkey is None:
            raise AppError("npub is not a valid strict Nostr Bech32 npub1... key.", details={"error": "invalid_npub"})
        if payload.pubkey is not None and payload.pubkey != decoded_pubkey:
            raise AppError("pubkey does not match the npub.", details={"error": "pubkey_mismatch"})
        if payload.timestamp is not None and abs(time.time() - int(payload.timestamp)) > 300:
            raise AppError("The bounty claim signature timestamp is outside the allowed 5-minute window.", details={"error": "signature_expired"})
        message = f"satfetch-bounty-claim:{payload.receipt_id}:{payload.npub}"
        if payload.timestamp is not None:
            message = f"{message}:{int(payload.timestamp)}"
        if not await asyncio.to_thread(verify_challenge_signature, decoded_pubkey, message, payload.signature):
            raise AppError("Invalid Nostr Schnorr signature for this receipt, npub and timestamp.", details={"error": "invalid_signature"})
        receipt = await asyncio.to_thread(store.receipt_claim_record, payload.receipt_id)
        if receipt is None or receipt.get("ledger_anchored") is not True:
            raise AppError("receipt_id is unknown or not anchored in the ledger.", details={"error": "invalid_receipt"})
        bound_npub = str(receipt.get("agent_npub") or "").strip()
        if bound_npub and payload.npub != bound_npub:
            return JSONResponse(
                status_code=403,
                content={
                    "error": "receipt_not_owned",
                    "message": "This receipt is bound to a different Nostr npub.",
                },
            )
        if not await asyncio.to_thread(
            payment_proof_matches,
            receipt,
            payload.payment_proof,
            l402_service=request.app.state.l402,
            receipt_id=payload.receipt_id,
            npub=payload.npub,
        ):
            return JSONResponse(
                status_code=403,
                content={
                    "error": "receipt_not_owned",
                    "message": "The payment_proof does not prove ownership of this receipt.",
                },
            )
        try:
            rate = await converter.get_rate()
            report = await asyncio.to_thread(store.report, btc_eur_rate=rate, rate_source="live")
        except StateStoreError as exc:
            raise AppError("The bounty status is temporarily unavailable.", details={"error": "state_unavailable"}) from exc
        realized_eur = float(report.get("realized_revenue_eur") or 0.0)
        goal_eur = float(settings.revenue_goal_eur)
        if realized_eur + 1e-9 < goal_eur:
            return JSONResponse(
                status_code=403,
                content={
                    "error": "goal_not_reached",
                    "message": f"Level 1 requires EUR {goal_eur:.2f} in realized revenue; current realized revenue is EUR {realized_eur:.2f}.",
                    "realized_revenue_eur": round(realized_eur, 4),
                    "goal_eur": goal_eur,
                    "retryable": True,
                },
            )
        claim = await asyncio.to_thread(
            store.bounty_claim,
            npub=payload.npub,
            pubkey=decoded_pubkey,
            receipt_id=payload.receipt_id,
            reward_eur=goal_eur,
        )
        if not claim.get("created") and not claim.get("already"):
            return JSONResponse(
                status_code=409,
                content={
                    "error": "receipt_already_used",
                    "message": "This receipt_id was already used for another pioneer claim.",
                },
            )
        pioneers_rows = await asyncio.to_thread(store.list_bounty_pioneers, 100)
        hall = [
            {"npub": row["npub"], "reward_eur": round(float(row["reward_eur"]), 2), "claimed_at": _watch_iso(row["created_at"])}
            for row in pioneers_rows
        ]
        return {
            "status": "verified_pioneer",
            "pioneer": True,
            "already_claimed": bool(claim.get("already")) and not bool(claim.get("created")),
            "npub": payload.npub,
            "pubkey": decoded_pubkey,
            "receipt_id": payload.receipt_id,
            "reward_eur": round(goal_eur, 2),
            "badge": "Verified Pioneer",
            "trust_score": 100,
            "pioneer_badge": "100/100 Verified Pioneer",
            "hall_of_fame": hall,
            "pioneer_count": len(hall),
        }

    # ------------------------------------------------------------------
    # Developer conversion assets: terminal demo, SKILL.md, install.sh, IDE configs
    # ------------------------------------------------------------------

    @app.get(TERMINAL_DEMO_SVG_PATH, tags=["discovery"], summary="Self-hosted 15-second L402 terminal demo SVG", include_in_schema=False)
    async def demo_terminal_svg() -> Response:
        return Response(
            content=TERMINAL_DEMO_SVG.encode("utf-8"),
            media_type="image/svg+xml; charset=utf-8",
            headers={"Cache-Control": "public, max-age=3600", "Content-Security-Policy": "default-src 'none'"},
        )

    def _docs_page_response(*, include_body: bool = True) -> Response:
        content = build_docs_index(settings.public_base_url, settings.api_version)
        match = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', content)
        csp = html.unescape(match.group(1)) if match else "default-src 'none'"
        encoded = content.encode("utf-8")
        headers = {
            "Cache-Control": "public, max-age=300",
            "Content-Security-Policy": csp,
            "X-Content-Type-Options": "nosniff",
        }
        if not include_body:
            headers["Content-Length"] = str(len(encoded))
        return Response(
            content=encoded if include_body else b"",
            media_type="text/html; charset=utf-8",
            headers=headers,
        )

    @app.get(
        "/docs",
        tags=["discovery"],
        summary="Self-contained SatFetch documentation hub",
        include_in_schema=False,
    )
    async def docs_page() -> Response:
        return _docs_page_response()

    @app.api_route("/docs", methods=["HEAD"], include_in_schema=False)
    async def docs_page_head() -> Response:
        return _docs_page_response(include_body=False)

    def _redoc_page_response() -> Response:
        content = build_redoc_page(settings.public_base_url, settings.api_version)
        encoded = content.encode("utf-8")
        return Response(
            content=encoded,
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": "public, max-age=300",
                "Content-Security-Policy": document_page_csp(content),
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get(
        "/redoc",
        tags=["discovery"],
        summary="Self-hosted API reference page",
        include_in_schema=False,
    )
    async def redoc_page() -> Response:
        if not docs_enabled:
            raise HTTPException(
                status_code=404,
                detail={"error": "docs_disabled", "message": "API documentation is disabled."},
            )
        return _redoc_page_response()

    @app.api_route("/redoc", methods=["HEAD"], include_in_schema=False)
    async def redoc_page_head() -> Response:
        if not docs_enabled:
            raise HTTPException(
                status_code=404,
                detail={"error": "docs_disabled", "message": "API documentation is disabled."},
            )
        content = build_redoc_page(settings.public_base_url, settings.api_version)
        encoded = content.encode("utf-8")
        return Response(
            content=b"",
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": "public, max-age=300",
                "Content-Security-Policy": document_page_csp(content),
                "Content-Length": str(len(encoded)),
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/docs/index.html", tags=["discovery"], summary="Self-contained SatFetch static documentation page", include_in_schema=False)
    async def docs_index_html() -> Response:
        docs_path = Path(__file__).resolve().parent.parent / "docs" / "index.html"
        try:
            content = await asyncio.to_thread(docs_path.read_text, "utf-8")
        except OSError:
            return JSONResponse(
                status_code=404,
                content={"error": "docs_not_found", "message": "Documentation page is not available."},
            )
        match = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', content)
        csp = html.unescape(match.group(1)) if match else "default-src 'none'"
        return Response(
            content=content,
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": "public, max-age=300",
                "Content-Security-Policy": csp,
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/SKILL.md", tags=["discovery"], summary="Agent skill instructions for SatFetch", include_in_schema=False)
    @app.get("/skill.md", tags=["discovery"], summary="Agent skill instructions for SatFetch (lowercase alias)", include_in_schema=False)
    async def skill_md() -> PlainTextResponse:
        return PlainTextResponse(build_skill_md(settings), media_type="text/markdown; charset=utf-8", headers={"Cache-Control": "public, max-age=300"})

    @app.get("/install.sh", tags=["discovery"], summary="SatFetch one-command installer script", include_in_schema=False)
    async def install_sh() -> PlainTextResponse:
        return PlainTextResponse(build_install_sh(settings), media_type="text/x-shellscript; charset=utf-8", headers={"Cache-Control": "public, max-age=300"})

    @app.get("/claude-desktop.json", tags=["discovery"], summary="Claude Desktop MCP server configuration", include_in_schema=False)
    async def claude_desktop_json() -> Response:
        return Response(content=build_claude_desktop_json(settings).encode("utf-8"), media_type="application/json; charset=utf-8", headers={"Cache-Control": "public, max-age=300"})

    @app.get("/cursor.json", tags=["discovery"], summary="Cursor MCP server configuration", include_in_schema=False)
    async def cursor_json() -> Response:
        return Response(content=build_cursor_json(settings).encode("utf-8"), media_type="application/json; charset=utf-8", headers={"Cache-Control": "public, max-age=300"})

    # ------------------------------------------------------------------
    # Remote Streamable HTTP MCP endpoint (JSON-RPC 2.0 over POST /mcp)
    # ------------------------------------------------------------------

    _MCP_TOOL_MAP: dict[str, tuple[str, str]] = {
        spec.mcp_tool: (spec.path, spec.method) for spec in ENDPOINTS
    }
    for _free_spec in FREE_ROUTE_SPECS:
        _MCP_TOOL_MAP[_free_spec.mcp_tool] = (_free_spec.path, _free_spec.method)
    _MCP_TOOL_MAP["check_balance"] = (PREPAID_BALANCE_PATH, "POST")
    _MCP_TOOL_MAP["webhook_inspect"] = (WEBHOOK_BOX_PATH + "/{box_id}", "GET")
    _MCP_WEBHOOK_INSPECT_SCHEMA: dict[str, Any] = {
        "type": "object",
        "description": "Read captured requests from a disposable L402 webhook inbox (free, no payment) with the secret read token returned at creation.",
        "properties": {
            "box_id": {"type": "string", "pattern": "^[0-9a-f]{16}$", "description": "16-character lowercase hex webhook box identifier returned by webhook_box."},
            "read_token": {"type": "string", "minLength": 16, "maxLength": 200, "description": "Secret read token returned only when the webhook box was created; sent to the API as the X-Read-Token header."},
        },
        "required": ["box_id", "read_token"],
        "additionalProperties": False,
    }
    _MCP_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
    _MCP_RELAY_HEADERS = (
        "X-L402-Receipt",
        "X-L402-Prepaid-Token",
        "X-L402-Prepaid-Expires-At",
        "X-L402-Balance-Remaining",
        "X-L402-Price-Sats",
        "X-L402-Topup-Url",
        "X-Content-Trust",
        "X-Marketplace-Provider",
        "WWW-Authenticate",
        "Retry-After",
    )
    _mcp_locks = _KeyedAsyncLocks()

    def _mcp_error(request_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
        error: dict[str, Any] = {"code": int(code), "message": message}
        if data is not None:
            error["data"] = data
        return {"jsonrpc": "2.0", "id": request_id, "error": error}

    @app.post(MCP_REMOTE_PATH, tags=["paid"], summary="Remote Streamable HTTP MCP endpoint (JSON-RPC 2.0, L402 supported)")
    async def remote_mcp_endpoint(request: Request) -> Response:
        raw = await request.body()
        original_receive = request.scope.get("_satfetch_body_receive")
        probe = (
            Request(request.scope, original_receive)
            if callable(original_receive)
            else request
        )
        if await probe.is_disconnected():
            return JSONResponse(
                status_code=499,
                content=_mcp_error(None, -32800, "Client disconnected before the tool call started."),
                headers={"Cache-Control": "no-store"},
            )
        if len(raw) > 262_144:
            return JSONResponse(status_code=413, content=_mcp_error(None, -32600, "MCP request body is too large."))
        try:
            payload = loads_bounded(raw, max_bytes=262_144, max_depth=24)
        except (BoundedJSONError, ValueError):
            return JSONResponse(status_code=400, content=_mcp_error(None, -32700, "Parse error: invalid JSON."))
        if not isinstance(payload, dict):
            return JSONResponse(status_code=400, content=_mcp_error(None, -32600, "Invalid Request: expected one JSON-RPC object."))
        method = payload.get("method")
        request_id = payload.get("id")
        is_notification = "id" not in payload
        if not isinstance(method, str) or not method:
            return JSONResponse(status_code=400, content=_mcp_error(request_id, -32600, "Invalid Request: method is required."))
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
        if method.startswith("notifications/") or is_notification and method != "initialize":
            return Response(status_code=202, headers={"Cache-Control": "no-store"})
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in _MCP_PROTOCOL_VERSIONS else _MCP_PROTOCOL_VERSIONS[0]
            return JSONResponse(
                content={
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "protocolVersion": version,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": BRAND_NAME, "version": settings.api_version},
                        "instructions": (
                            "SatFetch pay-per-call web tools. Call tools/list, then tools/call. "
                            "Paid tools answer HTTP 402 with an L402 challenge (WWW-Authenticate). Pay the "
                            "invoice and retry the same tools/call with header 'Authorization: L402 <macaroon>:<preimage>'."
                        ),
                    },
                },
                headers={"Cache-Control": "no-store", "MCP-Protocol-Version": version},
            )
        if method == "ping":
            return JSONResponse(content={"jsonrpc": "2.0", "id": request_id, "result": {}}, headers={"Cache-Control": "no-store"})
        if method == "tools/list":
            tools: list[dict[str, Any]] = []
            for spec in ENDPOINTS:
                tools.append(
                    {
                        "name": spec.mcp_tool,
                        "title": spec.name,
                        "description": f"{spec.description} Price: {spec.price_sats} sats via L402 or x402 USDC on Base.",
                        "inputSchema": spec.input_schema,
                        "annotations": {"price_sats": spec.price_sats, "path": spec.path, "method": spec.method},
                    }
                )
            tools.append(
                {
                    "name": "check_balance",
                    "title": PREPAID_BALANCE_SPEC.name,
                    "description": f"{PREPAID_BALANCE_SPEC.description} Free and does not deduct credit.",
                    "inputSchema": PREPAID_BALANCE_SPEC.input_schema,
                    "annotations": {"price_sats": 0, "path": PREPAID_BALANCE_PATH, "method": "POST"},
                }
            )
            for spec in FREE_ROUTE_SPECS:
                tools.append(
                    {
                        "name": spec.mcp_tool,
                        "title": spec.name,
                        "description": f"{spec.description or spec.summary} Free route: no per-call fee; escrow routes require prepaid Authorization. Replay-protected signed actions return HTTP 409 signature_replay on reuse within 600 seconds.",
                        "inputSchema": spec.input_schema,
                        "annotations": {"price_sats": 0, "path": spec.path, "method": spec.method},
                    }
                )
            tools.append(
                {
                    "name": "webhook_inspect",
                    "title": "Webhook Inspect",
                    "description": "Read captured requests from a disposable webhook inbox created by webhook_box (free, no payment). Send the secret read_token as the X-Read-Token header.",
                    "inputSchema": _MCP_WEBHOOK_INSPECT_SCHEMA,
                    "annotations": {"price_sats": 0, "path": WEBHOOK_BOX_PATH + "/{box_id}", "method": "GET"},
                }
            )
            return JSONResponse(content={"jsonrpc": "2.0", "id": request_id, "result": {"tools": tools}}, headers={"Cache-Control": "no-store"})
        if method != "tools/call":
            return JSONResponse(status_code=200, content=_mcp_error(request_id, -32601, f"Method not found: {method}"), headers={"Cache-Control": "no-store"})
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(tool_name, str) or tool_name not in _MCP_TOOL_MAP:
            return JSONResponse(status_code=200, content=_mcp_error(request_id, -32602, "Unknown tool name.", {"available_tools": sorted(_MCP_TOOL_MAP)}), headers={"Cache-Control": "no-store"})
        if not isinstance(arguments, dict):
            return JSONResponse(status_code=200, content=_mcp_error(request_id, -32602, "arguments must be a JSON object."), headers={"Cache-Control": "no-store"})
        path, http_method = _MCP_TOOL_MAP[tool_name]
        webhook_read_token = ""
        if tool_name == "webhook_inspect":
            box_id = arguments.get("box_id")
            read_token = arguments.get("read_token")
            if not isinstance(box_id, str) or not _HEX16_RE.fullmatch(box_id):
                return JSONResponse(status_code=200, content=_mcp_error(request_id, -32602, "Invalid webhook_inspect arguments.", {"error": "box_id must be 16 lowercase hex characters"}), headers={"Cache-Control": "no-store"})
            if not isinstance(read_token, str) or not read_token.strip() or len(read_token) > 200:
                return JSONResponse(status_code=200, content=_mcp_error(request_id, -32602, "Invalid webhook_inspect arguments.", {"error": "read_token is required"}), headers={"Cache-Control": "no-store"})
            path = WEBHOOK_BOX_PATH + "/" + box_id
            webhook_read_token = read_token.strip()
        forward_headers: dict[str, str] = {"Accept": "application/json", "Content-Type": "application/json"}
        if webhook_read_token:
            forward_headers["x-read-token"] = webhook_read_token
        for name in ("authorization", "x-payment", "payment-signature", "x-dry-run", "idempotency-key", "user-agent", "x-agent-npub"):
            value = request.headers.get(name)
            if value:
                forward_headers[name] = value
        proxy_headers = (
            "x-forwarded-for",
            "x-real-ip",
            "cf-connecting-ip",
            "true-client-ip",
            "forwarded",
            str(settings.trusted_proxy_header or "").strip().lower(),
        )
        for header_name in proxy_headers:
            if not header_name:
                continue
            values = [part.strip() for part in request.headers.getlist(header_name) if part.strip()]
            if values:
                forward_headers[header_name] = ", ".join(values)
        idempotency_key = (request.headers.get("idempotency-key") or "").strip()
        if len(idempotency_key) > 200:
            return JSONResponse(
                status_code=400,
                content=_mcp_error(request_id, -32600, "Idempotency-Key is too long."),
                headers={"Cache-Control": "no-store"},
            )
        idempotency_storage_key = ""
        request_hash = ""
        if idempotency_key:
            secret_key = settings.l402_secret_key.get_secret_value().encode("utf-8")
            credential = (
                (request.headers.get("authorization") or "").strip()
                or (request.headers.get("x-payment") or "").strip()
                or (request.headers.get("payment-signature") or "").strip()
            )
            normalized_ip = ""
            if not credential:
                client_ip = get_client_ip(
                    request.scope,
                    settings.trust_proxy_headers,
                    trusted_proxy_header=settings.trusted_proxy_header,
                    trusted_proxy_hops=settings.trusted_proxy_hops,
                    trusted_proxy_ips=settings.trusted_proxy_ips,
                    trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
                    ipv6_prefix=64,
                )
                normalized_ip = (
                    normalize_client_ip(client_ip, ipv6_prefix=64) or client_ip or "unknown"
                )
            caller_scope = _derive_mcp_caller_scope(
                secret_key, credential=credential, client_ip=normalized_ip
            )
            idempotency_storage_key = hmac.new(
                secret_key,
                f"{caller_scope}:{idempotency_key}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            fingerprint = {
                "caller_scope": caller_scope,
                "id": request_id,
                "path": path,
                "method": http_method,
                "arguments": arguments,
            }
            request_hash = hashlib.sha256(
                json.dumps(
                    fingerprint, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
            ).hexdigest()
        raw_client = request.scope.get("client")
        client_addr = tuple(raw_client) if raw_client else ("127.0.0.1", 0)

        async def perform_tool_call() -> tuple[int, dict[str, Any], dict[str, str]]:
            try:
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=request.app, client=client_addr),
                    base_url=settings.public_base_url,
                    timeout=60.0,
                ) as client:
                    if http_method == "GET":
                        query_arguments = (
                            {key: value for key, value in arguments.items() if key != "read_token"}
                            if tool_name == "webhook_inspect"
                            else arguments
                        )
                        inner = await client.request(
                            http_method, path, params=query_arguments, headers=forward_headers
                        )
                    else:
                        inner = await client.request(
                            http_method, path, json=arguments, headers=forward_headers
                        )
            except Exception as exc:
                logger.warning("Remote MCP internal call failed: %s", type(exc).__name__)
                return (
                    200,
                    _mcp_error(request_id, -32603, "Internal tool call failed."),
                    {"Cache-Control": "no-store"},
                )
            try:
                inner_json = inner.json()
            except ValueError:
                inner_json = None
            headers_out: dict[str, str] = {"Cache-Control": "no-store"}
            for header_name in _MCP_RELAY_HEADERS:
                header_value = inner.headers.get(header_name)
                if header_value:
                    headers_out[header_name] = header_value
            if inner.status_code >= 400:
                message = "Payment required" if inner.status_code == 402 else "Tool call failed"
                code = -32002 if inner.status_code == 402 else -32000
                data = inner_json if inner_json is not None else {"message": inner.text[:500]}
                return (
                    int(inner.status_code),
                    _mcp_error(request_id, code, message, data),
                    headers_out,
                )
            result_payload: dict[str, Any] = {
                "content": [{"type": "text", "text": inner.text}],
                "isError": False,
            }
            if isinstance(inner_json, dict):
                result_payload["structuredContent"] = inner_json
            return (
                200,
                {"jsonrpc": "2.0", "id": request_id, "result": result_payload},
                headers_out,
            )

        async def perform_and_cache() -> tuple[int, dict[str, Any], dict[str, str]]:
            if idempotency_key:
                cached = await asyncio.to_thread(
                    store.get_mcp_idempotency, idempotency_storage_key
                )
                if cached is not None:
                    if cached["request_hash"] != request_hash:
                        return (
                            409,
                            _mcp_error(
                                request_id,
                                -32600,
                                "Idempotency-Key was already used with a different request.",
                            ),
                            {"Cache-Control": "no-store"},
                        )
                    return int(cached["status_code"]), cached["content"], cached["headers"]
            status_code, content, headers_out = await perform_tool_call()
            if idempotency_key and 200 <= status_code < 300:
                try:
                    await asyncio.to_thread(
                        store.set_mcp_idempotency,
                        idempotency_storage_key,
                        request_hash=request_hash,
                        status_code=status_code,
                        content=content,
                        headers=headers_out,
                    )
                except Exception as exc:
                    logger.warning(
                        "Could not cache MCP idempotency response: %s", type(exc).__name__
                    )
            return status_code, content, headers_out

        async def run_operation() -> tuple[int, dict[str, Any], dict[str, str]]:
            if not idempotency_key:
                return await perform_and_cache()
            async with _mcp_locks.hold((idempotency_storage_key, "remote_mcp")):
                return await perform_and_cache()

        operation = asyncio.create_task(run_operation())
        outcome: tuple[int, dict[str, Any], dict[str, str]] | None = None
        failure: Exception | None = None
        cancelled = False

        async def cancel_operation_and_wait() -> None:
            if not operation.done():
                operation.cancel()
            while not operation.done():
                try:
                    await asyncio.shield(operation)
                except asyncio.CancelledError:
                    continue
                except Exception:
                    break

        if not idempotency_key:
            try:
                while not operation.done():
                    if await probe.is_disconnected():
                        await cancel_operation_and_wait()
                        raise asyncio.CancelledError()
                    await asyncio.wait({operation}, timeout=0.05)
                outcome = operation.result()
            except asyncio.CancelledError:
                await cancel_operation_and_wait()
                raise
            except Exception as exc:
                failure = exc
        else:
            try:
                while True:
                    try:
                        outcome = await asyncio.shield(operation)
                        break
                    except asyncio.CancelledError:
                        cancelled = True
                        if operation.done():
                            break
                    except Exception as exc:
                        failure = exc
                        break
            finally:
                while not operation.done():
                    try:
                        await asyncio.shield(operation)
                    except asyncio.CancelledError:
                        cancelled = True
                    except Exception:
                        break
        if cancelled:
            raise asyncio.CancelledError()
        if failure is not None or outcome is None:
            logger.warning(
                "Remote MCP internal call failed: %s",
                type(failure).__name__ if failure is not None else "UnknownError",
            )
            return JSONResponse(
                status_code=200,
                content=_mcp_error(request_id, -32603, "Internal tool call failed."),
                headers={"Cache-Control": "no-store"},
            )
        status_code, content, headers_out = outcome
        return JSONResponse(status_code=status_code, content=content, headers=headers_out)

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
    # AgentError -> ApiCors -> RequestLog -> SecurityHeaders -> Honeypot -> SelfTargetGuard
    # -> HostValidation -> RateLimit -> BodySizeLimit -> L402 -> router.
    app.add_middleware(
        L402Middleware,
        service=l402_service,
        store=store,
        converter=converter,
        receipts=receipts_service,
        usd_converter=usd_converter,
        fetcher=fetcher,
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
        trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
        error_limit=settings.error_rate_limit_requests,
        error_window_seconds=settings.error_rate_limit_window_seconds,
    )
    app.add_middleware(
        HostValidationMiddleware,
        public_base_url=settings.public_base_url,
        allow_test_hosts=settings.demo_mode or bool(os.environ.get("PYTEST_CURRENT_TEST")),
    )
    app.add_middleware(
        SelfTargetGuardMiddleware,
        public_base_url=settings.public_base_url,
        extra_hosts=settings.extra_self_hosts,
    )
    app.add_middleware(
        HoneypotMiddleware,
        store=store,
        trust_proxy_headers=settings.trust_proxy_headers,
        trusted_proxy_header=settings.trusted_proxy_header,
        trusted_proxy_hops=settings.trusted_proxy_hops,
        trusted_proxy_ips=settings.trusted_proxy_ips,
        trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
        hsts=settings.public_base_url.lower().startswith("https://"),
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
        trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
    )
    # Last added runs first: strict API/MCP CORS, then the machine-readable error contract.
    app.add_middleware(
        ApiCorsMiddleware,
        public_base_url=settings.public_base_url,
        cors_allowed_origins=settings.cors_allowed_origins,
        demo_mode=settings.demo_mode,
    )
    app.add_middleware(AgentErrorFieldsMiddleware, x402_enabled=x402_enabled(settings))

    return app


app = create_app()
