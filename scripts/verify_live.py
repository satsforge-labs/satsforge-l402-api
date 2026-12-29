#!/usr/bin/env python3
"""Verify a live or local SatFetch L402 deployment.

Usage:
    python scripts/verify_live.py --base-url https://satsforge.tail55ceab.ts.net
    python scripts/verify_live.py --base-url http://127.0.0.1:8000

The script is read-only and uses public discovery routes plus free sample and
unauthenticated paid probes. It exits with status 1 when any check fails.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import APP_VERSION as EXPECTED_VERSION

WEAPON_ORDER = (
    "/v1/render-extract",
    "/v1/dns-ssl-audit",
    "/v1/pipeline",
    "/v1/watch",
    "/v1/batch-markdown",
    "/v1/report/share",
)
NEW_PATHS = (
    "/v1/pdf-to-markdown",
    "/v1/site-report",
    "/v1/screenshot-pdf",
    "/v1/webhook-box",
    "/v1/fix-lookup",
    "/v1/fix-contribute",
    "/v1/agent-reputation",
    "/v1/vault/put",
    "/v1/vault/get",
    "/v1/vault/delete",
    "/v1/escrow/create",
    "/v1/escrow/submit",
    "/v1/escrow/verify",
    "/v1/structured-extract",
    "/v1/diff",
    "/v1/diff-monitor",
    "/v1/llms-audit",
    "/v1/verify-receipt",
    "/app",
)
PAID_402_PROBES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("/v1/render-extract", {"url": "https://example.com"}),
    ("/v1/site-report", {"url": "https://example.com"}),
    ("/v1/screenshot-pdf", {"url": "https://example.com", "format": "png", "full_page": False}),
    ("/v1/structured-extract", {"url": "https://example.com", "schema": {"title": "string"}}),
    ("/v1/diff", {"url": "https://example.com", "baseline_markdown": "# Old", "ignore_noise": True}),
    ("/v1/diff-monitor", {"url": "https://example.com", "previous_markdown": "# Old"}),
    ("/v1/llms-audit", {"url": "https://example.com", "share": False}),
    ("/v1/clean-markdown", {"url": "https://example.com", "schema": {"title": "string"}}),
)
FORBIDDEN_PAGE_TOKENS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(")
REQUIRED_SECURITY_HEADERS = (
    "content-security-policy",
    "x-content-type-options",
    "cache-control",
)


class CheckFailure(RuntimeError):
    pass


class Client:
    def __init__(self, base_url: str, timeout: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.opener = urllib.request.build_opener()
        self.opener.addheaders = [("User-Agent", f"SatFetch-VerifyLive/{EXPECTED_VERSION}")]

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        accept: str = "application/json",
        json_body: Any | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        url = f"{self.base_url}{path}" if path.startswith("/") else path
        headers = {"Accept": accept}
        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                response_headers = {key.lower(): value for key, value in response.headers.items()}
                return int(response.status), response_headers, response.read()
        except urllib.error.HTTPError as exc:
            response_headers = {key.lower(): value for key, value in exc.headers.items()}
            return int(exc.code), response_headers, exc.read()

    def post_json(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        return self.request(path, method="POST", json_body=payload)

    def json(self, path: str) -> Any:
        status, _headers, body = self.request(path)
        if status != 200:
            raise CheckFailure(f"GET {path} returned HTTP {status}")
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CheckFailure(f"GET {path} did not return valid JSON") from exc

    def text(self, path: str, *, accept: str = "text/plain") -> tuple[str, dict[str, str]]:
        status, headers, body = self.request(path, accept=accept)
        if status != 200:
            raise CheckFailure(f"GET {path} returned HTTP {status}")
        return body.decode("utf-8", errors="replace"), headers


def check_health(client: Client) -> dict[str, Any]:
    health = client.json("/healthz")
    alias = client.json("/health")
    if alias.get("version") != health.get("version") or alias.get("status") != health.get("status"):
        raise CheckFailure("/health is not an alias of /healthz")
    if health.get("status") != "ok":
        raise CheckFailure("/healthz status is not ok")
    if health.get("version") != EXPECTED_VERSION:
        raise CheckFailure(f"/healthz version is {health.get('version')!r}, expected {EXPECTED_VERSION}")
    manifest_hash = health.get("manifest_sha256")
    if not isinstance(manifest_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_hash):
        raise CheckFailure("/healthz manifest_sha256 is missing or not 64 hex characters")
    components = health.get("components") or {}
    for name in ("api", "integrity", "sqlite", "renderer_reachable"):
        if name not in components:
            raise CheckFailure(f"/healthz components missing {name}")
    if not components.get("integrity"):
        raise CheckFailure("/healthz reports integrity=false")
    if not health.get("zero_payload_logging") or not health.get("public_web_only"):
        raise CheckFailure("/healthz security posture fields are missing")
    if "post_quantum_security_posture" not in health:
        raise CheckFailure("/healthz post_quantum_security_posture is missing")
    return health


def check_openapi(client: Client) -> dict[str, Any]:
    schema = client.json("/openapi.json")
    if schema.get("info", {}).get("version") != EXPECTED_VERSION:
        raise CheckFailure("OpenAPI info.version is not " + EXPECTED_VERSION)
    paths = schema.get("paths", {})
    for path in NEW_PATHS:
        if path not in paths:
            raise CheckFailure(f"OpenAPI is missing {path}")
    for path in WEAPON_ORDER[:6]:
        operation = paths.get(path, {}).get("post", {})
        text = f"{operation.get('summary', '')} {operation.get('description', '')}".lower()
        if "l402" not in text:
            raise CheckFailure(f"OpenAPI operation {path} does not mention L402")
    return schema


def check_discovery(client: Client) -> None:
    llms, _headers = client.text("/llms.txt")
    llms_lower = llms.lower()
    for needle in (
        "site-report",
        "screenshot-pdf",
        "pdf-to-markdown",
        "webhook-box",
        "dns-ssl-audit",
        "uvx satsforge-mcp",
        "/v1/diff",
        "max_tokens",
        "focus_query",
        "observation_attestation",
    ):
        if needle not in llms_lower:
            raise CheckFailure(f"/llms.txt is missing {needle}")
    if llms_lower.index("site-report") > llms_lower.index("clean-markdown"):
        raise CheckFailure("/llms.txt does not list the strongest tools first")

    l402 = client.json("/.well-known/l402.json")
    strongest = [item.get("path") for item in l402.get("strongest_tools", [])]
    if strongest[:6] != list(WEAPON_ORDER):
        raise CheckFailure(f"/.well-known/l402.json strongest_tools order is {strongest!r}")
    if not l402.get("free_routes"):
        raise CheckFailure("/.well-known/l402.json is missing free_routes")

    card = client.json("/.well-known/agent.json")
    alias = client.json("/.well-known/agent-card.json")
    if card != alias:
        raise CheckFailure("/.well-known/agent-card.json is not a mirror of /agent.json")
    skill_ids = {skill.get("id") for skill in card.get("skills", [])}
    if "site_report" not in skill_ids or "screenshot_pdf" not in skill_ids:
        raise CheckFailure("A2A Agent Card is missing new skills")

    mcp = client.json("/.well-known/mcp.json")
    server = mcp.get("server", {})
    if server.get("command") != "uvx" or server.get("args") != ["satsforge-mcp"]:
        raise CheckFailure("MCP manifest primary command is not uvx satsforge-mcp")
    tool_names = {tool.get("name") for tool in mcp.get("tools", [])}
    for name in (
        "site_report",
        "screenshot_pdf",
        "pdf_to_markdown",
        "webhook_box",
        "fix_lookup",
        "agent_reputation",
        "vault_put",
        "structured_extract",
        "semantic_diff",
        "diff_monitor",
        "llms_audit",
    ):
        if name not in tool_names:
            raise CheckFailure(f"MCP manifest is missing tool {name}")
    free_tool_names = {tool.get("name") for tool in mcp.get("free_tools", [])}
    if "verify_receipt" not in free_tool_names:
        raise CheckFailure("MCP manifest is missing free tool verify_receipt")

    about = client.json("/about")
    for key in ("zero_payload_logging", "public_web_only", "post_quantum_security_posture", "manifest_sha256", "components"):
        if key not in about:
            raise CheckFailure(f"/about is missing {key}")

    economics = client.json("/economics")
    totals = (economics.get("funnel") or {}).get("totals") or {}
    for key in ("calls_by_endpoint", "challenges_by_endpoint", "paid_by_endpoint"):
        if key not in totals:
            raise CheckFailure(f"/economics funnel totals is missing {key}")


def check_seo(client: Client) -> None:
    status, headers, body = client.request("/", accept="text/html")
    if status != 200:
        raise CheckFailure(f"GET / returned HTTP {status}")
    page = body.decode("utf-8", errors="replace")
    if "text/html" not in headers.get("content-type", ""):
        raise CheckFailure("/ is not served as text/html")
    for pattern, label in (
        (r"<title[^>]*>[^<]+</title>", "title"),
        (r'<meta[^>]+name=["\']description["\'][^>]+content=["\'][^"\']+["\']', "meta description"),
        (r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']https?://[^"\']+["\']', "canonical link"),
        (r'<meta[^>]+property=["\']og:title["\']', "OpenGraph title"),
        (r'<script[^>]+type=["\']application/ld\+json["\']', "JSON-LD"),
    ):
        if not re.search(pattern, page, re.IGNORECASE):
            raise CheckFailure(f"/ is missing a valid {label}")
    if "noindex" in page.lower():
        raise CheckFailure("/ must be indexable for search engines")
    csp = headers.get("content-security-policy", "")
    if "default-src 'none'" not in csp or "script-src 'sha256-" not in csp:
        raise CheckFailure("/ CSP must have default-src 'none' and a sha256 script-src")
    if "x-powered-by" in headers:
        raise CheckFailure("/ response leaks X-Powered-By")

    robots, robots_headers = client.text("/robots.txt")
    if "text/plain" not in robots_headers.get("content-type", ""):
        raise CheckFailure("/robots.txt is not served as text/plain")
    if "User-agent:" not in robots or "Sitemap:" not in robots:
        raise CheckFailure("/robots.txt must declare a User-agent and Sitemap")

    sitemap, sitemap_headers = client.text("/sitemap.xml")
    if "xml" not in sitemap_headers.get("content-type", ""):
        raise CheckFailure("/sitemap.xml is not served as XML")
    if "<urlset" not in sitemap or "/llms.txt" not in sitemap:
        raise CheckFailure("/sitemap.xml is missing the urlset or discovery URLs")

    x402 = client.json("/.well-known/x402")
    x402_section = x402.get("x402") if isinstance(x402.get("x402"), dict) else {}
    x402_doc = x402_section or x402
    if (x402_doc.get("x402Version") or x402.get("x402Version")) != 1:
        raise CheckFailure("/.well-known/x402 must advertise x402Version 1")
    if not str(x402_doc.get("network") or x402.get("network", "")).startswith("eip155:"):
        raise CheckFailure("/.well-known/x402 network must be an eip155 chain id")
    if not (x402_doc.get("prices") or x402.get("prices")) or not (
        x402_doc.get("free_light_endpoints") or x402.get("free_light_endpoints")
    ):
        raise CheckFailure("/.well-known/x402 is missing prices or free light endpoints")


def check_try(client: Client) -> None:
    status, _headers, body = client.request("/v1/try/extract-metadata")
    if status != 200:
        raise CheckFailure(f"GET /v1/try/extract-metadata returned HTTP {status}")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CheckFailure("/v1/try/extract-metadata did not return valid JSON") from exc
    if payload.get("tool") != "extract-metadata":
        raise CheckFailure("/v1/try/extract-metadata response is missing the tool name")
    if payload.get("title") != "Example Domain" and "example" not in json.dumps(payload).lower():
        raise CheckFailure("/v1/try/extract-metadata sample payload is missing expected content")
    status, _headers, body = client.request("/v1/try/unknown-tool")
    if status != 404:
        raise CheckFailure(f"GET /v1/try/unknown-tool returned HTTP {status}, expected 404")


def check_paid_402(client: Client) -> None:
    for path, payload in PAID_402_PROBES:
        status, headers, body = client.post_json(path, payload)
        if status != 402:
            raise CheckFailure(f"POST {path} without authorization returned HTTP {status}, expected 402")
        if "l402" not in headers.get("www-authenticate", "").lower():
            raise CheckFailure(f"POST {path} 402 response is missing a WWW-Authenticate L402 challenge")
        try:
            error_body = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CheckFailure(f"POST {path} 402 response is not valid JSON") from exc
        if error_body.get("error") not in ("missing_authorization", "payment_required"):
            raise CheckFailure(f"POST {path} 402 response has an unexpected error: {error_body.get('error')!r}")
        if "x-powered-by" in headers:
            raise CheckFailure(f"POST {path} response leaks X-Powered-By")


def check_pages(client: Client) -> None:
    app_status, app_headers, app_body = client.request("/app", accept="text/html")
    if app_status != 200:
        raise CheckFailure(f"GET /app returned HTTP {app_status}")
    page = app_body.decode("utf-8", errors="replace")
    script_tags = re.findall(r"<script\b([^>]*)>", page, re.IGNORECASE)
    executable_scripts = [attrs for attrs in script_tags if "application/ld+json" not in attrs.lower()]
    if len(executable_scripts) != 1:
        raise CheckFailure("/app must contain exactly one executable script tag plus its JSON-LD blocks")
    csp = app_headers.get("content-security-policy", "")
    if "default-src 'none'" not in csp or "script-src 'sha256-" not in csp:
        raise CheckFailure("/app CSP must have default-src 'none' and a sha256 script-src")
    for token in FORBIDDEN_PAGE_TOKENS:
        if token in page:
            raise CheckFailure(f"/app contains forbidden token {token}")
    for needle in ("SatFetch", "L402", "/topup/qr.svg", "/topup/status", "WebLN"):
        if needle not in page:
            raise CheckFailure(f"/app is missing {needle}")

    topup_status, _headers, topup_body = client.request("/topup", accept="text/html")
    if topup_status != 200:
        raise CheckFailure(f"GET /topup returned HTTP {topup_status}")
    topup = topup_body.decode("utf-8", errors="replace")
    positions = [topup.find(f'data-amount="{amount}"') for amount in (100, 500, 5000)]
    if any(position < 0 for position in positions) or positions != sorted(positions):
        raise CheckFailure("/topup must list 100, 500 and 5,000 sats in that order")
    for needle in ("WebLN", "localStorage"):
        if needle not in topup:
            raise CheckFailure(f"/topup is missing {needle}")

    for path in ("/", "/playground", "/tools/diff"):
        status, headers, body = client.request(path, accept="text/html")
        if status != 200:
            raise CheckFailure(f"GET {path} returned HTTP {status}")
        if "text/html" not in headers.get("content-type", ""):
            raise CheckFailure(f"{path} is not served as text/html")
        html = body.decode("utf-8", errors="replace")
        if "SatFetch" not in html or "<title" not in html:
            raise CheckFailure(f"{path} is missing a page title or SatFetch branding")

    pricing_status, _headers, pricing_body = client.request("/pricing", accept="text/html")
    if pricing_status != 200:
        raise CheckFailure(f"GET /pricing returned HTTP {pricing_status}")
    pricing = pricing_body.decode("utf-8", errors="replace")
    for needle in ("L402", "Site Audit", "Screenshot / PDF", "Webhook Box"):
        if needle not in pricing:
            raise CheckFailure(f"/pricing is missing {needle}")


def check_honeypot(client: Client) -> None:
    status, headers, body = client.request("/.env")
    if status != 404:
        raise CheckFailure(f"honeypot /.env returned HTTP {status}, expected 404")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        payload = {}
    if payload.get("error") not in (None, "not_found"):
        raise CheckFailure("honeypot response leaked an unexpected error")
    for header in REQUIRED_SECURITY_HEADERS:
        if not headers.get(header):
            raise CheckFailure(f"honeypot response is missing {header}")
    if "no-store" not in headers.get("cache-control", "").lower():
        raise CheckFailure("honeypot response must use Cache-Control: no-store")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        raise CheckFailure("honeypot response must use X-Content-Type-Options: nosniff")
    if "x-powered-by" in headers:
        raise CheckFailure("honeypot response leaks X-Powered-By")
    if client.base_url.lower().startswith("https://") and not headers.get("strict-transport-security"):
        raise CheckFailure("honeypot response on HTTPS is missing Strict-Transport-Security")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a live SatFetch L402 deployment.")
    parser.add_argument("--base-url", default="https://satsforge.tail55ceab.ts.net", help="Public base URL.")
    parser.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout in seconds.")
    parser.add_argument("--skip-honeypot", action="store_true", help="Skip the honeypot probe.")
    args = parser.parse_args(argv)
    client = Client(args.base_url, timeout=args.timeout)
    checks: list[tuple[str, Any]] = [
        ("healthz", lambda: check_health(client)),
        ("openapi", lambda: check_openapi(client)),
        ("discovery", lambda: check_discovery(client)),
        ("seo", lambda: check_seo(client)),
        ("try", lambda: check_try(client)),
        ("pages", lambda: check_pages(client)),
        ("paid_402", lambda: check_paid_402(client)),
    ]
    if not args.skip_honeypot:
        checks.append(("honeypot", lambda: check_honeypot(client)))
    results: dict[str, str] = {}
    failed = False
    for name, check in checks:
        try:
            check()
            results[name] = "ok"
            print(f"[ok] {name}")
        except CheckFailure as exc:
            failed = True
            results[name] = f"fail: {exc}"
            print(f"[FAIL] {name}: {exc}", file=sys.stderr)
        except Exception as exc:  # pragma: no cover - network or parser errors
            failed = True
            results[name] = f"error: {type(exc).__name__}: {exc}"
            print(f"[ERROR] {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(json.dumps({"base_url": args.base_url, "version": EXPECTED_VERSION, "checks": results}, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
