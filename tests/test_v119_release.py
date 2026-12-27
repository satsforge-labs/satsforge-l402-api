"""Security and discovery regression tests for the 1.1.9 hardening release."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

import pytest
import yaml
from fastapi.testclient import TestClient

import app as app_package
import app.main as main_module
import app.security as security_module
from app.config import APP_VERSION
from app.errors import FetchError, InvalidDomainError, InvalidURLError
from app.extraction import ExtractionTimeoutError
from app.input_policy import validate_domain_target, validate_url_target
from app.security import (
    HTML_CHARSET_ALLOWLIST,
    RawResponse,
    SafeFetcher,
    _decode_html,
)
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    make_app,
    make_free_settings,
    make_resolver,
    make_settings,
)

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CHARSETS = {
    "utf-8",
    "utf8",
    "ascii",
    "us-ascii",
    "iso-8859-1",
    "latin-1",
    "latin1",
    "windows-1252",
    "cp1252",
    "iso-8859-2",
    "iso-8859-15",
    "windows-1250",
    "windows-1251",
    "koi8-r",
    "shift_jis",
    "shift-jis",
    "euc-jp",
    "iso-2022-jp",
    "gbk",
    "gb2312",
    "gb18030",
    "big5",
    "euc-kr",
}
CRAWLER_NAMES = (
    "GPTBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "Googlebot",
    "Bingbot",
)
CRAWLER_PATHS = ("/", "/docs", "/openapi.json", "/llms.txt", "/.well-known/*")


class DecodingFetcher(SafeFetcher):
    def __init__(self, resolver: object) -> None:
        super().__init__(resolver=resolver)  # type: ignore[arg-type]
        self.body = b""
        self.content_type = "text/html; charset=utf-8"
        self.calls = 0

    async def _fetch_once(self, target: object) -> RawResponse:
        self.calls += 1
        return RawResponse(
            status=200,
            headers={"content-type": self.content_type},
            body=self.body,
        )


class MapDecodingFetcher(SafeFetcher):
    def __init__(self, resolver: object, pages: dict[str, tuple[bytes, str]]) -> None:
        super().__init__(resolver=resolver)  # type: ignore[arg-type]
        self.pages = pages

    async def _fetch_once(self, target: object) -> RawResponse:
        path = urlsplit(target.normalized).path  # type: ignore[attr-defined]
        body, content_type = self.pages[path]
        return RawResponse(
            status=200,
            headers={"content-type": content_type},
            body=body,
        )


def _decoding_fetcher(resolver_table: dict[str, list[str]] | None = None) -> tuple[DecodingFetcher, object]:
    resolver = make_resolver(resolver_table or {"example.com": ["93.184.216.34"]})
    return DecodingFetcher(resolver), resolver


def _large_html(size: int) -> bytes:
    prefix = b"<!doctype html><html><head><title>Large Punycode Page</title></head><body><p>"
    suffix = b"</p></body></html>"
    return prefix + b"a" * (size - len(prefix) - len(suffix)) + suffix


def test_charset_allowlist_is_exact_and_unsafe_codecs_fall_back_to_utf8() -> None:
    assert HTML_CHARSET_ALLOWLIST == EXPECTED_CHARSETS

    for charset in (
        "punycode",
        "idna",
        "unicode-escape",
        "raw-unicode-escape",
        "utf-7",
        "utf-16",
        "utf-32",
        "bz2",
        "zlib",
        "hex",
        "base64",
        "x-unknown",
    ):
        assert _decode_html(b"hello", f"text/html; charset={charset}") == "hello"
        decoded = _decode_html(b"hello\xff", f"text/html; charset={charset}")
        assert decoded.startswith("hello") and "\ufffd" in decoded

    assert _decode_html("café".encode(), 'text/html; charset=" UTF-8 "') == "café"
    assert _decode_html(b"\x93Hello\x94", "text/html; charset=WINDOWS-1252") == "“Hello”"
    meta = b'<html><head><meta charset="windows-1252"></head><body>\x93x\x94</body></html>'
    assert "“x”" in _decode_html(meta, "text/html")


def test_punycode_payload_sizes_finish_fast_and_normal_encodings_extract(tmp_path: Path) -> None:
    fetcher, resolver = _decoding_fetcher()
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=12,
        free_domain_hourly_limit=0,
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    try:
        with TestClient(app) as client:
            for size in (400_000, 900_000, 1_500_000):
                fetcher.body = _large_html(size)
                fetcher.content_type = "text/html; charset=punycode"
                started = time.perf_counter()
                response = client.post(
                    "/v1/extract-metadata",
                    json={"url": f"https://example.com/punycode-{size}"},
                )
                elapsed = time.perf_counter() - started
                assert response.status_code == 200, response.text
                assert response.json()["title"] == "Large Punycode Page"
                assert elapsed < 0.5, f"{size} byte punycode request took {elapsed:.3f}s"
                assert response.headers["x-free-calls-remaining"]

            for charset in ("unicode-escape", "not-a-real-charset"):
                fetcher.body = _large_html(1_500_000)
                fetcher.content_type = f"text/html; charset={charset}"
                started = time.perf_counter()
                response = client.post(
                    "/v1/extract-metadata",
                    json={"url": f"https://example.com/{charset}"},
                )
                elapsed = time.perf_counter() - started
                assert response.status_code == 200, response.text
                assert response.json()["title"] == "Large Punycode Page"
                assert elapsed < 0.5, f"1.5 MB {charset} request took {elapsed:.3f}s"

            cases = (
                (
                    "text/html; charset=utf-8",
                    "<html lang=\"fr\"><head><title>Café UTF-8</title></head><body>ok</body></html>".encode("utf-8"),
                    "Café UTF-8",
                    "https://example.com/utf8",
                ),
                (
                    "text/html; charset=windows-1252",
                    "<html lang=\"en\"><head><title>Café — Windows</title></head><body>“quote”</body></html>".encode("cp1252"),
                    "Café — Windows",
                    "https://example.com/cp1252",
                ),
            )
            for content_type, body, expected_title, url in cases:
                fetcher.body = body
                fetcher.content_type = content_type
                response = client.post("/v1/extract-metadata", json={"url": url})
                assert response.status_code == 200, response.text
                assert response.json()["title"] == expected_title
    finally:
        resolver.close()  # type: ignore[attr-defined]


def test_oversized_idna_labels_are_rejected_before_encoding() -> None:
    started = time.perf_counter()
    with pytest.raises(InvalidURLError):
        validate_url_target("https://" + "\u00e9" * 64 + ".com/")
    with pytest.raises(InvalidURLError):
        validate_url_target("https://" + "a" * 64 + ".com/")
    with pytest.raises(InvalidDomainError):
        validate_domain_target("\u00e9" * 64 + ".com")
    assert time.perf_counter() - started < 0.2


def test_failed_upstream_responses_consume_free_tier_quota(tmp_path: Path) -> None:
    fetcher = FakeFetcher(error=FetchError("hostile upstream"))
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=2,
        free_domain_hourly_limit=0,
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        for expected_remaining in (1, 0):
            failed = client.post("/v1/extract-metadata", json=payload)
            assert failed.status_code == 502
            assert failed.json()["error"] == "upstream_fetch_failed"
            assert app.state.store.free_quota("testclient").remaining == expected_remaining

        blocked = client.post("/v1/extract-metadata", json=payload)
        assert blocked.status_code == 402
        assert blocked.json()["reason"] == "free_tier_exhausted"
        assert len(fetcher.calls) == 2


def test_slow_decode_stays_off_event_loop_times_out_and_consumes_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetcher, resolver = _decoding_fetcher()
    original_decode = security_module._decode_html

    def slow_decode(body: bytes, content_type: str) -> str:
        try:
            time.sleep(0.4)
            return original_decode(body, content_type)
        finally:
            finished.set()

    finished = threading.Event()
    monkeypatch.setattr(security_module, "HTML_DECODE_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(security_module, "_decode_html", slow_decode)
    fetcher.body = (
        b"<html><head><title>Slow</title></head><body>" + b"a" * 50_000 + b"</body></html>"
    )
    fetcher.content_type = "text/html; charset=punycode"
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=1,
        free_domain_hourly_limit=0,
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    try:
        with TestClient(app) as client:
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(
                    client.post,
                    "/v1/extract-metadata",
                    json={"url": "https://example.com/slow"},
                )
                time.sleep(0.05)
                started = time.perf_counter()
                health = client.get("/healthz")
                health_elapsed = time.perf_counter() - started
                assert health.status_code == 200
                assert health_elapsed < 0.05
                response = pending.result(timeout=2.0)
            assert response.status_code == 502
            assert response.json()["error"] == "upstream_fetch_failed"
            assert app.state.store.free_quota("testclient").remaining == 0

            blocked = client.post(
                "/v1/extract-metadata",
                json={"url": "https://example.com/slow"},
            )
            assert blocked.status_code == 402
            assert blocked.json()["reason"] == "free_tier_exhausted"
        assert finished.wait(1.0)
    finally:
        resolver.close()  # type: ignore[attr-defined]


def test_concurrent_large_payloads_keep_healthz_responsive(tmp_path: Path) -> None:
    pages = {
        "/large-a": (_large_html(1_500_000), "text/html; charset=punycode"),
        "/large-b": (_large_html(1_500_000), "text/html; charset=punycode"),
    }
    resolver = make_resolver({"example.com": ["93.184.216.34"]})
    fetcher = MapDecodingFetcher(resolver, pages)
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=8,
        free_domain_hourly_limit=0,
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    elapsed: dict[str, float] = {}

    def send(path: str) -> object:
        started = time.perf_counter()
        response = client.post(
            "/v1/extract-metadata",
            json={"url": f"https://example.com{path}"},
        )
        elapsed[path] = time.perf_counter() - started
        return response

    try:
        with TestClient(app) as client:
            assert client.get("/healthz").status_code == 200
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = {path: pool.submit(send, path) for path in pages}
                time.sleep(0.01)
                assert any(not future.done() for future in futures.values())
                health_elapsed: list[float] = []
                for _ in range(5):
                    started = time.perf_counter()
                    health = client.get("/healthz")
                    health_elapsed.append(time.perf_counter() - started)
                    assert health.status_code == 200
                for path, future in futures.items():
                    response = future.result(timeout=2.0)
                    assert response.status_code == 200, response.text
                    assert response.json()["title"] == "Large Punycode Page"
                    assert elapsed[path] < 0.5, f"1.5 MB concurrent request took {elapsed[path]:.3f}s"
                median_health = sorted(health_elapsed)[len(health_elapsed) // 2]
                assert median_health < 0.05, f"median /healthz took {median_health:.3f}s"
                assert max(health_elapsed) < 0.25, f"/healthz took {max(health_elapsed):.3f}s"
    finally:
        resolver.close()  # type: ignore[attr-defined]


def test_parsing_timeout_returns_502_and_consumes_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetcher, resolver = _decoding_fetcher()
    fetcher.body = b"<html><head><title>Timeout</title></head><body>ok</body></html>"
    fetcher.content_type = "text/html; charset=utf-8"
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=1,
        free_domain_hourly_limit=0,
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())

    async def timed_out_extract(_html: str, _url: str) -> dict[str, object]:
        await asyncio.sleep(0.02)
        raise ExtractionTimeoutError("HTML extraction exceeded the 2.0 second deadline.")

    monkeypatch.setattr(main_module, "run_extract_metadata", timed_out_extract)
    payload = {"url": "https://example.com/timeout"}
    try:
        with TestClient(app) as client:
            started = time.perf_counter()
            response = client.post("/v1/extract-metadata", json=payload)
            elapsed = time.perf_counter() - started
            assert response.status_code == 502
            assert response.json()["error"] == "extraction_timeout"
            assert elapsed < 0.5
            assert app.state.store.free_quota("testclient").remaining == 0
            assert client.get("/healthz").status_code == 200
            blocked = client.post("/v1/extract-metadata", json=payload)
            assert blocked.status_code == 402
            assert blocked.json()["reason"] == "free_tier_exhausted"
            assert fetcher.calls == 1
    finally:
        resolver.close()  # type: ignore[attr-defined]


def test_discovery_routes_openapi_and_version_are_consistent(tmp_path: Path) -> None:
    base = "https://agents.example.test"
    settings = make_settings(tmp_path, public_base_url=base)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        llms = client.get("/llms.txt")
        llms_full = client.get("/llms-full.txt")
        plugin = client.get("/.well-known/ai-plugin.json")
        agent = client.get("/.well-known/agent.json")
        robots = client.get("/robots.txt")
        sitemap = client.get("/sitemap.xml")
        openapi = client.get("/openapi.json")
        health = client.get("/healthz")
        mcp = client.get("/.well-known/mcp.json")
        discovery = client.get("/.well-known/l402.json")

        assert llms.status_code == 200
        assert llms.headers["content-type"] == "text/plain; charset=utf-8"
        assert f"Base URL: {base}" in llms.text
        assert f"Version: {APP_VERSION}" in llms.text
        assert "L402" in llms.text and "Lightning" in llms.text and "free" in llms.text.lower()
        assert "localhost" not in llms.text and "127.0.0.1" not in llms.text

        assert llms_full.status_code == 200
        assert llms_full.headers["content-type"] == "text/plain; charset=utf-8"
        assert f"POST {base}/v1/extract-metadata" in llms_full.text
        assert "Authorization: L402 <macaroon>:<preimage>" in llms_full.text
        assert "HTTP/1.1 402 Payment Required" in llms_full.text
        assert "Free-tier success" in llms_full.text
        assert "localhost" not in llms_full.text and "127.0.0.1" not in llms_full.text

        assert plugin.status_code == 200
        assert plugin.headers["content-type"].startswith("application/json")
        plugin_data = plugin.json()
        assert plugin_data["version"] == APP_VERSION
        assert plugin_data["api"] == {"type": "openapi", "url": f"{base}/openapi.json"}
        assert "localhost" not in plugin.text

        assert agent.status_code == 200
        assert agent.headers["content-type"].startswith("application/json")
        agent_data = agent.json()
        assert agent_data["version"] == APP_VERSION
        assert agent_data["endpoints"]["llms_txt"] == f"{base}/llms.txt"
        assert agent_data["endpoints"]["llms_full_txt"] == f"{base}/llms-full.txt"
        assert "localhost" not in agent.text

        assert robots.status_code == 200
        assert robots.headers["content-type"].startswith("text/plain")
        blocks = [block for block in robots.text.split("\n\n") if block.strip()]
        for crawler in CRAWLER_NAMES:
            block = next(item for item in blocks if item.startswith(f"User-agent: {crawler}\n"))
            for allowed in CRAWLER_PATHS:
                assert f"Allow: {allowed}" in block
            assert "Allow: /llms-full.txt" in block
        assert f"Sitemap: {base}/sitemap.xml" in robots.text
        assert "localhost" not in robots.text

        assert sitemap.status_code == 200
        assert sitemap.headers["content-type"].startswith("application/xml")
        root = ET.fromstring(sitemap.text)
        namespace = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        locations = [element.text for element in root.findall("s:url/s:loc", namespace)]
        assert all(location and location.startswith(base) for location in locations)
        for path in (
            "/",
            "/docs",
            "/openapi.json",
            "/llms.txt",
            "/llms-full.txt",
            "/.well-known/ai-plugin.json",
            "/.well-known/agent.json",
        ):
            assert f"{base}{path}" in locations
        assert "localhost" not in sitemap.text and "127.0.0.1" not in sitemap.text

        assert openapi.status_code == 200
        schema = openapi.json()
        info = schema["info"]
        assert info["title"].startswith("L402 Web Tools API")
        assert info["version"] == APP_VERSION
        assert "/llms-full.txt" in schema["paths"]
        summary_text = info["summary"].lower()
        for keyword in (
            "l402",
            "lightning micropayments",
            "web metadata extraction",
            "clean markdown scraping",
            "autonomous agent tools",
        ):
            assert keyword in summary_text
        description_text = info["description"].lower()
        for keyword in ("l402", "lightning micropayments", "web metadata extraction", "clean markdown scraping", "autonomous"):
            assert keyword in description_text
        tags = {tag["name"]: tag["description"].lower() for tag in schema["tags"]}
        assert "l402" in tags["paid"] and "autonomous" in tags["paid"]
        assert "autonomous agent tools" in tags["discovery"]
        for path in (
            "/v1/extract-metadata",
            "/v1/clean-markdown",
            "/v1/render-extract",
            "/v1/web-search",
            "/v1/dns-ssl-audit",
        ):
            operation = schema["paths"][path]["post"]
            operation_text = f"{operation['summary']} {operation['description']}".lower()
            assert "l402" in operation_text
            assert "autonomous agent tools" in operation_text
        keywords = (
            "l402",
            "lightning",
            "metadata extraction",
            "clean markdown scraping",
            "autonomous agent tools",
            "autonomous agents",
        )
        for path, methods in schema["paths"].items():
            for method, operation in methods.items():
                operation_text = f"{operation.get('summary', '')} {operation.get('description', '')}".lower()
                assert any(keyword in operation_text for keyword in keywords), f"{method} {path}"

        assert health.status_code == 200
        assert health.json()["version"] == APP_VERSION
        assert mcp.json()["version"] == APP_VERSION
        assert discovery.json()["version"] == APP_VERSION

    assert APP_VERSION == app_package.__version__
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == APP_VERSION
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == APP_VERSION


def test_dependency_automation_files_are_clean_and_configured() -> None:
    dependabot_text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    workflow_text = (
        ROOT / ".github" / "workflows" / "dependency-audit.yml"
    ).read_text(encoding="utf-8")
    assert "#" not in dependabot_text
    assert "#" not in workflow_text

    dependabot = yaml.safe_load(dependabot_text)
    assert dependabot["version"] == 2
    updates = {entry["package-ecosystem"]: entry for entry in dependabot["updates"]}
    assert set(updates) == {"pip", "github-actions"}
    pip = updates["pip"]
    assert pip["directory"] == "/"
    assert pip["schedule"] == {
        "interval": "daily",
        "time": "04:00",
        "timezone": "Europe/Amsterdam",
    }
    assert pip["open-pull-requests-limit"] == 5
    for group in pip["groups"].values():
        assert set(group["update-types"]) == {"minor", "patch"}
    actions = updates["github-actions"]
    assert actions["directory"] == "/"
    assert actions["schedule"]["interval"] == "weekly"
    assert actions["open-pull-requests-limit"] == 5
    for group in actions["groups"].values():
        assert set(group["update-types"]) == {"minor", "patch"}

    workflow = yaml.safe_load(workflow_text)
    triggers = workflow.get("on", workflow.get(True))
    assert triggers["push"]["branches"] == ["main"]
    assert "pull_request" in triggers
    assert triggers["schedule"] == [{"cron": "0 3 * * *"}]
    runs = [step.get("run", "") for step in workflow["jobs"]["pip-audit"]["steps"]]
    assert "pip install --quiet pip-audit==2.10.1" in runs
    assert "pip-audit -r requirements.txt" in runs


def test_readme_badge_and_v118_docs_are_synchronized() -> None:
    badge = (
        "[![Listed in Awesome MCP Servers](https://img.shields.io/badge/Awesome_MCP_Servers-Listed-f7931a.svg)]"
        "(https://github.com/Sagargupta16/awesome-mcp-servers)"
    )
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.splitlines()[2].endswith(badge)
    assert "\n\n\n" not in readme
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = changelog.split("## [1.1.8] - 2026-12-25", 1)[1].split("## [1.1.7]", 1)[0]
    assert "punycode" in section and "free-tier" in section
    assert "dependabot.yml" in section and "llms-full.txt" in section
