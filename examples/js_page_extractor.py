#!/usr/bin/env python3
"""Extract structured data from JavaScript/SPA pages with prepaid L402 credit.

Calls /v1/render-extract (always paid) through the shared HTTPS-only, redirect-safe
prepaid L402 client: BOLT-11 Bech32 validation, session spend cap, httpx with
follow_redirects=False. On HTTP 402 it buys the 5,000-sat prepaid bundle.

Usage:
    python examples/js_page_extractor.py https://example.com '{"title":"h1","links":["a"]}'
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from l402_client import AgentError, PrepaidL402Client, validate_https_base


async def extract_page(url: str, selectors: dict[str, str | list[str]], base_url: str, nwc_url: str | None, max_sats: int) -> dict:
    validate_https_base(base_url)
    if not url.lower().startswith("https://"):
        raise AgentError("URL must start with https:// for the JS page extractor.")
    if len(selectors) > 5 or any(
        isinstance(value, list) and len(value) > 3 for value in selectors.values()
    ):
        raise AgentError("The API accepts at most 5 selector keys and 3 selectors per key (15 total).")
    # Prepaid credit is the default for repeated render calls (35 sats each).
    async with PrepaidL402Client(base_url, nwc_url=nwc_url, max_session_sats=max_sats, topup_sats=5000) as client:
        return await client.post_paid("/v1/render-extract", {"url": url, "selectors": selectors})


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python examples/js_page_extractor.py https://example.com '<selectors json>'")
    url = sys.argv[1]
    selectors = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {"title": "h1", "headings": ["h2"]}
    base_url = os.environ.get("L402_API_BASE_URL", "https://satsforge.tail55ceab.ts.net")
    nwc_url = os.environ.get("L402_NWC_URL")
    max_sats = int(os.environ.get("L402_MAX_SESSION_SATS", "5000"))
    result = asyncio.run(extract_page(url, selectors, base_url, nwc_url, max_sats))
    print(json.dumps(result.get("structured", {}), indent=2, ensure_ascii=False))
    print(f"\nTitle: {result.get('title')}")
    print(f"Markdown: {result.get('word_count', 0)} words, {result.get('markdown_characters', 0)} characters")


if __name__ == "__main__":
    main()
