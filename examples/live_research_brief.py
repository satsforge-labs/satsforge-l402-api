#!/usr/bin/env python3
"""Build a live research brief from web search results and extracted page text.

Uses /v1/web-search plus /v1/clean-markdown via the shared HTTPS-only, redirect-safe
L402 client (BOLT-11 Bech32 validation, spend cap, httpx follow_redirects=False).

Usage:
    python examples/live_research_brief.py "bitcoin lightning L402 adoption" [max_sources]
"""

from __future__ import annotations

import asyncio
import os
import sys

from l402_client import PrepaidL402Client, validate_https_base


async def build_brief(query: str, max_sources: int, base_url: str, nwc_url: str | None, max_sats: int) -> str:
    validate_https_base(base_url)
    lines = [f"# Research brief: {query}", ""]
    async with PrepaidL402Client(base_url, nwc_url=nwc_url, max_session_sats=max_sats) as client:
        search = await client.post_paid("/v1/web-search", {"query": query, "max_results": max(1, min(max_sources, 5))})
        results = search.get("results") or []
        lines.append(f"Search backend: {search.get('backend', 'unknown')} ({len(results)} results)")
        lines.append("")
        for index, hit in enumerate(results[:max_sources], start=1):
            url = str(hit.get("url") or "")
            title = hit.get("title") or url
            lines.append(f"## {index}. {title}")
            lines.append(f"Source: {url}")
            lines.append(f"Snippet: {hit.get('snippet', '')}")
            if url.lower().startswith("https://"):
                try:
                    page = await client.post_paid("/v1/clean-markdown", {"url": url})
                    excerpt = str(page.get("markdown") or "")[:900].replace("\n\n", "\n")
                    lines.append("")
                    lines.append(f"Excerpt ({page.get('word_count', 0)} words):")
                    lines.append(excerpt)
                except Exception as exc:
                    lines.append(f"(Could not extract source text: {type(exc).__name__})")
            lines.append("")
    return "\n".join(lines)


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python examples/live_research_brief.py \"research question\" [max_sources]")
    query = sys.argv[1].strip()
    max_sources = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    base_url = os.environ.get("L402_API_BASE_URL", "https://satsforge.tail55ceab.ts.net")
    nwc_url = os.environ.get("L402_NWC_URL")
    max_sats = int(os.environ.get("L402_MAX_SESSION_SATS", "5000"))
    print(asyncio.run(build_brief(query, max_sources, base_url, nwc_url, max_sats)))


if __name__ == "__main__":
    main()
