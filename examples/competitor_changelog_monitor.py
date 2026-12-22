#!/usr/bin/env python3
"""Detect meaningful changes on competitor pages with clean Markdown diffs.

Fetches /v1/clean-markdown and /v1/extract-metadata through the shared HTTPS-only,
redirect-safe L402 client (BOLT-11 Bech32 parser + spend cap + follow_redirects=False).
The first run stores a baseline snapshot; later runs print a unified diff.

Usage:
    python examples/competitor_changelog_monitor.py https://example.com/pricing [--state state.json]
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import os
import sys
from pathlib import Path

from l402_client import AgentError, PrepaidL402Client, validate_https_base


async def check_pages(urls: list[str], base_url: str, nwc_url: str | None, max_sats: int) -> dict[str, dict]:
    validate_https_base(base_url)
    snapshots: dict[str, dict] = {}
    async with PrepaidL402Client(base_url, nwc_url=nwc_url, max_session_sats=max_sats) as client:
        for url in urls:
            if not url.lower().startswith("https://"):
                raise AgentError("Only https:// page URLs are accepted.")
            markdown_doc = await client.post_paid("/v1/clean-markdown", {"url": url})
            metadata = await client.post_paid("/v1/extract-metadata", {"url": url})
            markdown = str(markdown_doc.get("markdown") or "")
            snapshots[url] = {
                "title": metadata.get("title"),
                "sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
                "markdown": markdown,
            }
    return snapshots


def compute_changes(previous: dict, current: dict) -> dict[str, str]:
    changes: dict[str, str] = {}
    for url, snapshot in current.items():
        before = previous.get(url)
        if not before:
            changes[url] = f"baseline stored ({snapshot['sha256'][:12]}..., {len(snapshot['markdown'])} chars)"
        elif before.get("sha256") != snapshot["sha256"]:
            diff = difflib.unified_diff(
                str(before.get("markdown", "")).splitlines(),
                snapshot["markdown"].splitlines(),
                fromfile=f"{url} (before)",
                tofile=f"{url} (after)",
                lineterm="",
                n=2,
            )
            changes[url] = "\n".join(list(diff)[:200])
    return changes


async def run(urls: list[str], state_path: Path, base_url: str, nwc_url: str | None, max_sats: int) -> None:
    snapshots = await check_pages(urls, base_url, nwc_url, max_sats)
    previous = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    changes = compute_changes(previous, snapshots)
    state_path.write_text(json.dumps(snapshots, indent=2), encoding="utf-8")
    if not changes:
        print("No changes detected.")
        return
    for url, change in changes.items():
        print(f"=== {url} ===")
        print(change)


def parse_cli_args(argv: list[str]) -> tuple[list[str], Path]:
    """Parse page URLs and the --state file without treating the path as a URL."""
    state_path = Path("changelog_monitor_state.json")
    urls: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--state":
            if index + 1 >= len(argv):
                raise SystemExit("--state requires a file path")
            state_path = Path(argv[index + 1])
            index += 2
            continue
        if arg.startswith("--state="):
            state_path = Path(arg.split("=", 1)[1])
        elif not arg.startswith("-"):
            urls.append(arg)
        index += 1
    return urls, state_path


def main() -> None:
    urls, state_path = parse_cli_args(sys.argv[1:])
    if not urls:
        urls = [item.strip() for item in os.environ.get("MONITOR_URLS", "https://example.com").split(",") if item.strip()]
    base_url = os.environ.get("L402_API_BASE_URL", "https://satsforge.tail55ceab.ts.net")
    nwc_url = os.environ.get("L402_NWC_URL")
    max_sats = int(os.environ.get("L402_MAX_SESSION_SATS", "5000"))
    asyncio.run(run(urls, state_path, base_url, nwc_url, max_sats))


if __name__ == "__main__":
    main()
