#!/usr/bin/env python3
"""Audit TLS, DNS, SPF and DMARC posture for a list of public domains.

Calls POST /v1/dns-ssl-audit through the shared HTTPS-only, redirect-safe L402 client
(BOLT-11 Bech32 validation + spend cap + httpx follow_redirects=False).

Usage:
    python examples/domain_security_auditor.py example.com github.com
Environment:
    L402_API_BASE_URL (https only), L402_NWC_URL, L402_MAX_SESSION_SATS
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from urllib.parse import urlsplit

from l402_client import AgentError, PrepaidL402Client, validate_https_base


async def audit_domains(domains: list[str], base_url: str, nwc_url: str | None, max_sats: int) -> list[dict]:
    validate_https_base(base_url)
    results: list[dict] = []
    async with PrepaidL402Client(base_url, nwc_url=nwc_url, max_session_sats=max_sats) as client:
        for domain in domains:
            clean = domain.strip().lower()
            if not clean or "://" in clean or "/" in clean or " " in clean:
                raise AgentError(f"Enter a bare domain like example.com, got: {domain!r}")
            report = await client.post_paid("/v1/dns-ssl-audit", {"domain": clean})
            results.append(report)
    return results


def summarize(report: dict) -> str:
    domain = report.get("domain", "?")
    findings = report.get("findings") or []
    tls = report.get("tls") or report.get("certificate") or {}
    spf = report.get("spf") or {}
    dmarc = report.get("dmarc") or {}
    lines = [f"## {domain}", f"Findings ({len(findings)}):"]
    for finding in findings[:10]:
        if isinstance(finding, dict):
            lines.append(f"- [{finding.get('severity', 'info')}] {finding.get('message') or finding.get('title')}")
        else:
            lines.append(f"- {finding}")
    lines.append(f"TLS: {json.dumps(tls, sort_keys=True)[:300]}")
    lines.append(f"SPF: {json.dumps(spf, sort_keys=True)[:200]}")
    lines.append(f"DMARC: {json.dumps(dmarc, sort_keys=True)[:200]}")
    return "\n".join(lines)


def main() -> None:
    domains = sys.argv[1:] or [item.strip() for item in os.environ.get("AUDIT_DOMAINS", "example.com").split(",") if item.strip()]
    base_url = os.environ.get("L402_API_BASE_URL", "https://satsforge.tail55ceab.ts.net")
    nwc_url = os.environ.get("L402_NWC_URL")
    max_sats = int(os.environ.get("L402_MAX_SESSION_SATS", "5000"))
    if urlsplit(base_url).scheme != "https":
        raise SystemExit("L402_API_BASE_URL must use https://")
    reports = asyncio.run(audit_domains(domains, base_url, nwc_url, max_sats))
    for report in reports:
        print(summarize(report))


if __name__ == "__main__":
    main()
