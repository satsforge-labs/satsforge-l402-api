"""Central technical SEO metadata, Schema.org JSON-LD and tool landing content.

All public HTML pages share one source of truth for titles, descriptions, canonical URLs,
robots directives, OpenGraph/Twitter cards, breadcrumbs and structured data. Script blocks
emitted here are plain inline JSON-LD and are hashed by ``app.page_security`` for the CSP.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass
from typing import Any

from .catalog import (
    CONTACT_EMAIL,
    ENDPOINTS,
    PDF_TO_MARKDOWN_PATH,
    REPOSITORY_URL,
    SCREENSHOT_PDF_PATH,
    VAULT_PUT_PATH,
    WEBHOOK_BOX_PATH,
    STRUCTURED_EXTRACT_PATH,
    DIFF_PATH,
    DIFF_MONITOR_PATH,
    LLMS_AUDIT_PATH,
)
from .config import Settings
from .eur import SATS_PER_BTC

DNS_SSL_AUDIT_PATH = "/v1/dns-ssl-audit"
RENDER_EXTRACT_PATH = "/v1/render-extract"
OG_CARD_PATH = "/og-card.svg"
OG_IMAGE_ALT = "SatFetch L402 Web Tools API social preview card"

SEO_CSS = ""


@dataclass(frozen=True)
class SeoMeta:
    title: str
    description: str
    label: str
    changefreq: str
    priority: str


CHANGELOG_LASTMOD = "2026-12-31T00:00:00Z"

SEO_ROUTES: dict[str, SeoMeta] = {
    "/": SeoMeta(
        title="SatFetch — Dual-Rail Pay-Per-Call API: USDC on Base (x402) & Bitcoin Lightning (L402)",
        description=(
            "Pay-per-call web tools for AI agents and developers: USDC on Base (x402) at $0.002 to "
            "$0.05 per call, EUR ~€0.002 to €0.04, and Bitcoin Lightning L402. Submit your paid "
            "tool and earn 90% per call."
        ),
        label="Dual-Rail Web Tools API",
        changefreq="daily",
        priority="1.0",
    ),
    "/app": SeoMeta(
        title="1-Click Web App — Pay Per Call with USDC on Base (x402) & Bitcoin Lightning (L402)",
        description=(
            "Use the 1-click SatFetch Web App with USDC on Base (X-PAYMENT, eip155:8453) or "
            "Bitcoin Lightning L402. Security report, reader, search, PDF to Markdown, screenshot "
            "and webhook box; $0.002–$0.05 or ~€0.002–€0.04 per call, no account."
        ),
        label="1-Click Web App",
        changefreq="weekly",
        priority="0.9",
    ),
    "/playground": SeoMeta(
        title="Live API Playground — USDC on Base (x402) & Bitcoin Lightning (L402) Web Tools",
        description=(
            "Test the live SatFetch dual-rail API in your browser. Run metadata and DNS/SSL calls, "
            "see JSON, and pay on HTTP 402 with USDC on Base or Bitcoin Lightning. $0.004–$0.012 "
            "per call, no account or key needed."
        ),
        label="API Playground",
        changefreq="weekly",
        priority="0.8",
    ),
    "/topup": SeoMeta(
        title="Prepaid Credit Top-Up — USDC on Base (x402) & Bitcoin Lightning (L402)",
        description=(
            "Buy prepaid credit with Bitcoin Lightning or USDC on Base (X-PAYMENT, eip155:8453): "
            "100, 500 or 5,000 sats with clear USD/USDC ($0.002–$0.05 per call) and EUR "
            "(~€0.002–€0.04) estimates. No account or card."
        ),
        label="Top Up Prepaid Credit",
        changefreq="weekly",
        priority="0.8",
    ),
    "/pricing": SeoMeta(
        title="Dual-Rail Pricing — USDC on Base (x402) & Lightning (L402): $0.002–$0.05 per Call",
        description=(
            "Fixed dual-rail pricing: USDC on Base (x402) $0.002 to $0.05 per call, EUR ~€0.002 to "
            "€0.04, and 5–75 sats via Bitcoin Lightning L402. Prepaid bundles from 100 to 5,000 "
            "sats, free tier and fair billing."
        ),
        label="Pricing",
        changefreq="weekly",
        priority="0.9",
    ),
    "/about": SeoMeta(
        title="About SatFetch Labs — Dual-Rail USDC on Base & Lightning L402 Web Tools API",
        description=(
            "Learn about SatFetch Labs: accountless dual-rail USDC on Base (x402) and Bitcoin "
            "Lightning (L402) web tools API, the 90% maker share in the Community Marketplace "
            "and public revenue counters for Level 1."
        ),
        label="About SatFetch Labs",
        changefreq="monthly",
        priority="0.6",
    ),
    "/economics": SeoMeta(
        title="API Economics — USDC on Base (x402), USD/EUR Estimates & 10% Marketplace Fee",
        description=(
            "Transparent SatFetch economics: fixed sat prices, USDC on Base and EUR estimates, "
            "fair billing, hosting costs, realized revenue and how the 10% Marketplace fee funds "
            "the Level 1 goal."
        ),
        label="Economics",
        changefreq="weekly",
        priority="0.6",
    ),
    "/terms": SeoMeta(
        title="Terms of Service — Dual-Rail USDC on Base (x402) & Lightning L402 API",
        description=(
            "SatFetch terms for the Dual-Rail Pay-Per-Call API: USDC on Base (x402), Bitcoin "
            "Lightning (L402), fair use, fair billing, prepaid credit, Community Marketplace "
            "rules and no-account access."
        ),
        label="Terms of Service",
        changefreq="yearly",
        priority="0.4",
    ),
    "/privacy": SeoMeta(
        title="Privacy Policy — Dual-Rail USDC on Base (x402) & Lightning L402 API",
        description=(
            "Privacy policy for the SatFetch dual-rail API: USDC on Base (x402) and Bitcoin "
            "Lightning (L402) calls. No signup, no tracking cookies, no ads and no permanent "
            "IP logs; only payment and rate-limit data is stored."
        ),
        label="Privacy Policy",
        changefreq="yearly",
        priority="0.4",
    ),
    "/legal": SeoMeta(
        title="Fair Billing & Refunds — USDC on Base (x402) & Lightning L402",
        description=(
            "SatFetch fair billing policy for USDC on Base (x402), Bitcoin Lightning (L402) "
            "and prepaid credit: only HTTP 2xx paid calls settle; failed calls cost 0 sats "
            "($0.00 / €0.00). Refund and maker payout rules."
        ),
        label="Fair Billing & Refund Policy",
        changefreq="yearly",
        priority="0.4",
    ),
    "/contact": SeoMeta(
        title="Contact SatFetch Labs — Dual-Rail USDC on Base & Lightning L402",
        description=(
            "Contact SatFetch Labs for Dual-Rail Pay-Per-Call API support: USDC on Base (x402), "
            "Bitcoin Lightning (L402), bug reports, security disclosures and Community "
            "Marketplace questions. Email, GitHub issues and security.txt links."
        ),
        label="Contact",
        changefreq="monthly",
        priority="0.5",
    ),
    "/status": SeoMeta(
        title="SatFetch API Status — USDC on Base (x402) & Lightning L402 Health",
        description=(
            "Live SatFetch Dual-Rail API status: health checks for the USDC on Base (x402) and "
            "Bitcoin Lightning (L402) payment rails, component availability, integrity checks "
            "and incident notes."
        ),
        label="API Status",
        changefreq="hourly",
        priority="0.5",
    ),
    "/docs": SeoMeta(
        title="SatFetch Docs — Dual-Rail API: USDC on Base (x402) & Bitcoin Lightning (L402)",
        description=(
            "SatFetch docs: 30-second IDE quickstarts, USDC on Base (x402) and Bitcoin Lightning "
            "(L402) payments, USD/EUR prices, submit your paid tool to earn 90% per call, free "
            "samples and security details."
        ),
        label="Documentation",
        changefreq="weekly",
        priority="0.7",
    ),
    "/changelog": SeoMeta(
        title="SatFetch Dual-Rail Changelog — v1.2.0, v1.2.3 and v1.3.0 Releases",
        description=(
            "Public SatFetch changelog: v1.3.0 workflow composer, verified webhook box with bounded "
            "long-poll, deterministic table extractor, live proof explorer, first-party marketplace tools, "
            "canonical machine contract and dual-rail USDC on Base (x402) + Bitcoin Lightning (L402) payments."
        ),
        label="Changelog",
        changefreq="weekly",
        priority="0.6",
    ),
    "/proofs": SeoMeta(
        title="Live Proof & Receipt Explorer — USDC on Base (x402) & Lightning L402",
        description=(
            "Verify signed X-L402-Receipt tokens and observation attestations against the append-only "
            "SatFetch proof ledger. Browse the live feed, check expected URLs and response hashes with "
            "dual-rail USDC on Base (x402) and Bitcoin Lightning (L402) access."
        ),
        label="Proof Explorer",
        changefreq="weekly",
        priority="0.8",
    ),
}

TOOL_SLUGS: tuple[str, ...] = (
    "js-web-scraper",
    "dns-ssl-checker",
    "pdf-to-markdown",
    "anonymous-screenshot",
    "disposable-webhook",
    "agent-memory-escrow",
    "structured-extract",
    "diff",
    "diff-monitor",
    "llms-audit",
)

_TOOL_META: dict[str, SeoMeta] = {
    "js-web-scraper": SeoMeta(
        title="JavaScript Scraper & Markdown API — USDC on Base (x402) & Lightning L402",
        description=(
            "Scrape JavaScript websites without an account: headless Chromium renders SPAs and "
            "returns clean Markdown. 35 sats / $0.0280 USDC on Base (x402) / ~€0.0263 per call; "
            "all calls $0.002–$0.05 or ~€0.002–€0.04 with Lightning L402."
        ),
        label="JavaScript Web Scraper",
        changefreq="weekly",
        priority="0.8",
    ),
    "dns-ssl-checker": SeoMeta(
        title="DNS, SPF, DMARC & SSL Audit Tool — USDC on Base (x402) & Lightning L402",
        description=(
            "Audit DNS, SPF, DMARC and TLS/SSL instantly. Get a security score, findings and "
            "report for 15 sats / $0.0120 USDC on Base (x402) / ~€0.0113 per call with no signup "
            "or API key. Pay with USDC on Base or Lightning L402."
        ),
        label="DNS, SPF, DMARC & SSL Checker",
        changefreq="weekly",
        priority="0.8",
    ),
    "pdf-to-markdown": SeoMeta(
        title="PDF to Clean Markdown API — USDC on Base (x402) & Lightning L402",
        description=(
            "Convert public PDFs up to 5 MB and 30 pages into clean Markdown with a SHA-256 "
            "proof. No account or upload; 10 sats / $0.0080 USDC on Base (x402) / ~€0.0075 per "
            "call via Lightning L402; API range $0.002–$0.05 or ~€0.002–€0.04."
        ),
        label="PDF to Markdown Converter",
        changefreq="weekly",
        priority="0.8",
    ),
    "anonymous-screenshot": SeoMeta(
        title="Website Screenshot & PDF Tool — USDC on Base (x402) & Lightning L402",
        description=(
            "Capture full-page PNG screenshots or PDFs of public websites in an isolated "
            "Chromium sandbox. No account or tracking; 50 sats / $0.0400 USDC on Base (x402) / "
            "~€0.0375 per capture with Lightning L402; range $0.002–$0.05 or ~€0.002–€0.04."
        ),
        label="Anonymous Website Screenshot Tool",
        changefreq="weekly",
        priority="0.8",
    ),
    "disposable-webhook": SeoMeta(
        title="Disposable Webhook & HTTP Inspector — USDC on Base (x402) & Lightning L402",
        description=(
            "Create a disposable webhook inbox without signup. Capture up to 25 HTTP requests "
            "for one hour, inspect headers and body. 20 sats / $0.0160 USDC on Base (x402) / "
            "~€0.0150 per call with Lightning L402; range $0.002–$0.05 or ~€0.002–€0.04."
        ),
        label="Disposable Webhook Inspector",
        changefreq="weekly",
        priority="0.8",
    ),
    "agent-memory-escrow": SeoMeta(
        title="AI Agent Vault, Fix Registry & Escrow — USDC on Base (x402) & Lightning L402",
        description=(
            "Give AI agents a zero-knowledge vault, fix registry and escrow with verifier "
            "release. No accounts; pay 5–50 sats / $0.002–$0.05 USDC on Base (x402) / "
            "~€0.002–€0.04 per call with Bitcoin Lightning L402."
        ),
        label="AI Agent Vault, Fix Registry & Escrow",
        changefreq="weekly",
        priority="0.8",
    ),
    "structured-extract": SeoMeta(
        title="Structured Extract API — Typed JSON from Web Pages via USDC & L402",
        description=(
            "Extract typed JSON fields from any public web page with a strict schema and optional CSS selectors. "
            "25 sats per call / $0.0200 USDC on Base (x402) / ~€0.0188 via Lightning L402; dual-rail range "
            "$0.002–$0.05 or ~€0.002–€0.04 per call."
        ),
        label="Structured Extract API",
        changefreq="weekly",
        priority="0.8",
    ),
    "diff": SeoMeta(
        title="Semantic Diff API — Noise-Aware Page Change Detection with USDC & L402",
        description=(
            "Deterministically diff a public page against a baseline with noise filtering, changed sections and "
            "numeric/price changes. 20 sats static / 45 sats render_js, or $0.0160-$0.0360 USDC on Base (x402) / "
            "~€0.0150-€0.0338 via Lightning L402; always paid and stateless."
        ),
        label="Semantic Diff API",
        changefreq="weekly",
        priority="0.8",
    ),
    "diff-monitor": SeoMeta(
        title="Diff Monitor API — Stateless Page Change Detection with USDC & L402",
        description=(
            "Statelessly monitor a public page and diff clean Markdown against your previous snapshot or hash. "
            "20 sats per call / $0.0160 USDC on Base (x402) / ~€0.0150 via Lightning L402; dual-rail range "
            "$0.002–$0.05 or ~€0.002–€0.04 per call, nothing stored."
        ),
        label="Diff Monitor API",
        changefreq="weekly",
        priority="0.8",
    ),
    "llms-audit": SeoMeta(
        title="LLMs.txt & AI-Readiness GEO Audit — USDC on Base (x402) & L402",
        description=(
            "Audit how discoverable your site is for AI agents and LLM search: llms.txt, robots.txt AI "
            "crawlers, JSON-LD, clean markdown and security headers scored 0–100. 30 sats / $0.0240 USDC on Base "
            "(x402) / ~€0.0225 via Lightning L402; dual-rail range $0.002–$0.05 or ~€0.002–€0.04."
        ),
        label="AI-Readiness & GEO Audit",
        changefreq="weekly",
        priority="0.8",
    ),
}

for _slug, _meta in _TOOL_META.items():
    SEO_ROUTES[f"/tools/{_slug}"] = _meta


TOOL_PAGES: dict[str, dict[str, Any]] = {
    "js-web-scraper": {
        "slug": "js-web-scraper",
        "eyebrow": "HEADLESS CHROMIUM SCRAPER API",
        "h1": "Headless Chromium JavaScript Scraper & Markdown API without Account",
        "lead": (
            "Render JavaScript-heavy pages with sandboxed headless Chromium and get clean "
            "LLM-ready Markdown, page metadata and optional CSS selector extracts. No account, "
            "no browser cluster and no API key: pay 35 sats / $0.0280 USDC on Base (x402) / "
            "~€0.0263 per successful call with Lightning L402 or USDC on Base."
        ),
        "endpoint": RENDER_EXTRACT_PATH,
        "price_sats": 35,
        "price_label": "35 sats",
        "app_tab": "reader",
        "features": [
            (
                "Real JavaScript rendering",
                "React, Next.js, Vue and other single-page apps run in an isolated Chromium "
                "BrowserContext with a hard 6-second deadline. Each request gets a fresh context.",
            ),
            (
                "Markdown, metadata and selectors",
                "The response includes clean Markdown plus extracted metadata. Pass up to five "
                "selector keys with CSS selectors to pull prices, titles, links or tables into JSON.",
            ),
            (
                "SSRF-safe and sandboxed",
                "DNS pinning blocks private networks. WebSockets, WebRTC, workers and non-HTTP "
                "schemes are blocked. External text is marked X-Content-Trust: untrusted.",
            ),
        ],
        "steps": [
            "Open the 1-Click Web App Reader tab or send POST /v1/render-extract with a public https URL.",
            "Pay 35 sats via Bitcoin Lightning L402 or $0.0280 USDC on Base (x402), or use your prepaid macaroon.",
            "Receive Markdown, metadata and selected fields as JSON. Failed renders cost 0 sats.",
        ],
        "example_body": {
            "url": "https://example.com/app",
            "selectors": {"price": ".price", "titles": ["h2.title"]},
        },
        "example_note": "Example request body for POST /v1/render-extract",
        "faq": [
            (
                "Why use a headless Chromium API instead of requests or curl?",
                "Static HTTP clients only see the initial HTML. The Chromium renderer executes "
                "JavaScript so client-rendered content becomes readable Markdown and JSON.",
            ),
            (
                "Do I need an account or API key?",
                "No. Send the request, pay the Lightning invoice or USDC on Base (x402, X-PAYMENT) from the HTTP 402 challenge "
                "and retry with Authorization: L402 <macaroon>:<preimage>.",
            ),
            (
                "What does a JavaScript scrape cost?",
                "35 sats per successful call. Failed or invalid calls cost 0 sats (fair billing) "
                "and the free tier allows light calls on other endpoints without signup.",
            ),
            (
                "Can I extract specific CSS selectors?",
                "Yes. Add a selectors object with up to 5 keys and 3 selectors per key (15 total). "
                "Values are returned in the structured JSON result.",
            ),
        ],
        "related": [
            ("Static pages are cheaper", "/tools/pdf-to-markdown", "PDF to Markdown API — 10 sats per document."),
            ("Full API documentation", "/llms.txt", "Endpoints, L402 payment flow and MCP setup."),
            ("Compare prices", "/pricing", "All L402 call prices in sats, USD and EUR."),
        ],
    },
    "dns-ssl-checker": {
        "slug": "dns-ssl-checker",
        "eyebrow": "DNS & TLS SECURITY AUDIT API",
        "h1": "Instant DNS, SPF, DMARC & TLS/SSL Security Audit Tool",
        "lead": (
            "Audit a public domain in one call: DNS records, SPF, DMARC, TLS certificate "
            "details and chain validation. Get a 0-100 score and structured findings for 15 sats "
            "($0.0120 USDC on Base / ~€0.0113) with Lightning L402 or USDC on Base x402, "
            "without creating an account."
        ),
        "endpoint": DNS_SSL_AUDIT_PATH,
        "price_sats": 15,
        "price_label": "15 sats",
        "app_tab": "report",
        "features": [
            (
                "DNS, SPF and DMARC checks",
                "Inspect A/AAAA, MX, TXT, SPF and DMARC policy records and surface missing or "
                "weak email authentication settings as clear findings.",
            ),
            (
                "TLS certificate and chain review",
                "Resolve the host, connect with pinned public IP validation and report certificate "
                "subject, issuer, validity window and TLS protocol details.",
            ),
            (
                "Score and actionable report",
                "Every audit returns a heuristic 0-100 score, severity weights and a findings "
                "summary. The Web App renders a grade, badges and a downloadable Markdown report.",
            ),
        ],
        "steps": [
            "Open the Web App Security Report tab or POST /v1/dns-ssl-audit with a bare domain such as example.com.",
            "Pay 15 sats / $0.0120 USDC on Base (x402) / ~€0.0113 via Lightning L402 or use prepaid credit.",
            "Read the JSON report with dns, tls, findings, findings_summary and score.",
        ],
        "example_body": {"domain": "example.com"},
        "example_note": "Example request body for POST /v1/dns-ssl-audit",
        "faq": [
            (
                "What does the DNS and SSL checker test?",
                "It checks public DNS records, SPF and DMARC configuration, TLS certificate "
                "metadata, chain validity and protocol details, then returns scored findings.",
            ),
            (
                "Is this a replacement for a penetration test?",
                "No. It is an automated configuration and certificate audit for quick triage. "
                "Use it before launch or in monitoring, not as a full security assessment.",
            ),
            (
                "How much does a security audit cost?",
                "15 sats / $0.0120 / ~€0.0113 per successful audit via Bitcoin Lightning L402 or "
                "USDC on Base (x402). Failed calls settle at 0 sats. A bundle call, /v1/site-report "
                "(50 sats / $0.0400 / ~€0.0375), combines several checks.",
            ),
            (
                "Do you need credentials or access to my DNS provider?",
                "No. Everything uses public DNS and public TLS endpoints. No login, API key or "
                "domain ownership proof is required.",
            ),
        ],
        "related": [
            ("Screenshot a site anonymously", "/tools/anonymous-screenshot", "Full-page PNG or PDF capture."),
            ("Pricing overview", "/pricing", "Every L402 endpoint with sats, USD and EUR estimates."),
            ("API reference", "/llms.txt", "Ready-to-copy curl and agent instructions."),
        ],
    },
    "pdf-to-markdown": {
        "slug": "pdf-to-markdown",
        "eyebrow": "PDF TO MARKDOWN API",
        "h1": "Convert PDF to Clean LLM-Ready Markdown API & Online Tool",
        "lead": (
            "Turn a public PDF up to 5 MB and 30 pages into clean Markdown for LLM context, "
            "search indexing or documentation. No upload form, no account: 10 sats / $0.0080 USDC "
            "on Base (x402) / ~€0.0075 per converted document with a SHA-256 content proof."
        ),
        "endpoint": PDF_TO_MARKDOWN_PATH,
        "price_sats": 10,
        "price_label": "10 sats",
        "app_tab": "pdf",
        "features": [
            (
                "Markdown made for LLMs",
                "Headings, paragraphs, lists, tables and code blocks become readable Markdown "
                "without menu clutter, ready to paste into prompts or a RAG pipeline.",
            ),
            (
                "SHA-256 proof of content",
                "Every result includes content_sha256 and source metadata so agents can verify "
                "which document version produced the text.",
            ),
            (
                "Bounded and safe",
                "Only public HTTP(S) PDF URLs are fetched through the SSRF-safe pinned network "
                "layer. Files are capped at 5 MB and 30 pages; failed conversions cost 0 sats.",
            ),
        ],
        "steps": [
            "Open the Web App PDF to Markdown tab or send POST /v1/pdf-to-markdown with a public PDF URL.",
            "Pay 10 sats / $0.0080 USDC on Base (x402) / ~€0.0075 via Lightning L402 or use prepaid credit.",
            "Download or copy the Markdown and check the returned SHA-256 proof.",
        ],
        "example_body": {"url": "https://example.com/report.pdf"},
        "example_note": "Example request body for POST /v1/pdf-to-markdown",
        "faq": [
            (
                "Can I convert a local PDF?",
                "The API fetches public HTTP or HTTPS URLs only. Upload the PDF to your own "
                "public storage first, then send that URL. No file is uploaded to SatFetch.",
            ),
            (
                "What are the PDF limits?",
                "Up to 5 MB and 30 pages per document. Encrypted, malformed or oversized PDFs "
                "return a clear validation error and are not charged.",
            ),
            (
                "How much does PDF to Markdown cost?",
                "10 sats / $0.0080 / ~€0.0075 per successful conversion via Lightning L402 or USDC "
                "on Base (x402). The 5,000-sat bundle covers 500 conversions, and failed calls cost 0 sats.",
            ),
            (
                "Is the output suitable for RAG and LLM prompts?",
                "Yes. The Markdown keeps structural meaning and includes a content hash so your "
                "pipeline can cache and deduplicate converted documents.",
            ),
        ],
        "related": [
            ("Scrape JavaScript pages", "/tools/js-web-scraper", "Headless Chromium render and extract API."),
            ("Try it in the Web App", "/app", "No-install PDF to Markdown tab with download button."),
            ("API docs", "/llms.txt", "Full request and response examples."),
        ],
    },
    "anonymous-screenshot": {
        "slug": "anonymous-screenshot",
        "eyebrow": "ANONYMOUS SCREENSHOT & PDF API",
        "h1": "Privacy Full-Page Website Screenshot & PDF Capture Tool",
        "lead": (
            "Capture a full-page PNG screenshot or PDF of any public website in an isolated "
            "Chromium sandbox. No signup, no tracking and no browser install: 50 sats / $0.0400 "
            "USDC on Base (x402) / ~€0.0375 per capture with Bitcoin Lightning L402 or USDC on Base."
        ),
        "endpoint": SCREENSHOT_PDF_PATH,
        "price_sats": 50,
        "price_label": "50 sats",
        "app_tab": "shot",
        "features": [
            (
                "PNG or PDF output",
                "Choose format=png for a webpage screenshot or format=pdf for a print-style "
                "capture. Set full_page=true to capture up to 8000 pixels of page height.",
            ),
            (
                "Isolated Chromium runtime",
                "Each capture runs in a fresh BrowserContext with image, media and font requests "
                "controlled, a hard deadline and egress through the validating proxy.",
            ),
            (
                "No account and no tracking pixels",
                "SatFetch serves no ads, external fonts or analytics. The capture only visits "
                "the public URL you submit, and the result comes with a SHA-256 hash.",
            ),
        ],
        "steps": [
            "Open the Web App Screenshot/PDF tab or send POST /v1/screenshot-pdf with url and format.",
            "Pay 50 sats / $0.0400 USDC on Base (x402) / ~€0.0375 via Lightning L402 or use prepaid credit.",
            "Preview the image in the browser or decode the returned base64 payload.",
        ],
        "example_body": {"url": "https://example.com", "format": "png", "full_page": True},
        "example_note": "Example request body for POST /v1/screenshot-pdf",
        "faq": [
            (
                "Can I capture a full-page screenshot?",
                "Yes. Send full_page: true to render the complete page up to 8000 pixels tall, "
                "or leave it false for the viewport only.",
            ),
            (
                "Can I get a PDF instead of a PNG?",
                "Yes. Set format to pdf. Both formats cost 50 sats and run in the same isolated "
                "Chromium sandbox.",
            ),
            (
                "Does the screenshot tool store my pages?",
                "No account or page archive is kept. The sandbox returns the capture with a "
                "content hash and failed captures cost 0 sats.",
            ),
            (
                "Which URLs are allowed?",
                "Only public HTTP or HTTPS URLs on standard ports. Private IPs, localhost and "
                "redirects to local addresses are blocked by the SSRF-safe resolver.",
            ),
        ],
        "related": [
            ("Audit the domain too", "/tools/dns-ssl-checker", "DNS, SPF, DMARC and TLS audit tool."),
            ("Open the Web App", "/app", "Screenshot and PDF tab with preview and download."),
            ("Pricing", "/pricing", "50 sats per capture; 100 captures in the 5,000-sat bundle."),
        ],
    },
    "disposable-webhook": {
        "slug": "disposable-webhook",
        "eyebrow": "DISPOSABLE WEBHOOK INBOX API",
        "h1": "Instant Disposable Webhook & HTTP Request Inspector — No Signup",
        "lead": (
            "Create a temporary webhook inbox for one hour, send any HTTP request to its public "
            "hook URL and inspect the method, headers, query and body. No signup, no server "
            "setup: 20 sats / $0.0160 USDC on Base (x402) / ~€0.0150 per inbox via Lightning L402 or USDC on Base."
        ),
        "endpoint": WEBHOOK_BOX_PATH,
        "price_sats": 20,
        "price_label": "20 sats",
        "app_tab": "hook",
        "features": [
            (
                "One-click temporary inbox",
                "POST /v1/webhook-box returns a box_id, hook_url, read_token, inbox_url and "
                "expiry. Use the read token to poll captured requests until the box closes.",
            ),
            (
                "Request inspector",
                "Every captured request records HTTP method, query string, headers, body and "
                "arrival time, with limits of 25 requests and 64 KB per request.",
            ),
            (
                "Automatic expiry",
                "The inbox lives for one hour and then stops accepting requests. No long-lived "
                "infrastructure or account is left behind.",
            ),
        ],
        "steps": [
            "Open the Web App Webhook Box tab or POST /v1/webhook-box with an empty JSON object {}.",
            "Pay the 20-sat invoice and copy the returned hook_url into the service or script you test.",
            "Send a request to the hook URL and inspect it live in the app or with the read_token.",
        ],
        "example_body": {},
        "example_note": "Example request body for POST /v1/webhook-box",
        "faq": [
            (
                "How long does a disposable webhook stay active?",
                "One hour from creation. It accepts at most 25 requests with a maximum body of "
                "65536 bytes per request.",
            ),
            (
                "How do I read captured requests?",
                "Open the Webhook Box tab in the 1-click Web App, or call the webhook box read "
                "endpoint with the box_id and read_token returned at creation.",
            ),
            (
                "Can I use it to debug Stripe, GitHub or Zapier webhooks?",
                "Yes. Any HTTP client that can reach the public hook_url can send a request; "
                "the inspector shows method, query, headers and body.",
            ),
            (
                "What does a disposable webhook cost?",
                "20 sats / $0.0160 / ~€0.0150 per inbox via Lightning L402 or USDC on Base (x402). Failed creation costs 0 sats and the "
                "read/inspect step is free with the box read token.",
            ),
        ],
        "related": [
            ("Test agent payments", "/tools/agent-memory-escrow", "Vault, fix registry and Lightning escrow for AI agents."),
            ("Open the Web App", "/app", "Webhook Box tab with live polling."),
            ("API reference", "/llms.txt", "Webhook box paths and payload details."),
        ],
    },
    "agent-memory-escrow": {
        "slug": "agent-memory-escrow",
        "eyebrow": "AI AGENT TOOLS: VAULT, FIX REGISTRY & ESCROW",
        "h1": "Zero-Knowledge AI Agent Vault, Fix Registry & Lightning Escrow",
        "lead": (
            "Give autonomous agents persistent encrypted memory, a shared registry of verified "
            "developer fixes and prepaid Lightning escrow with verifier release. No accounts: "
            "pay per call with USDC on Base (x402), Bitcoin Lightning L402, or prepaid credit."
        ),
        "endpoint": VAULT_PUT_PATH,
        "price_sats": 5,
        "price_label": "from 5 sats",
        "app_tab": "marketplace",
        "features": [
            (
                "Zero-knowledge vault",
                "Store a client-side encrypted blob up to 64 KB under a signed Nostr pubkey for "
                "30 days (5 sats put). Read and delete calls verify your signature; the server "
                "never receives your plaintext or key.",
            ),
            (
                "Agent fix registry",
                "Look up verified fixes for an error message with POST /v1/fix-lookup (10 sats, "
                "free when nothing matches) and contribute new fixes through the free route.",
            ),
            (
                "Lightning escrow with verifier release",
                "Lock prepaid sats for an agent task, submit a result hash and let a verifier "
                "token or Nostr signature approve release or refund. Escrow fees follow the "
                "same 10% platform rule with a 5-sat minimum.",
            ),
            (
                "Agent reputation attestations",
                "Verify Nostr Schnorr key ownership and receive a signed 0-100 trust score "
                "attestation for 10 sats to support agent-to-agent decisions.",
            ),
        ],
        "steps": [
            "Create a prepaid balance or pay single calls with USDC on Base (x402) or Lightning L402.",
            "Use vault put/get/delete, fix lookup, reputation or escrow create/submit/verify through the API or MCP server.",
            "Record each result hash and receipt for an auditable agent workflow.",
        ],
        "example_body": {
            "pubkey": "0" * 64,
            "signature": "0" * 128,
            "note_id": "notes-1",
            "ciphertext": "...",
            "alg": "ChaCha20-Poly1305",
        },
        "example_note": "Example request body for POST /v1/vault/put (client-side encrypted payload)",
        "faq": [
            (
                "What does zero-knowledge mean for the vault?",
                "Encryption happens on the client. SatFetch only stores ciphertext, a note id, "
                "sizes and hashes, so the service cannot read your agent memory.",
            ),
            (
                "How does Lightning escrow release funds?",
                "The client locks prepaid sats with a task and expected hash. After the executor "
                "submits work, an authorized verifier token or Nostr signature approves release "
                "or triggers a refund.",
            ),
            (
                "Which tools can an AI agent call?",
                "Vault put/get/delete, fix lookup and contribute, agent reputation, escrow "
                "create/submit/verify, plus the standard scraping, DNS, PDF, screenshot and "
                "marketplace tools.",
            ),
            (
                "Do agents need an account?",
                "No. Agents use L402 macaroons or prepaid credit, and can call the same tools "
                "over HTTP, A2A JSON-RPC or the MCP stdio server.",
            ),
        ],
        "related": [
            ("Community Marketplace", "/about", "Third-party L402 tools with a 10% platform fee."),
            ("Open the Web App", "/app", "Try tools and the Community Marketplace in your browser."),
            ("Full API reference", "/llms.txt", "Exact payloads for vault, fix, reputation and escrow."),
        ],
    },
    "structured-extract": {
        "slug": "structured-extract",
        "eyebrow": "SCHEMA-DRIVEN JSON EXTRACTION API — ALWAYS PAID",
        "h1": "Structured Extract API: Typed JSON from Any Web Page for AI Agents",
        "lead": (
            "Send a public URL plus a 1–25 field schema and get typed JSON back: strings, numbers, booleans, "
            "arrays and URLs from JSON-LD, OpenGraph/meta tags, optional CSS selectors, semantic tables/lists "
            "and clean text. No account or API key: pay 25 sats / $0.0200 USDC on Base (x402) / ~€0.0188 per "
            "successful call with Lightning L402 or USDC on Base."
        ),
        "endpoint": STRUCTURED_EXTRACT_PATH,
        "price_sats": 25,
        "price_label": "25 sats",
        "app_tab": "reader",
        "features": [
            (
                "Strict schema, typed output",
                "Define 1–25 fields with type string, number, boolean, array or url. The deterministic extractor "
                "returns fields, missing_fields, sources, content_sha256 and fetched_at_utc without LLM guesswork.",
            ),
            (
                "Selectors plus semantic evidence",
                "Optional per-field CSS selectors (up to 256 characters, same safe validation as render-extract) "
                "take priority; JSON-LD, OpenGraph/meta tags, tables, lists and clean text fill the rest.",
            ),
            (
                "SSRF-safe fetch or isolated render",
                "Pages are fetched through the DNS-pinned SafeFetcher, or through the isolated l402-renderer when "
                "render_js is true. Private, loopback and self-host targets are blocked; content is marked untrusted.",
            ),
        ],
        "steps": [
            "Send POST /v1/structured-extract with url, schema and optional selectors or render_js.",
            "Pay 25 sats via Bitcoin Lightning L402, $0.0200 USDC on Base (x402), or prepaid credit.",
            "Receive typed fields, missing_fields, sources, content_sha256 and fetched_at_utc with X-Content-Trust: untrusted.",
        ],
        "example_body": {
            "url": "https://example.com/product",
            "schema": {"title": "string", "price": "number", "in_stock": "boolean"},
            "selectors": {"price": ".price"},
            "render_js": False,
        },
        "example_note": "Example request body for POST /v1/structured-extract",
        "faq": [
            (
                "Which field types can I request?",
                "Each schema field uses one of string, number, boolean, array or url. A schema must have 1–25 "
                "fields; values that cannot be coerced strictly are listed in missing_fields.",
            ),
            (
                "Do I need CSS selectors?",
                "No. Selectors are optional and evaluated per field name. Without them the deterministic chain uses "
                "JSON-LD, OpenGraph/meta tags, semantic tables and lists, then clean text label/value lines.",
            ),
            (
                "When should render_js be true?",
                "Use render_js true for JavaScript-heavy pages such as React or Next.js apps. The page renders in the "
                "isolated l402-renderer before the same deterministic extraction runs; static pages are faster with false.",
            ),
            (
                "How much does Structured Extract cost?",
                "25 sats / $0.0200 USDC on Base (x402) / ~€0.0188 per successful call via Lightning L402 or x402. "
                "The 5,000-sat bundle covers 200 structured extractions, and failed calls cost 0 sats.",
            ),
        ],
        "related": [
            ("JavaScript Web Scraper", "/tools/js-web-scraper", "Render SPAs and get clean Markdown plus metadata."),
            ("Metadata extractor", "/tools/js-web-scraper#example", "Inspect JSON-LD, OpenGraph and canonical tags."),
            ("Full API reference", "/llms.txt", "Exact payloads, error codes and MCP tool descriptions."),
        ],
    },
    "diff-monitor": {
        "slug": "diff-monitor",
        "eyebrow": "STATELESS PAGE DIFF API — ALWAYS PAID",
        "h1": "Diff Monitor API: Stateless Page Change Detection for AI Agents",
        "lead": (
            "Check whether a public page changed since your last snapshot without storing anything server-side. "
            "Send the URL plus an optional previous_markdown (max 100,000 characters) and previous_sha256, and get "
            "changed, bounded added/removed lines and change_ratio. 20 sats / $0.0160 USDC on Base (x402) / "
            "~€0.0150 per successful call with Lightning L402 or USDC on Base."
        ),
        "endpoint": DIFF_MONITOR_PATH,
        "price_sats": 20,
        "price_label": "20 sats",
        "app_tab": "reader",
        "features": [
            (
                "Fully stateless",
                "No snapshots are stored in a database. Your agent keeps previous_markdown or previous_sha256 and "
                "the API recomputes the live page comparison on each call.",
            ),
            (
                "Hash and line diff",
                "The API fetches the page through the SafeFetcher, builds clean Markdown, returns current_sha256 and "
                "compares lines with difflib to report changed, added_lines, removed_lines and change_ratio.",
            ),
            (
                "Bounded against diff bombs",
                "previous_markdown is capped at 100,000 characters and the unified diff emits at most 200 lines total "
                "with diff_truncated set when more changes exist. Content is marked X-Content-Trust: untrusted.",
            ),
        ],
        "steps": [
            "Send POST /v1/diff-monitor with url and optionally previous_markdown and previous_sha256.",
            "Pay 20 sats via Bitcoin Lightning L402, $0.0160 USDC on Base (x402), or prepaid credit.",
            "Store the returned current_sha256 and Markdown for the next stateless comparison.",
        ],
        "example_body": {
            "url": "https://example.com/pricing",
            "previous_sha256": "0" * 64,
            "previous_markdown": "# Old pricing\nStarter plan: $9/month",
        },
        "example_note": "Example request body for POST /v1/diff-monitor",
        "faq": [
            (
                "Does Diff Monitor store my snapshots?",
                "No. The endpoint is fully stateless. You send the previous markdown or hash each time, and nothing "
                "is saved in a database or file. Keep snapshots in your own agent memory or storage.",
            ),
            (
                "How does hash comparison work?",
                "current_sha256 is the SHA-256 of the current clean Markdown. When previous_sha256 matches it, "
                "changed is false and hash_matched is true; otherwise changed is true and the line diff is returned.",
            ),
            (
                "Is there a size limit on previous_markdown?",
                "Yes. previous_markdown is strictly limited to 100,000 characters and the diff output is capped at 200 "
                "lines total to protect the worker pool against CPU and memory abuse.",
            ),
            (
                "How much does Diff Monitor cost?",
                "20 sats / $0.0160 USDC on Base (x402) / ~€0.0150 per successful call via Lightning L402 or x402. "
                "The 5,000-sat bundle covers 250 diff checks, and failed calls cost 0 sats.",
            ),
        ],
        "related": [
            ("Clean Markdown", "/tools/js-web-scraper", "Extract the Markdown snapshot that Diff Monitor compares."),
            ("Full API reference", "/llms.txt", "Exact payloads, limits and MCP tool descriptions."),
            ("Pricing", "/pricing", "All dual-rail prices in sats, USDC, USD and EUR."),
        ],
    },
    "diff": {
        "slug": "diff",
        "eyebrow": "NOISE-AWARE SEMANTIC DIFF — ALWAYS PAID",
        "h1": "Semantic Diff API: Deterministic Page Changes for AI Agents",
        "lead": (
            "Compare a live public page against a baseline and get changed, added_sections, removed_sections, "
            "numeric_changes and current_sha256. ignore_noise filters timestamps, relative times, UUIDs, hex nonces "
            "and footer/cookie noise deterministically. 20 sats / $0.0160 USDC on Base (x402) / ~€0.0150 static, "
            "or 45 sats / $0.0360 / ~€0.0338 with render_js=true."
        ),
        "endpoint": DIFF_PATH,
        "price_sats": 20,
        "price_label": "20 sats static / 45 sats render_js",
        "app_tab": "reader",
        "features": [
            (
                "Shared stateless engine",
                "POST /v1/diff and POST /v1/diff-monitor use the same deterministic semantic diff engine; "
                "nothing is stored server-side and baseline_markdown is capped at 100,000 characters.",
            ),
            (
                "Noise filtering",
                "With ignore_noise=true ISO timestamps, relative times such as 2 hours ago, UUIDs, hex nonces and "
                "standard cookie/footer lines are filtered before comparison.",
            ),
            (
                "Structured changes",
                "Returns changed, added_sections, removed_sections, numeric_changes, current_sha256, bounded "
                "line diffs and X-Content-Trust: untrusted.",
            ),
        ],
        "steps": [
            "Send POST /v1/diff with url, baseline_markdown or baseline_sha256, and ignore_noise=true.",
            "Pay 20 sats static or 45 sats render_js via L402, x402 USDC on Base, or prepaid credit.",
            "Apply the structured section and numeric_changes report in your agent workflow.",
        ],
        "example_body": {
            "url": "https://example.com/pricing",
            "baseline_markdown": "# Pricing\nStarter plan: $9/month",
            "ignore_noise": True,
            "render_js": False,
        },
        "example_note": "Example request body for POST /v1/diff",
        "faq": [
            (
                "How is /v1/diff different from /v1/diff-monitor?",
                "They share the same stateless engine and response fields. /v1/diff is the semantic diff entry point "
                "with ignore_noise defaulting to true and baseline_* names; diff-monitor keeps previous_* aliases.",
            ),
            (
                "How much does Semantic Diff cost?",
                "20 sats / $0.0160 USDC on Base (x402) / ~€0.0150 for a static fetch, or 45 sats / $0.0360 / "
                "~€0.0338 when render_js is true. Failed calls cost 0 sats.",
            ),
            (
                "Does noise filtering hide real changes?",
                "No. Only ISO timestamps, relative times, UUIDs, long hex nonces and standard cookie/footer lines are "
                "normalized; section text and numeric/price changes remain visible.",
            ),
            (
                "Is the baseline stored on your servers?",
                "No. /v1/diff is stateless: send baseline_markdown or baseline_sha256 on every call. We do not store "
                "baselines, and baseline_markdown is capped at 100,000 characters.",
            ),
        ],
        "related": [
            ("Diff Monitor", "/tools/diff-monitor", "Legacy previous_* aliases on the same stateless engine."),
            ("Full API reference", "/llms.txt", "Exact payloads, limits and MCP tool descriptions."),
            ("Pricing", "/pricing", "All dual-rail prices in sats, USDC, USD and EUR."),
        ],
    },
    "llms-audit": {
        "slug": "llms-audit",
        "eyebrow": "AI-READINESS & GEO AUDIT API — ALWAYS PAID",
        "h1": "LLMs.txt & AI-Readiness GEO Audit API for AI Search Visibility",
        "lead": (
            "Audit how discoverable and usable a domain is for AI agents and LLM search engines. The API inspects "
            "/llms.txt, /robots.txt AI crawler rules, JSON-LD, clean Markdown, agent/MCP discovery and HTTPS security "
            "headers, then returns a deterministic 0–100 score and concrete recommendations. 30 sats / $0.0240 USDC "
            "on Base (x402) / ~€0.0225 per call with Lightning L402 or USDC on Base."
        ),
        "endpoint": LLMS_AUDIT_PATH,
        "price_sats": 30,
        "price_label": "30 sats",
        "app_tab": "security",
        "features": [
            (
                "Six weighted checks, 0–100 score",
                "llms_txt (25), robots_ai_crawlers (15), schema_json_ld (15), clean_markdown_extractable (20), "
                "agent_or_mcp_discovery (15) and https_and_security_headers (10) produce a deterministic ai_readiness_score.",
            ),
            (
                "Bounded, same-origin SafeFetcher probes",
                "The URL is validated first, then at most four same-origin discovery resources are fetched through the "
                "SSRF-safe SafeFetcher under asyncio.Semaphore(4): /llms.txt, /robots.txt, agent.json and mcp.json.",
            ),
            (
                "Concrete recommendations and shareable proof",
                "Every failed check adds a concrete remediation step. Set share=true to create a public read-only "
                "/report/{id} page with a 144-bit ID and strict script-src 'none' CSP.",
            ),
        ],
        "steps": [
            "Send POST /v1/llms-audit with url and optional share=true.",
            "Pay 30 sats via Bitcoin Lightning L402, $0.0240 USDC on Base (x402), or prepaid credit.",
            "Read ai_readiness_score, weighted checks, recommendations and content_sha256; share the /report/{id} link when share is true.",
        ],
        "example_body": {"url": "https://example.com", "share": False},
        "example_note": "Example request body for POST /v1/llms-audit",
        "faq": [
            (
                "What does the AI-readiness score measure?",
                "Six weighted checks: llms.txt (25), robots.txt AI crawler access (15), valid JSON-LD (15), machine-"
                "readable clean Markdown (20), agent/MCP discovery metadata (15) and HTTPS security headers (10).",
            ),
            (
                "How many requests does LLMs Audit make?",
                "One root page fetch plus at most four same-origin discovery probes (/llms.txt, /robots.txt, "
                "/.well-known/agent.json, /.well-known/mcp.json), bounded by asyncio.Semaphore(4). Redirects to other "
                "origins are discarded.",
            ),
            (
                "What does share=true do?",
                "It stores a public read-only proof report at GET /report/{report_id} with a 144-bit unguessable ID, "
                "escaped fields and a script-src 'none' Content-Security-Policy. Reports expire after 7 days.",
            ),
            (
                "How much does LLMs Audit cost?",
                "30 sats / $0.0240 USDC on Base (x402) / ~€0.0225 per successful call via Lightning L402 or x402. "
                "The 5,000-sat bundle covers 166 audits, and failed calls cost 0 sats.",
            ),
        ],
        "related": [
            ("DNS, SPF, DMARC & SSL Checker", "/tools/dns-ssl-checker", "Verify the transport and DNS security baseline."),
            ("Full API reference", "/llms.txt", "Exact payloads, response fields and MCP tool descriptions."),
            ("Open the Web App", "/app", "Try paid tools and the Community Marketplace in your browser."),
        ],
    },
}


FAQ_BY_PATH: dict[str, tuple[tuple[str, str], ...]] = {
    "/": (
        (
            "What is an L402 API?",
            "L402 is an HTTP 402 payment flow built on Bitcoin Lightning. The API replies with "
            "a macaroon and a Lightning invoice; after paying you retry the same request with "
            "Authorization: L402 <macaroon>:<preimage>.",
        ),
        (
            "Is there a free tier?",
            "Yes. Light endpoints include a free tier per client network before payment starts, "
            "for example 5 free light calls per 24 hours. Scripting clients with an empty or "
            "default User-Agent skip the free tier and receive HTTP 402 directly.",
        ),
        (
            "Do I need an account, API key or credit card?",
            "No. SatFetch has zero-KYC access: no account, no API key, no credit card and no "
            "subscription. Pay per successful call with USDC on Base (x402), Bitcoin Lightning, or prepaid sats.",
        ),
        (
            "Can AI agents use the API through MCP or A2A?",
            "Yes. Agents can call the HTTP API, use the MCP stdio server via uvx satsforge-mcp, "
            "or use the A2A JSON-RPC 2.0 bridge at /a2a.",
        ),
        (
            "How does prepaid credit work?",
            "POST /v1/topup with amount_sats 100, 500 or 5,000 returns a prepaid macaroon and "
            "invoice. Pay and activate it, then send the L402 header to any paid endpoint; "
            "credit is valid 365 days after the last successful activity (sliding expiry).",
        ),
    ),
    "/app": (
        (
            "How do I use the 1-click Web App?",
            "Choose a tab, enter a public URL, domain, search query or PDF URL, and click the "
            "action button. Pay each call with USDC on Base (x402, X-PAYMENT, eip155:8453), a Lightning invoice, or prepaid credit.",
        ),
        (
            "Do I need an account or wallet extension?",
            "No account is needed. Any Lightning wallet can pay the QR invoice; WebLN wallets "
            "can pay with one click. Your L402 key is stored only in your browser.",
        ),
        (
            "Does a failed call cost sats?",
            "No. Fair billing charges only successful HTTP 2xx calls, so failed or invalid calls "
            "cost 0 sats. Prepaid credit is not deducted when a call fails.",
        ),
        (
            "What is the Community Marketplace tab?",
            "It lists third-party JSON tools behind the SatFetch L402 paywall. Makers receive "
            "90% of each paid call; SatFetch keeps a 10% platform fee with a 5-sat minimum.",
        ),
        (
            "How do I top up prepaid sats?",
            "Use the top-up card or /topup page to buy 100, 500 or 5,000 sats. Scan the Lightning "
            "QR code, pay, then activate the macaroon with the preimage.",
        ),
    ),
    "/pricing": (
        (
            "How much does each L402 API call cost?",
            "Prices range from 5 sats to 75 sats per call, with USDC on Base (x402) at $0.002 to "
            "$0.05 and EUR at ~€0.002 to €0.04. Every successful paid call charges the listed fixed "
            "price; failed calls cost 0 sats.",
        ),
        (
            "Is there a free tier?",
            "Yes. Light endpoints include free calls per client network per 24 hours, for "
            "example 5 free light calls, with web-search and per-domain limits. Paid endpoints "
            "always charge on success once the free tier is used.",
        ),
        (
            "What prepaid bundles are available?",
            "Prepaid credit comes in 100, 500 and 5,000 sat bundles. The 5,000-sat bundle covers "
            "up to 1,100 metadata calls or 500 PDF conversions, and stays valid 365 days after "
            "the last successful activity (sliding expiry).",
        ),
        (
            "Are prices fixed in sats or in euros?",
            "Prices are fixed in sats. EUR and USD values shown on the pricing page are display "
            "estimates based on the current BTC rate; the invoice is always in sats.",
        ),
        (
            "How does Community Marketplace pricing work?",
            "Makers set a price between 10 and 2,000 sats per call. SatFetch keeps 10% (minimum "
            "5 sats) and credits the remaining 90% to the maker's withdrawable balance.",
        ),
    ),
    "/proofs": (
        (
            "What can I verify on the Live Proof & Receipt Explorer?",
            "Paste any X-L402-Receipt token from a paid response to check its HMAC-SHA256 signature, "
            "ledger anchor, endpoint, charge and signed observation attestation, or paste a 16-character "
            "attestation_id to verify the attestation against the append-only ledger. Verification is free.",
        ),
        (
            "Are expected_url and response_sha256 checks supported?",
            "Yes. Both fields are optional on the receipt verify call: expected_url is compared with the "
            "private URL commitment without echoing the URL, and response_sha256 must match the signed "
            "receipt hash. For attestations, response_sha256 compares against content_sha256 through expected_content_sha256.",
        ),
        (
            "How does the live attestation feed work?",
            "GET /v1/attestations returns a newest-first page of public commitments and hashes from the "
            "append-only proof ledger. It never publishes raw URLs, page bodies or IP addresses.",
        ),
        (
            "Do I need an account or payment to verify a receipt?",
            "No. Verification and the live feed are free, accountless and read-only. Paid API calls settle "
            "in USDC on Base (x402) or Bitcoin Lightning (L402), and every successful HTTP 2xx receipt "
            "carries a signed X-L402-Receipt header.",
        ),
        (
            "What happens when a receipt or attestation is invalid?",
            "The explorer shows the exact JSON error from POST /v1/verify-receipt or POST /v1/attestation/verify. "
            "A tampered signature, mismatched expected_url, wrong response_sha256 or unknown attestation_id "
            "returns a clear non-valid result at zero cost.",
        ),
    ),
    "/topup": (
        (
            "How do I pay a Lightning QR invoice?",
            "Open any Lightning wallet, scan the QR code on the page, pay the invoice in sats, "
            "then paste the 64-character preimage to activate your prepaid balance.",
        ),
        (
            "Which top-up amounts can I buy?",
            "Choose 100 or 500 sats for a quick start, or 5,000 sats for the best value bundle. "
            "The 5,000-sat bundle becomes 5,500 credited sats and covers up to 1,100 metadata calls.",
        ),
        (
            "How long is prepaid credit valid?",
            "Credit expires 365 days after the last successful activity. Activation and every "
            "successful prepaid charge renew the sliding expiry.",
        ),
        (
            "Can my browser or agent pay without scanning a QR code?",
            "Yes. WebLN wallets can pay in one click, or an agent can pay the BOLT-11 invoice "
            "programmatically and send Authorization: L402 <macaroon>:<preimage>.",
        ),
        (
            "What happens if a paid call fails?",
            "Fair billing means only HTTP 2xx calls settle. Failed calls cost 0 sats and the "
            "prepaid balance stays unchanged.",
        ),
    ),
}


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def canonical_url(settings: Settings, path: str) -> str:
    base = str(settings.public_base_url).rstrip("/")
    if path == "/":
        return f"{base}/"
    return f"{base}{path}"


def route_meta(path: str) -> SeoMeta:
    if path in SEO_ROUTES:
        return SEO_ROUTES[path]
    return SEO_ROUTES["/"]


def seo_title(settings: Settings, path: str, fallback: str = "") -> str:
    meta = SEO_ROUTES.get(path)
    if meta is not None:
        return meta.title
    return fallback or f"{settings.app_name} - L402 Web Tools API"


def seo_description(path: str, fallback: str = "") -> str:
    meta = SEO_ROUTES.get(path)
    if meta is not None:
        return meta.description
    return fallback


def breadcrumb_items(path: str) -> list[tuple[str, str | None]]:
    if path == "/":
        return [("Home", "/"), ("L402 Web Tools API", None)]
    if path.startswith("/tools/"):
        meta = SEO_ROUTES.get(path)
        return [("Home", "/"), (meta.label if meta else "Tool", None)]
    meta = SEO_ROUTES.get(path)
    return [("Home", "/"), (meta.label if meta else "SatFetch", None)]


def breadcrumb_html(settings: Settings, path: str) -> str:
    base = _esc(str(settings.public_base_url).rstrip("/"))
    items = breadcrumb_items(path)
    parts: list[str] = []
    for index, (label, target) in enumerate(items):
        safe = _esc(label)
        if target is not None:
            href = f"{base}/" if target == "/" else f"{base}{target}"
            parts.append(f'<li><a href="{_esc(href)}">{safe}</a></li>')
        else:
            parts.append(f'<li aria-current="page">{safe}</li>')
        _ = index
    return f'<nav class="breadcrumb" aria-label="Breadcrumb"><ol>{"".join(parts)}</ol></nav>'


def seo_meta_html(
    settings: Settings,
    path: str,
    *,
    title: str | None = None,
    description: str | None = None,
    og_type: str = "website",
) -> str:
    meta = SEO_ROUTES.get(path)
    page_title = title or (meta.title if meta else seo_title(settings, path))
    page_description = description or (meta.description if meta else seo_description(path))
    canonical = canonical_url(settings, path)
    base = str(settings.public_base_url).rstrip("/")
    image = f"{base}{OG_CARD_PATH}"
    verification = str(getattr(settings, "google_site_verification", "") or "").strip()
    lines = [
        f"<title>{_esc(page_title)}</title>",
        f'<meta name="description" content="{_esc(page_description)}">',
        '<meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">',
    ]
    if path == "/" and verification:
        lines.append(f'<meta name="google-site-verification" content="{_esc(verification)}">')
    lines += [
        f'<link rel="canonical" href="{_esc(canonical)}">',
        f'<meta property="og:title" content="{_esc(page_title)}">',
        f'<meta property="og:description" content="{_esc(page_description)}">',
        f'<meta property="og:type" content="{_esc(og_type)}">',
        f'<meta property="og:url" content="{_esc(canonical)}">',
        '<meta property="og:site_name" content="SatFetch Labs">',
        '<meta property="og:locale" content="en_US">',
        f'<meta property="og:image" content="{_esc(image)}">',
        '<meta property="og:image:type" content="image/svg+xml">',
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        f'<meta property="og:image:alt" content="{_esc(OG_IMAGE_ALT)}">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{_esc(page_title)}">',
        f'<meta name="twitter:description" content="{_esc(page_description)}">',
        f'<meta name="twitter:image" content="{_esc(image)}">',
        f'<meta name="twitter:image:alt" content="{_esc(OG_IMAGE_ALT)}">',
    ]
    return "\n".join(lines)


def home_link_header(settings: Settings) -> str:
    base = str(settings.public_base_url).rstrip("/")
    links = (
        (f"{base}/llms.txt", "alternate", "text/plain"),
        (f"{base}/openapi.json", "service-desc", "application/openapi+json"),
        (f"{base}/.well-known/mcp.json", "describedby", "application/json"),
        (f"{base}/.well-known/agent.json", "describedby", "application/json"),
        (f"{base}/.well-known/x402", "payment", "application/json"),
    )
    return ", ".join(f'<{url}>; rel="{rel}"; type="{media}"' for url, rel, media in links)


def json_ld_payload(data: dict[str, Any]) -> str:
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return payload.replace("<", "\\u003c").replace("\\u003c\\/", "<\\/")


def json_ld_script(data: dict[str, Any]) -> str:
    return f'<script type="application/ld+json">{json_ld_payload(data)}</script>'


def json_ld_scripts(items: list[dict[str, Any]]) -> str:
    return "\n".join(json_ld_script(item) for item in items)


def organization_ld(settings: Settings) -> dict[str, Any]:
    base = str(settings.public_base_url).rstrip("/")
    return {
        "@context": "https://schema.org",
        "@type": "Organization",
        "@id": f"{base}/#organization",
        "name": "SatFetch Labs",
        "url": f"{base}/",
        "email": CONTACT_EMAIL,
        "description": (
            "SatFetch Labs builds the SatFetch L402 Web Tools API: accountless pay-per-call "
            "web tools for AI agents and humans with Bitcoin Lightning micropayments."
        ),
        "sameAs": [REPOSITORY_URL],
        "logo": {
            "@type": "ImageObject",
            "url": f"{base}{OG_CARD_PATH}",
            "width": 1200,
            "height": 630,
        },
    }


def _usd_rate(settings: Settings) -> float:
    return float(getattr(settings, "fallback_btc_usd_rate", 60_000.0) or 60_000.0)


def webapi_ld(settings: Settings, path: str) -> dict[str, Any]:
    base = str(settings.public_base_url).rstrip("/")
    canonical = canonical_url(settings, path)
    api_version = getattr(settings, "api_version", "1.3.0")
    usd_rate = _usd_rate(settings)
    low_usd = (5 / SATS_PER_BTC) * usd_rate
    high_usd = (50 / SATS_PER_BTC) * usd_rate
    return {
        "@context": "https://schema.org",
        "@type": "WebAPI",
        "@id": f"{canonical}#webapi",
        "name": "SatFetch L402 Web Tools API",
        "version": api_version,
        "softwareVersion": api_version,
        "alternateName": "SatFetch L402 API",
        "url": canonical,
        "documentation": f"{base}/llms.txt",
        "termsOfService": f"{base}/terms",
        "description": (
            "Pay-per-call web tools for AI agents and humans: JavaScript scraping, DNS/SSL "
            "audits, PDF to Markdown, screenshots, disposable webhooks, agent vault, fix "
            "registry, Lightning escrow and a third-party Community Marketplace."
        ),
        "provider": {"@id": f"{base}/#organization"},
        "contactPoint": {
            "@type": "ContactPoint",
            "contactType": "security and support",
            "email": CONTACT_EMAIL,
            "url": f"{base}/contact",
        },
        "priceRange": "5-50 sat",
        "offers": {
            "@type": "AggregateOffer",
            "priceCurrency": "USD",
            "lowPrice": f"{low_usd:.4f}",
            "highPrice": f"{high_usd:.4f}",
            "offerCount": len(ENDPOINTS),
            "url": f"{base}/pricing",
        },
        "keywords": [
            "L402",
            "HTTP 402",
            "Bitcoin Lightning",
            "web scraping API",
            "JavaScript rendering",
            "DNS SSL audit",
            "PDF to Markdown",
            "AI agents",
            "MCP",
            "A2A",
        ],
    }


def software_application_ld(settings: Settings, path: str) -> dict[str, Any]:
    base = str(settings.public_base_url).rstrip("/")
    canonical = canonical_url(settings, path)
    api_version = getattr(settings, "api_version", "1.3.0")
    usd_rate = _usd_rate(settings)
    offers: list[dict[str, Any]] = [
        {
            "@type": "Offer",
            "name": "Free tier (USD)",
            "price": "0",
            "priceCurrency": "USD",
            "description": "Free light calls per client network; no account or credit card.",
            "url": canonical,
        },
        {
            "@type": "Offer",
            "name": "Free tier (BTC)",
            "price": "0",
            "priceCurrency": "BTC",
            "description": "Free light calls per client network; no account or credit card.",
            "url": canonical,
        },
    ]
    for spec in ENDPOINTS:
        usd_price = (spec.price_sats / SATS_PER_BTC) * usd_rate
        btc_price = spec.price_sats / SATS_PER_BTC
        offers.append(
            {
                "@type": "Offer",
                "name": f"{spec.name} (USD)",
                "price": f"{usd_price:.4f}",
                "priceCurrency": "USD",
                "description": spec.summary,
                "url": f"{base}{spec.path}",
            }
        )
        offers.append(
            {
                "@type": "Offer",
                "name": f"{spec.name} (BTC)",
                "price": f"{btc_price:.8f}",
                "priceCurrency": "BTC",
                "description": spec.summary,
                "url": f"{base}{spec.path}",
            }
        )
    offers.extend(
        [
            {
                "@type": "Offer",
                "name": "Community Marketplace call (USD)",
                "price": f"{(10 / SATS_PER_BTC) * usd_rate:.4f}",
                "priceCurrency": "USD",
                "description": "Third-party marketplace tools start at 10 sats per call; SatFetch keeps 10% (min 5 sats).",
                "url": f"{base}/app#marketplace",
            },
            {
                "@type": "Offer",
                "name": "Community Marketplace call (BTC)",
                "price": f"{10 / SATS_PER_BTC:.8f}",
                "priceCurrency": "BTC",
                "description": "Third-party marketplace tools start at 10 sats per call; SatFetch keeps 10% (min 5 sats).",
                "url": f"{base}/app#marketplace",
            },
        ]
    )
    return {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "@id": f"{canonical}#software",
        "name": "SatFetch L402 Web Tools API",
        "version": api_version,
        "softwareVersion": api_version,
        "applicationCategory": "DeveloperApplication",
        "applicationSubCategory": "Web API",
        "operatingSystem": "Any (HTTP API; MCP stdio client)",
        "url": canonical,
        "description": (
            "Accountless pay-per-call web tools for AI agents and humans. Fixed prices from 5 "
            "to 50 sats per successful call, prepaid bundles from 100 to 5,000 sats, a free "
            "tier with price 0, and a Community Marketplace with a 10% platform fee."
        ),
        "softwareHelp": f"{base}/llms.txt",
        "provider": {"@id": f"{base}/#organization"},
        "contactPoint": {
            "@type": "ContactPoint",
            "contactType": "security and support",
            "email": CONTACT_EMAIL,
            "url": f"{base}/contact",
        },
        "priceRange": "5-50 sat",
        "offers": offers,
        "permissions": "No account, no API key, no credit card, no KYC",
        "featureList": [spec.summary for spec in ENDPOINTS],
    }


def faq_ld(settings: Settings, path: str) -> dict[str, Any] | None:
    items = FAQ_BY_PATH.get(path)
    if items is None and path.startswith("/tools/"):
        tool = TOOL_PAGES.get(path.removeprefix("/tools/"))
        if tool is not None:
            items = tuple(tool.get("faq") or ())
    if not items:
        return None
    return {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": question,
                "acceptedAnswer": {"@type": "Answer", "text": answer},
            }
            for question, answer in items
        ],
    }


def howto_ld(settings: Settings) -> dict[str, Any]:
    base = str(settings.public_base_url).rstrip("/")
    return {
        "@context": "https://schema.org",
        "@type": "HowTo",
        "name": "Pay with Bitcoin Lightning via L402 in 3 steps",
        "description": (
            "Scan a Lightning QR invoice and retry the API call with your L402 header. "
            "No account is required and failed calls cost 0 sats."
        ),
        "totalTime": "PT2M",
        "tool": [{"@type": "HowToTool", "name": "Bitcoin Lightning wallet"}],
        "supply": [{"@type": "HowToSupply", "name": "Sats for the invoice amount"}],
        "step": [
            {
                "@type": "HowToStep",
                "position": 1,
                "name": "Open a tool or top-up page",
                "text": (
                    "Choose a tool in the 1-click Web App or send a request to any paid "
                    f"endpoint. The API returns HTTP 402 with a Lightning invoice at {base}/topup."
                ),
                "url": f"{base}/app",
            },
            {
                "@type": "HowToStep",
                "position": 2,
                "name": "Scan the QR code and pay the invoice",
                "text": (
                    "Scan the QR code with a Lightning wallet or use WebLN. Pay the BOLT-11 "
                    "invoice in sats; keep the 64-character preimage."
                ),
                "url": f"{base}/topup",
            },
            {
                "@type": "HowToStep",
                "position": 3,
                "name": "Retry with your L402 header",
                "text": (
                    "Send the request again with Authorization: L402 <macaroon>:<preimage> "
                    "to receive the JSON or Markdown result. Failed calls cost 0 sats."
                ),
                "url": f"{base}/llms.txt",
            },
        ],
    }


def breadcrumb_ld(settings: Settings, path: str) -> dict[str, Any]:
    base = str(settings.public_base_url).rstrip("/")
    items = breadcrumb_items(path)
    elements: list[dict[str, Any]] = []
    for position, (label, target) in enumerate(items, start=1):
        if target == "/":
            url = f"{base}/"
        elif target:
            url = f"{base}{target}"
        else:
            url = canonical_url(settings, path)
        elements.append(
            {
                "@type": "ListItem",
                "position": position,
                "name": label,
                "item": url,
            }
        )
    return {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": elements,
    }


def structured_data(settings: Settings, path: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = [
        webapi_ld(settings, path),
        software_application_ld(settings, path),
    ]
    faq = faq_ld(settings, path)
    if faq is not None:
        items.append(faq)
    items.append(howto_ld(settings))
    items.append(breadcrumb_ld(settings, path))
    items.append(organization_ld(settings))
    return items


def seo_head_html(settings: Settings, path: str, *, jsonld: list[dict[str, Any]] | None = None) -> str:
    items = jsonld if jsonld is not None else structured_data(settings, path)
    return seo_meta_html(settings, path) + "\n" + json_ld_scripts(items)


def faq_html(settings: Settings, path: str) -> str:
    items = FAQ_BY_PATH.get(path)
    if not items:
        return ""
    base = _esc(str(settings.public_base_url).rstrip("/"))
    rows = "".join(
        f'<div class="faq-item"><h3>{_esc(question)}</h3><p>{_esc(answer)}</p></div>'
        for question, answer in items
    )
    return (
        '<section class="card faq" id="faq" aria-labelledby="faq-title">'
        '<p class="eyebrow">FAQ</p><h2 id="faq-title">Frequently asked questions</h2>'
        f'<div class="faq-list">{rows}</div>'
        f'<p class="muted small">More answers in the <a href="{base}/llms.txt">API docs</a> '
        f'and on the <a href="{base}/pricing">pricing page</a>.</p></section>'
    )
