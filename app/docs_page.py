"""Builder for the self-contained static documentation page at docs/index.html."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

from .catalog import CONTACT_EMAIL, CONTACT_MAILTO, ENDPOINTS, HERO_TOPUP_SATS, REPOSITORY_URL
from .eur import sats_to_eur, sats_to_usd
from .page_security import all_script_sources, all_style_sources
from .seo import FAQ_BY_PATH, breadcrumb_html, seo_head_html
from .web_ui import DESIGN_CSS, esc, public_beta_banner, quickstart_script, quickstart_tabs_html, terminal_demo_html

_DOCS_CSS_EXTRA = """
.docs-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-top: 12px; }
.docs-hero { margin-top: 8px; }
.marketplace-cta pre { margin-top: 12px; }
"""


def _format_usd(value: float) -> str:
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"${amount:,.2f}"
    return f"${amount:.4f}"


def _format_eur(value: float) -> str:
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"~€{amount:,.2f}"
    return f"~€{amount:.4f}"


def build_docs_index(base_url: str = "https://satsforge.tail55ceab.ts.net", version: str = "1.3.0") -> str:
    """Return a complete static docs/index.html with hashed CSP-safe style and scripts."""
    base = base_url.rstrip("/")
    usd_rate = 80_000.0
    eur_rate = 75_000.0
    sample_endpoints = "".join(
        f'<tr><td><strong>{esc(spec.name)}</strong></td>'
        f'<td><code>{esc(spec.method)} {esc(spec.path)}</code></td>'
        f'<td class="num price">{spec.price_sats} sats</td>'
        f'<td class="num">{esc(_format_usd(sats_to_usd(spec.price_sats, usd_rate)))}</td>'
        f'<td class="num">{esc(_format_eur(sats_to_eur(spec.price_sats, eur_rate)))}</td>'
        f"<td>{esc(spec.summary)}</td></tr>"
        for spec in ENDPOINTS
    )
    marketplace_curl = esc(
        f"curl -sS -X POST {base}/v1/marketplace/register \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n"
        "  -d '{\"slug\":\"my-tool\",\"name\":\"My Tool\",\"description\":\"Returns paid JSON results for callers.\",\"target_url\":\"https://tools.example.com/api\",\"price_sats\":100,\"payout_lightning_address\":\"maker@example.com\"}'"
    )
    faq_items = "".join(
        f'<div class="faq-item"><h3>{esc(question)}</h3><p>{esc(answer)}</p></div>'
        for question, answer in FAQ_BY_PATH["/"]
    )
    meta_settings: Any = SimpleNamespace(
        public_base_url=base,
        api_version=version,
        fallback_btc_usd_rate=60_000.0,
        app_name="SatFetch",
        google_site_verification="",
    )
    crumb = breadcrumb_html(meta_settings, "/docs")
    seo_head = seo_head_html(meta_settings, "/docs")
    quickstart_html = quickstart_tabs_html(base)
    quickstart_js = quickstart_script()
    script = f'''const API_BASE = {json.dumps(base)};
(function () {{
  "use strict";
  Array.prototype.forEach.call(document.querySelectorAll("[data-api-path]"), function (link) {{
    var path = String(link.getAttribute("data-api-path") || "");
    if (path.charAt(0) === "/" && path.indexOf("//") !== 0) {{
      link.setAttribute("href", API_BASE + path);
    }}
  }});
}})();
{quickstart_js}'''
    style = f"<style>{DESIGN_CSS}{_DOCS_CSS_EXTRA}</style>"
    body = f"""
<div class="page-wrap">
  <nav class="topbar" aria-label="Primary">
    <a class="brand" href="{esc(base)}/"><span class="brand-mark" aria-hidden="true"></span><span>SatFetch <span class="brand-sub">Docs</span></span></a>
    <div class="nav-links">
      <a href="{esc(base)}/app">Web App</a>
      <a href="{esc(base)}/topup">Top up</a>
      <a href="{esc(base)}/playground">Playground</a>
      <a href="{esc(base)}/proofs">Proofs</a>
      <a href="{esc(base)}/pricing">Pricing</a>
      <a href="{esc(base)}/changelog">Changelog</a>
      <a href="{esc(base)}/status">Status</a>
    </div>
  </nav>
  {crumb}
  {public_beta_banner(version)}
  <header class="surface-dark hero docs-hero" id="docs-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>SATFETCH DOCS &bull; USDC ON BASE (x402) + BITCOIN LIGHTNING (L402) &bull; 30-SECOND QUICKSTART</span>
    <h1>Web Tools &amp; Agent Infrastructure — Pay Per Call with Bitcoin Lightning or USDC.</h1>
    <p class="lead">Dual-Rail Pay-Per-Call API: USDC on Base (x402) &amp; Bitcoin Lightning (L402). USDC on Base: $0.002 to $0.05 per call &middot; EUR: ~€0.002 to €0.04 per call &middot; Lightning: 5–75 sats per call.</p>
    <p class="lead">No account. No API key. No subscription. 5 free light calls/day, then 5–75 sats per successful call. Use the 1-Click Web App, an IDE quickstart, or plain HTTP 402.</p>
    <p class="small">Pay with USDC on Base using <code>X-PAYMENT</code> on <code>eip155:8453</code>, or with Bitcoin Lightning using <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>. Both rails settle only on HTTP 200.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{esc(base)}/app">Open 1-Click Web App (/app)</a>
      <a class="btn btn-secondary" href="#docs-quickstart">Connect AI Agent (30s Quickstart)</a>
      <a class="btn btn-secondary" href="{esc(base)}/topup">Top up sats</a>
    </div>
    {terminal_demo_html()}
  </header>
  <nav class="docs-nav" aria-label="Documentation sections">
    <a href="#docs-60-second">60-Second Agent Quickstart</a>
    <a href="#docs-quickstart">Quickstart</a>
    <a href="#docs-flow">How L402 works</a>
    <a href="#docs-ai-native">AI-native tools</a>
    <a href="#docs-endpoints">Endpoints &amp; pricing</a>
    <a href="#docs-marketplace">Submit a tool</a>
    <a href="#docs-security">Security &amp; CSP</a>
    <a href="#docs-faq">FAQ</a>
  </nav>
  <section class="card" id="docs-60-second">
    <p class="eyebrow">Copy-paste quickstart</p>
    <h2>60-Second Agent Quickstart</h2>
    <p class="muted">Base URL: <code>{esc(base)}</code>. Discovery: <a href="{esc(base)}/llms.txt" data-api-path="/llms.txt">llms.txt</a> &middot; <a href="{esc(base)}/.well-known/satfetch-contract.json" data-api-path="/.well-known/satfetch-contract.json">machine contract</a> &middot; <a href="{esc(base)}/proofs" data-api-path="/proofs">live proof explorer</a> &middot; <a href="{esc(base)}/changelog" data-api-path="/changelog">changelog</a>.</p>
    <h3>MCP config</h3>
    <pre><code>{esc(json.dumps({"mcpServers": {"satfetch": {"command": "uvx", "args": ["satsforge-mcp"], "env": {"L402_API_BASE_URL": base}}}}, indent=2))}</code></pre>
    <h3>Free / dry-run example (no payment, no quota)</h3>
    <pre><code>{esc(f"curl -sS -X POST {base}/v1/extract-metadata \\\n  -H 'Content-Type: application/json' \\\n  -H 'X-Dry-Run: true' \\\n  -A 'Mozilla/5.0 (compatible; SatFetchQuickstart/1.0)' \\\n  -d '{{\"url\":\"https://example.com\"}}'")}</code></pre>
    <h3>4-step paid call: 402 -&gt; pay -&gt; retry -&gt; verify receipt</h3>
    <ol class="steps">
      <li>Send <code>POST {esc(base)}/v1/extract-metadata</code> with <code>{{"url":"https://example.com"}}</code> and no <code>Authorization</code> header. HTTP 402 returns <code>macaroon</code>, <code>invoice</code>, <code>payment_hash</code>, <code>price_sats</code> and <code>expires_at</code>.</li>
      <li>Pay the BOLT-11 <code>invoice</code> with any Lightning wallet and keep the 64-hex <code>preimage</code>.</li>
      <li>Retry the identical request with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>. HTTP 200 returns the result with <code>X-L402-Paid-Sats</code> and <code>X-L402-Receipt</code>.</li>
      <li>Verify free: <code>POST {esc(base)}/v1/verify-receipt</code> with <code>{{"receipt":"&lt;X-L402-Receipt value&gt;"}}</code> returns <code>valid: true</code>, <code>receipt_id</code>, <code>endpoint</code>, <code>sats_charged</code> and attestation checks.</li>
    </ol>
    <h3>Error and retry examples</h3>
    <ul class="clean">
      <li>HTTP 400/422 <code>validation_error</code>: fix the body using <code>working_example</code>, then retry; 0 sats charged.</li>
      <li>HTTP 402 <code>free_tier_exhausted</code>: pay the returned invoice or buy prepaid credit at <code>POST /v1/topup</code>.</li>
      <li>HTTP 429 <code>rate_limit_exceeded</code> or HTTP 503 <code>render_busy</code>: <code>retryable: true</code>; wait <code>Retry-After</code> seconds and retry the same request.</li>
      <li>HTTP 502 <code>upstream_timeout</code>: <code>fault_source: target_site</code>, <code>retryable: true</code>, 0 sats charged.</li>
    </ul>
  </section>
  <section class="card" id="docs-quickstart">
    {quickstart_html}
    <p class="muted small">All snippets point to <code>{esc(base)}</code>. Free samples: <a href="{esc(base)}/v1/try/extract-metadata" data-api-path="/v1/try/extract-metadata">GET /v1/try/extract-metadata</a> &middot; <a href="{esc(base)}/llms.txt" data-api-path="/llms.txt">llms.txt</a> &middot; <a href="{esc(base)}/openapi.json" data-api-path="/openapi.json">openapi.json</a>.</p>
  </section>
  <section class="card" id="docs-flow">
    <p class="eyebrow">L402 payment flow</p>
    <h2>HTTP 402 in four steps</h2>
    <ol class="steps">
      <li>Send a request without payment headers. Free light tools return HTTP 200 within the free tier; paid calls return HTTP 402 with an L402 macaroon and Lightning invoice.</li>
      <li>Pay the BOLT-11 invoice in sats with any Lightning wallet, WebLN, or an agent wallet, or pay USDC on Base via <code>X-PAYMENT</code> on <code>eip155:8453</code>.</li>
      <li>Retry with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code> or the same request with <code>X-PAYMENT</code>.</li>
      <li>Receive JSON or Markdown with a signed <code>X-L402-Receipt</code>. Failed calls cost 0 sats (indicative estimate $0.00 / €0.00).</li>
    </ol>
    <h3>Verifiable receipt and POST /v1/verify-receipt example</h3>
    <p class="muted">Every paid 2xx response returns <code>X-L402-Receipt</code> plus a signed <code>observation_attestation</code> (HMAC-SHA256 + BIP-340 Schnorr over <code>url_commitment</code>, <code>content_sha256</code> and <code>fetched_at_utc</code>). Verify it free:</p>
    <pre><code>{esc(f"curl -sS -X POST {base}/v1/verify-receipt \\\n  -H 'Content-Type: application/json' \\\n  -d '{{\"receipt\":\"<X-L402-Receipt value>\",\"response_sha256\":\"<optional 64-hex>\",\"expected_url\":\"https://example.com\"}}'")}</code></pre>
    <p class="muted small">Example response: <code>{{"valid":true,"receipt_id":"0123456789abcdef","endpoint":"/v1/extract-metadata","sats_charged":5,"ts":1767225600,"ledger_anchored":true,"attestation_verified":true}}</code>.</p>
    <div class="docs-grid">
      <div class="value-card"><strong>Prepaid credit</strong><span class="muted small">100 sats (indicative estimate $0.0800 / ~€0.0750) quick start, 500 sats &rarr; 525 sats (+5%), 5,000 sats &rarr; 5,500 sats (+10%; indicative estimate $4.00 / ~€3.75). Expiry: 365 days sliding expiry after last successful activity. Pay with Lightning L402 or USDC on Base x402.</span></div>
      <div class="value-card"><strong>Free tier</strong><span class="muted small">5 free light calls/day per client network: metadata, clean Markdown, DNS/TLS audit and web search.</span></div>
      <div class="value-card"><strong>Agent transports</strong><span class="muted small">MCP stdio via <code>uvx satsforge-mcp</code>, remote MCP, A2A JSON-RPC, plain HTTP 402, Lightning L402 and USDC on Base (x402).</span></div>
    </div>
  </section>
  <section class="card" id="docs-ai-native">
    <p class="eyebrow">New in v1.3.0</p>
    <h2>Multi-step workflows, verified webhook long-poll and deterministic table extraction</h2>
    <div class="docs-grid">
      <div class="value-card"><strong>Workflow composer</strong><span class="muted small"><code>POST /v1/workflow</code> composes 2&ndash;4 allowlisted deterministic steps with dynamic price equal to the capped sum of step prices (max 250 sats), safe bounded <code>$step_id.path</code> chaining, HTTP 422 unresolved references, SSRF checks on substituted URLs and pro-rata fair billing with single-use refund tokens.</span></div>
      <div class="value-card"><strong>Verified webhook box &amp; wait</strong><span class="muted small"><code>POST /v1/webhook-box</code> accepts optional <code>hmac_secret</code> and <code>hmac_header</code>, stores only an encrypted secret and records <code>signature_verified</code> from constant-time HMAC-SHA256 checks. Free <code>GET /v1/webhook-box/{{box_id}}/wait</code> long-polls with <code>X-Read-Token</code>, <code>since_sequence</code> and a 1&ndash;15 second timeout, rate-limited to 20/min per network.</span></div>
      <div class="value-card"><strong>Table extractor</strong><span class="muted small"><code>POST /v1/table-extract</code> (20 sats static / 45 sats <code>render_js</code>) returns deterministic typed JSON tables with headers, rows, row_count and caption, bounded colspan/rowspan safety, numeric and boolean inference, <code>content_sha256</code>, <code>fetched_at_utc</code> and a signed observation attestation.</span></div>
      <div class="value-card"><strong>Live Proof &amp; Receipt Explorer</strong><span class="muted small"><code>GET /proofs</code> verifies any <code>X-L402-Receipt</code> token or <code>attestation_id</code> free via <code>POST /v1/verify-receipt</code> and <code>POST /v1/attestation/verify</code> with optional <code>expected_url</code> and <code>response_sha256</code> checks, and browses the live append-only feed from <code>GET /v1/attestations</code> under a strict CSP.</span></div>
      <div class="value-card"><strong>Official tools &amp; contract</strong><span class="muted small"><code>GET /v1/marketplace/tools</code> lists 8 flagship first-party tools and <code>GET /.well-known/satfetch-contract.json</code> publishes timeouts, limits, fair billing, proof layer, synchronized workflow and table-extract pricing and error codes. Public changelog: v1.2.0 through v1.3.0.</span></div>
    </div>
    <h2>AI-native tools: compaction, semantic diff, schema extraction and Observation Attestations</h2>
    <div class="docs-grid">
      <div class="value-card"><strong>Token-budget compaction</strong><span class="muted small">Add optional <code>max_tokens</code> (250&ndash;16000) and <code>focus_query</code> (max 256 printable characters, no regex) to <code>/v1/clean-markdown</code>, <code>/v1/render-extract</code>, <code>/v1/pdf-to-markdown</code> or <code>/v1/batch-markdown</code>. Deterministic BM25 section selection adds <code>full_content_sha256</code>, <code>returned_tokens</code> and <code>truncated</code> with a 250 ms deadline.</span></div>
      <div class="value-card"><strong>Noise-aware semantic diff</strong><span class="muted small"><code>POST /v1/diff</code> costs 20 sats static ($0.0160 USDC on Base / ~€0.0150) or 45 sats with <code>render_js</code> ($0.0360 / ~€0.0338), always paid. It shares one stateless engine with <code>/v1/diff-monitor</code> and filters timestamps, relative times, UUIDs, hex nonces and cookie/footer noise before reporting added/removed sections, numeric changes and <code>current_sha256</code>.</span></div>
      <div class="value-card"><strong>Zero-hallucination schema</strong><span class="muted small"><code>schema</code> + <code>selectors</code> (1&ndash;25 fields: string, number, boolean, array or url) works on <code>/v1/render-extract</code> and <code>/v1/clean-markdown</code>. Every field returns <code>{{'value': ..., 'found': true}}</code> or <code>{{'value': null, 'found': false}}</code> and is never guessed; schema mode on clean-markdown is 25 sats and always paid.</span></div>
      <div class="value-card"><strong>Web Proof Oracle attestations</strong><span class="muted small">Every paid 2xx <code>X-L402-Receipt</code> carries a signed <code>observation_attestation</code> (HMAC-SHA256 + BIP-340 Schnorr, <code>kid</code>, <code>url_commitment</code>, <code>content_sha256</code>, <code>fetched_at_utc</code>). Verify free at <code>POST /v1/verify-receipt</code> with optional <code>expected_url</code>; bind one attestation atomically to an escrow at <code>POST /v1/escrow/verify</code>.</span></div>
    </div>
  </section>
  <section class="card" id="docs-endpoints">
    <p class="eyebrow">Endpoint reference</p>
    <h2>Tools and fixed prices</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Tool</th><th>Endpoint</th><th class="num">Price</th><th class="num">USD / USDC (indicative estimate)</th><th class="num">EUR (indicative estimate)</th><th>Returns</th></tr></thead>
        <tbody>{sample_endpoints}</tbody>
      </table>
    </div>
    <p class="muted small">One-call bundles: 100 sats, 500 sats (525 credited; +5%) and 5,000 sats (5,500 credited; +10%, 1,100 metadata calls or 157 JS renders; indicative estimate $4.00 / ~€3.75). Expiry: 365 days sliding expiry after last successful activity. USD and EUR amounts are indicative spot-rate estimates; settlement is exact in integer sats (L402) or locked USDC micro-units (x402). No subscription, no account, no credit card. Pay with USDC on Base (x402) or Bitcoin Lightning (L402). <a href="{esc(base)}/pricing" data-api-path="/pricing">Full pricing</a> &middot; <a href="{esc(base)}/topup" data-api-path="/topup">Top up</a>.</p>
  </section>
  <section class="card marketplace-cta" id="docs-marketplace">
    <p class="eyebrow">Community Marketplace</p>
    <h2>Submit Your Paid Tool — Earn 90% per Call</h2>
    <p class="muted">Makers and directory crawlers can register a public HTTPS JSON tool in the Community Marketplace. Pay the 25-sat anti-spam registration fee with Lightning L402 or USDC on Base x402, set a price from 10 to 2,000 sats per call (with clear USD / USDC and EUR estimates), and keep 90% of every paid call. SatFetch keeps a 10% platform fee (minimum 5 sats).</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{esc(base)}/submit-tool" data-api-path="/submit-tool">Submit Your Paid Tool (/submit-tool)</a>
      <a class="btn btn-secondary" href="{esc(base)}/submit" data-api-path="/submit">Submit page (/submit)</a>
      <a class="btn btn-secondary" href="{esc(base)}/app#marketplace" data-api-path="/app">Open the Community Marketplace</a>
    </div>
    <p class="muted small">Copy-paste registration with a paid L402 header (or send the same body with <code>X-PAYMENT</code> on Base):</p>
    <pre><code>{marketplace_curl}</code></pre>
    <p class="muted small">Register endpoint: <code>POST /v1/marketplace/register</code> &middot; Earnings and payouts: <code>POST /v1/marketplace/earnings</code> &middot; Live tools: <code>GET /v1/marketplace/tools</code> &middot; <a href="{esc(base)}/llms.txt" data-api-path="/llms.txt">Full maker guide in llms.txt</a>.</p>
  </section>
  <section class="card" id="docs-security">
    <p class="eyebrow">Hardened by default</p>
    <h2>Security, privacy and fair billing</h2>
    <div class="grid">
      <article class="card"><h3>Strict CSP</h3><p class="muted small">This page uses <code>default-src 'none'</code> with exact SHA-256 hashes for every style and script block. No external fonts, CDNs, trackers or inline event handlers.</p></article>
      <article class="card"><h3>Safe DOM only</h3><p class="muted small">Interactive pages build all dynamic output with <code>document.createElement</code> and <code>textContent</code>. API text is never parsed as HTML.</p></article>
      <article class="card"><h3>SSRF DNS pinning</h3><p class="muted small">Every fetch validates public DNS and pins the public IP; private, loopback, link-local and rebinding targets are blocked.</p></article>
      <article class="card"><h3>Failed calls cost 0 sats</h3><p class="muted small">Only HTTP 200 settles. Credit expiry: 365 days sliding expiry after last successful activity. No raw-IP retention after settlement.</p></article>
    </div>
  </section>
  <section class="card" id="docs-faq">
    <p class="eyebrow">FAQ</p>
    <h2>Frequently asked questions</h2>
    <div class="faq-list">{faq_items}</div>
  </section>
  <footer>
    <p>SatFetch Labs &middot; L402 Web Tools API &middot; v{esc(version)} &middot; <a href="{esc(CONTACT_MAILTO)}">{esc(CONTACT_EMAIL)}</a></p>
    <p><a href="{esc(base)}/app" data-api-path="/app">Web App</a> &middot; <a href="{esc(base)}/pricing" data-api-path="/pricing">Pricing</a> &middot; <a href="{esc(base)}/proofs" data-api-path="/proofs">Proof Explorer</a> &middot; <a href="{esc(base)}/status" data-api-path="/status">Status</a> &middot; <a href="{esc(base)}/changelog" data-api-path="/changelog">Changelog</a> &middot; <a href="{esc(base)}/.well-known/satfetch-contract.json" data-api-path="/.well-known/satfetch-contract.json">Machine contract</a> &middot; <a href="{esc(REPOSITORY_URL)}">GitHub</a>. No external scripts, fonts or trackers.</p>
  </footer>
</div>
"""
    placeholder = '<meta http-equiv="Content-Security-Policy" content="__CSP__">'
    head = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="dark">\n'
        f"{placeholder}\n"
        f"{seo_head}\n"
        f"{style}\n"
        "</head>\n"
        '<body class="surface-vault">\n'
        f"{body}\n"
        f"<script>{script}</script>\n"
        "</body>\n</html>\n"
    )
    # Only include style hashes in style-src and script hashes in script-src.
    style_src = " ".join(f"'{s}'" for s in all_style_sources(head)) or "'none'"
    script_src = " ".join(f"'{s}'" for s in all_script_sources(head)) or "'none'"
    csp = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
        f"img-src 'self' data:; style-src {style_src}; script-src {script_src}"
    )
    return head.replace(placeholder, f'<meta http-equiv="Content-Security-Policy" content="{esc(csp)}">')


def build_redoc_page(base_url: str, version: str) -> str:
    """Build a fully self-hosted API reference page with no external CDN assets."""
    base = (base_url or "").rstrip("/")
    rows = []
    for spec in sorted(ENDPOINTS, key=lambda item: item.path):
        name = esc(str(getattr(spec, "name", "") or getattr(spec, "summary", spec.path)))
        method = esc(str(getattr(spec, "method", "GET")).upper())
        price = int(getattr(spec, "price_sats", 0) or 0)
        price_label = "Free" if price <= 0 else f"{price} sats"
        rows.append(
            "<tr>"
            f"<td><code>{esc(spec.path)}</code></td>"
            f"<td>{method}</td>"
            f"<td>{esc(price_label)}</td>"
            f"<td>{name}</td>"
            "</tr>"
        )
    table_rows = "\n".join(rows)
    style = (
        "body{margin:0 auto;max-width:1040px;padding:32px 20px;background:#090c11;color:#e7edf5;"
        "font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5}"
        "h1,h2{line-height:1.2}a{color:#7dd3fc}code{color:#fde68a}"
        "table{width:100%;border-collapse:collapse;margin-top:16px}"
        "th,td{text-align:left;padding:8px;border-bottom:1px solid #26303d;vertical-align:top}"
        ".muted{color:#9fb0c3}nav{display:flex;gap:16px;flex-wrap:wrap;margin:16px 0}"
    )
    body = (
        f"<nav><a href=\"{esc(base)}/docs\">Documentation hub</a>"
        f"<a href=\"{esc(base)}/openapi.json\">OpenAPI JSON</a>"
        f"<a href=\"{esc(base)}/llms.txt\">llms.txt</a></nav>"
        f"<h1>SatFetch API reference <span class=\"muted\">v{esc(version)}</span></h1>"
        "<p class=\"muted\">This reference is served entirely from this host. "
        "It loads no external scripts, fonts, styles or CDN assets.</p>"
        "<h2>Endpoints</h2>"
        "<table><thead><tr><th>Path</th><th>Method</th><th>Price</th><th>Summary</th></tr></thead>"
        f"<tbody>{table_rows}</tbody></table>"
    )
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>SatFetch API Reference v{esc(version)}</title>\n"
        f"<style>{style}</style>\n</head>\n<body>\n{body}\n</body>\n</html>\n"
    )
