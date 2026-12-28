"""Builder for the self-contained static documentation page at docs/index.html."""

from __future__ import annotations

import json
from typing import Any

from .catalog import CONTACT_EMAIL, CONTACT_MAILTO, ENDPOINTS, HERO_TOPUP_SATS, REPOSITORY_URL
from .page_security import all_script_sources, all_style_sources
from .seo import FAQ_BY_PATH, json_ld_payload
from .web_ui import DESIGN_CSS, esc, public_beta_banner, quickstart_script, quickstart_tabs_html, terminal_demo_html

_DOCS_CSS_EXTRA = """
.docs-nav { display: flex; flex-wrap: wrap; gap: 8px 14px; margin: 14px 0; font-size: 0.88rem; }
.docs-nav a { color: #1E40AF; font-weight: 650; }
.docs-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-top: 12px; }
.docs-hero { margin-top: 8px; }
"""


def build_docs_index(base_url: str = "https://satsforge.tail55ceab.ts.net", version: str = "1.2.0") -> str:
    """Return a complete static docs/index.html with hashed CSP-safe style and scripts."""
    base = base_url.rstrip("/")
    sample_endpoints = "".join(
        f'<tr><td><strong>{esc(spec.name)}</strong></td>'
        f'<td><code>{esc(spec.method)} {esc(spec.path)}</code></td>'
        f'<td class="num price">{spec.price_sats} sats</td>'
        f"<td>{esc(spec.summary)}</td></tr>"
        for spec in ENDPOINTS
    )
    faq_items = "".join(
        f'<div class="faq-item"><h3>{esc(question)}</h3><p>{esc(answer)}</p></div>'
        for question, answer in FAQ_BY_PATH["/"]
    )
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
    website_ld = {
        "@context": "https://schema.org",
        "@type": "WebAPI",
        "name": "SatFetch L402 Web Tools API",
        "version": version,
        "url": f"{base}/",
        "documentation": f"{base}/llms.txt",
        "description": "Pay-per-call web tools and agent infrastructure with Bitcoin Lightning L402 or USDC. No account, no API key, no subscription.",
        "provider": {"@type": "Organization", "name": "SatFetch Labs", "url": REPOSITORY_URL, "email": CONTACT_EMAIL},
    }
    faq_ld = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {"@type": "Question", "name": question, "acceptedAnswer": {"@type": "Answer", "text": answer}}
            for question, answer in FAQ_BY_PATH["/"]
        ],
    }
    jsonld_scripts = "\n".join(
        f'<script type="application/ld+json">{json_ld_payload(item)}</script>'
        for item in (website_ld, faq_ld)
    )
    style = f"<style>{DESIGN_CSS}{_DOCS_CSS_EXTRA}</style>"
    body = f"""
<div class="page-wrap">
  <nav class="topbar" aria-label="Primary">
    <a class="brand" href="{esc(base)}/"><span class="brand-mark" aria-hidden="true"></span><span>SatFetch <span class="brand-sub">Docs</span></span></a>
    <div class="nav-links">
      <a href="{esc(base)}/app">Web App</a>
      <a href="{esc(base)}/topup">Top up</a>
      <a href="{esc(base)}/playground">Playground</a>
      <a href="{esc(base)}/pricing">Pricing</a>
      <a href="{esc(base)}/status">Status</a>
    </div>
  </nav>
  {public_beta_banner(version)}
  <header class="surface-dark hero docs-hero" id="docs-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>SATFETCH DOCS &bull; L402 + USDC &bull; 30-SECOND QUICKSTART</span>
    <h1>Web Tools &amp; Agent Infrastructure — Pay Per Call with Bitcoin Lightning or USDC.</h1>
    <p class="lead">No account. No API key. No subscription. 5 free light calls/day, then 5–75 sats per successful call. Use the 1-Click Web App, an IDE quickstart, or plain HTTP 402.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{esc(base)}/app">Open 1-Click Web App (/app)</a>
      <a class="btn btn-secondary" href="#docs-quickstart">Connect AI Agent (30s Quickstart)</a>
      <a class="btn btn-secondary" href="{esc(base)}/topup">Top up sats</a>
    </div>
    {terminal_demo_html()}
  </header>
  <nav class="docs-nav" aria-label="Documentation sections">
    <a href="#docs-quickstart">Quickstart</a>
    <a href="#docs-flow">How L402 works</a>
    <a href="#docs-endpoints">Endpoints &amp; pricing</a>
    <a href="#docs-security">Security &amp; CSP</a>
    <a href="#docs-faq">FAQ</a>
  </nav>
  <section class="card" id="docs-quickstart">
    {quickstart_html}
    <p class="muted small">All snippets point to <code>{esc(base)}</code>. Free samples: <a href="{esc(base)}/v1/try/extract-metadata" data-api-path="/v1/try/extract-metadata">GET /v1/try/extract-metadata</a> &middot; <a href="{esc(base)}/llms.txt" data-api-path="/llms.txt">llms.txt</a> &middot; <a href="{esc(base)}/openapi.json" data-api-path="/openapi.json">openapi.json</a>.</p>
  </section>
  <section class="card" id="docs-flow">
    <p class="eyebrow">L402 payment flow</p>
    <h2>HTTP 402 in four steps</h2>
    <ol class="steps">
      <li>Send a request without Authorization. Free light tools return HTTP 200 within the free tier; paid calls return HTTP 402 with an L402 macaroon and Lightning invoice.</li>
      <li>Pay the BOLT-11 invoice in sats with any Lightning wallet, WebLN, or an agent wallet.</li>
      <li>Retry with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>.</li>
      <li>Receive JSON or Markdown with a signed <code>X-L402-Receipt</code>. Failed calls cost 0 sats.</li>
    </ol>
    <div class="docs-grid">
      <div class="value-card"><strong>Prepaid credit</strong><span class="muted small">100 sats quick start, 500 sats &rarr; 525 sats (+5%), 5,000 sats &rarr; 5,500 sats (+10%). Valid 12 months after the last activity.</span></div>
      <div class="value-card"><strong>Free tier</strong><span class="muted small">5 free light calls/day per client network: metadata, clean Markdown, DNS/TLS audit and web search.</span></div>
      <div class="value-card"><strong>Agent transports</strong><span class="muted small">MCP stdio via <code>uvx satsforge-mcp</code>, remote MCP, A2A JSON-RPC, plain HTTP 402 and x402 USDC on Base.</span></div>
    </div>
  </section>
  <section class="card" id="docs-endpoints">
    <p class="eyebrow">Endpoint reference</p>
    <h2>Tools and fixed prices</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Tool</th><th>Endpoint</th><th class="num">Price</th><th>Returns</th></tr></thead>
        <tbody>{sample_endpoints}</tbody>
      </table>
    </div>
    <p class="muted small">One-call bundles: 100 sats, 500 sats (525 credited) and 5,000 sats (5,500 credited). No subscription, no account, no credit card. <a href="{esc(base)}/pricing" data-api-path="/pricing">Full pricing</a> &middot; <a href="{esc(base)}/topup" data-api-path="/topup">Top up</a>.</p>
  </section>
  <section class="card" id="docs-security">
    <p class="eyebrow">Hardened by default</p>
    <h2>Security, privacy and fair billing</h2>
    <div class="grid">
      <article class="card"><h3>Strict CSP</h3><p class="muted small">This page uses <code>default-src 'none'</code> with exact SHA-256 hashes for every style and script block. No external fonts, CDNs, trackers or inline event handlers.</p></article>
      <article class="card"><h3>Safe DOM only</h3><p class="muted small">Interactive pages build all dynamic output with <code>document.createElement</code> and <code>textContent</code>. API text is never parsed as HTML.</p></article>
      <article class="card"><h3>SSRF DNS pinning</h3><p class="muted small">Every fetch validates public DNS and pins the public IP; private, loopback, link-local and rebinding targets are blocked.</p></article>
      <article class="card"><h3>Failed calls cost 0 sats</h3><p class="muted small">Only HTTP 200 settles. Credit is valid 12 months after the last activity. No raw-IP retention after settlement.</p></article>
    </div>
  </section>
  <section class="card" id="docs-faq">
    <p class="eyebrow">FAQ</p>
    <h2>Frequently asked questions</h2>
    <div class="faq-list">{faq_items}</div>
  </section>
  <footer>
    <p>SatFetch Labs &middot; L402 Web Tools API &middot; v{esc(version)} &middot; <a href="{esc(CONTACT_MAILTO)}">{esc(CONTACT_EMAIL)}</a></p>
    <p><a href="{esc(base)}/app" data-api-path="/app">Web App</a> &middot; <a href="{esc(base)}/pricing" data-api-path="/pricing">Pricing</a> &middot; <a href="{esc(base)}/status" data-api-path="/status">Status</a> &middot; <a href="{esc(REPOSITORY_URL)}">GitHub</a>. No external scripts, fonts or trackers.</p>
  </footer>
</div>
"""
    placeholder = '<meta http-equiv="Content-Security-Policy" content="__CSP__">'
    head = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="light">\n'
        "<title>SatFetch Docs: L402 Web Tools API &amp; Agent Quickstart</title>\n"
        '<meta name="description" content="SatFetch L402 docs: 30-second IDE quickstarts, HTTP 402 Lightning and USDC payments, fixed sat prices, free samples and security details.">\n'
        '<meta name="robots" content="index, follow">\n'
        f'<link rel="canonical" href="{esc(base)}/docs">\n'
        f'<meta property="og:title" content="SatFetch Docs: L402 Web Tools API &amp; Agent Quickstart">\n'
        f'<meta property="og:description" content="Pay-per-call web tools and agent infrastructure with Bitcoin Lightning or USDC.">\n'
        f'<meta property="og:type" content="website">\n'
        f'<meta property="og:url" content="{esc(base)}/docs">\n'
        f'<meta name="twitter:card" content="summary_large_image">\n'
        f"{placeholder}\n"
        f"{jsonld_scripts}\n"
        f"{style}\n"
        "</head>\n"
        '<body class="surface-light">\n'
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
