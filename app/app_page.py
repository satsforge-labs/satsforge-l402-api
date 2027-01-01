"""One-click L402 web app page (GET /app) under a strict SHA-256 CSP.

All DOM is built with document.createElement, textContent and createTextNode.
The page has one executable inline script (app + quickstart + free samples)
plus CSP-hashed JSON-LD blocks and one hashed style block.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .catalog import (
    ATTESTATION_DIFF_PATH,
    EXPIRY_POLICY,
    FACT_VERIFY_PATH,
    FIAT_DISCLAIMER,
    LLMS_AUDIT_PATH,
    LLMS_GENERATE_PATH,
    PDF_TO_MARKDOWN_PATH,
    SCREENSHOT_PDF_PATH,
    SITE_REPORT_PATH,
    STRUCTURED_EXTRACT_PATH,
    WEBHOOK_BOX_PATH,
)
from .eur import sats_to_eur, sats_to_usd
from .seo import TOOL_PAGES, TOOL_SLUGS, faq_html
from .web_ui import (
    DESIGN_CSS,
    esc,
    page_shell,
    public_beta_banner,
    quickstart_script,
    quickstart_tabs_html,
)

if TYPE_CHECKING:  # pragma: no cover
    from .config import Settings

CLEAN_MARKDOWN_PATH = "/v1/clean-markdown"
DNS_SSL_AUDIT_PATH = "/v1/dns-ssl-audit"
RENDER_EXTRACT_PATH = "/v1/render-extract"
WEB_SEARCH_PATH = "/v1/web-search"

APP_PAGE_CSS_MARKERS = (":root", "@media")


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


def _price_triplet(sats: int, usd_rate: float, eur_rate: float) -> str:
    return f"{sats} sats ({_format_usd(sats_to_usd(sats, usd_rate))} / {_format_eur(sats_to_eur(sats, eur_rate))})"


def _app_shell(settings: "Settings", body: str, script: str) -> str:
    return page_shell(
        settings,
        path="/app",
        title="1-Click Web App — Dual-Rail Pay-Per-Call API: USDC on Base (x402) & Bitcoin Lightning (L402)",
        body=body,
        scripts=script,
        active="app",
    )


def build_app_page(settings: "Settings") -> str:
    """Build the self-contained one-click web app page."""
    base = esc(str(settings.public_base_url).rstrip("/"))
    app_faq_html = faq_html(settings, "/app")
    app_tool_links_html = "".join(
        f'<li><a href="{base}/tools/{slug}">{esc(TOOL_PAGES[slug]["h1"])}</a></li>'
        for slug in TOOL_SLUGS
    )
    version = esc(getattr(settings, "api_version", "1.3.0"))
    usd_rate = float(getattr(settings, "fallback_btc_usd_rate", 80_000.0))
    eur_rate = float(getattr(settings, "fallback_btc_eur_rate", 75_000.0))
    p5 = _price_triplet(5, usd_rate, eur_rate)
    p10 = _price_triplet(10, usd_rate, eur_rate)
    p15 = _price_triplet(15, usd_rate, eur_rate)
    p20 = _price_triplet(20, usd_rate, eur_rate)
    p35 = _price_triplet(35, usd_rate, eur_rate)
    p50 = _price_triplet(50, usd_rate, eur_rate)
    p25 = _price_triplet(25, usd_rate, eur_rate)
    p30 = _price_triplet(30, usd_rate, eur_rate)
    p45 = _price_triplet(45, usd_rate, eur_rate)
    p100 = _price_triplet(100, usd_rate, eur_rate)
    p500 = _price_triplet(500, usd_rate, eur_rate)
    p525 = _price_triplet(525, usd_rate, eur_rate)
    p5000 = _price_triplet(5000, usd_rate, eur_rate)
    p5500 = _price_triplet(5500, usd_rate, eur_rate)
    body = f"""
  <div class="balance-wrap" aria-label="Local balance">
    <span id="balance" aria-live="polite">Balance: no balance</span>
    <button type="button" class="btn btn-small" id="copy-key">Copy key</button>
    <button type="button" class="btn btn-small" id="download-key">Download key</button>
    <button type="button" class="btn btn-small" id="clear-balance">Clear Local Balance</button>
  </div>
  <header class="surface-dark hero" id="app-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>SATFETCH WEB APP v{version} &bull; NO ACCOUNT &bull; NO API KEY</span>
    <h1>Run verifiable web tools in one click. Pay per successful call.</h1>
    <p class="lead">Pick a tool, enter a URL, and pay only on success. Indicative per-call estimates: $0.002 to $0.05 / ~€0.002 to €0.04, or 5–75 sats. Pay per call with USDC on Base (x402) via <code>X-PAYMENT</code> on <code>eip155:8453</code> or Bitcoin Lightning (L402) with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>.</p>
    <p class="small">Prepaid credit expiry: {esc(EXPIRY_POLICY)}. Failed paid calls cost 0 sats. {esc(FIAT_DISCLAIMER)}</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/topup">Top up sats</a>
      <a class="btn btn-secondary" href="#quickstart-tabs">Connect AI Agent (60s Quickstart)</a>
      <a class="btn btn-secondary" href="{base}/pricing">Bundle Calculator</a>
    </div>
    <div class="pillar-grid" id="app-pillars" aria-label="Four core pillars">
      <article class="pillar"><span class="pillar-num">01</span><h3>Verifiable Web Memory &amp; Proof Layer</h3><p>Signed receipts and observation attestations with HMAC-SHA256 + BIP-340 Schnorr, hash-chained ledger and free verification.</p></article>
      <article class="pillar"><span class="pillar-num">02</span><h3>Zero-Hallucination Extraction &amp; Sandboxed Chromium</h3><p>Strict typed schemas, deterministic fact verification and isolated Chromium with prompt-injection defenses.</p></article>
      <article class="pillar"><span class="pillar-num">03</span><h3>Multi-Agent Economy &amp; Budget Delegation</h3><p>Prepaid macaroons, bounded child-token delegation, escrow, Agent Fix Registry and marketplace payouts.</p></article>
      <article class="pillar"><span class="pillar-num">04</span><h3>Dual-Rail Accountless Pay-Per-Call (L402 Lightning + USDC on Base)</h3><p>Lightning L402 and USDC on Base x402 settle only on HTTP 2xx; no signup, no subscription, no KYC.</p></article>
    </div>
    <div id="global-status" class="status info" role="status" aria-live="polite"></div>
  </header>

  <section class="card" id="quickstart-tabs">
    {quickstart_tabs_html(base)}
    <p class="muted small">Remote Streamable HTTP MCP: <code>POST {base}/mcp</code> &middot; Server skill: <a href="{base}/SKILL.md">SKILL.md</a> &middot; Install: <a href="{base}/install.sh">install.sh</a>.</p>
  </section>

  <section class="card" id="new-agent-tools" aria-labelledby="new-tools-title">
    <div class="section-head">
      <div><p class="eyebrow">New in v1.3.0</p><h2 id="new-tools-title">Workflows, Verified Webhooks &amp; Table Extraction</h2></div>
      <span class="badge badge-blue">USDC on Base (x402) + Lightning (L402)</span>
    </div>
    <p class="muted">Batch 8 adds the multi-step workflow composer at <code>POST /v1/workflow</code> (dynamic sum of step prices, max 250 sats), HMAC-verified webhook boxes with free bounded long-poll at <code>GET /v1/webhook-box/{{box_id}}/wait</code>, and deterministic typed table extraction at <code>POST /v1/table-extract</code> (20 sats static / 45 sats render_js). Pay per successful call with USDC on Base (x402), Bitcoin Lightning (L402) or prepaid sats; failed calls cost 0 sats. Prices in sats, USD and EUR: Structured Extract {p25}; Semantic Diff and Diff Monitor {p20} static or {p45} render_js; AI-Readiness &amp; GEO Audit {p30}; schema extraction on Clean Markdown is 25 sats and always paid.</p>
    <div class="grid">
      <article class="card">
        <p class="eyebrow">25 sats &middot; always paid</p>
        <h3>Structured Extract</h3>
        <p class="muted">Typed JSON fields from a 1&ndash;25 field schema (string, number, boolean, array, url) with optional CSS selectors and isolated render_js.</p>
        <p><code>POST /v1/structured-extract</code></p>
        <p class="small">{p25} &middot; USDC on Base (x402) or Lightning L402</p>
        <p><a href="{base}/tools/structured-extract">Structured Extract guide</a> &middot; <a href="{base}/llms.txt">API reference</a></p>
      </article>
      <article class="card">
        <p class="eyebrow">20 sats &middot; always paid</p>
        <h3>Diff Monitor</h3>
        <p class="muted">Stateless page change detection: compares live clean Markdown with previous_markdown (max 100,000 chars) or previous_sha256 and caps the diff at 200 lines.</p>
        <p><code>POST /v1/diff-monitor</code></p>
        <p class="small">{p20} &middot; USDC on Base (x402) or Lightning L402</p>
        <p><a href="{base}/tools/diff-monitor">Diff Monitor guide</a> &middot; <a href="{base}/llms.txt">API reference</a></p>
      </article>
      <article class="card">
        <p class="eyebrow">30 sats &middot; always paid</p>
        <h3>AI-Readiness &amp; GEO Audit</h3>
        <p class="muted">Deterministic 0&ndash;100 score for llms.txt, robots.txt AI crawlers, JSON-LD, clean Markdown, agent/MCP discovery and HTTPS security headers, with optional public share report.</p>
        <p><code>POST /v1/llms-audit</code></p>
        <p class="small">{p30} &middot; USDC on Base (x402) or Lightning L402</p>
        <p><a href="{base}/tools/llms-audit">LLMs Audit guide</a> &middot; <a href="{base}/llms.txt">API reference</a></p>
      </article>
      <article class="card">
        <p class="eyebrow">20 sats &middot; 45 sats render_js &middot; always paid</p>
        <h3>Semantic Diff</h3>
        <p class="muted">Noise-aware deterministic diff at <code>POST /v1/diff</code>: filters timestamps, relative times, UUIDs, hex nonces and cookie/footer noise, then reports changed, added_sections, removed_sections and numeric_changes.</p>
        <p class="small">{p20} static &middot; {p45} render_js &middot; USDC on Base (x402) or Lightning L402</p>
        <p><a href="{base}/tools/diff">Semantic Diff guide</a></p>
      </article>
      <article class="card">
        <p class="eyebrow">Deterministic &middot; LLM-free</p>
        <h3>Context Compaction &amp; Zero-Hallucination Schema</h3>
        <p class="muted">Token-budget compaction with max_tokens and focus_query works on clean-markdown, render-extract, pdf-to-markdown and batch-markdown. Schema extraction on clean-markdown and render-extract returns value + found for every requested field and never guesses; schema mode on clean-markdown is 25 sats and always paid.</p>
        <p class="small">{p25} schema on Clean Markdown &middot; USDC on Base (x402) or Lightning L402</p>
      </article>
      <article class="card">
        <p class="eyebrow">Free verification &middot; escrow binding</p>
        <h3>Web Proof Oracle Attestations</h3>
        <p class="muted">Every paid 2xx receipt carries a signed observation_attestation with HMAC-SHA256, BIP-340 Schnorr, url_commitment, content_sha256 and fetched_at_utc. Verify free at <code>POST /v1/verify-receipt</code> or bind atomically to an escrow at <code>POST /v1/escrow/verify</code>.</p>
      </article>
    </div>
  </section>

  <section class="card" id="topup-card" aria-labelledby="topup-title">
    <div class="section-head">
      <div><p class="eyebrow">1. Prepaid balance</p><h2 id="topup-title">Top up prepaid credit with Lightning or USDC on Base</h2></div>
      <span class="badge badge-blue">USDC on Base (x402) + Lightning (L402)</span>
    </div>
    <p class="muted">Pick 100 sats or 500 sats for a quick start. 5,000 sats is the best value bundle (+10% bonus). Pay the Lightning invoice with WebLN or any wallet, or pay with USDC on Base using <code>X-PAYMENT</code> on <code>eip155:8453</code>; your key stays in this browser's localStorage.</p>
    <p class="muted small">Top-up prices: 100 sats = {p100}; 500 sats = {p500} &rarr; 525 sats = {p525}; 5,000 sats = {p5000} &rarr; 5,500 sats = {p5500}. Per-call API prices: USDC on Base $0.002 to $0.05, EUR ~€0.002 to €0.04, Lightning 5–75 sats.</p>
    <div class="bonus-strip">
      <span><strong>Top-up bonus</strong></span>
      <span>500 sats ({_format_usd(sats_to_usd(500, usd_rate))} / {_format_eur(sats_to_eur(500, eur_rate))}) <span class="bonus-emerald">&rarr; 525 sats (+5%)</span></span>
      <span>5,000 sats ({_format_usd(sats_to_usd(5000, usd_rate))} / {_format_eur(sats_to_eur(5000, eur_rate))}) <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span></span>
      <span>100 sats ({_format_usd(sats_to_usd(100, usd_rate))} / {_format_eur(sats_to_eur(100, eur_rate))}) &rarr; 100 sats</span>
    </div>
    <div class="row">
      <button type="button" class="btn topup-amount" data-amount="100">100 sats ({_format_usd(sats_to_usd(100, usd_rate))} / {_format_eur(sats_to_eur(100, eur_rate))})</button>
      <button type="button" class="btn topup-amount" data-amount="500">500 sats &rarr; 525 sats (+5% bonus) ({_format_usd(sats_to_usd(500, usd_rate))} / {_format_eur(sats_to_eur(500, eur_rate))})</button>
      <button type="button" class="btn topup-amount" data-amount="5000">5,000 sats &rarr; 5,500 sats (+10% bonus) ({_format_usd(sats_to_usd(5000, usd_rate))} / {_format_eur(sats_to_eur(5000, eur_rate))})</button>
    </div>
    <div id="topup-panel" class="invoice-box" hidden>
      <h3>Pay this Lightning invoice</h3>
      <p class="muted" id="topup-summary"></p>
      <img id="topup-qr" class="qr" alt="Lightning invoice QR code">
      <pre id="topup-invoice"></pre>
      <div class="row">
        <button type="button" class="btn" id="topup-copy-invoice">Copy invoice</button>
        <button type="button" class="btn btn-primary" id="topup-webln">Pay with WebLN</button>
      </div>
      <p class="muted" id="topup-status-text">Waiting for payment...</p>
      <label for="topup-preimage">Preimage (64 hex chars) or automatic with demo/WebLN</label>
      <input id="topup-preimage" autocomplete="off" spellcheck="false" placeholder="preimage">
      <div class="row">
        <button type="button" class="btn btn-primary" id="topup-activate">Activate balance</button>
        <button type="button" class="btn" id="topup-cancel">Cancel</button>
      </div>
    </div>
  </section>

  <section class="card" id="dual-rail">
    <p class="eyebrow">Dual-Rail Payments</p>
    <h2>Pay with USDC on Base (x402) or Bitcoin Lightning (L402)</h2>
    <div class="docs-grid">
      <div class="value-card">
        <strong>USDC on Base (x402)</strong>
        <p class="muted small">Send a Base mainnet USDC payment with <code>X-PAYMENT</code> on <code>eip155:8453</code> (6 decimals). Per-call prices are $0.002 to $0.05 / ~€0.002 to €0.04. The same prepaid balance unlocks every paid tool, and failed calls cost $0.00 / €0.00. Discovery document: <a href="{base}/.well-known/x402">/.well-known/x402</a>.</p>
      </div>
      <div class="value-card">
        <strong>Bitcoin Lightning (L402)</strong>
        <p class="muted small">Pay the BOLT-11 invoice with any Lightning wallet or WebLN, then retry with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>. Per-call prices are 5–75 sats (USDC on Base $0.002 to $0.05 / EUR ~€0.002 to €0.04).</p>
      </div>
    </div>
  </section>

  <section>
    <div class="section-head">
      <div><p class="eyebrow">2. Choose your tool</p><h2>Web tools with free samples</h2></div>
      <p class="muted">Every tab has a visible free sample button: see a real result before you pay any sats. USDC on Base $0.002 to $0.05 / EUR ~€0.002 to €0.04 per call.</p>
    </div>
    <div class="tabs" role="tablist" aria-label="Web app tools">
      <button type="button" class="tab active" role="tab" id="tab-report" data-tab="report" aria-controls="panel-report" aria-selected="true">Website Security Audit 15s</button>
      <button type="button" class="tab" role="tab" id="tab-reader" data-tab="reader" aria-controls="panel-reader" aria-selected="false">Clean Page / JS Chromium Reader 10–35s</button>
      <button type="button" class="tab" role="tab" id="tab-site" data-tab="site" aria-controls="panel-site" aria-selected="false">All-in-1 Site Report 50s</button>
      <button type="button" class="tab" role="tab" id="tab-pdf" data-tab="pdf" aria-controls="panel-pdf" aria-selected="false">PDF to Markdown 10s</button>
      <button type="button" class="tab" role="tab" id="tab-shot" data-tab="shot" aria-controls="panel-shot" aria-selected="false">Screenshot / PDF 50s</button>
      <button type="button" class="tab" role="tab" id="tab-search" data-tab="search" aria-controls="panel-search" aria-selected="false">Web Search 20s</button>
      <button type="button" class="tab" role="tab" id="tab-hook" data-tab="hook" aria-controls="panel-hook" aria-selected="false">Disposable Webhook Box 20s</button>
      <button type="button" class="tab" role="tab" id="tab-marketplace" data-tab="marketplace" aria-controls="panel-marketplace" aria-selected="false">Community Marketplace</button>
      <button type="button" class="tab" role="tab" id="tab-fact" data-tab="fact" aria-controls="panel-fact" aria-selected="false">Fact Verify &amp; Proof</button>
      <button type="button" class="tab" role="tab" id="tab-structured" data-tab="structured" aria-controls="panel-structured" aria-selected="false">Structured Extract</button>
      <button type="button" class="tab" role="tab" id="tab-diff" data-tab="diff" aria-controls="panel-diff" aria-selected="false">Semantic / Proof Diff</button>
      <button type="button" class="tab" role="tab" id="tab-llms" data-tab="llms" aria-controls="panel-llms" aria-selected="false">LLMs Audit &amp; Generator</button>
    </div>

    <div class="card tab-panel" id="panel-report" role="tabpanel" aria-labelledby="tab-report">
      <h3>Website Security Audit</h3>
      <p class="muted">Checks DNS, SPF, DMARC and the TLS certificate. You get a grade out of 10, badges and a downloadable Markdown report. Price: {p15}.</p>
      <div class="row">
        <div><label for="report-domain">Domain</label><input id="report-domain" value="example.com" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="sample-report-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="report-run">Run Security Audit (15 sats)</button>
      </div>
      <div id="report-result"></div>
    </div>

    <div class="card tab-panel" id="panel-reader" role="tabpanel" aria-labelledby="tab-reader" hidden>
      <h3>Clean Page / JS Chromium Reader</h3>
      <p class="muted">Read a web page as clean Markdown. Choose Clean Markdown ({p10}, fast, no JavaScript) or Chromium render-extract ({p35}, runs JavaScript).</p>
      <div class="row">
        <div><label for="reader-url">URL</label><input id="reader-url" value="https://example.com/article" spellcheck="false"></div>
        <div><label for="reader-mode">Mode</label><select id="reader-mode"><option value="clean">Clean Markdown ({p10})</option><option value="chromium">Chromium render-extract ({p35})</option></select></div>
        <button type="button" class="btn btn-secondary" id="reader-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="reader-run">Read Page</button>
      </div>
      <div id="reader-result"></div>
    </div>

    <div class="card tab-panel" id="panel-site" role="tabpanel" aria-labelledby="tab-site" hidden>
      <h3>All-in-1 Site Report</h3>
      <p class="muted">A complete report in one call: DNS/TLS, metadata, clean Markdown, security headers and link overview. Price: {p50}.</p>
      <div class="row">
        <div><label for="site-url">URL</label><input id="site-url" value="https://example.com" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="site-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="site-run">Run Site Report (50 sats)</button>
      </div>
      <div id="site-result"></div>
    </div>

    <div class="card tab-panel" id="panel-pdf" role="tabpanel" aria-labelledby="tab-pdf" hidden>
      <h3>PDF to Markdown</h3>
      <p class="muted">Convert a public PDF (max 5 MB and 30 pages) to Markdown with a SHA-256 proof. Price: {p10}.</p>
      <div class="row">
        <div><label for="pdf-url">PDF URL</label><input id="pdf-url" value="https://example.com/document.pdf" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="pdf-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="pdf-run">Convert PDF (10 sats)</button>
      </div>
      <div id="pdf-result"></div>
    </div>

    <div class="card tab-panel" id="panel-shot" role="tabpanel" aria-labelledby="tab-shot" hidden>
      <h3>Screenshot / PDF</h3>
      <p class="muted">Capture a PNG screenshot or PDF of a public page in the isolated Chromium sandbox. Preview and download supported. Price: {p50}.</p>
      <div class="row">
        <div><label for="shot-url">URL</label><input id="shot-url" value="https://example.com" spellcheck="false"></div>
        <div><label for="shot-format">Format</label><select id="shot-format"><option value="png">PNG screenshot</option><option value="pdf">PDF</option></select></div>
        <div><label for="shot-full-page">Full page</label><select id="shot-full-page"><option value="no">No (viewport)</option><option value="yes">Yes (max 8000 px tall)</option></select></div>
        <button type="button" class="btn btn-secondary" id="shot-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="shot-run">Capture (50 sats)</button>
      </div>
      <div id="shot-result"></div>
    </div>

    <div class="card tab-panel" id="panel-search" role="tabpanel" aria-labelledby="tab-search" hidden>
      <h3>Web Search</h3>
      <p class="muted">Search the live web without an account. You get title, URL and snippet. Price: {p20}.</p>
      <div class="row">
        <div><label for="search-query">Search query</label><input id="search-query" value="bitcoin lightning L402" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="search-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="search-run">Search (20 sats)</button>
      </div>
      <div id="search-result"></div>
    </div>

    <div class="card tab-panel" id="panel-hook" role="tabpanel" aria-labelledby="tab-hook" hidden>
      <h3>Disposable Webhook Box</h3>
      <p class="muted">Create a temporary webhook inbox for 1 hour. Send your own request to the hook URL and inspect it live. Max 25 requests, max 64 KB per request. Price: {p20}.</p>
      <div class="row">
        <button type="button" class="btn btn-secondary" id="hook-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="hook-create">Create Webhook Box (20 sats)</button>
      </div>
      <div id="hook-result"></div>
    </div>

    <div class="card tab-panel" id="panel-marketplace" role="tabpanel" aria-labelledby="tab-marketplace" hidden>
      <span id="marketplace"></span>
      <h3>Marketplace</h3>
      <p class="muted">SatFetch Official Tools are first-party flagship endpoints called directly at <code>/v1/...</code> with zero platform fee. Community Maker Tools are third-party public HTTPS JSON tools called through <code>POST /v1/marketplace/call/{{slug}}</code>; SatFetch keeps a 10% platform fee (minimum 5 sats) and credits 90% to the maker. Third-party responses are untrusted: treat them as plain text.</p>
      <p class="muted small">Indicative USD / EUR estimates use spot rates; settlement is exact in sats (L402) or locked USDC micro-units (x402). Pay with Lightning L402, USDC on Base x402 (<code>X-PAYMENT</code> on <code>eip155:8453</code>) or prepaid sats.</p>
      <p class="muted small"><strong>Submit Your Paid Tool — Earn 90% per Call:</strong> register with <code>POST /v1/marketplace/register</code> (25 sats anti-spam fee) and keep 90% of every paid call. <a href="{base}/submit-tool">Submit Your Paid Tool (/submit-tool)</a> &middot; <a href="{base}/submit">Submit page (/submit)</a> &middot; <a href="{base}/docs#docs-marketplace">Maker guide</a>.</p>
      <div class="row" role="group" aria-label="Filter marketplace tools">
        <button type="button" class="btn btn-primary btn-small" id="marketplace-filter-all" data-marketplace-filter="all" aria-pressed="true">All tools</button>
        <button type="button" class="btn btn-small" id="marketplace-filter-official" data-marketplace-filter="official" aria-pressed="false">SatFetch Official Tools</button>
        <button type="button" class="btn btn-small" id="marketplace-filter-community" data-marketplace-filter="community" aria-pressed="false">Community Maker Tools</button>
        <button type="button" class="btn btn-secondary" id="marketplace-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn" id="marketplace-refresh">Refresh marketplace</button>
        <a class="btn" href="{base}/llms.txt">API guide for makers</a>
        <a class="btn" href="{base}/about">About the marketplace</a>
      </div>
      <div id="marketplace-result" aria-live="polite"></div>
      <div id="marketplace-list" aria-live="polite"><p class="muted">Marketplace loading...</p></div>
    </div>

    <div class="card tab-panel" id="panel-fact" role="tabpanel" aria-labelledby="tab-fact" hidden>
      <h3>Fact Verify &amp; Proof</h3>
      <p class="muted">Deterministically verify 1–10 claims against a public page with verbatim quotes and no LLM calls. Price: {p25} (indicative estimate; 50 sats with render_js).</p>
      <div class="row">
        <div><label for="fact-url">URL</label><input id="fact-url" value="https://example.com/pricing" spellcheck="false"></div>
      </div>
      <label for="fact-claims">Claims (one per line)</label>
      <textarea id="fact-claims" rows="3" spellcheck="false">The Pro plan costs $19 per month.</textarea>
      <div class="row"><button type="button" class="btn btn-primary" id="fact-run">Verify Claims (25 sats)</button></div>
      <div id="fact-result"></div>
    </div>

    <div class="card tab-panel" id="panel-structured" role="tabpanel" aria-labelledby="tab-structured" hidden>
      <h3>Structured Extract</h3>
      <p class="muted">Extract typed JSON fields from a strict 1–25 field schema with optional CSS selectors. Never guesses missing fields. Price: {p25} (indicative estimate).</p>
      <div class="row">
        <div><label for="structured-url">URL</label><input id="structured-url" value="https://example.com/product" spellcheck="false"></div>
      </div>
      <label for="structured-schema">Schema JSON (field name to type)</label>
      <textarea id="structured-schema" rows="3" spellcheck="false">{{"title":"string","price":"number"}}</textarea>
      <label for="structured-selectors">Selectors JSON (optional)</label>
      <textarea id="structured-selectors" rows="2" spellcheck="false">{{"price":".price"}}</textarea>
      <div class="row"><button type="button" class="btn btn-primary" id="structured-run">Extract Fields (25 sats)</button></div>
      <div id="structured-result"></div>
    </div>

    <div class="card tab-panel" id="panel-diff" role="tabpanel" aria-labelledby="tab-diff" hidden>
      <h3>Semantic / Proof Diff</h3>
      <p class="muted">Diff a live page against a ledger baseline attestation or semantic noise filter. Price: {p20} static or {p45} render_js (indicative estimate).</p>
      <div class="row">
        <div><label for="diff-url">URL</label><input id="diff-url" value="https://example.com/pricing" spellcheck="false"></div>
        <div><label for="diff-baseline">Baseline attestation_id (optional)</label><input id="diff-baseline" value="" spellcheck="false" placeholder="16 lowercase hex"></div>
      </div>
      <div class="row">
        <button type="button" class="btn btn-primary" id="diff-run">Run Proof Diff (20 sats)</button>
      </div>
      <div id="diff-result"></div>
    </div>

    <div class="card tab-panel" id="panel-llms" role="tabpanel" aria-labelledby="tab-llms" hidden>
      <h3>LLMs Audit &amp; Generator</h3>
      <p class="muted">Audit AI-readiness and GEO discoverability, or generate a deterministic llms.txt and agent.json bundle. Audit {p30}, generator 40 sats (indicative estimate).</p>
      <div class="row">
        <div><label for="llms-url">URL</label><input id="llms-url" value="https://example.com" spellcheck="false"></div>
      </div>
      <div class="row">
        <button type="button" class="btn btn-primary" id="llms-audit-run">Run LLMs Audit (30 sats)</button>
        <button type="button" class="btn btn-secondary" id="llms-generate-run">Generate llms.txt &amp; agent.json (40 sats)</button>
      </div>
      <div id="llms-result"></div>
    </div>
  </section>

  <section class="card" id="pay-panel" hidden aria-live="polite">
    <h2>Pay this call with Lightning (L402) or USDC on Base (x402)</h2>
    <p class="muted">The Lightning invoice below is an L402 challenge. To pay with USDC on Base instead, send <code>X-PAYMENT</code> on <code>eip155:8453</code> for the same endpoint; failed calls cost $0.00 / €0.00.</p>
    <p class="muted" id="pay-summary"></p>
    <img id="pay-qr" class="qr" alt="Lightning invoice QR code">
    <pre id="pay-invoice"></pre>
    <div class="row">
      <button type="button" class="btn" id="pay-copy-invoice">Copy invoice</button>
      <button type="button" class="btn btn-primary" id="pay-webln">Pay with WebLN</button>
      <a class="btn" href="{base}/topup">Buy prepaid sats instead</a>
    </div>
    <p class="muted" id="pay-status-text">After payment the call is retried automatically.</p>
    <label for="pay-preimage">Manual preimage (64 hex chars)</label>
    <input id="pay-preimage" autocomplete="off" spellcheck="false" placeholder="preimage">
    <div class="row">
      <button type="button" class="btn btn-primary" id="pay-retry">Paid? Retry call</button>
      <button type="button" class="btn" id="pay-cancel">Close</button>
    </div>
  </section>

  <section class="card">
    <h2>How it works</h2>
    <ol class="steps">
      <li>Top up 100, 500 or 5,000 sats prepaid credit (5,000 sats is best value; approx. {_format_usd(sats_to_usd(5000, usd_rate))} / {_format_eur(sats_to_eur(5000, eur_rate))}) with Bitcoin Lightning or USDC on Base.</li>
      <li>Your key stays local in this browser: <code>macaroon:preimage</code>. The server never sees your wallet. USDC on Base payments use <code>X-PAYMENT</code> on <code>eip155:8453</code>.</li>
      <li>Pick a tool. Every successful call costs a fixed number of sats (USD / USDC $0.002 to $0.05 per call, EUR ~€0.002 to €0.04 per call). Failed calls cost 0 sats ($0.00 / €0.00) (Fair Billing).</li>
      <li>No JavaScript? Use <code>curl</code> or the MCP server. See <a href="{base}/llms.txt">llms.txt</a>.</li>
    </ol>
    <p class="muted">This page uses a strict CSP with SHA-256 hashes for its style and scripts. All API text is rendered as plain text with createElement and textContent.</p>
  </section>
  <section class="card">
    <h2>Tool landing pages</h2>
    <p class="muted">Deep dives, examples and FAQs for the main web tools.</p>
    <ul>{app_tool_links_html}</ul>
  </section>
  {app_faq_html}
"""
    script = _APP_SCRIPT + "\n" + _SAMPLE_SCRIPT + "\n" + quickstart_script()
    return _app_shell(settings, body, script)


_SAMPLE_SCRIPT = r"""
(function () {
  "use strict";
  function byId(id) { return document.getElementById(id); }
  function clearNode(node) { if (!node) { return; } while (node.firstChild) { node.removeChild(node.firstChild); } }
  function make(tag, text, cls) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }
  function setGlobalStatus(text, css) {
    var node = byId("global-status");
    if (!node) { return; }
    node.textContent = text || "";
    node.className = "status " + (css || "info");
  }
  function renderSample(targetId, label, data) {
    var target = byId(targetId);
    if (!target) { return; }
    clearNode(target);
    target.appendChild(make("p", "Free sample: " + label + " (0 sats, cached).", "muted"));
    var pre = make("pre", JSON.stringify(data, null, 2));
    target.appendChild(pre);
  }
  var samples = [
    ["reader-sample-btn", "reader-result", function () { return byId("reader-mode") && byId("reader-mode").value === "chromium" ? "render-extract" : "clean-markdown"; }, "Reader"],
    ["site-sample-btn", "site-result", function () { return "site-report"; }, "Site Report"],
    ["pdf-sample-btn", "pdf-result", function () { return "pdf-to-markdown"; }, "PDF to Markdown"],
    ["shot-sample-btn", "shot-result", function () { return "screenshot-pdf"; }, "Screenshot / PDF"],
    ["search-sample-btn", "search-result", function () { return "web-search"; }, "Web Search"],
    ["hook-sample-btn", "hook-result", function () { return "webhook-box"; }, "Webhook Box"]
  ];
  samples.forEach(function (entry) {
    var button = byId(entry[0]);
    if (!button) { return; }
    button.addEventListener("click", function () {
      var tool = entry[2]();
      var target = byId(entry[1]);
      setGlobalStatus("Loading free " + entry[3] + " sample (0 sats)...", "info");
      if (target) {
        clearNode(target);
        target.appendChild(make("p", "Loading free sample...", "muted"));
      }
      fetch("/v1/try/" + encodeURIComponent(tool), { method: "GET", headers: { "Accept": "application/json" } })
        .then(function (res) { return res.json().catch(function () { return {}; }).then(function (data) { return { ok: res.ok, status: res.status, data: data }; }); })
        .then(function (result) {
          if (!result.ok) {
            renderSample(entry[1], entry[3], result.data || { error: "HTTP " + String(result.status) });
            setGlobalStatus("Free sample failed (HTTP " + String(result.status) + ").", "error");
            return;
          }
          renderSample(entry[1], entry[3], result.data);
          setGlobalStatus("Free " + entry[3] + " sample loaded (0 sats, no wallet needed).", "ok");
        })
        .catch(function () {
          setGlobalStatus("Network error while loading free " + entry[3] + " sample.", "error");
        });
    });
  });
  var marketplaceSample = byId("marketplace-sample-btn");
  if (marketplaceSample) {
    marketplaceSample.addEventListener("click", function () {
      var tab = byId("tab-marketplace");
      if (tab) { tab.click(); }
      var target = byId("marketplace-result");
      setGlobalStatus("Loading free Community Marketplace sample (0 sats)...", "info");
      if (target) {
        clearNode(target);
        target.appendChild(make("p", "Loading free sample...", "muted"));
      }
      fetch("/v1/try/marketplace", { method: "GET", headers: { "Accept": "application/json" } })
        .then(function (res) { return res.json().catch(function () { return {}; }).then(function (data) { return { ok: res.ok, status: res.status, data: data }; }); })
        .then(function (result) {
          if (!result.ok) {
            renderSample("marketplace-result", "Community Marketplace", result.data || { error: "HTTP " + String(result.status) });
            setGlobalStatus("Free sample failed (HTTP " + String(result.status) + ").", "error");
            return;
          }
          renderSample("marketplace-result", "Community Marketplace", result.data);
          setGlobalStatus("Free Community Marketplace sample loaded (0 sats, no wallet needed).", "ok");
        })
        .catch(function () {
          setGlobalStatus("Network error while loading free Community Marketplace sample.", "error");
        });
    });
  }
})();
"""
APP_PAGE_CSS_MARKERS = (":root", "@media")


_APP_SCRIPT = r"""
(function () {
  "use strict";

  var KEY_STORAGE = "satsforge_l402_key";
  var BALANCE_STORAGE = "satsforge_l402_balance";
  var state = {
    key: null,
    balance: null,
    pendingTopup: null,
    pendingCall: null,
    topupTimer: null,
    webhookBox: null,
    webhookTimer: null,
    marketplaceData: null,
    marketplaceFilter: "all",
    authEpoch: 0
  };

  function byId(id) { return document.getElementById(id); }

  function clearNode(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  function isSafeHref(href, allowBlob) {
    if (typeof href !== "string" || !href || href.length > 4096) { return false; }
    if (/[\u0000-\u001f\u007f\s]/.test(href)) { return false; }
    if (href.indexOf("//") === 0 || href.indexOf("/\\") === 0) { return false; }
    if (href.charAt(0) === "/") { return true; }
    if (/^https?:\/\//i.test(href)) { return true; }
    return allowBlob === true && /^blob:/.test(href);
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (key === "allowBlob") { return; }
        if (value === null || value === undefined || value === false) { return; }
        if (key === "text") { node.textContent = String(value); }
        else if (key === "className") { node.className = String(value); }
        else if (key === "click" && typeof value === "function") {
          node.addEventListener("click", value);
        } else if (key === "href") {
          var href = String(value);
          if (isSafeHref(href, attrs.allowBlob === true)) {
            node.setAttribute("href", href);
          }
        } else { node.setAttribute(key, String(value)); }
      });
    }
    if (children) {
      children.forEach(function (child) {
        if (child === null || child === undefined) { return; }
        if (typeof child === "string" || typeof child === "number") {
          node.appendChild(document.createTextNode(String(child)));
        } else { node.appendChild(child); }
      });
    }
    return node;
  }

  function setStatus(message, kind) {
    var node = byId("global-status");
    if (!node) { return; }
    node.textContent = String(message || "");
    node.className = "status " + (kind || "info");
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(String(text)).then(function () { return true; }).catch(function () { return false; });
    }
    return Promise.resolve(false);
  }

  function downloadBlob(filename, content, mediaType) {
    var blob = new Blob([content], { type: mediaType || "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var link = el("a", { href: url, download: filename, allowBlob: true });
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }

  function readStorage(name) {
    try { return window.localStorage.getItem(name); } catch (err) { return null; }
  }
  function writeStorage(name, value) {
    try { window.localStorage.setItem(name, value); } catch (err) { /* storage disabled */ }
  }
  function removeStorage(name) {
    try { window.localStorage.removeItem(name); } catch (err) { /* storage disabled */ }
  }

  function getKey() {
    if (state.key) { return state.key; }
    var stored = readStorage(KEY_STORAGE);
    if (stored && stored.indexOf(":") > 0) { state.key = stored; return stored; }
    return null;
  }

  function authHeader() {
    var key = getKey();
    return key ? "L402 " + key : null;
  }

  function setKey(macaroon, preimage) {
    var key = String(macaroon) + ":" + String(preimage);
    state.key = key;
    writeStorage(KEY_STORAGE, key);
    renderKeyUI();
  }

  function renderKeyUI() {
    var balanceEl = byId("balance");
    if (!balanceEl) { return; }
    var key = getKey();
    if (state.balance !== null && state.balance !== undefined) {
      balanceEl.textContent = "Balance: " + String(state.balance) + " sats";
    } else if (key) {
      balanceEl.textContent = "Balance: unknown";
    } else {
      balanceEl.textContent = "Balance: no balance";
    }
  }

  function clearLocalBalance() {
    state.authEpoch += 1;
    if (state.topupTimer) { window.clearInterval(state.topupTimer); state.topupTimer = null; }
    if (state.webhookTimer) { window.clearInterval(state.webhookTimer); state.webhookTimer = null; }
    state.key = null;
    state.balance = null;
    state.pendingTopup = null;
    state.pendingCall = null;
    state.webhookBox = null;
    removeStorage(KEY_STORAGE);
    removeStorage(BALANCE_STORAGE);
    var topupPanel = byId("topup-panel");
    if (topupPanel) { topupPanel.setAttribute("hidden", "hidden"); }
    var topupInvoice = byId("topup-invoice");
    if (topupInvoice) { topupInvoice.textContent = ""; }
    var topupPreimage = byId("topup-preimage");
    if (topupPreimage) { topupPreimage.value = ""; }
    var topupSummary = byId("topup-summary");
    if (topupSummary) { topupSummary.textContent = ""; }
    var topupStatus = byId("topup-status-text");
    if (topupStatus) { topupStatus.textContent = ""; }
    var topupQr = byId("topup-qr");
    if (topupQr) { topupQr.removeAttribute("src"); topupQr.setAttribute("hidden", "hidden"); }
    var payPanel = byId("pay-panel");
    if (payPanel) { payPanel.setAttribute("hidden", "hidden"); }
    var payInvoice = byId("pay-invoice");
    if (payInvoice) { payInvoice.textContent = ""; }
    var payPreimage = byId("pay-preimage");
    if (payPreimage) { payPreimage.value = ""; }
    var payStatus = byId("pay-status-text");
    if (payStatus) { payStatus.textContent = ""; }
    var payQr = byId("pay-qr");
    if (payQr) { payQr.removeAttribute("src"); payQr.setAttribute("hidden", "hidden"); }
    ["report-result", "reader-result", "search-result", "site-result", "pdf-result", "shot-result", "hook-result"].forEach(function (id) {
      var node = byId(id);
      if (node) { clearNode(node); }
    });
    renderKeyUI();
    setStatus("Local balance cleared. The key and temporary payment data have been removed from this browser.", "info");
  }

  function refreshBalance() {
    var auth = authHeader();
    if (!auth) { renderKeyUI(); return; }
    var keyAtStart = getKey();
    fetch("/v1/prepaid/balance", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": auth, "Accept": "application/json" },
      body: "{}"
    }).then(function (res) {
      if (getKey() !== keyAtStart) { return null; }
      if (res.status === 200) {
        return res.json().then(function (data) {
          if (getKey() !== keyAtStart) { return; }
          state.balance = Number(data.balance_sats || 0);
          renderKeyUI();
        });
      }
      if (res.status === 401) {
        state.balance = null;
        renderKeyUI();
      }
      return null;
    }).catch(function () { /* offline; keep local value */ });
  }

  function safeJson(text) {
    try { return text ? JSON.parse(text) : {}; } catch (err) { return { raw: text }; }
  }

  function apiCall(path, body, extraHeaders, method) {
    var headers = { "Accept": "application/json" };
    if (body !== undefined && body !== null) { headers["Content-Type"] = "application/json"; }
    var auth = authHeader();
    if (auth) { headers["Authorization"] = auth; }
    if (extraHeaders) { Object.keys(extraHeaders).forEach(function (k) { headers[k] = extraHeaders[k]; }); }
    var init = { method: method || "POST", headers: headers };
    if (body !== undefined && body !== null) { init.body = JSON.stringify(body); }
    return fetch(path, init).then(function (res) {
      return res.text().then(function (text) {
        return { status: res.status, data: safeJson(text), retryAfter: res.headers.get("Retry-After") };
      });
    });
  }

  function messageFrom(data, status) {
    if (data && typeof data === "object") {
      var msg = data.message || data.detail || data.error;
      if (typeof msg === "string" && msg) { return msg; }
      if (Array.isArray(msg)) { return "Invalid input."; }
    }
    return "HTTP " + String(status);
  }

  function handleResponseError(res) {
    if (res.status === 401) {
      setStatus("Your L402 key is invalid or expired. Clear local balance and create a new top-up.", "error");
      return;
    }
    if (res.status === 429) {
      setStatus("Too many requests. Wait " + String(res.retryAfter || res.data.retry_after || "a moment") + " seconds and try again.", "error");
      return;
    }
    setStatus("Error " + String(res.status) + ": " + messageFrom(res.data, res.status), "error");
  }

  function textBlock(label, value) {
    var textValue = "";
    if (typeof value === "string") { textValue = value; }
    else { textValue = JSON.stringify(value, null, 2); }
    return el("div", null, [
      el("h3", { text: label }),
      el("pre", { text: textValue })
    ]);
  }

  function renderJsonResult(data, target, title) {
    clearNode(target);
    target.appendChild(el("h3", { text: title }));
    target.appendChild(responseMeta(data));
    target.appendChild(textBlock("Full JSON", data));
  }

  function responseMeta(data) {
    var wrap = el("p", { className: "muted" });
    if (data && data.fetched_at_utc) { wrap.appendChild(document.createTextNode("Fetched (UTC): " + data.fetched_at_utc + ". ")); }
    if (data && data.content_sha256) { wrap.appendChild(document.createTextNode("SHA-256: " + data.content_sha256 + ". ")); }
    if (data && data.source_url) { wrap.appendChild(document.createTextNode("Source: " + data.source_url + ". ")); }
    return wrap;
  }

  function showEndpointPayment(data, call) {
    state.pendingCall = call;
    var panel = byId("pay-panel");
    var amount = data.price_sats || 0;
    byId("pay-summary").textContent = data.endpoint + " costs " + String(amount) + " sats. Pay the Lightning invoice (or use USDC on Base via X-PAYMENT on eip155:8453) and retry.";
    byId("pay-invoice").textContent = String(data.invoice || "");
    byId("pay-preimage").value = data.demo_preimage ? String(data.demo_preimage) : "";
    var qr = byId("pay-qr");
    if (data.invoice) {
      qr.setAttribute("src", "/topup/qr.svg?invoice=" + encodeURIComponent(String(data.invoice)));
      qr.removeAttribute("hidden");
    } else { qr.setAttribute("hidden", "hidden"); }
    byId("pay-status-text").textContent = data.demo_preimage
      ? "Demo mode: the preimage is already filled in. Click 'Paid? Retry call'."
      : "After payment the preimage is filled in automatically via WebLN, or enter it manually.";
    panel.removeAttribute("hidden");
    panel.scrollIntoView({ behavior: "auto", block: "start" });
    window.setTimeout(function () {
      var auth = authHeader();
      if (auth && !state.pendingCall) { refreshBalance(); }
    }, 100);
  }

  function callPaid(path, body, onSuccess) {
    var epoch = state.authEpoch;
    setStatus("Running " + path + "...", "info");
    return apiCall(path, body).then(function (res) {
      if (epoch !== state.authEpoch) { return res; }
      if (res.status === 200) {
        setStatus("Done.", "ok");
        refreshBalance();
        onSuccess(res.data);
        return res;
      }
      if (res.status === 402) {
        setStatus("Payment required for this call (" + String(res.data.price_sats || 0) + " sats / USDC on Base).", "info");
        showEndpointPayment(res.data, { path: path, body: body, onSuccess: onSuccess });
        return res;
      }
      handleResponseError(res);
      return res;
    }).catch(function () {
      if (epoch === state.authEpoch) { setStatus("Network error. Try again.", "error"); }
    });
  }

  function retryPendingCallWithHeader(auth) {
    var pending = state.pendingCall;
    if (!pending) { return Promise.resolve(null); }
    var epoch = state.authEpoch;
    var headers = { "Content-Type": "application/json", "Accept": "application/json", "Authorization": auth };
    return fetch(pending.path, { method: "POST", headers: headers, body: JSON.stringify(pending.body || {}) })
      .then(function (res) {
        return res.text().then(function (text) {
          var data = safeJson(text);
          if (epoch !== state.authEpoch || state.pendingCall !== pending) { return; }
          if (res.status === 200) {
            state.pendingCall = null;
            byId("pay-panel").setAttribute("hidden", "hidden");
            setStatus("Payment succeeded. Call completed.", "ok");
            pending.onSuccess(data);
          } else if (res.status === 401) {
            setStatus("This paid key is invalid, expired, or already used.", "error");
          } else {
            setStatus("Error " + String(res.status) + ": " + messageFrom(data, res.status), "error");
          }
        });
      }).catch(function () { setStatus("Network error while retrying.", "error"); });
  }

  function payWithWebln(invoice, onPreimage) {
    if (!window.webln) {
      setStatus("WebLN is not available in this browser. Open your Lightning wallet or copy the invoice.", "error");
      return Promise.resolve(false);
    }
    var epoch = state.authEpoch;
    return window.webln.enable().then(function () {
      return window.webln.sendPayment(String(invoice));
    }).then(function (result) {
      if (epoch !== state.authEpoch) { return false; }
      if (result && result.preimage) {
        onPreimage(String(result.preimage));
        return true;
      }
      setStatus("WebLN did not return a preimage. Enter the preimage manually.", "error");
      return false;
    }).catch(function () {
      if (epoch === state.authEpoch) { setStatus("WebLN payment canceled or failed.", "error"); }
      return false;
    });
  }

  function stopTopup() {
    if (state.topupTimer) { window.clearInterval(state.topupTimer); state.topupTimer = null; }
    state.pendingTopup = null;
    var panel = byId("topup-panel");
    if (panel) { panel.setAttribute("hidden", "hidden"); }
  }

  function activateTopup(preimage) {
    var pending = state.pendingTopup;
    if (!pending) { setStatus("Start a top-up first.", "error"); return; }
    var value = String(preimage || "").trim();
    if (!/^[0-9a-fA-F]{64}$/.test(value)) {
      setStatus("Enter a 64-character hex preimage.", "error");
      return;
    }
    var auth = "L402 " + pending.macaroon + ":" + value;
    var epoch = state.authEpoch;
    fetch("/v1/topup", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json", "Authorization": auth },
      body: JSON.stringify({ amount_sats: pending.amount_sats })
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = safeJson(text);
        if (epoch !== state.authEpoch || state.pendingTopup !== pending) { return; }
        if (res.status === 200) {
          var balance = Number(data.balance_sats !== undefined ? data.balance_sats : (data.prepaid_balance_sats || pending.amount_sats));
          setKey(pending.macaroon, value);
          state.balance = balance;
          writeStorage(BALANCE_STORAGE, String(balance));
          renderKeyUI();
          stopTopup();
          setStatus("Balance activated: " + String(balance) + " sats. You can now use every tool.", "ok");
        } else {
          setStatus("Activation failed (" + String(res.status) + "): " + messageFrom(data, res.status), "error");
        }
      });
    }).catch(function () { setStatus("Network error while activating balance.", "error"); });
  }

  function pollTopupStatus(paymentHash) {
    var pending = state.pendingTopup;
    if (!pending || pending.payment_hash !== paymentHash) { return; }
    fetch("/topup/status?payment_hash=" + encodeURIComponent(paymentHash), { headers: { "Accept": "application/json" } })
      .then(function (res) { return res.json().catch(function () { return {}; }); })
      .then(function (data) {
        if (!state.pendingTopup || state.pendingTopup.payment_hash !== paymentHash) { return; }
        if (data && data.paid === true) {
          byId("topup-status-text").textContent = "Payment seen. Activating balance...";
          if (state.pendingTopup.demo_preimage) {
            activateTopup(state.pendingTopup.demo_preimage);
          } else {
            byId("topup-status-text").textContent = "Payment seen. Enter the preimage below and click 'Activate balance'.";
          }
        }
      }).catch(function () { /* status poll is best effort */ });
  }

  function startTopup(amount) {
    var epoch = state.authEpoch;
    setStatus("Preparing top-up of " + String(amount) + " sats...", "info");
    fetch("/v1/topup", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({ amount_sats: amount })
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = safeJson(text);
        if (epoch !== state.authEpoch) { return; }
        if (res.status === 402) {
          if (state.topupTimer) { window.clearInterval(state.topupTimer); state.topupTimer = null; }
          state.pendingTopup = data;
          byId("topup-summary").textContent = "Top-up: " + String(data.price_sats || amount) + " sats. Keep this page open until the payment arrives.";
          byId("topup-invoice").textContent = String(data.invoice || "");
          byId("topup-preimage").value = data.demo_preimage ? String(data.demo_preimage) : "";
          var qr = byId("topup-qr");
          if (data.invoice) { qr.setAttribute("src", "/topup/qr.svg?invoice=" + encodeURIComponent(String(data.invoice))); qr.removeAttribute("hidden"); }
          else { qr.setAttribute("hidden", "hidden"); }
          byId("topup-status-text").textContent = data.demo_preimage
            ? "Demo mode: the preimage is filled in. Click 'Activate balance' or pay with WebLN."
            : "Waiting for payment... Status is checked every 3 seconds.";
          byId("topup-panel").removeAttribute("hidden");
          var hash = String(data.payment_hash || "");
          if (hash) {
            state.topupTimer = window.setInterval(function () { pollTopupStatus(hash); }, 3000);
          }
          byId("topup-panel").scrollIntoView({ behavior: "auto", block: "start" });
        } else if (res.status === 429) {
          setStatus("Too many open invoices. Wait " + String(res.headers.get("Retry-After") || "30") + " seconds.", "error");
        } else {
          setStatus("Top-up failed (" + String(res.status) + "): " + messageFrom(data, res.status), "error");
        }
      });
    }).catch(function () { setStatus("Network error while creating top-up.", "error"); });
  }

  /* ---------- tabs ---------- */

  function showTab(name) {
    var tabs = document.querySelectorAll(".tab");
    Array.prototype.forEach.call(tabs, function (tab) {
      var active = tab.getAttribute("data-tab") === name;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });
    var panels = document.querySelectorAll(".tab-panel");
    Array.prototype.forEach.call(panels, function (panel) {
      if (panel.id === "panel-" + name) { panel.removeAttribute("hidden"); }
      else { panel.setAttribute("hidden", "hidden"); }
    });
  }

  /* ---------- Security Report ---------- */

  function gradeFromAudit(data) {
    var rawScore = Number(data && data.score !== undefined ? data.score : 0);
    if (!isFinite(rawScore)) { rawScore = 0; }
    var score = Math.max(0, Math.min(100, rawScore));
    var grade = Math.max(0, Math.min(10, Math.round(score / 10)));
    var summary = (data && data.findings_summary) || {};
    var badges = [];
    if (Number(summary.critical || 0) === 0) { badges.push({ label: "No critical issues", kind: "ok" }); }
    else { badges.push({ label: String(summary.critical) + " critical issues", kind: "bad" }); }
    if (Number(summary.high || 0) === 0) { badges.push({ label: "No high risks", kind: "ok" }); }
    else { badges.push({ label: String(summary.high) + " high risks", kind: "warn" }); }
    if (Number(summary.medium || 0) === 0) { badges.push({ label: "No medium risks", kind: "ok" }); }
    else { badges.push({ label: String(summary.medium) + " medium risks", kind: "warn" }); }
    var tls = (data && data.tls) || {};
    badges.push(tls.valid ? { label: "TLS valid", kind: "ok" } : { label: "Check TLS", kind: "warn" });
    var dns = (data && data.dns) || {};
    if (dns.SPF && dns.SPF.present) { badges.push({ label: "SPF present", kind: "ok" }); }
    if (dns.DMARC && dns.DMARC.present) { badges.push({ label: "DMARC present", kind: "ok" }); }
    return { score: score, grade: grade, badges: badges };
  }

  function auditMarkdown(data) {
    var grade = gradeFromAudit(data);
    var lines = [];
    lines.push("# Security Report: " + String(data.domain || ""));
    lines.push("");
    lines.push("- Grade: " + String(grade.grade) + "/10 (" + String(grade.score) + "/100)");
    lines.push("- Fetched (UTC): " + String(data.audited_at || data.fetched_at_utc || "unknown"));
    lines.push("- SHA-256: " + String(data.content_sha256 || "not provided"));
    lines.push("");
    lines.push("## Badges");
    grade.badges.forEach(function (b) { lines.push("- " + b.label); });
    lines.push("");
    lines.push("## Findings");
    var findings = Array.isArray(data.findings) ? data.findings : [];
    if (!findings.length) { lines.push("No findings."); }
    findings.forEach(function (f) {
      lines.push("- [" + String(f.severity || "") + "] " + String(f.code || "") + ": " + String(f.message || ""));
    });
    lines.push("");
    lines.push("## Summary (JSON)");
    lines.push("```json");
    lines.push(JSON.stringify(data, null, 2));
    lines.push("```");
    lines.push("");
    return lines.join("\n");
  }

  function renderAudit(data, target, options) {
    clearNode(target);
    var grade = gradeFromAudit(data);
    var header = el("div", null, [
      el("p", { className: "grade", text: String(grade.grade) + "/10" }),
      el("p", { className: "muted", text: "Heuristic score: " + String(grade.score) + "/100" })
    ]);
    var badgeRow = el("div");
    grade.badges.forEach(function (b) { badgeRow.appendChild(el("span", { className: "badge " + b.kind, text: b.label })); });
    target.appendChild(header);
    target.appendChild(badgeRow);
    if (options && options.sample) {
      target.appendChild(el("p", { className: "muted", text: "Free sample: cached 0-sat response, no wallet needed." }));
    }
    target.appendChild(responseMeta(data));
    target.appendChild(el("div", { className: "row" }, [
      el("button", { type: "button", className: "btn btn-small", text: "Download Markdown", click: function () {
        var name = "security-report-" + String(data.domain || "example").replace(/[^a-zA-Z0-9.-]/g, "_") + ".md";
        downloadBlob(name, auditMarkdown(data), "text/markdown;charset=utf-8");
      } }),
      el("button", { type: "button", className: "btn btn-small", text: "Copy JSON", click: function () {
        copyText(JSON.stringify(data, null, 2)).then(function (ok) { setStatus(ok ? "JSON copied." : "Copy was blocked by the browser.", ok ? "ok" : "error"); });
      } })
    ]));
    var findings = Array.isArray(data.findings) ? data.findings : [];
    if (findings.length) {
      var list = el("div");
      findings.forEach(function (f) {
        list.appendChild(el("div", { className: "hook-item" }, [
          el("strong", { text: "[" + String(f.severity || "") + "] " + String(f.code || "") }),
          el("p", { text: String(f.message || "") })
        ]));
      });
      target.appendChild(el("h3", { text: "Findings" }));
      target.appendChild(list);
    } else {
      target.appendChild(el("p", { text: "No findings." }));
    }
    target.appendChild(textBlock("Full JSON", data));
  }

  /* ---------- Reader ---------- */

  function renderMarkdownResult(data, target, title) {
    clearNode(target);
    var markdown = String((data && data.markdown) || "");
    var heading = el("h3", { text: title + (data && data.title ? ": " + String(data.title) : "") });
    var meta = el("p", { className: "muted", text: "Words: " + String(data.word_count || 0) + " \u00b7 Characters: " + String(data.markdown_characters || markdown.length) });
    var actions = el("div", { className: "row" }, [
      el("button", { type: "button", className: "btn btn-small", text: "Copy .md", click: function () {
        copyText(markdown).then(function (ok) { setStatus(ok ? "Markdown copied." : "Copy was blocked by the browser.", ok ? "ok" : "error"); });
      } }),
      el("button", { type: "button", className: "btn btn-small", text: "Download .md", click: function () {
        downloadBlob("reader.md", markdown, "text/markdown;charset=utf-8");
      } })
    ]);
    target.appendChild(heading);
    target.appendChild(meta);
    target.appendChild(responseMeta(data));
    target.appendChild(actions);
    target.appendChild(el("h3", { text: "Markdown" }));
    target.appendChild(el("pre", { text: markdown }));
    if (data && data.rendered !== undefined) { target.appendChild(textBlock("Full JSON", data)); }
  }

  /* ---------- Search ---------- */

  function renderSearchResults(data, target) {
    clearNode(target);
    var results = Array.isArray(data && data.results) ? data.results : [];
    target.appendChild(el("h3", { text: "Results (" + String(results.length) + ")" }));
    target.appendChild(responseMeta(data));
    if (!results.length) { target.appendChild(el("p", { text: "No results found." })); }
    results.forEach(function (item) {
      var link = el("a", { href: String(item.url || ""), text: String(item.title || item.url || "result"), target: "_blank", rel: "noopener noreferrer" });
      target.appendChild(el("div", { className: "hook-item" }, [
        el("strong", null, [String(item.rank || "") + ". ", link]),
        el("p", { text: String(item.snippet || "") }),
        el("p", { className: "muted", text: String(item.url || "") })
      ]));
    });
    target.appendChild(textBlock("Full JSON", data));
  }

  /* ---------- Site Audit ---------- */

  function renderSiteReport(data, target) {
    clearNode(target);
    target.appendChild(el("h3", { text: "Site Audit: " + String(data.domain || data.final_url || data.source_url || "") }));
    target.appendChild(responseMeta(data));
    if (data.score_out_of_10 !== undefined) {
      target.appendChild(el("p", { className: "grade", text: String(data.score_out_of_10) + "/10" }));
    } else if (data.grade !== undefined) {
      target.appendChild(el("p", { className: "grade", text: String(data.grade) + "/10" }));
    }
    if (data.metadata) { target.appendChild(textBlock("Metadata", data.metadata)); }
    if (data.dns_ssl) { target.appendChild(textBlock("DNS/TLS", data.dns_ssl)); }
    if (data.security_headers) { target.appendChild(textBlock("Security headers", data.security_headers)); }
    if (data.links) { target.appendChild(textBlock("Links", data.links)); }
    if (data.markdown) {
      target.appendChild(el("h3", { text: "Markdown" }));
      target.appendChild(el("pre", { text: String(data.markdown) }));
    }
    target.appendChild(textBlock("Full JSON", data));
  }

  /* ---------- PDF ---------- */

  function renderPdfResult(data, target) {
    clearNode(target);
    var markdown = String((data && data.markdown) || "");
    target.appendChild(el("h3", { text: "PDF to Markdown" }));
    target.appendChild(el("p", { className: "muted", text: "Pages: " + String((data && data.page_count) || 0) + " \u00b7 Words: " + String((data && data.word_count) || 0) }));
    target.appendChild(responseMeta(data));
    target.appendChild(el("div", { className: "row" }, [
      el("button", { type: "button", className: "btn btn-small", text: "Copy .md", click: function () { copyText(markdown).then(function (ok) { setStatus(ok ? "Markdown copied." : "Copy failed.", ok ? "ok" : "error"); }); } }),
      el("button", { type: "button", className: "btn btn-small", text: "Download .md", click: function () { downloadBlob("pdf.md", markdown, "text/markdown;charset=utf-8"); } })
    ]));
    target.appendChild(el("pre", { text: markdown }));
    target.appendChild(textBlock("Full JSON", data));
  }

  /* ---------- Screenshot / PDF ---------- */

  function base64ToBlob(contentBase64, mediaType) {
    var binary = window.atob(String(contentBase64 || ""));
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) { bytes[i] = binary.charCodeAt(i); }
    return new Blob([bytes], { type: mediaType });
  }

  function renderShot(data, target) {
    clearNode(target);
    var format = String(data.format || "png");
    var mediaType = format === "pdf" ? "application/pdf" : "image/png";
    target.appendChild(el("h3", { text: "Screenshot / PDF (" + format + ")" }));
    target.appendChild(el("p", { className: "muted", text: "Size: " + String(data.size_bytes || 0) + " bytes \u00b7 Height: " + String(data.height_px || 0) + " px \u00b7 Time: " + String(data.render_time_ms || 0) + " ms" }));
    target.appendChild(responseMeta(data));
    var blob = base64ToBlob(data.content_base64, mediaType);
    var url = URL.createObjectURL(blob);
    var actions = el("div", { className: "row" }, [
      el("a", { className: "btn btn-small", href: url, text: "Download " + format, download: "satsforge-" + format + "." + format, allowBlob: true }),
      el("button", { type: "button", className: "btn btn-small", text: "Open in new tab", click: function () { window.open(url, "_blank", "noopener"); } })
    ]);
    target.appendChild(actions);
    if (format === "pdf") {
      var frame = el("iframe", { className: "pdf-frame", title: "PDF preview" });
      frame.setAttribute("src", url);
      target.appendChild(frame);
    } else {
      var img = el("img", { className: "preview", alt: "Screenshot preview" });
      img.setAttribute("src", url);
      target.appendChild(img);
    }
  }

  /* ---------- Webhook Box ---------- */

  function stopWebhookPolling() {
    if (state.webhookTimer) { window.clearInterval(state.webhookTimer); state.webhookTimer = null; }
  }

  function renderWebhookRequests(target, box) {
    clearNode(target);
    target.appendChild(el("h3", { text: "Webhook Box live inspector" }));
    target.appendChild(el("p", { className: "muted", text: "Box: " + String(box.box_id) + " \u00b7 Expires: " + String(box.expires_at || "") + " \u00b7 Requests: " + String(box.request_count || 0) + "/" + String(box.max_requests || 25) }));
    var intro = el("div", { className: "hook-item" }, [
      el("p", null, [el("strong", { text: "Hook-URL: " }), el("code", { text: String(box.hook_url || "") })]),
      el("p", null, [el("strong", { text: "Read token: " }), el("code", { text: String(box.read_token || "") })]),
      el("div", { className: "row" }, [
        el("button", { type: "button", className: "btn btn-small", text: "Copy hook URL", click: function () { copyText(box.hook_url || "").then(function (ok) { setStatus(ok ? "Hook URL copied." : "Copy failed.", ok ? "ok" : "error"); }); } }),
        el("button", { type: "button", className: "btn btn-small", text: "Copy read token", click: function () { copyText(box.read_token || "").then(function (ok) { setStatus(ok ? "Read token copied." : "Copy failed.", ok ? "ok" : "error"); }); } })
      ])
    ]);
    target.appendChild(intro);
    var requests = Array.isArray(box.requests) ? box.requests : [];
    if (!requests.length) {
      target.appendChild(el("p", { className: "muted", text: "No requests received yet. Send a request to the hook URL and wait for the next refresh." }));
    }
    requests.forEach(function (req) {
      target.appendChild(el("div", { className: "hook-item" }, [
        el("strong", { text: "#" + String(req.sequence || "") + " " + String(req.method || "") + " " + String(req.received_at || "") }),
        el("p", { className: "muted", text: "Query: " + String(req.query || "") + " \u00b7 Content-Type: " + String(req.content_type || "") }),
        el("pre", { text: "Headers:\n" + JSON.stringify(req.headers || {}, null, 2) + "\n\nBody:\n" + String(req.body || "") })
      ]));
    });
  }

  function pollWebhookBox() {
    var box = state.webhookBox;
    if (!box) { return; }
    fetch("/v1/webhook-box/" + encodeURIComponent(box.box_id), {
      headers: { "Accept": "application/json", "X-Read-Token": box.read_token }
    }).then(function (res) { return res.json().catch(function () { return {}; }); })
      .then(function (data) {
        if (!state.webhookBox || state.webhookBox.box_id !== box.box_id) { return; }
        if (data && Array.isArray(data.requests)) {
          state.webhookBox.request_count = data.request_count;
          renderWebhookRequests(byId("hook-result"), state.webhookBox);
        }
      }).catch(function () { /* best effort */ });
  }

  function startWebhook(data) {
    stopWebhookPolling();
    state.webhookBox = data;
    renderWebhookRequests(byId("hook-result"), state.webhookBox);
    state.webhookTimer = window.setInterval(pollWebhookBox, 2500);
  }

  /* ---------- events ---------- */

  function bind() {
    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (tab) {
      tab.addEventListener("click", function () { showTab(String(tab.getAttribute("data-tab") || "report")); });
    });

    byId("clear-balance").addEventListener("click", clearLocalBalance);

    byId("copy-key").addEventListener("click", function () {
      var key = getKey();
      if (!key) { setStatus("No key yet. Create a top-up first.", "error"); return; }
      copyText("L402 " + key).then(function (ok) { setStatus(ok ? "Key copied (L402 macaroon:preimage)." : "Copy was blocked by the browser.", ok ? "ok" : "error"); });
    });

    byId("download-key").addEventListener("click", function () {
      var key = getKey();
      if (!key) { setStatus("No key yet. Create a top-up first.", "error"); return; }
      downloadBlob("satsforge-l402-key.txt", "L402 " + key + "\n", "text/plain;charset=utf-8");
      setStatus("Key downloaded. Keep this file safe.", "ok");
    });

    Array.prototype.forEach.call(document.querySelectorAll(".topup-amount"), function (button) {
      button.addEventListener("click", function () { startTopup(Number(button.getAttribute("data-amount") || 100)); });
    });
    byId("topup-cancel").addEventListener("click", function () { stopTopup(); setStatus("Top-up canceled.", "info"); });
    byId("topup-copy-invoice").addEventListener("click", function () {
      var invoice = state.pendingTopup ? String(state.pendingTopup.invoice || "") : "";
      copyText(invoice).then(function (ok) { setStatus(ok ? "Invoice copied." : "Copy failed.", ok ? "ok" : "error"); });
    });
    byId("topup-webln").addEventListener("click", function () {
      if (!state.pendingTopup) { return; }
      payWithWebln(state.pendingTopup.invoice, function (preimage) {
        byId("topup-preimage").value = preimage;
        activateTopup(preimage);
      });
    });
    byId("topup-activate").addEventListener("click", function () { activateTopup(byId("topup-preimage").value); });

    byId("pay-cancel").addEventListener("click", function () {
      state.pendingCall = null;
      byId("pay-panel").setAttribute("hidden", "hidden");
      setStatus("Payment panel closed.", "info");
    });
    byId("pay-copy-invoice").addEventListener("click", function () {
      var text = byId("pay-invoice").textContent || "";
      copyText(text).then(function (ok) { setStatus(ok ? "Invoice copied." : "Copy failed.", ok ? "ok" : "error"); });
    });
    byId("pay-webln").addEventListener("click", function () {
      var invoice = byId("pay-invoice").textContent || "";
      payWithWebln(invoice, function (preimage) {
        byId("pay-preimage").value = preimage;
        if (state.pendingCall) { retryPendingCallWithHeader("L402 " + state.pendingCall.macaroon + ":" + preimage); }
      });
    });
    byId("pay-retry").addEventListener("click", function () {
      var pending = state.pendingCall;
      if (!pending) { setStatus("There is no pending call.", "info"); return; }
      var preimage = String(byId("pay-preimage").value || "").trim();
      if (!/^[0-9a-fA-F]{64}$/.test(preimage)) { setStatus("Enter a 64-character hex preimage.", "error"); return; }
      retryPendingCallWithHeader("L402 " + pending.macaroon + ":" + preimage);
    });

    byId("sample-report-btn").addEventListener("click", function () {
      showTab("report");
      var target = byId("report-result");
      setStatus("Loading free Website Security Audit sample (0 sats)...", "info");
      if (target) {
        clearNode(target);
        target.appendChild(el("p", { className: "muted", text: "Loading free sample..." }));
      }
      fetch("/v1/try/dns-ssl-audit", { method: "GET", headers: { "Accept": "application/json" } })
        .then(function (res) { return res.json().catch(function () { return {}; }).then(function (data) { return { ok: res.ok, status: res.status, data: data }; }); })
        .then(function (result) {
          if (!result.ok) {
            if (target) {
              clearNode(target);
              target.appendChild(el("p", { className: "muted", text: "Free sample failed (HTTP " + String(result.status) + ")." }));
            }
            setStatus("Free sample failed (HTTP " + String(result.status) + ").", "error");
            return;
          }
          renderAudit(result.data, target, { sample: true });
          setStatus("Free Website Security Audit sample loaded (0 sats, no wallet needed).", "ok");
        })
        .catch(function () {
          setStatus("Network error while loading free Website Security Audit sample.", "error");
        });
    });

    byId("report-run").addEventListener("click", function () {
      var domain = String(byId("report-domain").value || "").trim();
      if (!domain) { setStatus("Enter a domain.", "error"); return; }
      callPaid("__DNS_PATH__", { domain: domain }, function (data) { renderAudit(data, byId("report-result"), { sample: false }); });
    });

    byId("reader-run").addEventListener("click", function () {
      var url = String(byId("reader-url").value || "").trim();
      var mode = String(byId("reader-mode").value || "clean");
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      if (mode === "chromium") {
        callPaid("__RENDER_PATH__", { url: url }, function (data) { renderMarkdownResult(data, byId("reader-result"), "Chromium render-extract"); });
      } else {
        callPaid("__CLEAN_PATH__", { url: url }, function (data) { renderMarkdownResult(data, byId("reader-result"), "Clean Markdown"); });
      }
    });

    byId("search-run").addEventListener("click", function () {
      var query = String(byId("search-query").value || "").trim();
      if (query.length < 2) { setStatus("Enter a search query.", "error"); return; }
      callPaid("__SEARCH_PATH__", { query: query, max_results: 5 }, function (data) { renderSearchResults(data, byId("search-result")); });
    });

    byId("site-run").addEventListener("click", function () {
      var url = String(byId("site-url").value || "").trim();
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      callPaid("__SITE_PATH__", { url: url }, function (data) { renderSiteReport(data, byId("site-result")); });
    });

    byId("pdf-run").addEventListener("click", function () {
      var url = String(byId("pdf-url").value || "").trim();
      if (!url) { setStatus("Enter a PDF URL.", "error"); return; }
      callPaid("__PDF_PATH__", { url: url }, function (data) { renderPdfResult(data, byId("pdf-result")); });
    });

    byId("shot-run").addEventListener("click", function () {
      var url = String(byId("shot-url").value || "").trim();
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      var format = String(byId("shot-format").value || "png");
      var fullPage = String(byId("shot-full-page").value || "no") === "yes";
      callPaid("__SHOT_PATH__", { url: url, format: format, full_page: fullPage }, function (data) { renderShot(data, byId("shot-result")); });
    });

    byId("marketplace-refresh").addEventListener("click", loadMarketplace);
    Array.prototype.forEach.call(document.querySelectorAll("[data-marketplace-filter]"), function (button) {
      button.addEventListener("click", function () {
        state.marketplaceFilter = String(button.getAttribute("data-marketplace-filter") || "all");
        Array.prototype.forEach.call(document.querySelectorAll("[data-marketplace-filter]"), function (other) {
          var active = other === button;
          other.setAttribute("aria-pressed", active ? "true" : "false");
          other.classList.toggle("btn-primary", active);
        });
        if (state.marketplaceData) { renderMarketplace(state.marketplaceData); }
      });
    });

    byId("fact-run").addEventListener("click", function () {
      var url = String(byId("fact-url").value || "").trim();
      var claims = String(byId("fact-claims").value || "").split("\n").map(function (line) { return line.trim(); }).filter(function (line) { return line.length > 0; });
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      if (!claims.length) { setStatus("Enter at least one claim.", "error"); return; }
      callPaid("__FACT_PATH__", { url: url, claims: claims }, function (data) { renderJsonResult(data, byId("fact-result"), "Fact verification result"); });
    });

    byId("structured-run").addEventListener("click", function () {
      var url = String(byId("structured-url").value || "").trim();
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      var schema;
      var selectors;
      try { schema = JSON.parse(String(byId("structured-schema").value || "{}")); } catch (err) { setStatus("Schema is not valid JSON.", "error"); return; }
      try { selectors = JSON.parse(String(byId("structured-selectors").value || "{}")); } catch (err) { setStatus("Selectors are not valid JSON.", "error"); return; }
      var body = { url: url, schema: schema };
      if (selectors && typeof selectors === "object" && !Array.isArray(selectors) && Object.keys(selectors).length) { body.selectors = selectors; }
      callPaid("__STRUCTURED_PATH__", body, function (data) { renderJsonResult(data, byId("structured-result"), "Structured extraction result"); });
    });

    byId("diff-run").addEventListener("click", function () {
      var url = String(byId("diff-url").value || "").trim();
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      var body = { url: url, ignore_noise: true, render_js: false };
      var baseline = String(byId("diff-baseline").value || "").trim();
      if (baseline) { body.baseline_attestation_id = baseline; }
      callPaid("__DIFF_PATH__", body, function (data) { renderJsonResult(data, byId("diff-result"), "Semantic / proof diff result"); });
    });

    byId("llms-audit-run").addEventListener("click", function () {
      var url = String(byId("llms-url").value || "").trim();
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      callPaid("__LLMS_AUDIT_PATH__", { url: url }, function (data) { renderJsonResult(data, byId("llms-result"), "LLMs audit result"); });
    });

    byId("llms-generate-run").addEventListener("click", function () {
      var url = String(byId("llms-url").value || "").trim();
      if (!url) { setStatus("Enter a URL.", "error"); return; }
      callPaid("__LLMS_GENERATE_PATH__", { url: url }, function (data) { renderJsonResult(data, byId("llms-result"), "LLMs generator result"); });
    });

    byId("hook-create").addEventListener("click", function () {
      var epoch = state.authEpoch;
      setStatus("Creating Webhook Box...", "info");
      apiCall("__HOOK_PATH__", {}).then(function (res) {
        if (epoch !== state.authEpoch) { return; }
        if (res.status === 200) {
          setStatus("Webhook Box ready. Send a request to the hook URL.", "ok");
          refreshBalance();
          startWebhook(res.data);
        } else if (res.status === 402) {
          showEndpointPayment(res.data, { path: "__HOOK_PATH__", body: {}, onSuccess: function (data) { startWebhook(data); } });
        } else { handleResponseError(res); }
      }).catch(function () {
        if (epoch === state.authEpoch) { setStatus("Network error while creating Webhook Box.", "error"); }
      });
    });
  }

  /* ---------- Marketplace: SatFetch Official Tools + Community Maker Tools ---------- */

  function renderMarketplaceResult(node, data, official) {
    clearNode(node);
    if (official) {
      node.appendChild(el("p", { className: "muted", text: "SatFetch Official Tool result. Provider: satfetch. Platform fee: 0 sats." }));
      node.appendChild(el("pre", { text: JSON.stringify(data, null, 2) }));
      return;
    }
    node.appendChild(el("p", { className: "muted", text: "Third party (untrusted). Provider: " + String(data.provider || "third-party") + ". Fee: " + String(data.fee_sats || 0) + " sats, maker: " + String(data.maker_sats || 0) + " sats." }));
    node.appendChild(el("pre", { text: JSON.stringify(data.result, null, 2) }));
  }

  function marketplaceCard(tool, official) {
    var safeSlug = String(tool.slug || "tool").replace(/[^a-zA-Z0-9_-]/g, "_");
    var inputId = "marketplace-payload-" + (official ? "official-" : "community-") + safeSlug;
    var payloadInput = el("input", {
      id: inputId,
      value: "{}",
      spellcheck: "false",
      "aria-label": "JSON payload for " + String(tool.name)
    });
    var resultNode = el("div", null, []);
    var button = el("button", { type: "button", className: "btn btn-primary btn-small" }, [(official ? "Call official tool (" : "Call community tool (") + String(tool.price_sats) + " sats)"]);
    button.addEventListener("click", function () {
      var parsed;
      try { parsed = JSON.parse(String(payloadInput.value || "{}")); } catch (err) {
        setStatus("Payload is not valid JSON.", "error");
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setStatus("Payload must be a JSON object.", "error");
        return;
      }
      setStatus(official ? "Calling SatFetch Official Tool..." : "Calling Community Maker Tool...", "info");
      var path = official ? String(tool.call_path || "") : ("/v1/marketplace/call/" + encodeURIComponent(String(tool.slug)));
      callPaid(path, parsed, function (data) {
        setStatus(official ? "SatFetch Official Tool result received." : "Community Maker result received (third party, untrusted).", "ok");
        renderMarketplaceResult(resultNode, data, official);
      });
    });
    var meta = "Price: " + String(tool.price_sats) + " sats per call. Provider: " + String(tool.provider || (official ? "satfetch" : "third-party")) + ". Fee: " + String(tool.fee_sats || 0) + " sats. Maker: " + String(tool.maker_sats || tool.price_sats) + " sats. Call path: " + String(tool.call_path || "") + ".";
    return el("div", { className: "hook-item" }, [
      el("h3", { text: String(tool.name) + " (" + String(tool.slug || "") + ")" }),
      el("p", { text: String(tool.description || "") }),
      el("p", { className: "muted", text: meta }),
      el("label", { for: inputId, text: "JSON payload" }),
      payloadInput,
      el("div", { className: "row" }, [button]),
      resultNode
    ]);
  }

  function renderMarketplace(data) {
    var list = byId("marketplace-list");
    if (!list) { return; }
    clearNode(list);
    state.marketplaceData = data || {};
    var allTools = (data && Array.isArray(data.tools)) ? data.tools : [];
    var official = (data && Array.isArray(data.first_party_tools)) ? data.first_party_tools : allTools.filter(function (tool) { return tool.provider === "satfetch"; });
    var community = (data && Array.isArray(data.community_tools)) ? data.community_tools : allTools.filter(function (tool) { return tool.provider !== "satfetch"; });
    var filter = state.marketplaceFilter || "all";
    if (filter === "all" || filter === "official") {
      list.appendChild(el("h3", { text: "SatFetch Official Tools" }));
      list.appendChild(el("p", { className: "muted small", text: "First-party flagship endpoints called directly at /v1/... with zero platform fee." }));
      if (official.length) { official.forEach(function (tool) { list.appendChild(marketplaceCard(tool, true)); }); }
      else { list.appendChild(el("p", { className: "muted", text: "No SatFetch Official Tools are listed." })); }
    }
    if (filter === "all" || filter === "community") {
      list.appendChild(el("h3", { text: "Community Maker Tools" }));
      list.appendChild(el("p", { className: "muted small", text: "Third-party public HTTPS JSON tools called through POST /v1/marketplace/call/{slug}; 10% platform fee, 90% to the maker." }));
      if (community.length) { community.forEach(function (tool) { list.appendChild(marketplaceCard(tool, false)); }); }
      else { list.appendChild(el("p", { className: "muted", text: "No active Community Maker Tools yet. Makers can register a public HTTPS tool via POST /v1/marketplace/register (25 sats anti-spam fee) and keep 90% per call." })); }
    }
  }

  function loadMarketplace() {
    var list = byId("marketplace-list");
    if (list) {
      clearNode(list);
      list.appendChild(el("p", { className: "muted", text: "Loading marketplace..." }));
    }
    apiCall("/v1/marketplace/tools", null, null, "GET").then(function (res) {
      if (res.status === 200) { renderMarketplace(res.data); }
      else if (list) { clearNode(list); list.appendChild(el("p", { className: "muted", text: "Could not load the marketplace (HTTP " + String(res.status) + ")." })); }
    }).catch(function () {
      if (list) { clearNode(list); list.appendChild(el("p", { className: "muted", text: "Network error while loading the marketplace." })); }
    });
  }

  function init() {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init);
      return;
    }
    var storedBalance = readStorage(BALANCE_STORAGE);
    if (storedBalance !== null && storedBalance !== "" && isFinite(Number(storedBalance))) {
      state.balance = Number(storedBalance);
    }
    renderKeyUI();
    bind();
    loadMarketplace();
    if (window.location.hash === "#marketplace") {
      showTab("marketplace");
      var anchor = byId("marketplace");
      if (anchor && anchor.scrollIntoView) { anchor.scrollIntoView({ behavior: "auto", block: "start" }); }
    }
    if (getKey()) { refreshBalance(); }
  }

  init();
})();
"""

_APP_SCRIPT = (
    _APP_SCRIPT.replace("__CLEAN_PATH__", CLEAN_MARKDOWN_PATH)
    .replace("__RENDER_PATH__", RENDER_EXTRACT_PATH)
    .replace("__SEARCH_PATH__", WEB_SEARCH_PATH)
    .replace("__SITE_PATH__", SITE_REPORT_PATH)
    .replace("__PDF_PATH__", PDF_TO_MARKDOWN_PATH)
    .replace("__SHOT_PATH__", SCREENSHOT_PDF_PATH)
    .replace("__HOOK_PATH__", WEBHOOK_BOX_PATH)
    .replace("__DNS_PATH__", DNS_SSL_AUDIT_PATH)
    .replace("__FACT_PATH__", FACT_VERIFY_PATH)
    .replace("__STRUCTURED_PATH__", STRUCTURED_EXTRACT_PATH)
    .replace("__DIFF_PATH__", ATTESTATION_DIFF_PATH)
    .replace("__LLMS_AUDIT_PATH__", LLMS_AUDIT_PATH)
    .replace("__LLMS_GENERATE_PATH__", LLMS_GENERATE_PATH)
)
