"""One-click L402 web app page (GET /app) under a strict SHA-256 CSP.

All DOM is built with document.createElement, textContent and createTextNode.
The page has one executable inline script plus CSP-hashed JSON-LD blocks.
"""

from __future__ import annotations

import html
from typing import TYPE_CHECKING

from .catalog import (
    PDF_TO_MARKDOWN_PATH,
    SCREENSHOT_PDF_PATH,
    SITE_REPORT_PATH,
    WEBHOOK_BOX_PATH,
)
from .pages import _cta_row_html, code_tabs_html, code_tabs_script, public_beta_banner
from .page_theme import HYBRID_COMPONENT_CSS
from .seo import (
    SEO_CSS,
    TOOL_PAGES,
    TOOL_SLUGS,
    breadcrumb_html,
    faq_html,
    seo_head_html,
)
from .walkthrough import WALKTHROUGH_CSS, walkthrough_markup, walkthrough_script

if TYPE_CHECKING:  # pragma: no cover
    from .config import Settings

CLEAN_MARKDOWN_PATH = "/v1/clean-markdown"
DNS_SSL_AUDIT_PATH = "/v1/dns-ssl-audit"
RENDER_EXTRACT_PATH = "/v1/render-extract"
WEB_SEARCH_PATH = "/v1/web-search"

_APP_CSS = """
:root { color-scheme: light; --bg: #F1F5F9; --panel: #FFFFFF; --surface: #FFFFFF; --panel-soft: #F1F5F9; --line: #CBD5E1; --border: #CBD5E1; --line-strong: #94A3B8; --text: #1E293B; --heading: #0F172A; --muted: #475569; --amber: #F59E0B; --amber-bright: #F59E0B; --amber-soft: #FFFBEB; --amber-line: #FCD34D; --blue: #2563EB; --blue-ink: #1D4ED8; --green: #10B981; --red: #DC2626; --mono: ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; --shadow: 0 1px 2px rgba(15,23,42,0.04),0 10px 28px rgba(15,23,42,0.06); }
* { box-sizing:border-box; }
html { color-scheme: light; scroll-behavior:smooth; }
body { margin:0; background:#F1F5F9; color:var(--text); font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; line-height:1.55; -webkit-font-smoothing:antialiased; }
h1, h2, h3 { color:var(--heading); }
a { color:var(--blue-ink); }
.topbar { display:flex; flex-wrap:wrap; align-items:center; gap:12px; justify-content:space-between; padding:14px 20px; border-bottom:1px solid var(--line); background:#FFFFFF; box-shadow:0 1px 2px rgba(15,23,42,0.04); }
.brand { font-weight:800; letter-spacing:-0.01em; color:var(--heading); }
.nav { display:flex; flex-wrap:wrap; gap:10px 14px; font-size:.92rem; }
.nav a { color:var(--muted); font-weight:600; text-decoration:none; }
.nav a:hover { color:var(--amber); }
.saldo-wrap { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
#saldo { font-family:var(--mono); background:#F1F5F9; color:var(--heading); border:1px solid var(--line); border-radius:999px; padding:6px 12px; font-size:.85rem; }
main { width:min(1080px,100%); margin:0 auto; padding:24px 18px 64px; }
h1 { font-size:clamp(1.7rem,4vw,2.4rem); margin:8px 0 10px; letter-spacing:-0.025em; }
h2 { font-size:1.25rem; margin:26px 0 10px; }
h3 { font-size:1.05rem; margin:18px 0 8px; }
p, li { color:var(--text); }
.muted { color:var(--muted); }
.lead { font-size:1.06rem; max-width:70ch; color:var(--text); }
.card { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:16px 18px; margin:14px 0; box-shadow:var(--shadow); }
.grid { display:grid; gap:12px; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); }
.cta-row { display:flex; flex-wrap:wrap; gap:10px; margin:14px 0 4px; }
.btn { display:inline-flex; align-items:center; justify-content:center; gap:8px; min-height:42px; padding:10px 16px; border-radius:10px; border:1px solid var(--line-strong); background:#FFFFFF; color:var(--heading); font-weight:700; cursor:pointer; font-size:.95rem; text-decoration:none; }
.btn:hover { border-color:var(--amber); background:var(--amber-soft); }
.btn:focus-visible, button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible { outline:2px solid var(--blue); outline-offset:2px; }
.btn:disabled { opacity:.55; cursor:not-allowed; }
.btn-primary { background:#2563EB; color:#FFFFFF; border-color:#2563EB; box-shadow:0 8px 22px rgba(37,99,235,0.24); }
.btn-primary:hover { background:#1D4ED8; color:#FFFFFF; border-color:#1D4ED8; }
.btn-small { min-height:34px; padding:6px 10px; font-size:.85rem; }
input, select, textarea { width:100%; padding:10px 12px; border-radius:10px; border:1px solid var(--line-strong); background:#FFFFFF; color:var(--heading); font-size:1rem; font-family:inherit; }
input:focus, select:focus, textarea:focus { border-color:var(--blue); }
label { display:block; font-weight:700; margin:10px 0 5px; color:var(--heading); }
.row { display:flex; flex-wrap:wrap; gap:10px; align-items:end; }
.row > * { flex:1 1 220px; }
.row > .btn { flex:0 0 auto; }
.tabs { display:flex; flex-wrap:wrap; gap:8px; margin:18px 0 12px; }
.tab { border:1px solid var(--line); background:#FFFFFF; color:var(--text); padding:10px 13px; border-radius:999px; font-weight:700; cursor:pointer; font-size:.9rem; }
.tab:hover { border-color:var(--amber); background:var(--amber-soft); }
.tab.active { background:var(--amber-bright); color:#111827; border-color:var(--amber); }
.tab-panel[hidden] { display:none !important; }
pre { white-space:pre-wrap; word-break:break-word; background:#F1F5F9; color:var(--heading); border:1px solid var(--line); border-radius:10px; padding:12px; overflow:auto; font-family:var(--mono); font-size:.86rem; }
.status { min-height:1.4em; font-weight:700; margin:10px 0; }
.status.error { color:var(--red); }
.status.ok { color:#047857; }
.status.info { color:var(--muted); }
.invoice-box { border:1px dashed var(--amber); border-radius:12px; padding:14px; margin:12px 0; background:var(--amber-soft); }
.invoice-box[hidden] { display:none !important; }
.qr { width:180px; height:180px; background:#fff; border:1px solid var(--line); border-radius:10px; padding:8px; display:block; margin:10px 0; box-shadow:var(--shadow); }
.badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:.8rem; font-weight:800; margin:3px 4px 3px 0; border:1px solid var(--line); background:#F1F5F9; color:var(--heading); }
.badge.ok { background:#ECFDF5; color:#047857; border-color:#A7F3D0; }
.badge.warn { background:#FFFBEB; color:#92400E; border-color:#FDE68A; }
.badge.bad { background:#FEF2F2; color:#B91C1C; border-color:#FECACA; }
.grade { font-size:2rem; font-weight:900; color:var(--amber); }
.preview { max-width:100%; max-height:420px; border:1px solid var(--line); border-radius:10px; display:block; margin-top:10px; background:#FFFFFF; }
.pdf-frame { width:100%; height:420px; border:1px solid var(--line); border-radius:10px; margin-top:10px; background:#fff; }
.hook-item { border:1px solid var(--line); border-radius:10px; padding:10px; margin:8px 0; background:#F1F5F9; }
footer { border-top:1px solid var(--line); padding:22px 18px 40px; background:#FFFFFF; color:var(--muted); font-size:.9rem; }
footer .inner { width:min(1080px,100%); margin:0 auto; }
code { font-family:var(--mono); background:#F1F5F9; color:var(--heading); border-radius:5px; padding:1px 5px; font-size:.9em; }
pre code { background:transparent; padding:0; }
@media (max-width:640px) { .topbar { padding:12px; } .btn { width:100%; } .row > .btn { width:100%; } .nav { width:100%; } }
"""


def _app_shell(settings: "Settings", body: str, script: str) -> str:
    seo_head = seo_head_html(settings, "/app")
    return (
        "<!doctype html>\n"
        '<html lang="nl">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"{seo_head}\n"
        f"<style>{_APP_CSS}{HYBRID_COMPONENT_CSS}{WALKTHROUGH_CSS}{SEO_CSS}</style>\n"
        "</head>\n<body>\n"
        f"{body}\n"
        f"<script>{script}</script>\n"
        "</body>\n</html>\n"
    )


def build_app_page(settings: "Settings") -> str:
    """Build the self-contained one-click web app page."""
    base = html.escape(settings.public_base_url, quote=True)
    walkthrough_html = walkthrough_markup("/app")
    app_faq_html = faq_html(settings, "/app")
    app_tool_links_html = "".join(
        f'<li><a href="{base}/tools/{slug}">{html.escape(TOOL_PAGES[slug]["h1"], quote=True)}</a></li>'
        for slug in TOOL_SLUGS
    )
    body = f"""
<header class="topbar">
  <div class="brand"><a href="/" style="color:inherit;text-decoration:none">SatFetch L402</a></div>
  <nav class="nav" aria-label="Hoofdnavigatie">
    <a href="{base}/">Start</a>
    <a href="{base}/app">Web App</a>
    <a href="{base}/topup">Top-up</a>
    <a href="{base}/playground">Playground</a>
    <a href="{base}/pricing">Prijzen</a>
    <a href="{base}/about">Over</a>
  </nav>
  <div class="saldo-wrap">
    <span id="saldo" aria-live="polite">Saldo: geen saldo</span>
    <button type="button" class="btn btn-small" id="copy-key">Kopieer sleutel</button>
    <button type="button" class="btn btn-small" id="download-key">Download sleutel</button>
    <button type="button" class="btn btn-small" id="clear-balance">Wis lokaal saldo</button>
  </div>
</header>
<main>
  {public_beta_banner()}
  {breadcrumb_html(settings, "/app")}
  <section class="hero-band">
    <p class="muted">1-klik web app &middot; geen account, geen creditcard, geen API-sleutel</p>
    <h1>Doe je webtaak in een paar klikken.</h1>
    <p class="lead">Kies een tab, vul een URL, domein of zoekterm in en klik op de knop. Je krijgt JSON of Markdown terug. Betaal per keer met Lightning (L402) of met prepaid sats. Nieuwe klanten krijgen 5 gratis lichte calls per netwerk per 24 uur.</p>
    <div class="row">
      <button type="button" class="btn btn-primary" id="sample-report-btn">Probeer gratis voorbeeld-rapport</button>
      <a class="btn" href="{base}/topup">Sats kopen (top-up)</a>
      <a class="btn" href="/playground">Playground</a>
    </div>
    {_cta_row_html(base)}
    <div id="global-status" class="status info" role="status" aria-live="polite"></div>
  </section>

  {walkthrough_html}

  <section class="card" id="topup-card" aria-labelledby="topup-title">
    <h2 id="topup-title">1. Sats kopen (prepaid saldo)</h2>
    <p class="muted">Kies 100 of 500 sats voor een snelle start. 5.000 sats is het voordeelbundel. Je betaalt een Lightning-invoice en bewaart de sleutel lokaal in je browser.</p>
    <div class="bonus-strip">
      <span><strong>Top-up bonus</strong></span>
      <span>500 sats <span class="bonus-emerald">&rarr; 525 sats (+5%)</span></span>
      <span>5,000 sats <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span></span>
      <span>100 sats &rarr; 100 sats</span>
    </div>
    <div class="row">
      <button type="button" class="btn topup-amount" data-amount="100">100 sats</button>
      <button type="button" class="btn topup-amount" data-amount="500">500 sats &rarr; 525 sats (+5% bonus)</button>
      <button type="button" class="btn topup-amount" data-amount="5000">5,000 sats &rarr; 5,500 sats (+10% bonus)</button>
    </div>
    <div id="topup-panel" class="invoice-box" hidden>
      <h3>Betaal deze Lightning-invoice</h3>
      <p class="muted" id="topup-summary"></p>
      <img id="topup-qr" class="qr" alt="QR-code van de Lightning-invoice">
      <pre id="topup-invoice"></pre>
      <div class="row">
        <button type="button" class="btn" id="topup-copy-invoice">Kopieer invoice</button>
        <button type="button" class="btn btn-primary" id="topup-webln">Betaal met WebLN</button>
      </div>
      <p class="muted" id="topup-status-text">Wacht op betaling...</p>
      <label for="topup-preimage">Preimage (64 tekens) of automatisch bij demo/WebLN</label>
      <input id="topup-preimage" autocomplete="off" spellcheck="false" placeholder="preimage">
      <div class="row">
        <button type="button" class="btn btn-primary" id="topup-activate">Activeer saldo</button>
        <button type="button" class="btn" id="topup-cancel">Annuleren</button>
      </div>
    </div>
  </section>

  <section>
    <h2>2. Kies je tool</h2>
    <div class="tabs" role="tablist" aria-label="Web app tools">
      <button type="button" class="tab active" role="tab" id="tab-report" data-tab="report" aria-controls="panel-report" aria-selected="true">Security Report &middot; 15 sats</button>
      <button type="button" class="tab" role="tab" id="tab-reader" data-tab="reader" aria-controls="panel-reader" aria-selected="false">Reader &middot; 10 of 35 sats</button>
      <button type="button" class="tab" role="tab" id="tab-search" data-tab="search" aria-controls="panel-search" aria-selected="false">Anoniem zoeken &middot; 20 sats</button>
      <button type="button" class="tab" role="tab" id="tab-site" data-tab="site" aria-controls="panel-site" aria-selected="false">Site Audit &middot; 50 sats</button>
      <button type="button" class="tab" role="tab" id="tab-pdf" data-tab="pdf" aria-controls="panel-pdf" aria-selected="false">PDF &rarr; Markdown &middot; 10 sats</button>
      <button type="button" class="tab" role="tab" id="tab-shot" data-tab="shot" aria-controls="panel-shot" aria-selected="false">Screenshot / PDF &middot; 50 sats</button>
      <button type="button" class="tab" role="tab" id="tab-hook" data-tab="hook" aria-controls="panel-hook" aria-selected="false">Webhook Box &middot; 20 sats</button>
      <button type="button" class="tab" role="tab" id="tab-marketplace" data-tab="marketplace" aria-controls="panel-marketplace" aria-selected="false">Community Marketplace</button>
    </div>

    <div class="card tab-panel" id="panel-report" role="tabpanel" aria-labelledby="tab-report">
      <h3>Security Report</h3>
      <p class="muted">Controleert DNS, SPF, DMARC en het TLS-certificaat. Je krijgt een cijfer op 10, badges en een rapport dat je als Markdown downloadt. Prijs: 15 sats.</p>
      <div class="row">
        <div><label for="report-domain">Domein</label><input id="report-domain" value="example.com" spellcheck="false"></div>
        <button type="button" class="btn btn-primary" id="report-run">Maak Security Report (15 sats)</button>
      </div>
      <div id="report-result"></div>
    </div>

    <div class="card tab-panel" id="panel-reader" role="tabpanel" aria-labelledby="tab-reader" hidden>
      <h3>Reader</h3>
      <p class="muted">Lees een webpagina als schone Markdown. Kies Clean Markdown (10 sats, snel, geen JavaScript) of Chromium render-extract (35 sats, voert JavaScript uit).</p>
      <div class="row">
        <div><label for="reader-url">URL</label><input id="reader-url" value="https://example.com/article" spellcheck="false"></div>
        <div><label for="reader-mode">Modus</label><select id="reader-mode"><option value="clean">Clean Markdown (10 sats)</option><option value="chromium">Chromium render-extract (35 sats)</option></select></div>
        <button type="button" class="btn btn-primary" id="reader-run">Lees pagina</button>
      </div>
      <div id="reader-result"></div>
    </div>

    <div class="card tab-panel" id="panel-search" role="tabpanel" aria-labelledby="tab-search" hidden>
      <h3>Anoniem zoeken</h3>
      <p class="muted">Zoek live op het web zonder account. Je krijgt titel, URL en snippet. Prijs: 20 sats.</p>
      <div class="row">
        <div><label for="search-query">Zoekterm</label><input id="search-query" value="bitcoin lightning L402" spellcheck="false"></div>
        <button type="button" class="btn btn-primary" id="search-run">Zoek anoniem (20 sats)</button>
      </div>
      <div id="search-result"></div>
    </div>

    <div class="card tab-panel" id="panel-site" role="tabpanel" aria-labelledby="tab-site" hidden>
      <h3>Site Audit</h3>
      <p class="muted">Een compleet rapport in een call: DNS/TLS, metadata, schone Markdown, beveiligingsheaders en linkoverzicht. Prijs: 50 sats.</p>
      <div class="row">
        <div><label for="site-url">URL</label><input id="site-url" value="https://example.com" spellcheck="false"></div>
        <button type="button" class="btn btn-primary" id="site-run">Start Site Audit (50 sats)</button>
      </div>
      <div id="site-result"></div>
    </div>

    <div class="card tab-panel" id="panel-pdf" role="tabpanel" aria-labelledby="tab-pdf" hidden>
      <h3>PDF &rarr; Markdown</h3>
      <p class="muted">Zet een publieke PDF (max 5 MB en 30 pagina's) om naar Markdown met een SHA-256-bewijs. Prijs: 10 sats.</p>
      <div class="row">
        <div><label for="pdf-url">PDF-URL</label><input id="pdf-url" value="https://example.com/document.pdf" spellcheck="false"></div>
        <button type="button" class="btn btn-primary" id="pdf-run">Zet PDF om (10 sats)</button>
      </div>
      <div id="pdf-result"></div>
    </div>

    <div class="card tab-panel" id="panel-shot" role="tabpanel" aria-labelledby="tab-shot" hidden>
      <h3>Screenshot / PDF</h3>
      <p class="muted">Maak een PNG-screenshot of PDF van een publieke pagina in de ge&iuml;soleerde Chromium-sandbox. Je ziet een voorbeeld en kunt het bestand downloaden. Prijs: 50 sats.</p>
      <div class="row">
        <div><label for="shot-url">URL</label><input id="shot-url" value="https://example.com" spellcheck="false"></div>
        <div><label for="shot-format">Formaat</label><select id="shot-format"><option value="png">PNG screenshot</option><option value="pdf">PDF</option></select></div>
        <div><label for="shot-full-page">Volledige pagina</label><select id="shot-full-page"><option value="no">Nee (viewport)</option><option value="yes">Ja (max 8000 px hoog)</option></select></div>
        <button type="button" class="btn btn-primary" id="shot-run">Maak afbeelding (50 sats)</button>
      </div>
      <div id="shot-result"></div>
    </div>

    <div class="card tab-panel" id="panel-hook" role="tabpanel" aria-labelledby="tab-hook" hidden>
      <h3>Webhook Box</h3>
      <p class="muted">Maak een tijdelijke webhook-inbox voor 1 uur. Stuur je eigen request naar de hook-URL en bekijk hem hier live. Max 25 requests, max 64 KB per request. Prijs: 20 sats.</p>
      <div class="row">
        <button type="button" class="btn btn-primary" id="hook-create">Maak Webhook Box (20 sats)</button>
      </div>
      <div id="hook-result"></div>
    </div>

    <div class="card tab-panel" id="panel-marketplace" role="tabpanel" aria-labelledby="tab-marketplace" hidden>
      <span id="marketplace"></span>
      <h3>Community Marketplace</h3>
      <p class="muted">Accountloze L402 paywall-as-a-service: externe makers en AI-agents bieden hun eigen publieke HTTPS JSON-tool aan. Jij betaalt per call de makerprijs (10 tot 2.000 sats) met Lightning of prepaid sats. SatFetch houdt 10% platform-fee (minimaal 5 sats) en boekt 90% bij de maker. Antwoorden van derden zijn onbetrouwbaar: bekijk ze altijd als platte tekst.</p>
      <div class="row">
        <button type="button" class="btn" id="marketplace-refresh">Ververs marketplace</button>
        <a class="btn" href="/llms.txt">API-uitleg voor makers</a>
        <a class="btn" href="/about">Over de marketplace</a>
      </div>
      <div id="marketplace-list" aria-live="polite"><p class="muted">Marketplace laden...</p></div>
    </div>
  </section>

  <section class="card" id="pay-panel" hidden aria-live="polite">
    <h2>Betaal deze call met Lightning</h2>
    <p class="muted" id="pay-summary"></p>
    <img id="pay-qr" class="qr" alt="QR-code van de Lightning-invoice">
    <pre id="pay-invoice"></pre>
    <div class="row">
      <button type="button" class="btn" id="pay-copy-invoice">Kopieer invoice</button>
      <button type="button" class="btn btn-primary" id="pay-webln">Betaal met WebLN</button>
      <a class="btn" href="{base}/topup">Liever prepaid sats kopen</a>
    </div>
    <p class="muted" id="pay-status-text">Na betaling wordt de call automatisch opnieuw geprobeerd.</p>
    <label for="pay-preimage">Handmatige preimage (64 tekens)</label>
    <input id="pay-preimage" autocomplete="off" spellcheck="false" placeholder="preimage">
    <div class="row">
      <button type="button" class="btn btn-primary" id="pay-retry">Betaald? Probeer opnieuw</button>
      <button type="button" class="btn" id="pay-cancel">Sluiten</button>
    </div>
  </section>

  <section class="card">
    <h2>Hoe werkt het?</h2>
    <ol>
      <li>Koop 100 of 500 sats prepaid saldo (of 5.000 sats voor veel calls).</li>
      <li>Je sleutel blijft lokaal in deze browser: <code>macaroon:preimage</code>. De server ziet nooit je wallet.</li>
      <li>Kies een tool. Elke succesvolle call kost vaste sats. Bij een fout betaal je niets (Fair Billing).</li>
      <li>Geen JavaScript? Gebruik <code>curl</code> of de MCP-server. Zie <a href="/llms.txt">llms.txt</a>.</li>
    </ol>
    <p class="muted">Deze pagina gebruikt een strenge CSP met SHA-256 hashes voor alle scripts. Alle tekst uit de API wordt als platte tekst getoond.</p>
  </section>
  <section class="card">
    <h2>Tool landing pages</h2>
    <p class="muted">Uitleg, voorbeelden en FAQ per hoofdtoepassing.</p>
    <ul>{app_tool_links_html}</ul>
  </section>
  <section class="card" id="quickstart-tabs">
    {code_tabs_html(base)}
    <p class="muted">Remote Streamable HTTP MCP: <code>POST {base}/mcp</code> &middot; Server skill: <a href="{base}/SKILL.md">SKILL.md</a> &middot; Install: <a href="{base}/install.sh">install.sh</a>.</p>
  </section>
  {app_faq_html}
</main>
<footer><div class="inner"><p>SatFetch Labs &middot; L402 Web Tools API v{html.escape(settings.api_version, quote=True)} &middot; <a href="/about">Over</a> &middot; <a href="/terms">Voorwaarden</a> &middot; <a href="/privacy">Privacy</a> &middot; <a href="/legal">Fair billing</a> &middot; <a href="/contact">Contact</a></p></div></footer>
"""
    body = body.replace("__CLEAN_PATH__", CLEAN_MARKDOWN_PATH).replace("__RENDER_PATH__", RENDER_EXTRACT_PATH)
    return _app_shell(settings, body, _APP_SCRIPT + "\n" + code_tabs_script())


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
        else if (key.indexOf("on") === 0 && typeof value === "function") {
          node.addEventListener(key.slice(2), value);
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
    var saldo = byId("saldo");
    if (!saldo) { return; }
    var key = getKey();
    if (state.balance !== null && state.balance !== undefined) {
      saldo.textContent = "Saldo: " + String(state.balance) + " sats";
    } else if (key) {
      saldo.textContent = "Saldo: onbekend";
    } else {
      saldo.textContent = "Saldo: geen saldo";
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
    setStatus("Lokaal saldo gewist. De sleutel en tijdelijke betaalgegevens zijn uit deze browser verwijderd.", "info");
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
      if (Array.isArray(msg)) { return "Ongeldige invoer."; }
    }
    return "HTTP " + String(status);
  }

  function handleResponseError(res) {
    if (res.status === 401) {
      setStatus("Je L402-sleutel is ongeldig of verlopen. Wis lokaal saldo en maak een nieuwe top-up.", "error");
      return;
    }
    if (res.status === 429) {
      setStatus("Te veel requests. Wacht " + String(res.retryAfter || res.data.retry_after || "even") + " seconden en probeer opnieuw.", "error");
      return;
    }
    setStatus("Fout " + String(res.status) + ": " + messageFrom(res.data, res.status), "error");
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

  function responseMeta(data) {
    var wrap = el("p", { className: "muted" });
    if (data && data.fetched_at_utc) { wrap.appendChild(document.createTextNode("Opgehaald (UTC): " + data.fetched_at_utc + ". ")); }
    if (data && data.content_sha256) { wrap.appendChild(document.createTextNode("SHA-256: " + data.content_sha256 + ". ")); }
    if (data && data.source_url) { wrap.appendChild(document.createTextNode("Bron: " + data.source_url + ". ")); }
    return wrap;
  }

  function showEndpointPayment(data, call) {
    state.pendingCall = call;
    var panel = byId("pay-panel");
    var amount = data.price_sats || 0;
    byId("pay-summary").textContent = data.endpoint + " kost " + String(amount) + " sats. Betaal de invoice en probeer opnieuw.";
    byId("pay-invoice").textContent = String(data.invoice || "");
    byId("pay-preimage").value = data.demo_preimage ? String(data.demo_preimage) : "";
    var qr = byId("pay-qr");
    if (data.invoice) {
      qr.setAttribute("src", "/topup/qr.svg?invoice=" + encodeURIComponent(String(data.invoice)));
      qr.removeAttribute("hidden");
    } else { qr.setAttribute("hidden", "hidden"); }
    byId("pay-status-text").textContent = data.demo_preimage
      ? "Demo-modus: de preimage is al ingevuld. Klik op 'Betaald? Probeer opnieuw'."
      : "Na betaling wordt de preimage automatisch ingevuld via WebLN, of vul hem handmatig in.";
    panel.removeAttribute("hidden");
    panel.scrollIntoView({ behavior: "auto", block: "start" });
    window.setTimeout(function () {
      var auth = authHeader();
      if (auth && !state.pendingCall) { refreshBalance(); }
    }, 100);
  }

  function callPaid(path, body, onSuccess) {
    var epoch = state.authEpoch;
    setStatus("Bezig met " + path + "...", "info");
    return apiCall(path, body).then(function (res) {
      if (epoch !== state.authEpoch) { return res; }
      if (res.status === 200) {
        setStatus("Klaar.", "ok");
        refreshBalance();
        onSuccess(res.data);
        return res;
      }
      if (res.status === 402) {
        setStatus("Betaling nodig voor deze call (" + String(res.data.price_sats || 0) + " sats).", "info");
        showEndpointPayment(res.data, { path: path, body: body, onSuccess: onSuccess });
        return res;
      }
      handleResponseError(res);
      return res;
    }).catch(function () {
      if (epoch === state.authEpoch) { setStatus("Netwerkfout. Probeer opnieuw.", "error"); }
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
            setStatus("Betaling gelukt. Call uitgevoerd.", "ok");
            pending.onSuccess(data);
          } else if (res.status === 401) {
            setStatus("Deze betaalde sleutel is ongeldig, verlopen of al gebruikt.", "error");
          } else {
            setStatus("Fout " + String(res.status) + ": " + messageFrom(data, res.status), "error");
          }
        });
      }).catch(function () { setStatus("Netwerkfout tijdens opnieuw proberen.", "error"); });
  }

  function payWithWebln(invoice, onPreimage) {
    if (!window.webln) {
      setStatus("WebLN is niet beschikbaar in deze browser. Open de Lightning-wallet of kopieer de invoice.", "error");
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
      setStatus("WebLN gaf geen preimage terug. Vul de preimage handmatig in.", "error");
      return false;
    }).catch(function () {
      if (epoch === state.authEpoch) { setStatus("WebLN-betaling geannuleerd of mislukt.", "error"); }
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
    if (!pending) { setStatus("Start eerst een top-up.", "error"); return; }
    var value = String(preimage || "").trim();
    if (!/^[0-9a-fA-F]{64}$/.test(value)) {
      setStatus("Vul een preimage van 64 hex-tekens in.", "error");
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
          setStatus("Saldo geactiveerd: " + String(balance) + " sats. Je kunt nu elke tool gebruiken.", "ok");
        } else {
          setStatus("Activatie mislukt (" + String(res.status) + "): " + messageFrom(data, res.status), "error");
        }
      });
    }).catch(function () { setStatus("Netwerkfout bij activeren van saldo.", "error"); });
  }

  function pollTopupStatus(paymentHash) {
    var pending = state.pendingTopup;
    if (!pending || pending.payment_hash !== paymentHash) { return; }
    fetch("/topup/status?payment_hash=" + encodeURIComponent(paymentHash), { headers: { "Accept": "application/json" } })
      .then(function (res) { return res.json().catch(function () { return {}; }); })
      .then(function (data) {
        if (!state.pendingTopup || state.pendingTopup.payment_hash !== paymentHash) { return; }
        if (data && data.paid === true) {
          byId("topup-status-text").textContent = "Betaling gezien. Saldo wordt geactiveerd...";
          if (state.pendingTopup.demo_preimage) {
            activateTopup(state.pendingTopup.demo_preimage);
          } else {
            byId("topup-status-text").textContent = "Betaling gezien. Vul hieronder de preimage in en klik op 'Activeer saldo'.";
          }
        }
      }).catch(function () { /* status poll is best effort */ });
  }

  function startTopup(amount) {
    var epoch = state.authEpoch;
    setStatus("Top-up van " + String(amount) + " sats voorbereiden...", "info");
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
          byId("topup-summary").textContent = "Top-up: " + String(data.price_sats || amount) + " sats. Houd deze pagina open tot de betaling binnen is.";
          byId("topup-invoice").textContent = String(data.invoice || "");
          byId("topup-preimage").value = data.demo_preimage ? String(data.demo_preimage) : "";
          var qr = byId("topup-qr");
          if (data.invoice) { qr.setAttribute("src", "/topup/qr.svg?invoice=" + encodeURIComponent(String(data.invoice))); qr.removeAttribute("hidden"); }
          else { qr.setAttribute("hidden", "hidden"); }
          byId("topup-status-text").textContent = data.demo_preimage
            ? "Demo-modus: de preimage is ingevuld. Klik op 'Activeer saldo' of betaal via WebLN."
            : "Wacht op betaling... De status wordt elke 3 seconden gecontroleerd.";
          byId("topup-panel").removeAttribute("hidden");
          var hash = String(data.payment_hash || "");
          if (hash) {
            state.topupTimer = window.setInterval(function () { pollTopupStatus(hash); }, 3000);
          }
          byId("topup-panel").scrollIntoView({ behavior: "auto", block: "start" });
        } else if (res.status === 429) {
          setStatus("Te veel open invoices. Wacht " + String(res.headers.get("Retry-After") || "30") + " seconden.", "error");
        } else {
          setStatus("Top-up mislukt (" + String(res.status) + "): " + messageFrom(data, res.status), "error");
        }
      });
    }).catch(function () { setStatus("Netwerkfout bij top-up.", "error"); });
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
    if (Number(summary.critical || 0) === 0) { badges.push({ label: "Geen kritieke fouten", kind: "ok" }); }
    else { badges.push({ label: String(summary.critical) + " kritieke fouten", kind: "bad" }); }
    if (Number(summary.high || 0) === 0) { badges.push({ label: "Geen hoge risico's", kind: "ok" }); }
    else { badges.push({ label: String(summary.high) + " hoge risico's", kind: "warn" }); }
    if (Number(summary.medium || 0) === 0) { badges.push({ label: "Geen middelgrote risico's", kind: "ok" }); }
    else { badges.push({ label: String(summary.medium) + " middelgrote risico's", kind: "warn" }); }
    var tls = (data && data.tls) || {};
    badges.push(tls.valid ? { label: "TLS geldig", kind: "ok" } : { label: "TLS controleren", kind: "warn" });
    var dns = (data && data.dns) || {};
    if (dns.SPF && dns.SPF.present) { badges.push({ label: "SPF aanwezig", kind: "ok" }); }
    if (dns.DMARC && dns.DMARC.present) { badges.push({ label: "DMARC aanwezig", kind: "ok" }); }
    return { score: score, grade: grade, badges: badges };
  }

  function auditMarkdown(data) {
    var grade = gradeFromAudit(data);
    var lines = [];
    lines.push("# Security Report: " + String(data.domain || ""));
    lines.push("");
    lines.push("- Cijfer: " + String(grade.grade) + "/10 (" + String(grade.score) + "/100)");
    lines.push("- Opgehaald (UTC): " + String(data.audited_at || data.fetched_at_utc || "onbekend"));
    lines.push("- SHA-256: " + String(data.content_sha256 || "niet meegeleverd"));
    lines.push("");
    lines.push("## Badges");
    grade.badges.forEach(function (b) { lines.push("- " + b.label); });
    lines.push("");
    lines.push("## Bevindingen");
    var findings = Array.isArray(data.findings) ? data.findings : [];
    if (!findings.length) { lines.push("Geen bevindingen."); }
    findings.forEach(function (f) {
      lines.push("- [" + String(f.severity || "") + "] " + String(f.code || "") + ": " + String(f.message || ""));
    });
    lines.push("");
    lines.push("## Samenvatting (JSON)");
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
      el("p", { className: "muted", text: "Heuristiek: " + String(grade.score) + "/100" })
    ]);
    var badgeRow = el("div");
    grade.badges.forEach(function (b) { badgeRow.appendChild(el("span", { className: "badge " + b.kind, text: b.label })); });
    target.appendChild(header);
    target.appendChild(badgeRow);
    if (options && options.sample) {
      target.appendChild(el("p", { className: "muted", text: "Voorbeeldrapport: gratis, geen API-call en geen sats." }));
    }
    target.appendChild(responseMeta(data));
    target.appendChild(el("div", { className: "row" }, [
      el("button", { type: "button", className: "btn btn-small", text: "Download Markdown", onclick: function () {
        var name = "security-report-" + String(data.domain || "voorbeeld").replace(/[^a-zA-Z0-9.-]/g, "_") + ".md";
        downloadBlob(name, auditMarkdown(data), "text/markdown;charset=utf-8");
      } }),
      el("button", { type: "button", className: "btn btn-small", text: "Kopieer JSON", onclick: function () {
        copyText(JSON.stringify(data, null, 2)).then(function (ok) { setStatus(ok ? "JSON gekopieerd." : "Kopieren niet toegestaan door de browser.", ok ? "ok" : "error"); });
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
      target.appendChild(el("h3", { text: "Bevindingen" }));
      target.appendChild(list);
    } else {
      target.appendChild(el("p", { text: "Geen bevindingen." }));
    }
    target.appendChild(textBlock("Volledige JSON", data));
  }

  function sampleReport() {
    return {
      domain: "voorbeeld.nl",
      ascii_domain: "voorbeeld.nl",
      audited_at: "2026-12-26T12:00:00Z",
      fetched_at_utc: "2026-12-26T12:00:00Z",
      source_url: "https://voorbeeld.nl",
      content_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      score: 82,
      findings_summary: { critical: 0, high: 0, medium: 1, low: 1, info: 2 },
      findings: [
        { severity: "medium", code: "DMARC_POLICY_NONE", message: "DMARC staat op p=none. Zet hem op quarantine om misbruik te blokkeren." },
        { severity: "low", code: "HSTS_MISSING", message: "Strict-Transport-Security ontbreekt." }
      ],
      dns: { SPF: { present: true }, DMARC: { present: true } },
      tls: { valid: true, issuer: "Voorbeeld CA", tls_version: "TLSv1.3" }
    };
  }

  /* ---------- Reader ---------- */

  function renderMarkdownResult(data, target, title) {
    clearNode(target);
    var markdown = String((data && data.markdown) || "");
    var heading = el("h3", { text: title + (data && data.title ? ": " + String(data.title) : "") });
    var meta = el("p", { className: "muted", text: "Woorden: " + String(data.word_count || 0) + " \u00b7 Tekens: " + String(data.markdown_characters || markdown.length) });
    var actions = el("div", { className: "row" }, [
      el("button", { type: "button", className: "btn btn-small", text: "Kopieer .md", onclick: function () {
        copyText(markdown).then(function (ok) { setStatus(ok ? "Markdown gekopieerd." : "Kopieren niet toegestaan door de browser.", ok ? "ok" : "error"); });
      } }),
      el("button", { type: "button", className: "btn btn-small", text: "Download .md", onclick: function () {
        downloadBlob("reader.md", markdown, "text/markdown;charset=utf-8");
      } })
    ]);
    target.appendChild(heading);
    target.appendChild(meta);
    target.appendChild(responseMeta(data));
    target.appendChild(actions);
    target.appendChild(el("h3", { text: "Markdown" }));
    target.appendChild(el("pre", { text: markdown }));
    if (data && data.rendered !== undefined) { target.appendChild(textBlock("Volledige JSON", data)); }
  }

  /* ---------- Search ---------- */

  function renderSearchResults(data, target) {
    clearNode(target);
    var results = Array.isArray(data && data.results) ? data.results : [];
    target.appendChild(el("h3", { text: "Resultaten (" + String(results.length) + ")" }));
    target.appendChild(responseMeta(data));
    if (!results.length) { target.appendChild(el("p", { text: "Geen resultaten gevonden." })); }
    results.forEach(function (item) {
      var link = el("a", { href: String(item.url || ""), text: String(item.title || item.url || "resultaat"), target: "_blank", rel: "noopener noreferrer" });
      target.appendChild(el("div", { className: "hook-item" }, [
        el("strong", null, [String(item.rank || "") + ". ", link]),
        el("p", { text: String(item.snippet || "") }),
        el("p", { className: "muted", text: String(item.url || "") })
      ]));
    });
    target.appendChild(textBlock("Volledige JSON", data));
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
    if (data.security_headers) { target.appendChild(textBlock("Beveiligingsheaders", data.security_headers)); }
    if (data.links) { target.appendChild(textBlock("Links", data.links)); }
    if (data.markdown) {
      target.appendChild(el("h3", { text: "Markdown" }));
      target.appendChild(el("pre", { text: String(data.markdown) }));
    }
    target.appendChild(textBlock("Volledige JSON", data));
  }

  /* ---------- PDF ---------- */

  function renderPdfResult(data, target) {
    clearNode(target);
    var markdown = String((data && data.markdown) || "");
    target.appendChild(el("h3", { text: "PDF naar Markdown" }));
    target.appendChild(el("p", { className: "muted", text: "Pagina's: " + String((data && data.page_count) || 0) + " \u00b7 Woorden: " + String((data && data.word_count) || 0) }));
    target.appendChild(responseMeta(data));
    target.appendChild(el("div", { className: "row" }, [
      el("button", { type: "button", className: "btn btn-small", text: "Kopieer .md", onclick: function () { copyText(markdown).then(function (ok) { setStatus(ok ? "Markdown gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); }); } }),
      el("button", { type: "button", className: "btn btn-small", text: "Download .md", onclick: function () { downloadBlob("pdf.md", markdown, "text/markdown;charset=utf-8"); } })
    ]));
    target.appendChild(el("pre", { text: markdown }));
    target.appendChild(textBlock("Volledige JSON", data));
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
    target.appendChild(el("p", { className: "muted", text: "Grootte: " + String(data.size_bytes || 0) + " bytes \u00b7 Hoogte: " + String(data.height_px || 0) + " px \u00b7 Tijd: " + String(data.render_time_ms || 0) + " ms" }));
    target.appendChild(responseMeta(data));
    var blob = base64ToBlob(data.content_base64, mediaType);
    var url = URL.createObjectURL(blob);
    var actions = el("div", { className: "row" }, [
      el("a", { className: "btn btn-small", href: url, text: "Download " + format, download: "satsforge-" + format + "." + format, allowBlob: true }),
      el("button", { type: "button", className: "btn btn-small", text: "Open in nieuw tabblad", onclick: function () { window.open(url, "_blank", "noopener"); } })
    ]);
    target.appendChild(actions);
    if (format === "pdf") {
      var frame = el("iframe", { className: "pdf-frame", title: "PDF voorbeeld" });
      frame.setAttribute("src", url);
      target.appendChild(frame);
    } else {
      var img = el("img", { className: "preview", alt: "Screenshot voorbeeld" });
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
    target.appendChild(el("p", { className: "muted", text: "Box: " + String(box.box_id) + " \u00b7 Verloopt: " + String(box.expires_at || "") + " \u00b7 Requests: " + String(box.request_count || 0) + "/" + String(box.max_requests || 25) }));
    var intro = el("div", { className: "hook-item" }, [
      el("p", null, [el("strong", { text: "Hook-URL: " }), el("code", { text: String(box.hook_url || "") })]),
      el("p", null, [el("strong", { text: "Read token: " }), el("code", { text: String(box.read_token || "") })]),
      el("div", { className: "row" }, [
        el("button", { type: "button", className: "btn btn-small", text: "Kopieer hook-URL", onclick: function () { copyText(box.hook_url || "").then(function (ok) { setStatus(ok ? "Hook-URL gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); }); } }),
        el("button", { type: "button", className: "btn btn-small", text: "Kopieer read token", onclick: function () { copyText(box.read_token || "").then(function (ok) { setStatus(ok ? "Read token gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); }); } })
      ])
    ]);
    target.appendChild(intro);
    var requests = Array.isArray(box.requests) ? box.requests : [];
    if (!requests.length) {
      target.appendChild(el("p", { className: "muted", text: "Nog geen requests ontvangen. Stuur een request naar de hook-URL en wacht op de volgende verversing." }));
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
      if (!key) { setStatus("Er is nog geen sleutel. Maak eerst een top-up.", "error"); return; }
      copyText("L402 " + key).then(function (ok) { setStatus(ok ? "Sleutel gekopieerd (L402 macaroon:preimage)." : "Kopieren niet toegestaan door de browser.", ok ? "ok" : "error"); });
    });

    byId("download-key").addEventListener("click", function () {
      var key = getKey();
      if (!key) { setStatus("Er is nog geen sleutel. Maak eerst een top-up.", "error"); return; }
      downloadBlob("satsforge-l402-key.txt", "L402 " + key + "\n", "text/plain;charset=utf-8");
      setStatus("Sleutel gedownload. Bewaar dit bestand veilig.", "ok");
    });

    Array.prototype.forEach.call(document.querySelectorAll(".topup-amount"), function (button) {
      button.addEventListener("click", function () { startTopup(Number(button.getAttribute("data-amount") || 100)); });
    });
    byId("topup-cancel").addEventListener("click", function () { stopTopup(); setStatus("Top-up geannuleerd.", "info"); });
    byId("topup-copy-invoice").addEventListener("click", function () {
      var invoice = state.pendingTopup ? String(state.pendingTopup.invoice || "") : "";
      copyText(invoice).then(function (ok) { setStatus(ok ? "Invoice gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); });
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
      setStatus("Betaalvenster gesloten.", "info");
    });
    byId("pay-copy-invoice").addEventListener("click", function () {
      var text = byId("pay-invoice").textContent || "";
      copyText(text).then(function (ok) { setStatus(ok ? "Invoice gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); });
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
      if (!pending) { setStatus("Er is geen openstaande call.", "info"); return; }
      var preimage = String(byId("pay-preimage").value || "").trim();
      if (!/^[0-9a-fA-F]{64}$/.test(preimage)) { setStatus("Vul een preimage van 64 hex-tekens in.", "error"); return; }
      retryPendingCallWithHeader("L402 " + pending.macaroon + ":" + preimage);
    });

    byId("sample-report-btn").addEventListener("click", function () {
      showTab("report");
      renderAudit(sampleReport(), byId("report-result"), { sample: true });
      setStatus("Gratis voorbeeldrapport getoond. Geen API-call en geen sats gebruikt.", "ok");
    });

    byId("report-run").addEventListener("click", function () {
      var domain = String(byId("report-domain").value || "").trim();
      if (!domain) { setStatus("Vul een domein in.", "error"); return; }
      callPaid("__DNS_PATH__", { domain: domain }, function (data) { renderAudit(data, byId("report-result"), { sample: false }); });
    });

    byId("reader-run").addEventListener("click", function () {
      var url = String(byId("reader-url").value || "").trim();
      var mode = String(byId("reader-mode").value || "clean");
      if (!url) { setStatus("Vul een URL in.", "error"); return; }
      if (mode === "chromium") {
        callPaid("__RENDER_PATH__", { url: url }, function (data) { renderMarkdownResult(data, byId("reader-result"), "Chromium render-extract"); });
      } else {
        callPaid("__CLEAN_PATH__", { url: url }, function (data) { renderMarkdownResult(data, byId("reader-result"), "Clean Markdown"); });
      }
    });

    byId("search-run").addEventListener("click", function () {
      var query = String(byId("search-query").value || "").trim();
      if (query.length < 2) { setStatus("Vul een zoekterm in.", "error"); return; }
      callPaid("__SEARCH_PATH__", { query: query, max_results: 5 }, function (data) { renderSearchResults(data, byId("search-result")); });
    });

    byId("site-run").addEventListener("click", function () {
      var url = String(byId("site-url").value || "").trim();
      if (!url) { setStatus("Vul een URL in.", "error"); return; }
      callPaid("__SITE_PATH__", { url: url }, function (data) { renderSiteReport(data, byId("site-result")); });
    });

    byId("pdf-run").addEventListener("click", function () {
      var url = String(byId("pdf-url").value || "").trim();
      if (!url) { setStatus("Vul een PDF-URL in.", "error"); return; }
      callPaid("__PDF_PATH__", { url: url }, function (data) { renderPdfResult(data, byId("pdf-result")); });
    });

    byId("shot-run").addEventListener("click", function () {
      var url = String(byId("shot-url").value || "").trim();
      if (!url) { setStatus("Vul een URL in.", "error"); return; }
      var format = String(byId("shot-format").value || "png");
      var fullPage = String(byId("shot-full-page").value || "no") === "yes";
      callPaid("__SHOT_PATH__", { url: url, format: format, full_page: fullPage }, function (data) { renderShot(data, byId("shot-result")); });
    });

    byId("marketplace-refresh").addEventListener("click", loadMarketplace);

    byId("hook-create").addEventListener("click", function () {
      var epoch = state.authEpoch;
      setStatus("Webhook Box maken...", "info");
      apiCall("__HOOK_PATH__", {}).then(function (res) {
        if (epoch !== state.authEpoch) { return; }
        if (res.status === 200) {
          setStatus("Webhook Box klaar. Stuur een request naar de hook-URL.", "ok");
          refreshBalance();
          startWebhook(res.data);
        } else if (res.status === 402) {
          showEndpointPayment(res.data, { path: "__HOOK_PATH__", body: {}, onSuccess: function (data) { startWebhook(data); } });
        } else { handleResponseError(res); }
      }).catch(function () {
        if (epoch === state.authEpoch) { setStatus("Netwerkfout bij maken van Webhook Box.", "error"); }
      });
    });
  }

  /* ---------- Community Marketplace ---------- */

  function renderMarketplaceResult(node, data) {
    clearNode(node);
    node.appendChild(el("p", { className: "muted", text: "Derde partij (onbetrouwbaar). Provider: " + String(data.provider || "third-party") + ". Fee: " + String(data.fee_sats || 0) + " sats, maker: " + String(data.maker_sats || 0) + " sats." }));
    node.appendChild(el("pre", { text: JSON.stringify(data.result, null, 2) }));
  }

  function marketplaceCard(tool) {
    var payloadInput = el("input", {
      id: "marketplace-payload-" + String(tool.slug),
      value: "{}",
      spellcheck: "false",
      "aria-label": "JSON payload voor " + String(tool.name)
    });
    var resultNode = el("div", null, []);
    var button = el("button", { type: "button", className: "btn btn-primary btn-small" }, ["Roep tool aan (" + String(tool.price_sats) + " sats)"]);
    button.addEventListener("click", function () {
      var parsed;
      try { parsed = JSON.parse(String(payloadInput.value || "{}")); } catch (err) {
        setStatus("Payload is geen geldige JSON.", "error");
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setStatus("Payload moet een JSON-object zijn.", "error");
        return;
      }
      setStatus("Marketplace tool aanroepen...", "info");
      callPaid("/v1/marketplace/call/" + encodeURIComponent(String(tool.slug)), parsed, function (data) {
        setStatus("Marketplace resultaat ontvangen (derde partij, onbetrouwbaar).", "ok");
        renderMarketplaceResult(resultNode, data);
      });
    });
    return el("div", { className: "hook-item" }, [
      el("h3", { text: String(tool.name) + " (" + String(tool.slug) + ")" }),
      el("p", { text: String(tool.description) }),
      el("p", { className: "muted", text: "Prijs: " + String(tool.price_sats) + " sats per call. Platform-fee: " + String(tool.fee_sats) + " sats. Maker: " + String(tool.maker_sats) + " sats." }),
      el("label", { for: "marketplace-payload-" + String(tool.slug), text: "JSON payload" }),
      payloadInput,
      el("div", { className: "row" }, [button]),
      resultNode
    ]);
  }

  function renderMarketplace(data) {
    var list = byId("marketplace-list");
    if (!list) { return; }
    clearNode(list);
    var tools = (data && Array.isArray(data.tools)) ? data.tools : [];
    if (!tools.length) {
      list.appendChild(el("p", { className: "muted", text: "Er zijn nog geen actieve marketplace-tools. Makers kunnen een publieke HTTPS-tool registreren via POST /v1/marketplace/register (25 sats anti-spam fee)." }));
      return;
    }
    tools.forEach(function (tool) { list.appendChild(marketplaceCard(tool)); });
  }

  function loadMarketplace() {
    var list = byId("marketplace-list");
    if (list) { list.appendChild(el("p", { className: "muted", text: "Marketplace laden..." })); }
    apiCall("/v1/marketplace/tools", null, null, "GET").then(function (res) {
      if (res.status === 200) { renderMarketplace(res.data); }
      else if (list) { clearNode(list); list.appendChild(el("p", { className: "muted", text: "Marketplace kon niet worden geladen (HTTP " + String(res.status) + ")." })); }
    }).catch(function () {
      if (list) { clearNode(list); list.appendChild(el("p", { className: "muted", text: "Netwerkfout bij laden van de marketplace." })); }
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

_APP_SCRIPT = _APP_SCRIPT + "\n" + walkthrough_script("/app")
_APP_SCRIPT = (
    _APP_SCRIPT.replace("__CLEAN_PATH__", CLEAN_MARKDOWN_PATH)
    .replace("__RENDER_PATH__", RENDER_EXTRACT_PATH)
    .replace("__SEARCH_PATH__", WEB_SEARCH_PATH)
    .replace("__SITE_PATH__", SITE_REPORT_PATH)
    .replace("__PDF_PATH__", PDF_TO_MARKDOWN_PATH)
    .replace("__SHOT_PATH__", SCREENSHOT_PDF_PATH)
    .replace("__HOOK_PATH__", WEBHOOK_BOX_PATH)
    .replace("__DNS_PATH__", DNS_SSL_AUDIT_PATH)
)
