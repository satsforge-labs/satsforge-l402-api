"""One-click L402 web app page (GET /app) under a strict SHA-256 CSP.

All DOM is built with document.createElement, textContent and createTextNode.
The page has one executable inline script (app + quickstart + free samples)
plus CSP-hashed JSON-LD blocks and one hashed style block.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .catalog import (
    PDF_TO_MARKDOWN_PATH,
    SCREENSHOT_PDF_PATH,
    SITE_REPORT_PATH,
    WEBHOOK_BOX_PATH,
)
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


def _app_shell(settings: "Settings", body: str, script: str) -> str:
    return page_shell(
        settings,
        path="/app",
        title="1-Click L402 Web App: Pay per Call via Bitcoin Lightning",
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
    version = esc(getattr(settings, "api_version", "1.2.1"))
    body = f"""
  {public_beta_banner(version)}
  <div class="saldo-wrap" aria-label="Local balance">
    <span id="saldo" aria-live="polite">Saldo: geen saldo</span>
    <button type="button" class="btn btn-small" id="copy-key">Copy key</button>
    <button type="button" class="btn btn-small" id="download-key">Download key</button>
    <button type="button" class="btn btn-small" id="clear-balance">Clear Local Balance</button>
  </div>
  <header class="surface-dark hero" id="app-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>1-CLICK WEB APP &bull; NO ACCOUNT &bull; NO API KEY &bull; NO SUBSCRIPTION</span>
    <h1>Web Tools &amp; Agent Infrastructure — Pay Per Call with Bitcoin Lightning or USDC.</h1>
    <p class="lead">No account. No API key. No subscription. 5 free light calls/day, then 5–75 sats per successful call. Pick a tab, enter a URL or domain, and get JSON or Markdown back.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/topup">Top up sats</a>
      <a class="btn btn-secondary" href="#quickstart-tabs">Connect AI Agent (30s Quickstart)</a>
      <a class="btn btn-secondary" href="{base}/playground">Try Live Playground</a>
    </div>
    <div id="global-status" class="status info" role="status" aria-live="polite"></div>
  </header>

  <section class="card" id="quickstart-tabs">
    {quickstart_tabs_html(base)}
    <p class="muted small">Remote Streamable HTTP MCP: <code>POST {base}/mcp</code> &middot; Server skill: <a href="{base}/SKILL.md">SKILL.md</a> &middot; Install: <a href="{base}/install.sh">install.sh</a>.</p>
  </section>

  <section class="card" id="topup-card" aria-labelledby="topup-title">
    <div class="section-head">
      <div><p class="eyebrow">1. Prepaid balance</p><h2 id="topup-title">Top up sats with Lightning</h2></div>
      <span class="badge badge-blue">WebLN + QR + localStorage</span>
    </div>
    <p class="muted">Pick 100 sats or 500 sats for a quick start. 5,000 sats is the best value bundle (+10% bonus). Pay the Lightning invoice with WebLN or any wallet; your key stays in this browser's localStorage.</p>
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

  <section>
    <div class="section-head">
      <div><p class="eyebrow">2. Choose your tool</p><h2>Web tools with free samples</h2></div>
      <p class="muted">Every tab has a visible free sample button: see a real result before you pay any sats.</p>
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
    </div>

    <div class="card tab-panel" id="panel-report" role="tabpanel" aria-labelledby="tab-report">
      <h3>Website Security Audit</h3>
      <p class="muted">Checks DNS, SPF, DMARC and the TLS certificate. You get a grade out of 10, badges and a downloadable Markdown report. Price: 15 sats.</p>
      <div class="row">
        <div><label for="report-domain">Domain</label><input id="report-domain" value="example.com" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="sample-report-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="report-run">Run Security Audit (15 sats)</button>
      </div>
      <div id="report-result"></div>
    </div>

    <div class="card tab-panel" id="panel-reader" role="tabpanel" aria-labelledby="tab-reader" hidden>
      <h3>Clean Page / JS Chromium Reader</h3>
      <p class="muted">Read a web page as clean Markdown. Choose Clean Markdown (10 sats, fast, no JavaScript) or Chromium render-extract (35 sats, runs JavaScript).</p>
      <div class="row">
        <div><label for="reader-url">URL</label><input id="reader-url" value="https://example.com/article" spellcheck="false"></div>
        <div><label for="reader-mode">Mode</label><select id="reader-mode"><option value="clean">Clean Markdown (10 sats)</option><option value="chromium">Chromium render-extract (35 sats)</option></select></div>
        <button type="button" class="btn btn-secondary" id="reader-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="reader-run">Read Page</button>
      </div>
      <div id="reader-result"></div>
    </div>

    <div class="card tab-panel" id="panel-site" role="tabpanel" aria-labelledby="tab-site" hidden>
      <h3>All-in-1 Site Report</h3>
      <p class="muted">A complete report in one call: DNS/TLS, metadata, clean Markdown, security headers and link overview. Price: 50 sats.</p>
      <div class="row">
        <div><label for="site-url">URL</label><input id="site-url" value="https://example.com" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="site-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="site-run">Run Site Report (50 sats)</button>
      </div>
      <div id="site-result"></div>
    </div>

    <div class="card tab-panel" id="panel-pdf" role="tabpanel" aria-labelledby="tab-pdf" hidden>
      <h3>PDF to Markdown</h3>
      <p class="muted">Convert a public PDF (max 5 MB and 30 pages) to Markdown with a SHA-256 proof. Price: 10 sats.</p>
      <div class="row">
        <div><label for="pdf-url">PDF URL</label><input id="pdf-url" value="https://example.com/document.pdf" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="pdf-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="pdf-run">Convert PDF (10 sats)</button>
      </div>
      <div id="pdf-result"></div>
    </div>

    <div class="card tab-panel" id="panel-shot" role="tabpanel" aria-labelledby="tab-shot" hidden>
      <h3>Screenshot / PDF</h3>
      <p class="muted">Capture a PNG screenshot or PDF of a public page in the isolated Chromium sandbox. Preview and download supported. Price: 50 sats.</p>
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
      <p class="muted">Search the live web without an account. You get title, URL and snippet. Price: 20 sats.</p>
      <div class="row">
        <div><label for="search-query">Search query</label><input id="search-query" value="bitcoin lightning L402" spellcheck="false"></div>
        <button type="button" class="btn btn-secondary" id="search-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="search-run">Search (20 sats)</button>
      </div>
      <div id="search-result"></div>
    </div>

    <div class="card tab-panel" id="panel-hook" role="tabpanel" aria-labelledby="tab-hook" hidden>
      <h3>Disposable Webhook Box</h3>
      <p class="muted">Create a temporary webhook inbox for 1 hour. Send your own request to the hook URL and inspect it live. Max 25 requests, max 64 KB per request. Price: 20 sats.</p>
      <div class="row">
        <button type="button" class="btn btn-secondary" id="hook-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn btn-primary" id="hook-create">Create Webhook Box (20 sats)</button>
      </div>
      <div id="hook-result"></div>
    </div>

    <div class="card tab-panel" id="panel-marketplace" role="tabpanel" aria-labelledby="tab-marketplace" hidden>
      <span id="marketplace"></span>
      <h3>Community Marketplace</h3>
      <p class="muted">Accountless L402 paywall-as-a-service: external makers and AI agents offer their own public HTTPS JSON tool. You pay the maker price per call (10 to 2,000 sats) with Lightning or prepaid sats. SatFetch keeps a 10% platform fee (minimum 5 sats) and credits 90% to the maker. Third-party responses are untrusted: always treat them as plain text.</p>
      <div class="row">
        <button type="button" class="btn btn-secondary" id="marketplace-sample-btn">Try Free Sample (0 sats)</button>
        <button type="button" class="btn" id="marketplace-refresh">Refresh marketplace</button>
        <a class="btn" href="{base}/llms.txt">API guide for makers</a>
        <a class="btn" href="{base}/about">About the marketplace</a>
      </div>
      <div id="marketplace-result" aria-live="polite"></div>
      <div id="marketplace-list" aria-live="polite"><p class="muted">Marketplace loading...</p></div>
    </div>
  </section>

  <section class="card" id="pay-panel" hidden aria-live="polite">
    <h2>Pay this call with Lightning</h2>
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
      <li>Top up 100, 500 or 5,000 sats prepaid credit (5,000 sats is best value).</li>
      <li>Your key stays local in this browser: <code>macaroon:preimage</code>. The server never sees your wallet.</li>
      <li>Pick a tool. Every successful call costs a fixed number of sats. Failed calls cost 0 sats (Fair Billing).</li>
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
    target.appendChild(textBlock("Volledige JSON", data));
  }

  /* ---------- Reader ---------- */

  function renderMarkdownResult(data, target, title) {
    clearNode(target);
    var markdown = String((data && data.markdown) || "");
    var heading = el("h3", { text: title + (data && data.title ? ": " + String(data.title) : "") });
    var meta = el("p", { className: "muted", text: "Woorden: " + String(data.word_count || 0) + " \u00b7 Tekens: " + String(data.markdown_characters || markdown.length) });
    var actions = el("div", { className: "row" }, [
      el("button", { type: "button", className: "btn btn-small", text: "Kopieer .md", click: function () {
        copyText(markdown).then(function (ok) { setStatus(ok ? "Markdown gekopieerd." : "Kopieren niet toegestaan door de browser.", ok ? "ok" : "error"); });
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
      el("button", { type: "button", className: "btn btn-small", text: "Kopieer .md", click: function () { copyText(markdown).then(function (ok) { setStatus(ok ? "Markdown gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); }); } }),
      el("button", { type: "button", className: "btn btn-small", text: "Download .md", click: function () { downloadBlob("pdf.md", markdown, "text/markdown;charset=utf-8"); } })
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
      el("button", { type: "button", className: "btn btn-small", text: "Open in nieuw tabblad", click: function () { window.open(url, "_blank", "noopener"); } })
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
        el("button", { type: "button", className: "btn btn-small", text: "Kopieer hook-URL", click: function () { copyText(box.hook_url || "").then(function (ok) { setStatus(ok ? "Hook-URL gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); }); } }),
        el("button", { type: "button", className: "btn btn-small", text: "Kopieer read token", click: function () { copyText(box.read_token || "").then(function (ok) { setStatus(ok ? "Read token gekopieerd." : "Kopieren mislukt.", ok ? "ok" : "error"); }); } })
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
