"""Interactive browser playground page for the two free-tier light endpoints."""

from __future__ import annotations

import json

from .catalog import (
    CONTACT_EMAIL,
    CONTACT_MAILTO,
    ENDPOINTS_BY_PATH,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    topup_value_breakdown,
)
from .config import Settings
from .eur import sats_to_eur, sats_to_usd
from .page_security import script_sha256
from .seo import FAQ_BY_PATH, TOOL_PAGES, TOOL_SLUGS, faq_html
from .web_ui import cta_row, esc, page_shell, terminal_demo_html

_PLAYGROUND_ENDPOINTS = (
    ("/v1/extract-metadata", "Public URL", "https://example.com"),
    ("/v1/dns-ssl-audit", "Public domain", "example.com"),
)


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


def _js_literal(value: object) -> str:
    """Serialize a Python value as a safe inline-script literal."""
    return (
        json.dumps(value, ensure_ascii=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _endpoint_config() -> dict[str, dict[str, object]]:
    """Build the browser endpoint table from the shared catalog."""
    config: dict[str, dict[str, object]] = {}
    for path, label, default in _PLAYGROUND_ENDPOINTS:
        spec = ENDPOINTS_BY_PATH[path]
        config[path] = {
            "tool": spec.mcp_tool,
            "field": spec.input_field,
            "label": label,
            "placeholder": default,
            "defaultValue": default,
            "price": spec.price_sats,
        }
    return config


def playground_script_sha256(settings: Settings) -> str:
    """Return the CSP SHA-256 hash source for the inline script on /playground."""
    return script_sha256(build_playground_page(settings))


_PLAYGROUND_SCRIPT_TEMPLATE = r"""
(function () {
  "use strict";
  var API_BASE = __API_BASE__;
  var MCP_COMMAND = __MCP_COMMAND__;
  var PLAYGROUND_UA = __PLAYGROUND_UA__;
  var HERO_SATS = __HERO_SATS__;
  var METADATA_CALLS = __METADATA_CALLS__;
  var AUDIT_CALLS = __AUDIT_CALLS__;
  var FREE_CALLS = __FREE_CALLS__;
  var ENDPOINTS = __ENDPOINTS__;
  var activeEndpoint = "/v1/extract-metadata";
  var busy = false;
  var pollTimer = null;
  var pollGeneration = 0;
  var pollDelay = 8000;
  var MAX_POLL_DELAY = 64000;
  var activePaymentHash = "";
  var qrToken = 0;
  var requestSequence = 0;
  var statusEl = document.getElementById("pg-status");
  var resultEl = document.getElementById("pg-result");
  var metaEl = document.getElementById("pg-meta");
  var inputEl = document.getElementById("pg-input");
  var labelEl = document.getElementById("pg-input-label");
  var runBtn = document.getElementById("run-test");
  var endpointButtons = document.querySelectorAll(".endpoint-btn");
  var paymentBox = document.getElementById("payment-box");
  var paymentReasonEl = document.getElementById("pg-payment-reason");
  var invoiceWrap = document.getElementById("pg-invoice-wrap");
  var invoiceEl = document.getElementById("pg-invoice");
  var qrEl = document.getElementById("pg-qr");
  var paymentStatusEl = document.getElementById("pg-payment-status");
  var curlEl = document.getElementById("pg-curl");
  var mcpEl = document.getElementById("pg-mcp");
  var snippetNoteEl = document.getElementById("pg-snippet-note");

  function setStatus(text, css) {
    statusEl.textContent = text || "";
    statusEl.className = "status" + (css ? " " + css : "");
  }

  function stopPolling() {
    pollGeneration += 1;
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  }

  function schedulePoll(paymentHash, generation, delay) {
    if (generation !== pollGeneration || paymentHash !== activePaymentHash) return;
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = setTimeout(function () {
      pollTimer = null;
      if (generation !== pollGeneration || paymentHash !== activePaymentHash) return;
      refreshPaymentStatus(paymentHash, generation);
    }, delay);
  }

  function clearQr() {
    qrToken += 1;
    qrEl.hidden = true;
    qrEl.removeAttribute("src");
  }

  function resetOutput() {
    stopPolling();
    activePaymentHash = "";
    paymentBox.hidden = true;
    invoiceWrap.hidden = true;
    invoiceEl.textContent = "";
    paymentReasonEl.textContent = "";
    paymentStatusEl.textContent = "";
    metaEl.textContent = "";
    resultEl.textContent = "No request sent yet.";
    clearQr();
  }

  function shellQuote(value) {
    return "'" + String(value).split("'").join("'\\''") + "'";
  }

  function buildPayload(endpoint, value) {
    var payload = {};
    payload[ENDPOINTS[endpoint].field] = value;
    return payload;
  }

  function updateSnippets() {
    var cfg = ENDPOINTS[activeEndpoint];
    var value = inputEl.value.trim() || cfg.defaultValue;
    var body = JSON.stringify(buildPayload(activeEndpoint, value));
    var curlLines = [
      "curl -sS -X POST " + API_BASE + activeEndpoint + " \\",
      "  -H " + shellQuote("Content-Type: application/json") + " \\",
      "  -A " + shellQuote(PLAYGROUND_UA) + " \\",
      "  -d " + shellQuote(body)
    ];
    curlEl.textContent = curlLines.join(String.fromCharCode(10));
    var parts = MCP_COMMAND.split(" ");
    var mcpConfig = {
      mcpServers: {
        "l402-web-tools": {
          command: parts[0],
          args: parts.slice(1),
          env: {
            L402_API_BASE_URL: API_BASE,
            L402_MCP_AUTHORIZATION: "L402 <macaroon>:<preimage>"
          }
        }
      }
    };
    mcpEl.textContent = JSON.stringify(mcpConfig, null, 2);
    snippetNoteEl.textContent = "Tool: " + cfg.tool + " (" + cfg.price + " sats) \u00b7 arguments: " + body;
  }

  function selectEndpoint(endpoint) {
    if (!ENDPOINTS[endpoint]) return;
    var previous = ENDPOINTS[activeEndpoint];
    var next = ENDPOINTS[endpoint];
    var current = inputEl.value.trim();
    activeEndpoint = endpoint;
    requestSequence += 1;
    activePaymentHash = "";
    for (var i = 0; i < endpointButtons.length; i++) {
      var button = endpointButtons[i];
      var selected = button.getAttribute("data-endpoint") === endpoint;
      button.className = selected ? "endpoint-btn active" : "endpoint-btn";
      button.setAttribute("aria-pressed", selected ? "true" : "false");
    }
    labelEl.textContent = next.label;
    inputEl.placeholder = next.placeholder;
    if (!current || current === previous.defaultValue) {
      inputEl.value = next.defaultValue;
    }
    resetOutput();
    var trial = FREE_CALLS > 0 ? "free trial available" : "free trial disabled";
    setStatus("Ready: POST " + endpoint + " (" + next.price + " sats, " + trial + ").");
    updateSnippets();
  }

  function showPayment(data) {
    stopPolling();
    clearQr();
    var reason = data && typeof data.reason === "string" ? data.reason : "";
    var message = data && typeof data.message === "string" ? data.message : "";
    if (reason === "free_tier_exhausted") {
      paymentReasonEl.textContent = "The free light calls for your network are used up. Pay this single call below, or get the recommended 5,000-sat prepaid bundle for repeat calls.";
    } else {
      paymentReasonEl.textContent = message || "This call needs a Lightning payment.";
    }
    var invoice = data && typeof data.invoice === "string" ? data.invoice : "";
    if (invoice) {
      invoiceEl.textContent = invoice;
      invoiceWrap.hidden = false;
      if (/^ln/i.test(invoice)) {
        var qrUrl = API_BASE + "/topup/qr.svg?invoice=" + encodeURIComponent(invoice);
        var qrRequest = qrToken;
        var probe = new Image();
        probe.onload = function () {
          if (qrRequest !== qrToken) return;
          qrEl.setAttribute("src", qrUrl);
          qrEl.hidden = false;
        };
        probe.onerror = function () {
          if (qrRequest !== qrToken) return;
          qrEl.hidden = true;
          qrEl.removeAttribute("src");
        };
        probe.src = qrUrl;
      }
      paymentStatusEl.textContent = "Waiting for payment on this single-call invoice...";
      paymentStatusEl.className = "muted";
    } else {
      invoiceWrap.hidden = true;
      invoiceEl.textContent = "";
    }
    var priceText = data && typeof data.price_sats === "number" ? "Single call: " + data.price_sats + " sats. " : "";
    metaEl.textContent = (priceText + "Recommended: the " + HERO_SATS.toLocaleString("en-US") + "-sat prepaid bundle unlocks up to " + METADATA_CALLS.toLocaleString("en-US") + " metadata calls or " + AUDIT_CALLS.toLocaleString("en-US") + " DNS/TLS audits with one balance.").trim();
    paymentBox.hidden = false;
    var paymentHash = data && typeof data.payment_hash === "string" ? data.payment_hash : "";
    if (paymentHash && /^[0-9a-f]{64}$/.test(paymentHash)) {
      stopPolling();
      activePaymentHash = paymentHash;
      pollDelay = 8000;
      var generation = pollGeneration;
      schedulePoll(paymentHash, generation, 8000);
      refreshPaymentStatus(paymentHash, generation);
    } else {
      activePaymentHash = "";
    }
  }

  async function refreshPaymentStatus(paymentHash, generation) {
    if (generation !== undefined && generation !== pollGeneration) return;
    if (paymentHash !== activePaymentHash) return;
    try {
      var res = await fetch(API_BASE + "/topup/status?payment_hash=" + encodeURIComponent(paymentHash), { cache: "no-store" });
      if (generation !== undefined && generation !== pollGeneration) return;
      if (paymentHash !== activePaymentHash) return;
      if (res.status === 404) {
        stopPolling();
        activePaymentHash = "";
        paymentStatusEl.textContent = "Invoice not found or expired.";
        paymentStatusEl.className = "muted err";
        return;
      }
      if (res.status === 429 || res.status >= 500) {
        var retryAfter = parseInt(res.headers.get("Retry-After") || "0", 10);
        var nextDelay = Math.max(pollDelay * 2, Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : pollDelay * 2);
        pollDelay = Math.min(MAX_POLL_DELAY, nextDelay);
        schedulePoll(paymentHash, generation, pollDelay);
        return;
      }
      if (!res.ok) {
        schedulePoll(paymentHash, generation, pollDelay);
        return;
      }
      pollDelay = 8000;
      var data = await res.json();
      if (generation !== undefined && generation !== pollGeneration) return;
      if (paymentHash !== activePaymentHash) return;
      if (data && data.paid) {
        stopPolling();
        activePaymentHash = "";
        paymentStatusEl.textContent = "Payment seen. For repeat calls, activate the " + HERO_SATS.toLocaleString("en-US") + "-sat prepaid bundle at /topup.";
        paymentStatusEl.className = "muted ok";
        return;
      }
      schedulePoll(paymentHash, generation, 8000);
    } catch (err) {
      pollDelay = Math.min(MAX_POLL_DELAY, pollDelay * 2);
      schedulePoll(paymentHash, generation, pollDelay);
    }
  }

  async function runTest() {
    if (busy) return;
    var endpoint = activeEndpoint;
    var cfg = ENDPOINTS[endpoint];
    var value = inputEl.value.trim();
    if (!value) {
      setStatus("Enter a public " + (cfg.field === "url" ? "URL" : "domain") + " first.", "err");
      return;
    }
    var sequence = ++requestSequence;
    busy = true;
    runBtn.disabled = true;
    resetOutput();
    inputEl.value = value;
    updateSnippets();
    setStatus("Sending POST " + endpoint + "...");
    resultEl.textContent = "Waiting for response...";
    try {
      // Browsers send their own standard User-Agent automatically; fetch cannot override it.
      // X-Playground-Client marks the caller and the API applies its normal free tier.
      var res = await fetch(API_BASE + endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-Playground-Client": "browser"
        },
        body: JSON.stringify(buildPayload(endpoint, value)),
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer"
      });
      var raw = await res.text();
      if (sequence !== requestSequence) return;
      var data = null;
      try { data = JSON.parse(raw); } catch (parseError) { data = null; }
      resultEl.textContent = data !== null ? JSON.stringify(data, null, 2) : raw;
      if (res.status === 402) {
        var paymentData = data && typeof data === "object" ? data : {};
        showPayment(paymentData);
        setStatus("HTTP 402: payment required. Recommended: the " + HERO_SATS.toLocaleString("en-US") + "-sat prepaid bundle at /topup covers repeat calls.", "err");
        return;
      }
      if (res.ok) {
        var remaining = res.headers.get("X-Free-Calls-Remaining");
        var limit = res.headers.get("X-Free-Calls-Limit");
        var reset = res.headers.get("X-Free-Calls-Reset");
        var balance = res.headers.get("X-L402-Balance-Remaining");
        var note = "HTTP " + res.status;
        if (remaining !== null) {
          note += " \u00b7 free calls remaining: " + remaining + " of " + (limit !== null ? limit : String(FREE_CALLS));
          if (reset !== null) note += " \u00b7 resets in " + reset + "s";
        }
        if (balance !== null) note += " \u00b7 prepaid balance: " + balance + " sats";
        metaEl.textContent = note;
        setStatus(res.status === 200 ? "Request succeeded." : "Request completed.", "ok");
      } else {
        var errorMessage = data && typeof data.message === "string" ? data.message : ("HTTP " + res.status);
        setStatus("HTTP " + res.status + ": " + errorMessage, "err");
      }
    } catch (err) {
      if (sequence !== requestSequence) return;
      resultEl.textContent = "";
      setStatus("Network error. Check your connection and try again.", "err");
    } finally {
      busy = false;
      runBtn.disabled = false;
    }
  }

  endpointButtons.forEach(function (button) {
    button.addEventListener("click", function () {
      selectEndpoint(button.getAttribute("data-endpoint"));
    });
  });
  inputEl.addEventListener("input", updateSnippets);
  runBtn.addEventListener("click", runTest);
  selectEndpoint(activeEndpoint);
})();
"""


def build_playground_page(settings: Settings) -> str:
    """Render the interactive browser playground under a strict SHA-256 CSP."""
    base = esc(str(settings.public_base_url).rstrip("/"))
    metadata = ENDPOINTS_BY_PATH["/v1/extract-metadata"]
    audit = ENDPOINTS_BY_PATH["/v1/dns-ssl-audit"]
    usd_rate = float(getattr(settings, "fallback_btc_usd_rate", 80_000.0))
    eur_rate = float(getattr(settings, "fallback_btc_eur_rate", 75_000.0))
    metadata_usd = _format_usd(sats_to_usd(metadata.price_sats, usd_rate))
    metadata_eur = _format_eur(sats_to_eur(metadata.price_sats, eur_rate))
    audit_usd = _format_usd(sats_to_usd(audit.price_sats, usd_rate))
    audit_eur = _format_eur(sats_to_eur(audit.price_sats, eur_rate))
    p20_usd = _format_usd(sats_to_usd(20, usd_rate))
    p20_eur = _format_eur(sats_to_eur(20, eur_rate))
    p25_usd = _format_usd(sats_to_usd(25, usd_rate))
    p25_eur = _format_eur(sats_to_eur(25, eur_rate))
    p30_usd = _format_usd(sats_to_usd(30, usd_rate))
    p30_eur = _format_eur(sats_to_eur(30, eur_rate))
    p45_usd = _format_usd(sats_to_usd(45, usd_rate))
    p45_eur = _format_eur(sats_to_eur(45, eur_rate))
    bundle_usd = _format_usd(sats_to_usd(HERO_TOPUP_SATS, usd_rate))
    bundle_eur = _format_eur(sats_to_eur(HERO_TOPUP_SATS, eur_rate))
    calls = topup_value_breakdown(HERO_TOPUP_SATS)
    free_calls = int(getattr(settings, "free_calls_per_window", 0) or 0)
    free_hours = max(1, round(int(getattr(settings, "free_tier_window_seconds", 86_400) or 86_400) / 3600))
    if free_calls > 0:
        trial_label = "free trial"
        initial_status = (
            f"Ready: POST /v1/extract-metadata ({metadata.price_sats} sats, free trial available)."
        )
        free_copy = (
            f"Each client network (IPv4 /24, IPv6 /48) gets {free_calls} free light calls per "
            f"{free_hours} hours, shared by both endpoints. When the quota is used up or a call "
            f"needs payment, the page shows the Lightning invoice and a link to the "
            f"{HERO_TOPUP_SATS:,}-sat prepaid bundle."
        )
        hero_intro = (
            f"{free_calls} free light calls every {free_hours}h (no signup), then "
            "5–50 sats per successful call, with zero accounts, zero API keys, "
            "zero credit cards and zero monthly subscriptions."
        )
    else:
        trial_label = "paid"
        initial_status = (
            f"Ready: POST /v1/extract-metadata ({metadata.price_sats} sats, free trial disabled)."
        )
        free_copy = (
            "The free trial is disabled on this deployment. A call that needs payment shows "
            f"the Lightning invoice and a link to the {HERO_TOPUP_SATS:,}-sat prepaid bundle."
        )
        hero_intro = (
            "Paid calls cost 5 to 50 sats per successful call, with zero accounts, "
            "zero API keys, zero credit cards and zero monthly subscriptions."
        )
    contact_email = esc(CONTACT_EMAIL)
    contact_mailto = esc(CONTACT_MAILTO)
    mcp_command = esc(MCP_UVX_COMMAND)
    api_version = esc(str(getattr(settings, "api_version", "1.2.3")))
    metadata_calls = calls[metadata.mcp_tool]
    audit_calls = calls[audit.mcp_tool]
    safe_free_copy = esc(free_copy)
    safe_initial_status = esc(initial_status)
    safe_hero_intro = esc(hero_intro)
    script = (
        _PLAYGROUND_SCRIPT_TEMPLATE.replace("__API_BASE__", _js_literal(settings.public_base_url))
        .replace("__MCP_COMMAND__", _js_literal(MCP_UVX_COMMAND))
        .replace(
            "__PLAYGROUND_UA__",
            _js_literal(f"Mozilla/5.0 (compatible; SatFetch-Playground/{getattr(settings, 'api_version', '1.2.3')})"),
        )
        .replace("__HERO_SATS__", str(HERO_TOPUP_SATS))
        .replace("__METADATA_CALLS__", str(metadata_calls))
        .replace("__AUDIT_CALLS__", str(audit_calls))
        .replace("__FREE_CALLS__", str(free_calls))
        .replace("__ENDPOINTS__", _js_literal(_endpoint_config()))
    )
    tool_links_html = "".join(
        f'<li><a href="{base}/tools/{slug}">{esc(TOOL_PAGES[slug]["h1"])}</a></li>'
        for slug in TOOL_SLUGS
    )
    playground_faq = faq_html(settings, "/playground") if "/playground" in FAQ_BY_PATH else ""
    body = f"""
  <header class="surface-dark hero" id="playground-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>LIVE &bull; USDC ON BASE (x402) + BITCOIN LIGHTNING (L402) &bull; BROWSER PLAYGROUND &bull; NO ACCOUNT OR API KEY</span>
    <h1>Test live web tools <span class="accent">in your browser.</span></h1>
    <p class="lead">Run a real request against the live API in 30 seconds. Pick an endpoint, enter a public URL or domain, and see the JSON response. No account, no API key, no credit card, no monthly subscription and no cookie.</p>
    <p class="lead">Dual-Rail Pay-Per-Call API: USDC on Base (x402) &amp; Bitcoin Lightning (L402). USDC on Base: $0.002 to $0.05 per call &middot; EUR: ~€0.002 to €0.04 per call (indicative estimate) &middot; Lightning: 5–75 sats per call. Pay with <code>X-PAYMENT</code> on <code>eip155:8453</code> or <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>.</p>
    <p class="hero-sub">{safe_hero_intro}</p>
    <p class="small">{safe_free_copy}</p>
    {cta_row(str(settings.public_base_url).rstrip("/"))}
  </header>
  {terminal_demo_html()}
  <section class="card plain-card">
    <p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>
    <h2>How to test a tool</h2>
    <ol class="steps">
      <li>Pick one of the two light tools below: <strong>Extract Metadata (5 sats / $0.0040 / ~€0.0038)</strong> or <strong>DNS &amp; SSL Audit (15 sats / $0.0120 / ~€0.0113)</strong>.</li>
      <li>Enter a public URL or domain.</li>
      <li>Click <strong>Run live test</strong>. The JSON response appears immediately.</li>
      <li>Got HTTP 402? You see a Lightning invoice (L402). Pay it, or pay with USDC on Base using <code>X-PAYMENT</code> on <code>eip155:8453</code>, or buy 100 or 500 sats prepaid.</li>
      <li>Need the strongest tools (Security Report, Site Audit, Screenshot/PDF, Reader, PDF to Markdown, Webhook Box)? Open the <a href="{base}/app">1-click Web App</a>.</li>
    </ol>
  </section>
  <section class="card">
    <div class="section-head">
      <div><p class="eyebrow">Step 1</p><h2>Pick an endpoint</h2></div>
      <span class="value-chip">5–75 sats &middot; USDC $0.002–$0.05 &middot; EUR ~€0.002–€0.04 per call</span>
    </div>
    <div class="endpoints" id="endpoints">
      <button type="button" class="endpoint-btn active" data-endpoint="/v1/extract-metadata" aria-pressed="true">{esc(metadata.name)} &middot; {metadata.price_sats} sats ({trial_label})</button>
      <button type="button" class="endpoint-btn" data-endpoint="/v1/dns-ssl-audit" aria-pressed="false">{esc(audit.name)} &middot; {audit.price_sats} sats ({trial_label})</button>
    </div>
    <div class="value-grid" aria-label="Per-call value">
      <div class="value-card">
        <span class="eyebrow">{esc(metadata.name)}</span>
        <strong>{metadata.price_sats} sats <span class="muted">/ call</span></strong>
        <span class="muted small">USDC on Base {metadata_usd} / EUR {metadata_eur} per call</span>
        <span class="muted small">Up to {metadata_calls:,} calls per {HERO_TOPUP_SATS:,}-sat bundle</span>
      </div>
      <div class="value-card">
        <span class="eyebrow">{esc(audit.name)}</span>
        <strong>{audit.price_sats} sats <span class="muted">/ call</span></strong>
        <span class="muted small">USDC on Base {audit_usd} / EUR {audit_eur} per call</span>
        <span class="muted small">Up to {audit_calls:,} calls per {HERO_TOPUP_SATS:,}-sat bundle</span>
      </div>
    </div>
    <label for="pg-input" id="pg-input-label">Public URL</label>
    <input id="pg-input" type="text" value="https://example.com" placeholder="https://example.com" autocomplete="off" spellcheck="false" maxlength="2048">
    <div class="buttons">
      <button type="button" class="btn btn-primary" id="run-test">Run live test</button>
    </div>
    <p class="muted">Requests send your browser's standard User-Agent, marked with <code>X-Playground-Client: browser</code>, so the free-trial check matches any other browser call.</p>
    <div class="status" id="pg-status" aria-live="polite">{safe_initial_status}</div>
    <p class="muted" id="pg-meta"></p>
    <pre id="pg-result">No request sent yet.</pre>
  </section>
  <section class="card payment-card" id="payment-box" hidden>
    <p class="eyebrow">HTTP 402</p>
    <h2>Payment required</h2>
    <p id="pg-payment-reason"></p>
    <div class="bundle-offer">
      <span class="recommended-tag">Recommended</span>
      <h3>5,000-sat Prepaid Bundle</h3>
      <p class="muted small">One balance for repeat calls: up to {metadata_calls:,} metadata calls ({metadata.price_sats} sats / {metadata_usd} / {metadata_eur}) or {audit_calls:,} DNS/TLS audits ({audit.price_sats} sats / {audit_usd} / {audit_eur}). 5,000 sats credits 5,500 sats (indicative estimate approx. {bundle_usd} / {bundle_eur}). Expiry: 365 days sliding expiry after last successful activity. No account, no subscription.</p>
      <p><a class="btn-link" id="pg-topup-link" href="{base}/topup">Buy the {HERO_TOPUP_SATS:,}-sat prepaid bundle</a></p>
    </div>
    <div class="invoice-box" id="pg-invoice-wrap" hidden>
      <h3>Or pay for this single call</h3>
      <p class="muted">Single-call Lightning invoice:</p>
      <pre id="pg-invoice"></pre>
      <img id="pg-qr" class="qr" alt="Lightning invoice QR code" width="220" height="220" hidden>
      <p class="muted" id="pg-payment-status" aria-live="polite"></p>
    </div>
  </section>
  <section class="card">
    <div class="section-head">
      <div><p class="eyebrow">Step 2</p><h2>Copy-paste snippets</h2></div>
    </div>
    <p class="muted" id="pg-snippet-note"></p>
    <h3>curl</h3>
    <p class="muted">Default scripting User-Agents skip the free tier, so this command sends a playground User-Agent. Add <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code> from <a href="{base}/topup">/topup</a> for paid calls.</p>
    <pre id="pg-curl"></pre>
    <h3>MCP configuration (uvx)</h3>
    <p class="muted">Pinned server command: <code>{mcp_command}</code>. Set <code>L402_API_BASE_URL</code> and <code>L402_MCP_AUTHORIZATION</code> for paid calls, or <code>L402_MCP_NWC_URL</code> for automatic Lightning payments.</p>
    <pre id="pg-mcp"></pre>
  </section>
  <section class="card" id="new-agent-tools">
    <p class="eyebrow">New commercial AI-agent endpoints (always paid)</p>
    <h2>AI-Native Tools: Structured Extract, Semantic Diff, Compaction, Schema &amp; LLMs Audit</h2>
    <p class="muted">Always-paid commercial tools work through the API, MCP stdio tools (<code>structured_extract</code>, <code>semantic_diff</code>, <code>diff_monitor</code>, <code>llms_audit</code>), remote MCP and A2A JSON-RPC. Pay with USDC on Base (x402), Bitcoin Lightning (L402) or prepaid sats; failed calls cost 0 sats. Token-budget compaction (max_tokens + focus_query) is available on clean-markdown, render-extract, pdf-to-markdown and batch-markdown; zero-hallucination schema works on clean-markdown (25 sats, always paid) and render-extract; every paid receipt carries a verifiable Web Proof Oracle observation_attestation.</p>
    <div class="grid">
      <article class="card">
        <h3>Structured Extract &mdash; 25 sats</h3>
        <p class="muted small">25 sats / {p25_usd} USDC on Base (x402) / {p25_eur} per call. Typed JSON from a 1&ndash;25 field schema with optional CSS selectors and render_js.</p>
        <p><code>POST /v1/structured-extract</code></p>
        <p><a href="{base}/tools/structured-extract">Open Structured Extract guide</a></p>
      </article>
      <article class="card">
        <h3>Diff Monitor &mdash; 20 sats</h3>
        <p class="muted small">20 sats / {p20_usd} USDC on Base (x402) / {p20_eur} per call. Stateless clean Markdown diff against previous_markdown or previous_sha256, capped at 200 lines.</p>
        <p><code>POST /v1/diff-monitor</code></p>
        <p><a href="{base}/tools/diff-monitor">Open Diff Monitor guide</a></p>
      </article>
      <article class="card">
        <h3>AI-Readiness &amp; GEO Audit &mdash; 30 sats</h3>
        <p class="muted small">30 sats / {p30_usd} USDC on Base (x402) / {p30_eur} per call. Deterministic 0&ndash;100 score for llms.txt, robots.txt AI crawlers, JSON-LD, clean Markdown, agent/MCP discovery and security headers.</p>
        <p><code>POST /v1/llms-audit</code></p>
        <p><a href="{base}/tools/llms-audit">Open LLMs Audit guide</a></p>
      </article>
      <article class="card">
        <h3>Semantic Diff &mdash; 20 sats / {p45_usd} USDC on Base render_js</h3>
        <p class="muted small">20 sats / {p20_usd} USDC on Base (x402) / {p20_eur} static, or 45 sats / {p45_usd} / {p45_eur} with render_js. Noise-aware sections and numeric/price changes via the shared stateless diff engine.</p>
        <p><code>POST /v1/diff</code></p>
        <p><a href="{base}/tools/diff">Open Semantic Diff guide</a></p>
      </article>
      <article class="card">
        <h3>Compaction, Schema &amp; Proof Attestations</h3>
        <p class="muted small">LLM-free BM25 compaction with full_content_sha256, schema extraction returning value + found for every field, and signed observation_attestation receipts verified free at <code>POST /v1/verify-receipt</code>.</p>
        <p><code>POST /v1/verify-receipt</code></p>
        <p><a href="{base}/tools/diff-monitor">Diff Monitor guide</a></p>
      </article>
    </div>
  </section>
  <section class="card" id="tool-pages">
    <h2>Tool landing pages</h2>
    <p class="muted">Deep dives with examples and FAQs for the most requested web tools.</p>
    <ul>{tool_links_html}</ul>
  </section>
  <section class="card support-card">
    <h2>Support &amp; fair billing</h2>
    <p class="muted">Failed paid calls cost 0 sats. Only HTTP 200 settles. Expiry: 365 days sliding expiry after last successful activity. USD and EUR amounts are indicative estimates.</p>
    <p class="muted support-links"><span>Support and security reports: <a href="{contact_mailto}">{contact_email}</a></span><span><a href="{base}/contact">Contact page</a></span><span><a href="{base}/legal">Fair billing policy</a></span></p>
  </section>
  {playground_faq}
"""
    return page_shell(
        settings,
        path="/playground",
        title="Live API Playground — Dual-Rail Pay-Per-Call API: USDC on Base (x402) & Bitcoin Lightning (L402)",
        body=body,
        scripts=script,
        active="playground",
    )
