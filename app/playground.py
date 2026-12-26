"""Interactive browser playground page for the two free-tier light endpoints."""

from __future__ import annotations

import html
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
from .page_security import script_sha256
from .page_theme import BASE_THEME_CSS
from .pages import _site_footer, _site_topbar
from .seo import SEO_CSS, TOOL_PAGES, TOOL_SLUGS, breadcrumb_html, seo_head_html
from .walkthrough import WALKTHROUGH_CSS, walkthrough_markup, walkthrough_script

_PLAYGROUND_ENDPOINTS = (
    ("/v1/extract-metadata", "Public URL", "https://example.com"),
    ("/v1/dns-ssl-audit", "Public domain", "example.com"),
)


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


_PLAYGROUND_CSS = BASE_THEME_CSS + """
  main { width: min(1040px, 100%); margin: 0 auto; padding: 0 22px 56px; }
  .hero { display: flex; flex-direction: column; gap: 16px; padding: 44px 0 8px; }
  h1 { margin: 0; max-width: 22ch; font-size: clamp(2rem, 4.8vw, 3.25rem); line-height: 1.07; letter-spacing: -0.035em; }
  .lead { margin: 0; max-width: 72ch; color: var(--muted); font-size: clamp(1rem, 1.5vw, 1.12rem); }
  .hero-sub { margin: 0; max-width: 78ch; color: var(--muted-strong); font-size: 0.92rem; }
  .card { padding: 20px; margin-top: 18px; }
  .card h2:first-child { margin-top: 0; }
  h2 { font-size: clamp(1.2rem, 2.2vw, 1.55rem); line-height: 1.18; }
  h3 { margin: 18px 0 6px; font-size: 1rem; }
  .section-head { gap: 10px; margin-bottom: 12px; }
  .value-chip { display: inline-flex; align-items: center; padding: 5px 9px; border: 1px solid var(--border); border-radius: 999px; color: var(--muted); font-family: var(--mono); font-size: 0.72rem; }
  .endpoints { display: flex; flex-wrap: wrap; gap: 10px; margin: 10px 0 12px; }
  button { font: inherit; padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border-strong); background: var(--surface); color: var(--heading); cursor: pointer; font-weight: 650; }
  button:hover { border-color: var(--amber); background: var(--amber-soft); }
  button.endpoint-btn.active { background: var(--amber-soft); color: #92400E; border-color: var(--amber); font-weight: 800; }
  button.primary { background: var(--amber-bright); color: #111827; border-color: var(--amber); font-weight: 800; box-shadow: 0 8px 22px rgba(245, 158, 11, 0.24); }
  button.primary:hover { background: var(--amber); color: #111827; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-link { display: inline-flex; align-items: center; justify-content: center; min-height: 44px; padding: 10px 16px; border-radius: 9px; background: var(--amber-bright); color: #111827; text-decoration: none; font-weight: 800; border: 1px solid var(--amber); box-shadow: 0 8px 22px rgba(245, 158, 11, 0.24); }
  .btn-link:hover { text-decoration: none; background: var(--amber); color: #111827; }
  .value-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin: 12px 0 16px; }
  .value-card { padding: 12px 14px; border: 1px solid var(--border); border-radius: 11px; background: #F8FAFC; }
  .value-card strong { display: block; margin: 2px 0 3px; color: var(--heading); font-size: 1.08rem; letter-spacing: -0.015em; }
  .value-card .muted { display: block; }
  label { display: block; font-weight: 650; margin-top: 8px; color: var(--muted-strong); }
  input { font: inherit; width: 100%; padding: 10px 12px; margin-top: 6px; border: 1px solid var(--border-strong); border-radius: 9px; background: #FFFFFF; color: var(--heading); }
  input:focus { outline: 2px solid var(--blue); outline-offset: 1px; border-color: var(--blue); }
  #pg-result { min-height: 110px; color: var(--heading); }
  #pg-qr { display: block; width: 220px; max-width: 100%; height: auto; margin: 10px 0; background: #fff; border: 1px solid var(--border); border-radius: 8px; padding: 8px; box-shadow: var(--shadow-sm); }
  .muted { font-size: 0.9rem; }
  .small { font-size: 0.84rem; }
  .status { margin: 10px 0; font-weight: 600; min-height: 1.5em; }
  .ok { color: #047857; }
  .err { color: var(--red); }
  .buttons { display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0; }
  .payment-card { border-color: var(--amber-line); background: linear-gradient(180deg, #FFFBEB, #FFFFFF); }
  .bundle-offer { margin: 14px 0; padding: 16px; border: 1px solid var(--amber-line); border-radius: 12px; background: #FFFBEB; }
  .bundle-offer h3 { margin: 0 0 6px; font-size: 1.08rem; }
  .invoice-box { margin-top: 14px; padding: 14px; border: 1px solid var(--border); border-radius: 11px; background: #F8FAFC; }
  .invoice-box h3 { margin: 0 0 4px; font-size: 0.95rem; color: var(--muted-strong); }
  .support-card { border-color: var(--border); background: #FFFFFF; }
  .support-links { display: flex; flex-wrap: wrap; gap: 6px 14px; }
  .cta-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px; }
  .btn { display: inline-flex; align-items: center; justify-content: center; min-height: 44px; padding: 10px 16px; border-radius: 10px; border: 1px solid var(--border-strong); background: #FFFFFF; color: var(--heading); font-weight: 700; text-decoration: none; }
  .btn:hover { border-color: var(--amber); background: var(--amber-soft); text-decoration: none; }
  .btn-primary { background: var(--amber-bright); color: #111827; border-color: var(--amber); box-shadow: 0 8px 22px rgba(245, 158, 11, 0.24); }
  .btn-primary:hover { background: var(--amber); color: #111827; }
  .btn-ghost { border-color: var(--border-strong); background: #FFFFFF; color: var(--heading); }
  footer { margin-top: 36px; padding-top: 18px; font-size: 0.85rem; }
  @media (max-width: 640px) {
    main { padding: 0 16px 40px; }
    .hero { padding: 30px 0 6px; }
    .bundle-offer .btn-link, .buttons button { width: 100%; }
  }
"""


def build_playground_page(settings: Settings) -> str:
    """Render the interactive browser playground under a strict SHA-256 CSP."""
    base = html.escape(settings.public_base_url, quote=True)
    metadata = ENDPOINTS_BY_PATH["/v1/extract-metadata"]
    audit = ENDPOINTS_BY_PATH["/v1/dns-ssl-audit"]
    calls = topup_value_breakdown(HERO_TOPUP_SATS)
    free_calls = settings.free_calls_per_window
    free_hours = round(settings.free_tier_window_seconds / 3600)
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
    else:
        trial_label = "paid"
        initial_status = (
            f"Ready: POST /v1/extract-metadata ({metadata.price_sats} sats, free trial disabled)."
        )
        free_copy = (
            "The free trial is disabled on this deployment. A call that needs payment shows "
            f"the Lightning invoice and a link to the {HERO_TOPUP_SATS:,}-sat prepaid bundle."
        )
    contact_email = html.escape(CONTACT_EMAIL, quote=True)
    contact_mailto = html.escape(CONTACT_MAILTO, quote=True)
    mcp_command = html.escape(MCP_UVX_COMMAND, quote=True)
    api_version = html.escape(str(settings.api_version), quote=True)
    metadata_calls = calls[metadata.mcp_tool]
    audit_calls = calls[audit.mcp_tool]
    if free_calls > 0:
        hero_intro = (
            f"{free_calls} free light calls every {free_hours}h (no signup), then "
            "5–50 sats per successful call, with zero accounts, zero API keys, "
            "zero credit cards and zero monthly subscriptions."
        )
    else:
        hero_intro = (
            "Paid calls cost 5 to 50 sats per successful call, with zero accounts, "
            "zero API keys, zero credit cards and zero monthly subscriptions."
        )
    safe_free_copy = html.escape(free_copy, quote=True)
    safe_initial_status = html.escape(initial_status, quote=True)
    safe_hero_intro = html.escape(hero_intro, quote=True)
    script = (
        _PLAYGROUND_SCRIPT_TEMPLATE.replace("__API_BASE__", _js_literal(settings.public_base_url))
        .replace("__MCP_COMMAND__", _js_literal(MCP_UVX_COMMAND))
        .replace(
            "__PLAYGROUND_UA__",
            _js_literal(f"Mozilla/5.0 (compatible; SatsForge-Playground/{settings.api_version})"),
        )
        .replace("__HERO_SATS__", str(HERO_TOPUP_SATS))
        .replace("__METADATA_CALLS__", str(metadata_calls))
        .replace("__AUDIT_CALLS__", str(audit_calls))
        .replace("__FREE_CALLS__", str(free_calls))
        .replace("__ENDPOINTS__", _js_literal(_endpoint_config()))
    )
    script = script + "\n" + walkthrough_script("/playground")
    walkthrough_html = walkthrough_markup("/playground")
    playground_seo_head = seo_head_html(settings, "/playground")
    tool_links_html = "".join(
        f'<li><a href="{base}/tools/{slug}">{html.escape(TOOL_PAGES[slug]["h1"], quote=True)}</a></li>'
        for slug in TOOL_SLUGS
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{playground_seo_head}
<style>{_PLAYGROUND_CSS}{WALKTHROUGH_CSS}{SEO_CSS}</style>
</head>
<body>
<main>
  {_site_topbar(settings, active="playground")}
  {breadcrumb_html(settings, "/playground")}
  <header class="hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>LIVE • BROWSER PLAYGROUND • NO ACCOUNT OR API KEY</span>
    <h1>Test live web tools <span class="accent">in your browser.</span></h1>
    <p class="lead">Run a real request against the live API in 30 seconds. Pick an endpoint, enter a public URL or domain, and see the JSON response. No account, no API key, no credit card, no monthly subscription and no cookie.</p>
    <p class="hero-sub">{safe_hero_intro}</p>
    <p class="muted small">{safe_free_copy}</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/app">Start direct in /app</a>
      <a class="btn btn-ghost" href="{base}/playground">Probeer gratis voorbeeld</a>
      <a class="btn btn-ghost" href="{base}/pricing">Bekijk prijzen vanaf 5 sats</a>
    </div>
  </header>
  {walkthrough_html}
  <section class="card mbo-card" style="border-color:var(--amber-line)">
    <p class="eyebrow">MBO-uitleg &middot; korte zinnen</p>
    <h2>Zo test je een tool</h2>
    <ol class="steps">
      <li>Kies hieronder een van de twee lichte tools: <strong>Extract Metadata (5 sats)</strong> of <strong>DNS &amp; SSL Audit (15 sats)</strong>.</li>
      <li>Vul een publieke URL of een domein in.</li>
      <li>Klik op <strong>Run live test</strong>. Je ziet direct het JSON-antwoord.</li>
      <li>Krijg je HTTP 402? Dan zie je een Lightning-invoice. Betaal of koop 100 of 500 sats prepaid.</li>
      <li>Wil je de sterkste tools (Security Report, Site Audit, Screenshot/PDF, Reader, PDF naar Markdown, Webhook Box)? Open de <a href="{base}/app">1-klik Web App</a>.</li>
    </ol>
  </section>
  <section class="card">
    <div class="section-head">
      <div>
        <p class="eyebrow">Step 1</p>
        <h2>Pick an endpoint</h2>
      </div>
      <span class="value-chip">5–50 sats per successful call</span>
    </div>
    <div class="endpoints" id="endpoints">
      <button type="button" class="endpoint-btn active" data-endpoint="/v1/extract-metadata" aria-pressed="true">{html.escape(metadata.name, quote=True)} &middot; {metadata.price_sats} sats ({trial_label})</button>
      <button type="button" class="endpoint-btn" data-endpoint="/v1/dns-ssl-audit" aria-pressed="false">{html.escape(audit.name, quote=True)} &middot; {audit.price_sats} sats ({trial_label})</button>
    </div>
    <div class="value-grid" aria-label="Per-call value">
      <div class="value-card">
        <span class="eyebrow">{html.escape(metadata.name, quote=True)}</span>
        <strong>{metadata.price_sats} sats <span class="muted">/ call</span></strong>
        <span class="muted small">Up to {metadata_calls:,} calls per {HERO_TOPUP_SATS:,}-sat bundle</span>
      </div>
      <div class="value-card">
        <span class="eyebrow">{html.escape(audit.name, quote=True)}</span>
        <strong>{audit.price_sats} sats <span class="muted">/ call</span></strong>
        <span class="muted small">Up to {audit_calls:,} calls per {HERO_TOPUP_SATS:,}-sat bundle</span>
      </div>
    </div>
    <label for="pg-input" id="pg-input-label">Public URL</label>
    <input id="pg-input" type="text" value="https://example.com" placeholder="https://example.com" autocomplete="off" spellcheck="false" maxlength="2048">
    <div class="buttons">
      <button type="button" class="primary" id="run-test">Run live test</button>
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
      <p class="muted small">One balance for repeat calls: up to {metadata_calls:,} metadata calls ({metadata.price_sats} sats) or {audit_calls:,} DNS/TLS audits ({audit.price_sats} sats). Valid 12 months after the last activity. No account, no subscription.</p>
      <p><a class="btn-link" id="pg-topup-link" href="{base}/topup">Buy the {HERO_TOPUP_SATS:,}-sat prepaid bundle</a></p>
    </div>
    <div class="invoice-box" id="pg-invoice-wrap" hidden>
      <h3>Or pay for this single call</h3>
      <p class="muted">Single-call Lightning invoice:</p>
      <pre id="pg-invoice"></pre>
      <img id="pg-qr" alt="Lightning invoice QR code" width="220" height="220" hidden>
      <p class="muted" id="pg-payment-status" aria-live="polite"></p>
    </div>
  </section>
  <section class="card">
    <div class="section-head">
      <div>
        <p class="eyebrow">Step 2</p>
        <h2>Copy-paste snippets</h2>
      </div>
    </div>
    <p class="muted" id="pg-snippet-note"></p>
    <h3>curl</h3>
    <p class="muted">Default scripting User-Agents skip the free tier, so this command sends a playground User-Agent. Add <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code> from <a href="{base}/topup">/topup</a> for paid calls.</p>
    <pre id="pg-curl"></pre>
    <h3>MCP configuration (uvx)</h3>
    <p class="muted">Pinned server command: <code>{mcp_command}</code>. Set <code>L402_API_BASE_URL</code> and <code>L402_MCP_AUTHORIZATION</code> for paid calls, or <code>L402_MCP_NWC_URL</code> for automatic Lightning payments.</p>
    <pre id="pg-mcp"></pre>
  </section>
  <section class="card" id="tool-pages">
    <h2>Tool landing pages</h2>
    <p class="muted">Deep dives with examples and FAQs for the most requested web tools.</p>
    <ul>{tool_links_html}</ul>
  </section>
  <section class="card support-card">
    <h2>Support &amp; fair billing</h2>
    <p class="muted">Failed paid calls cost 0 sats. Only HTTP 200 settles. Prepaid credit is valid for 12 months after the last activity.</p>
    <p class="muted support-links"><span>Support and security reports: <a href="{contact_mailto}">{contact_email}</a></span><span><a href="{base}/contact">Contact page</a></span><span><a href="{base}/legal">Fair billing policy</a></span></p>
  </section>
  {_site_footer(settings)}
</main>
<script>{script}</script>
</body>
</html>
"""
