"""Interactive browser playground page for the two free-tier light endpoints."""

from __future__ import annotations

import html
import json

from .catalog import (
    ENDPOINTS_BY_PATH,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    topup_value_breakdown,
)
from .config import Settings
from .page_security import script_sha256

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
      paymentReasonEl.textContent = "The free light calls for your network are used up. This single call needs a Lightning payment, or buy prepaid credit for repeat calls.";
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
    metaEl.textContent = (priceText + "Prepaid credit covers repeat calls with one balance.").trim();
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
        setStatus("HTTP 402: payment required. Buy the " + HERO_SATS.toLocaleString("en-US") + "-sat bundle at /topup for repeat calls.", "err");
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
    script = (
        _PLAYGROUND_SCRIPT_TEMPLATE.replace("__API_BASE__", _js_literal(settings.public_base_url))
        .replace("__MCP_COMMAND__", _js_literal(MCP_UVX_COMMAND))
        .replace(
            "__PLAYGROUND_UA__",
            _js_literal(f"Mozilla/5.0 (compatible; SatsForge-Playground/{settings.api_version})"),
        )
        .replace("__HERO_SATS__", str(HERO_TOPUP_SATS))
        .replace("__FREE_CALLS__", str(free_calls))
        .replace("__ENDPOINTS__", _js_literal(_endpoint_config()))
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Live API playground - L402 Web Tools</title>
<style>
  :root {{ color-scheme: light; }}
  [hidden] {{ display: none !important; }}
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f6f6f4; color: #1b1b1b; line-height: 1.5; }}
  main {{ max-width: 860px; margin: 0 auto; padding: 24px 16px 48px; }}
  h1 {{ font-size: 1.6rem; margin: 0 0 8px; }}
  h2 {{ font-size: 1.15rem; margin: 26px 0 8px; }}
  h3 {{ font-size: 1rem; margin: 16px 0 6px; }}
  p {{ margin: 8px 0; }}
  a {{ color: #0b57d0; }}
  .topnav {{ font-size: 0.9rem; margin-bottom: 14px; }}
  .card {{ background: #fff; border: 1px solid #d9d9d4; border-radius: 8px; padding: 16px; margin-top: 16px; }}
  .endpoints {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 10px 0 14px; }}
  button {{ font: inherit; padding: 10px 14px; border-radius: 6px; border: 1px solid #8a8a84; background: #fff; cursor: pointer; }}
  button:hover {{ border-color: #111; }}
  button.endpoint-btn.active {{ background: #111; color: #fff; border-color: #111; font-weight: 600; }}
  button.primary {{ background: #111; color: #fff; border-color: #111; font-weight: 600; }}
  button:disabled {{ opacity: 0.5; cursor: not-allowed; }}
  .btn-link {{ display: inline-block; padding: 10px 16px; border-radius: 6px; background: #111; color: #fff; text-decoration: none; font-weight: 600; }}
  label {{ display: block; font-weight: 600; margin-top: 8px; }}
  input {{ font: inherit; width: 100%; box-sizing: border-box; padding: 8px; margin-top: 4px; border: 1px solid #8a8a84; border-radius: 6px; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  pre {{ background: #f0f0ec; border: 1px solid #d9d9d4; border-radius: 6px; padding: 10px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font-size: 0.85rem; }}
  #pg-result {{ min-height: 90px; }}
  #pg-qr {{ display: block; width: 220px; max-width: 100%; height: auto; margin: 10px 0; background: #fff; border: 1px solid #d9d9d4; border-radius: 6px; }}
  .muted {{ color: #55554f; font-size: 0.9rem; }}
  .status {{ margin: 10px 0; font-weight: 600; min-height: 1.5em; }}
  .ok {{ color: #0a6b2d; }}
  .err {{ color: #a01818; }}
  .buttons {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0; }}
  footer {{ margin-top: 32px; font-size: 0.85rem; color: #55554f; }}
</style>
</head>
<body>
<main>
  <nav class="topnav"><a href="{base}/">Service index</a> &middot; <a href="{base}/topup">Top up</a> &middot; <a href="{base}/llms.txt">llms.txt</a></nav>
  <h1>Live API playground</h1>
  <p>Run a real request from your browser against the live API. Pick an endpoint, enter a public URL or domain, and press Run. No account, no API key and no cookie.</p>
  <p class="muted">{html.escape(free_copy, quote=True)}</p>
  <section class="card">
    <h2 style="margin-top:0">1. Pick an endpoint</h2>
    <div class="endpoints" id="endpoints">
      <button type="button" class="endpoint-btn active" data-endpoint="/v1/extract-metadata" aria-pressed="true">{html.escape(metadata.name, quote=True)} &middot; {metadata.price_sats} sats ({trial_label})</button>
      <button type="button" class="endpoint-btn" data-endpoint="/v1/dns-ssl-audit" aria-pressed="false">{html.escape(audit.name, quote=True)} &middot; {audit.price_sats} sats ({trial_label})</button>
    </div>
    <label for="pg-input" id="pg-input-label">Public URL</label>
    <input id="pg-input" type="text" value="https://example.com" placeholder="https://example.com" autocomplete="off" spellcheck="false" maxlength="2048">
    <div class="buttons">
      <button type="button" class="primary" id="run-test">Run live test</button>
    </div>
    <p class="muted">Requests send your browser's standard User-Agent, marked with <code>X-Playground-Client: browser</code>, so the free-trial check matches any other browser call.</p>
    <div class="status" id="pg-status" aria-live="polite">{html.escape(initial_status, quote=True)}</div>
    <p class="muted" id="pg-meta"></p>
    <pre id="pg-result">No request sent yet.</pre>
  </section>
  <section class="card" id="payment-box" hidden>
    <h2 style="margin-top:0">Payment required (HTTP 402)</h2>
    <p id="pg-payment-reason"></p>
    <p class="muted">Repeat calls are cheaper on prepaid credit. The {HERO_TOPUP_SATS:,}-sat bundle covers up to {calls['extract_metadata']:,} metadata calls ({metadata.price_sats} sats) or {calls['dns_ssl_audit']:,} DNS/TLS audits ({audit.price_sats} sats).</p>
    <p><a class="btn-link" id="pg-topup-link" href="{base}/topup">Buy the {HERO_TOPUP_SATS:,}-sat prepaid bundle</a></p>
    <div id="pg-invoice-wrap" hidden>
      <p class="muted">Single-call Lightning invoice:</p>
      <pre id="pg-invoice"></pre>
      <img id="pg-qr" alt="Lightning invoice QR code" width="220" height="220" hidden>
      <p class="muted" id="pg-payment-status" aria-live="polite"></p>
    </div>
  </section>
  <section class="card">
    <h2 style="margin-top:0">2. Copy-paste snippets</h2>
    <p class="muted" id="pg-snippet-note"></p>
    <h3>curl</h3>
    <p class="muted">Default scripting User-Agents skip the free tier, so this command sends a playground User-Agent. Add <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code> from <a href="{base}/topup">/topup</a> for paid calls.</p>
    <pre id="pg-curl"></pre>
    <h3>MCP configuration (uvx)</h3>
    <pre id="pg-mcp"></pre>
  </section>
  <p class="muted">Navigation: <a href="{base}/">Service index</a> &middot; <a href="{base}/topup">Top up</a> &middot; <a href="{base}/playground">Playground</a> &middot; <a href="{base}/llms.txt">llms.txt</a> &middot; <a href="{base}/pricing">pricing</a> &middot; <a href="{base}/contact">contact</a></p>
  <footer>No external scripts, fonts or trackers are loaded on this page. API output is rendered as text only.</footer>
</main>
<script>{script}</script>
</body>
</html>
"""
