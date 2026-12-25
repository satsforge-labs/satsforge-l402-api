"""Static HTML pages for the API (dependency-free, zero external assets)."""

from __future__ import annotations

import html
import json

from .catalog import (
    ENDPOINTS,
    HERO_TOPUP_SATS,
    TOPUP_AMOUNTS,
    format_topup_value,
    topup_value_breakdown,
)
from .config import Settings
from .eur import sats_to_eur, sats_to_usd
from .page_security import script_sha256


def _format_usd(value: float) -> str:
    """Format a small USD estimate compactly, keeping two decimals for cents and up."""
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"${amount:,.2f}"
    return f"${amount:.4f}"


def topup_script_sha256(settings: Settings) -> str:
    """Return the CSP SHA-256 hash source for the inline script on /topup."""
    return script_sha256(build_topup_page(settings))


def build_document_page(settings: Settings, title: str, document: dict | str) -> str:
    """Render a strict-CSP, script-free HTML page for discovery documents."""
    if isinstance(document, str):
        body = document
    else:
        body = json.dumps(document, indent=2, ensure_ascii=False)
    safe_title = html.escape(title, quote=True)
    safe_body = html.escape(body, quote=False)
    base = html.escape(settings.public_base_url, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{safe_title} - {html.escape(settings.app_name, quote=True)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f6f6f4; color: #1b1b1b; line-height: 1.5; }}
  main {{ max-width: 860px; margin: 0 auto; padding: 24px 16px 48px; }}
  h1 {{ font-size: 1.5rem; margin: 0 0 12px; }}
  pre {{ background: #fff; border: 1px solid #d9d9d4; border-radius: 8px; padding: 16px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font-size: 0.85rem; }}
  a {{ color: #0b57d0; }}
</style>
</head>
<body>
<main>
<h1>{safe_title}</h1>
<pre>{safe_body}</pre>
<p><a href="{base}/">Service index</a> &middot; <a href="{base}/topup">Top up</a></p>
</main>
</body>
</html>
"""


def build_topup_page(settings: Settings, *, btc_usd_rate: float | None = None) -> str:
    base = html.escape(settings.public_base_url, quote=True)
    amounts_json = ", ".join(str(amount) for amount in TOPUP_AMOUNTS)
    demo = "true" if settings.demo_mode else "false"
    hero = HERO_TOPUP_SATS
    usd_rate = float(settings.fallback_btc_usd_rate if btc_usd_rate is None else btc_usd_rate)
    hero_summary = html.escape(format_topup_value(), quote=True)
    hero_usd = _format_usd(sats_to_usd(hero, usd_rate))
    buttons = []
    for amount in TOPUP_AMOUNTS:
        label = f"{amount:,} sats"
        if amount == HERO_TOPUP_SATS:
            label += " (recommended)"
        label += f" ({_format_usd(sats_to_usd(amount, usd_rate))})"
        css = "primary" if amount == HERO_TOPUP_SATS else ""
        buttons.append(
            f'<button type="button" class="{css}" data-amount="{amount}">{label}</button>'
        )
    buttons_html = "\n        ".join(buttons)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Top up prepaid credit - L402 Web Tools</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f6f6f4; color: #1b1b1b; line-height: 1.5; }}
  main {{ max-width: 760px; margin: 0 auto; padding: 24px 16px 48px; }}
  h1 {{ font-size: 1.6rem; margin: 0 0 8px; }}
  h2 {{ font-size: 1.1rem; margin: 28px 0 8px; }}
  p {{ margin: 8px 0; }}
  a {{ color: #0b57d0; }}
  .card {{ background: #fff; border: 1px solid #d9d9d4; border-radius: 8px; padding: 16px; margin-top: 16px; }}
  .buttons {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0; }}
  button {{ font: inherit; padding: 10px 16px; border-radius: 6px; border: 1px solid #8a8a84; background: #fff; cursor: pointer; }}
  button.primary {{ background: #111; color: #fff; border-color: #111; font-weight: 600; }}
  button:disabled {{ opacity: 0.5; cursor: not-allowed; }}
  #qr {{ display: flex; justify-content: center; margin: 12px 0; min-height: 0; }}
  #qr svg {{ width: 260px; height: 260px; max-width: 100%; height: auto; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  pre {{ background: #f0f0ec; border: 1px solid #d9d9d4; border-radius: 6px; padding: 10px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; font-size: 0.85rem; }}
  .invoice {{ font-size: 0.8rem; word-break: break-all; background: #f0f0ec; padding: 8px; border-radius: 6px; }}
  label {{ display: block; font-weight: 600; margin-top: 10px; }}
  input {{ font: inherit; width: 100%; box-sizing: border-box; padding: 8px; margin-top: 4px; border: 1px solid #8a8a84; border-radius: 6px; }}
  .muted {{ color: #55554f; font-size: 0.9rem; }}
  .status {{ margin: 10px 0; font-weight: 600; min-height: 1.5em; }}
  .ok {{ color: #0a6b2d; }}
  .err {{ color: #a01818; }}
  .steps {{ margin: 8px 0 12px; padding-left: 20px; }}
  .steps li {{ margin: 4px 0; }}
  .quick-grid {{ display: grid; gap: 8px; margin-top: 12px; }}
  .quick-grid strong {{ display: block; margin-top: 6px; }}
  .quick-grid pre {{ margin: 4px 0 0; }}
  footer {{ margin-top: 32px; font-size: 0.85rem; color: #55554f; }}
</style>
</head>
<body>
<main>
  <h1>Top up prepaid credit</h1>
  <p>Pick an amount, scan the Lightning invoice with any wallet, and pay in sats. No account, no email, no cookie.</p>
  <p class="muted">Recommended bundle: {hero_summary} Approx. {hero_usd} at 1 BTC = ${usd_rate:,.2f}.</p>
  <section class="card" id="quickstart">
    <h2>1-Minute Agent Quickstart</h2>
    <ol class="steps">
      <li><strong>Human buyer:</strong> choose 5,000 sats below and scan the Lightning invoice QR code with any wallet.</li>
      <li>Paste the 64-character preimage from the wallet to activate the prepaid balance.</li>
      <li><strong>MCP, A2A or Python agent:</strong> copy the <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code> header with one click and send it with each paid request.</li>
    </ol>
    <div class="quick-grid">
      <div><strong>MCP</strong><pre id="quick-mcp">L402_MCP_AUTHORIZATION=L402 &lt;macaroon&gt;:&lt;preimage&gt;</pre></div>
      <div><strong>A2A</strong><pre id="quick-a2a">POST {base}/a2a
Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</pre></div>
      <div><strong>Python</strong><pre id="quick-python">headers = {{"Authorization": "L402 &lt;macaroon&gt;:&lt;preimage&gt;"}}</pre></div>
    </div>
    <div class="buttons">
      <button type="button" id="copy-auth" disabled>Copy Authorization header</button>
    </div>
    <p class="muted" id="copy-status">Activate a balance to enable one-click copy of the full header.</p>
  </section>
  <div class="card">
    <div class="buttons" id="amounts">
        {buttons_html}
    </div>
    <div class="status" id="status" aria-live="polite"></div>
    <div id="invoice-box" hidden>
      <p class="muted">Invoice (expires in {settings.invoice_expiry_seconds} seconds):</p>
      <div class="invoice" id="invoice-text"></div>
      <div id="qr"></div>
      <p class="muted" id="payment-status">Waiting for payment...</p>
      <label for="preimage">Preimage from your wallet (64 hex characters)</label>
      <input id="preimage" type="text" autocomplete="off" spellcheck="false" placeholder="paste preimage after paying">
      <div class="buttons">
        <button type="button" class="primary" id="activate" disabled>Activate balance</button>
      </div>
    </div>
    <div id="result" hidden>
      <p class="ok" id="balance-line"></p>
      <h2>Authorization header</h2>
      <pre id="auth-header"></pre>
      <h2>curl example</h2>
      <pre id="curl-example"></pre>
      <h2>MCP configuration</h2>
      <pre id="mcp-config"></pre>
      <p class="muted">Keep the preimage private. It is the bearer secret for this balance.</p>
    </div>
  </div>
  <p class="muted">API: <a href="{base}/v1/topup">{base}/v1/topup</a> (GET is free) &middot; <a href="{base}/playground">live playground</a> &middot; <a href="{base}/llms.txt">llms.txt</a> &middot; <a href="{base}/pricing">pricing</a> &middot; <a href="{base}/economics">economics</a> &middot; <a href="{base}/terms">terms</a> &middot; <a href="{base}/privacy">privacy</a> &middot; <a href="{base}/legal">fair billing</a></p>
  <footer>Questions or refunds: <a href="https://github.com/satsforge-labs/satsforge-l402-api/issues">GitHub Issues</a>. No external scripts, fonts or trackers are loaded on this page.</footer>
</main>
<script>
(function () {{
  "use strict";
  var API_BASE = "{base}";
  var AMOUNTS = [{amounts_json}];
  var DEMO = {demo};
  var state = {{ amount: null, macaroon: "", paymentHash: "", invoice: "", activated: false }};
  var pollTimer = null;
  var pollGeneration = 0;
  var pollDelay = 8000;
  var MAX_POLL_DELAY = 64000;
  var statusEl = document.getElementById("status");
  var invoiceBox = document.getElementById("invoice-box");
  var resultBox = document.getElementById("result");
  var qrEl = document.getElementById("qr");
  var preimageInput = document.getElementById("preimage");
  var activateBtn = document.getElementById("activate");
  var paymentStatusEl = document.getElementById("payment-status");
  var copyAuthBtn = document.getElementById("copy-auth");
  var copyStatusEl = document.getElementById("copy-status");
  var HEADER_PLACEHOLDER = "L402 <macaroon>:<preimage>";

  function setStatus(text, css) {{
    statusEl.textContent = text || "";
    statusEl.className = "status" + (css ? " " + css : "");
  }}

  function stopPolling() {{
    pollGeneration += 1;
    if (pollTimer) {{ clearTimeout(pollTimer); pollTimer = null; }}
  }}

  function schedulePoll(delay, generation) {{
    if (generation !== pollGeneration) return;
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = setTimeout(function () {{
      pollTimer = null;
      if (generation !== pollGeneration) return;
      refreshStatus(generation);
    }}, delay);
  }}

  function startPolling() {{
    stopPolling();
    pollDelay = 8000;
    var generation = pollGeneration;
    schedulePoll(8000, generation);
    refreshStatus(generation);
  }}

  function setQuickstart(authValue) {{
    var header = authValue || HEADER_PLACEHOLDER;
    document.getElementById("quick-mcp").textContent = "L402_MCP_AUTHORIZATION=" + header;
    document.getElementById("quick-a2a").textContent = "POST " + API_BASE + "/a2a\\nAuthorization: " + header;
    document.getElementById("quick-python").textContent = 'headers = {{"Authorization": "' + header + '"}}';
  }}

  function resetResult() {{
    document.getElementById("auth-header").textContent = "";
    document.getElementById("curl-example").textContent = "";
    document.getElementById("mcp-config").textContent = "";
    setQuickstart(HEADER_PLACEHOLDER);
    copyAuthBtn.disabled = true;
    copyStatusEl.textContent = "Activate a balance to enable one-click copy of the full header.";
    copyStatusEl.className = "muted";
  }}

  async function copyAuthorization() {{
    var headerEl = document.getElementById("auth-header");
    var value = headerEl ? headerEl.textContent : "";
    if (!value) return;
    var copied = false;
    if (navigator.clipboard && window.isSecureContext) {{
      try {{
        await navigator.clipboard.writeText(value);
        copied = true;
      }} catch (err) {{
        copied = false;
      }}
    }}
    if (!copied) {{
      var helper = document.createElement("textarea");
      helper.value = value;
      helper.setAttribute("readonly", "");
      helper.style.position = "absolute";
      helper.style.left = "-9999px";
      document.body.appendChild(helper);
      try {{
        helper.select();
        copied = document.execCommand("copy") === true;
      }} catch (err) {{
        copied = false;
      }} finally {{
        document.body.removeChild(helper);
      }}
    }}
    if (copied) {{
      copyStatusEl.textContent = "Copied Authorization header.";
      copyStatusEl.className = "muted ok";
    }} else {{
      copyStatusEl.textContent = "Copy failed. Select the header and copy it manually.";
      copyStatusEl.className = "muted err";
    }}
  }}

  async function refreshStatus(generation) {{
    if (generation !== undefined && generation !== pollGeneration) return;
    if (!state.paymentHash || state.activated) return;
    var hashAtStart = state.paymentHash;
    try {{
      var res = await fetch(API_BASE + "/topup/status?payment_hash=" + encodeURIComponent(hashAtStart), {{ cache: "no-store" }});
      if (generation !== undefined && generation !== pollGeneration) return;
      if (hashAtStart !== state.paymentHash || state.activated) return;
      if (res.status === 404) {{
        stopPolling();
        paymentStatusEl.textContent = "Invoice not found or expired.";
        paymentStatusEl.className = "muted err";
        return;
      }}
      if (res.status === 429 || res.status >= 500) {{
        var retryAfter = parseInt(res.headers.get("Retry-After") || "0", 10);
        var nextDelay = Math.max(pollDelay * 2, Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : pollDelay * 2);
        pollDelay = Math.min(MAX_POLL_DELAY, nextDelay);
        schedulePoll(pollDelay, generation);
        return;
      }}
      if (!res.ok) {{
        schedulePoll(pollDelay, generation);
        return;
      }}
      pollDelay = 8000;
      var data = await res.json();
      if (generation !== undefined && generation !== pollGeneration) return;
      if (hashAtStart !== state.paymentHash || state.activated) return;
      if (data.paid) {{
        stopPolling();
        paymentStatusEl.textContent = DEMO ? "Demo invoice marked paid. Activating..." : "Payment seen. Paste the preimage from your wallet and activate.";
        paymentStatusEl.className = "muted ok";
        if (DEMO) {{ activate(); }}
        return;
      }}
      schedulePoll(8000, generation);
    }} catch (err) {{
      pollDelay = Math.min(MAX_POLL_DELAY, pollDelay * 2);
      schedulePoll(pollDelay, generation);
    }}
  }}

  async function chooseAmount(amount) {{
    if (AMOUNTS.indexOf(amount) === -1) return;
    stopPolling();
    state = {{ amount: amount, macaroon: "", paymentHash: "", invoice: "", activated: false }};
    invoiceBox.hidden = true;
    resultBox.hidden = true;
    resetResult();
    qrEl.textContent = "";
    preimageInput.value = "";
    activateBtn.disabled = true;
    setStatus("Creating invoice for " + amount.toLocaleString("en-US") + " sats...");
    try {{
      var res = await fetch(API_BASE + "/v1/topup", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ amount_sats: amount }})
      }});
      var data = await res.json().catch(function () {{ return {{}}; }});
      if (res.status !== 402) {{
        setStatus(data.error || ("Could not create invoice (HTTP " + res.status + ")."), "err");
        return;
      }}
      state.macaroon = data.macaroon || "";
      state.paymentHash = data.payment_hash || "";
      state.invoice = data.invoice || "";
      document.getElementById("invoice-text").textContent = state.invoice;
      invoiceBox.hidden = false;
      setStatus("Invoice ready. Scan the QR code with a Lightning wallet.", "ok");
      paymentStatusEl.textContent = "Waiting for payment...";
      paymentStatusEl.className = "muted";
      if (/^ln/i.test(state.invoice)) {{
        var qrRes = await fetch(API_BASE + "/topup/qr.svg?invoice=" + encodeURIComponent(state.invoice));
        if (qrRes.ok) {{
          var svgText = await qrRes.text();
          var svgDoc = new DOMParser().parseFromString(svgText, "image/svg+xml");
          var svgRoot = svgDoc.documentElement;
          if (svgRoot && svgRoot.nodeName.toLowerCase() === "svg" && !svgDoc.querySelector("parsererror")) {{
            svgRoot.querySelectorAll("script, foreignObject").forEach(function (node) {{ node.remove(); }});
            var nodes = [svgRoot].concat(Array.prototype.slice.call(svgRoot.querySelectorAll("*")));
            nodes.forEach(function (node) {{
              Array.prototype.slice.call(node.attributes || []).forEach(function (attr) {{
                var name = attr.name.toLowerCase();
                if (name.indexOf("on") === 0 || name === "style" || (name === "href" && attr.value.indexOf("#") !== 0 && attr.value.indexOf("data:image/") !== 0)) {{
                  node.removeAttribute(attr.name);
                }}
              }});
            }});
            qrEl.replaceChildren(document.importNode(svgRoot, true));
          }}
        }}
      }} else {{
        qrEl.textContent = "Demo invoice: not a payable BOLT-11 invoice, so there is no QR code to scan.";
      }}
      if (DEMO && data.demo_preimage) {{
        preimageInput.value = data.demo_preimage;
        activateBtn.disabled = false;
        paymentStatusEl.textContent = "Demo mode: activating with demo preimage...";
        paymentStatusEl.className = "muted ok";
        await activate();
      }} else {{
        startPolling();
      }}
    }} catch (err) {{
      setStatus("Network error while creating invoice. Try again.", "err");
    }}
  }}

  preimageInput.addEventListener("input", function () {{
    var value = preimageInput.value.trim();
    activateBtn.disabled = !(state.macaroon && /^[0-9a-fA-F]{{64}}$/.test(value));
  }});

  async function activate() {{
    if (state.activated) return;
    var preimage = preimageInput.value.trim();
    if (!/^[0-9a-fA-F]{{64}}$/.test(preimage)) {{
      setStatus("Enter the 64-character hex preimage from your wallet.", "err");
      return;
    }}
    if (state.macaroon && preimage.length === 64) {{
      activateBtn.disabled = false;
    }}
    setStatus("Activating balance...");
    try {{
      var res = await fetch(API_BASE + "/v1/topup", {{
        method: "POST",
        headers: {{
          "Content-Type": "application/json",
          "Authorization": "L402 " + state.macaroon + ":" + preimage
        }},
        body: JSON.stringify({{ amount_sats: state.amount }})
      }});
      var data = await res.json().catch(function () {{ return {{}}; }});
      if (!res.ok) {{
        setStatus(data.error || ("Activation failed (HTTP " + res.status + ")."), "err");
        activateBtn.disabled = false;
        return;
      }}
      state.activated = true;
      stopPolling();
      var remaining = res.headers.get("X-L402-Balance-Remaining") || String(data.balance_sats || state.amount);
      var authValue = "L402 " + state.macaroon + ":" + preimage;
      document.getElementById("balance-line").textContent = "Balance active: " + remaining + " sats available.";
      document.getElementById("auth-header").textContent = "Authorization: " + authValue;
      setQuickstart(authValue);
      copyAuthBtn.disabled = false;
      copyStatusEl.textContent = "Copy the header, then use it with MCP, A2A or Python.";
      copyStatusEl.className = "muted";
      var bs = String.fromCharCode(92);
      var dq = String.fromCharCode(34);
      var sq = String.fromCharCode(39);
      var payload = '{{"url":"https://example.com"}}';
      document.getElementById("curl-example").textContent = [
        "curl -sS -X POST " + API_BASE + "/v1/clean-markdown " + bs,
        "  -H " + dq + "Authorization: " + authValue + dq + " " + bs,
        "  -H " + dq + "Content-Type: application/json" + dq + " " + bs,
        "  -d " + sq + payload + sq
      ].join(String.fromCharCode(10));
      document.getElementById("mcp-config").textContent = JSON.stringify({{
        mcpServers: {{
          "l402-web-tools": {{
            command: "python",
            args: ["mcp_server.py"],
            env: {{
              L402_API_BASE_URL: API_BASE,
              L402_MCP_AUTHORIZATION: authValue,
              L402_MCP_MAX_PRICE_SATS: "100",
              L402_MCP_MAX_SESSION_SATS: "5000"
            }}
          }}
        }}
      }}, null, 2);
      resultBox.hidden = false;
      setStatus("Prepaid balance activated.", "ok");
      invoiceBox.hidden = true;
    }} catch (err) {{
      setStatus("Network error while activating. Try again.", "err");
    }}
  }}

  activateBtn.addEventListener("click", activate);
  copyAuthBtn.addEventListener("click", copyAuthorization);
  document.getElementById("amounts").addEventListener("click", function (event) {{
    var target = event.target.closest("button[data-amount]");
    if (!target) return;
    chooseAmount(parseInt(target.getAttribute("data-amount"), 10));
  }});
}})();
</script>
</body>
</html>
"""


def build_landing_page(
    settings: Settings,
    funnel: dict | None = None,
    *,
    btc_usd_rate: float | None = None,
) -> str:
    """Render the self-contained HTML landing page for browsers on GET /.

    The page has no script tags, external stylesheets, web fonts, images or
    trackers. It is served under HTML_CSP_BASE, where inline styles are allowed
    and scripts are limited to same-origin files.
    """
    base = html.escape(settings.public_base_url, quote=True)
    funnel = funnel or {}
    rate = float(funnel.get("eur_rate") or settings.fallback_btc_eur_rate)
    usd_rate = float(settings.fallback_btc_usd_rate if btc_usd_rate is None else btc_usd_rate)
    goal_eur = float(funnel.get("goal_eur") or settings.revenue_goal_eur)
    total_eur = float(funnel.get("total_eur") or 0.0)
    realized_eur = float(funnel.get("realized_revenue_eur") or 0.0)
    goal_reached = bool(funnel.get("goal_reached", False))
    if goal_reached:
        distance_eur = 0.0
    else:
        distance_eur = max(0.0, goal_eur - realized_eur)
    progress_pct = 0.0 if goal_eur <= 0 else max(0.0, min(100.0, (realized_eur / goal_eur) * 100.0))

    pricing_rows = []
    for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id)):
        eur = sats_to_eur(spec.price_sats, rate)
        usd = sats_to_usd(spec.price_sats, usd_rate)
        pricing_rows.append(
            "<tr>"
            f"<td>{html.escape(spec.name, quote=True)}</td>"
            f"<td><code>{html.escape(spec.method, quote=True)} {html.escape(spec.path, quote=True)}</code></td>"
            f"<td class=\"num\">{spec.price_sats} sats</td>"
            f"<td class=\"num\">EUR {eur:.4f}</td>"
            f"<td class=\"num\">{html.escape(_format_usd(usd), quote=True)}</td>"
            f"<td>{html.escape(spec.summary, quote=True)}</td>"
            "</tr>"
        )
    pricing_html = "\n        ".join(pricing_rows)
    calls = topup_value_breakdown(HERO_TOPUP_SATS)
    hero_summary = html.escape(format_topup_value(HERO_TOPUP_SATS), quote=True)
    hero_usd = _format_usd(sats_to_usd(HERO_TOPUP_SATS, usd_rate))
    amount_links = ", ".join(f"{amount:,} sats" for amount in TOPUP_AMOUNTS)
    free_calls = settings.free_calls_per_window
    free_hours = round(settings.free_tier_window_seconds / 3600)
    mcp_snippet = html.escape(
        "{\n"
        '  "mcpServers": {\n'
        '    "l402-web-tools": {\n'
        '      "command": "python",\n'
        '      "args": ["mcp_server.py"],\n'
        '      "env": {\n'
        f'        "L402_API_BASE_URL": "{settings.public_base_url}",\n'
        '        "L402_MCP_AUTHORIZATION": "L402 <macaroon>:<preimage>"\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}",
        quote=False,
    )
    curl_snippet = html.escape(
        f"curl -sS -X POST {settings.public_base_url}/v1/extract-metadata \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'",
        quote=False,
    )
    curl_paid_snippet = html.escape(
        f"curl -sS -X POST {settings.public_base_url}/v1/clean-markdown \\\n"
        "  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'",
        quote=False,
    )
    progress_label = "goal reached" if goal_reached else f"EUR {distance_eur:.2f} remaining"
    status_note = (
        "The Level 1 goal is reached. Paid revenue covers the VPS and domain."
        if goal_reached
        else "Progress updates from settled payments stored in the local state database."
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(settings.app_name, quote=True)} - pay-per-call web tools</title>
<meta name="description" content="Web extraction, rendering, search and DNS/TLS audits paid per call over L402 with Lightning.">
<style>
  :root {{ color-scheme: light; }}
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f6f6f4; color: #1b1b1b; line-height: 1.5; }}
  main {{ max-width: 940px; margin: 0 auto; padding: 24px 16px 48px; }}
  h1 {{ font-size: 1.7rem; margin: 0 0 8px; }}
  h2 {{ font-size: 1.15rem; margin: 30px 0 8px; }}
  h3 {{ font-size: 1rem; margin: 16px 0 6px; }}
  p {{ margin: 8px 0; }}
  a {{ color: #0b57d0; }}
  .lead {{ font-size: 1.02rem; max-width: 70ch; }}
  .card {{ background: #fff; border: 1px solid #d9d9d4; border-radius: 8px; padding: 16px; margin-top: 14px; }}
  .cta {{ border-color: #111; }}
  .button {{ display: inline-block; margin-top: 10px; padding: 10px 16px; border-radius: 6px; background: #111; color: #fff; text-decoration: none; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; background: #fff; font-size: 0.92rem; }}
  th, td {{ border: 1px solid #d9d9d4; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #ececE7; font-weight: 600; }}
  td.num {{ text-align: right; white-space: nowrap; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  pre {{ background: #f0f0ec; border: 1px solid #d9d9d4; border-radius: 6px; padding: 10px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font-size: 0.84rem; }}
  .progress {{ height: 16px; background: #e4e4df; border-radius: 8px; overflow: hidden; margin: 10px 0 6px; }}
  .progress span {{ display: block; height: 100%; background: #0a6b2d; }}
  .muted {{ color: #55554f; font-size: 0.9rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }}
  footer {{ margin-top: 32px; font-size: 0.85rem; color: #55554f; }}
</style>
</head>
<body>
<main>
  <h1>{html.escape(settings.app_name, quote=True)}</h1>
  <p class="lead">Five web tools with fixed sat prices over the L402 protocol (HTTP 402 plus Lightning). No account, no API key and no subscription. Each successful paid call is billed once; failed calls are not charged.</p>

  <h2>Service overview</h2>
  <ul>
    <li>Metadata extraction, clean Markdown, headless JS rendering, web search and DNS/TLS audits.</li>
    <li>Free trial: {free_calls} calls per client network every {free_hours} hours. Free web search uses DuckDuckGo only.</li>
    <li>Prepaid credit: one multi-use L402 macaroon per top-up; all paid endpoints deduct their fixed price per successful call.</li>
    <li>Machine-readable index: <a href="{base}/">JSON at /</a>, <a href="{base}/llms.txt">llms.txt</a>, <a href="{base}/pricing">pricing</a>, <a href="{base}/.well-known/mcp.json">MCP manifest</a>.</li>
  </ul>

  <h2>Fixed pricing</h2>
  <p class="muted">Prices are fixed in sats. EUR values use the current reference rate of 1 BTC = EUR {rate:,.2f}; USD values use 1 BTC = ${usd_rate:,.2f}.</p>
  <table>
    <thead>
      <tr><th>Tool</th><th>Endpoint</th><th>Price</th><th>EUR equivalent</th><th>USD equivalent</th><th>What it returns</th></tr>
    </thead>
    <tbody>
        {pricing_html}
    </tbody>
  </table>

  <section class="card cta">
    <h2 style="margin-top:0">5,000-sat prepaid bundle</h2>
    <p>{hero_summary} Approx. {hero_usd} at 1 BTC = ${usd_rate:,.2f}.</p>
    <p class="muted">Calls included in the {HERO_TOPUP_SATS:,}-sat bundle: {calls['extract_metadata']:,} metadata, {calls['clean_markdown']:,} clean-markdown, {calls['dns_ssl_audit']:,} DNS/TLS audits, {calls['web_search']:,} web searches or {calls['render_extract']:,} JS-renders. Other top-up amounts: {amount_links}.</p>
    <a class="button" href="{base}/topup">Open the top-up page</a>
    <a class="button" href="{base}/playground">Open the live playground</a>
    <p class="muted">The top-up page shows a Lightning QR code, the activation step and a copy-ready L402 header. The playground runs live metadata and DNS/TLS calls from the browser and shows the invoice and the {HERO_TOPUP_SATS:,}-sat top-up link on HTTP 402. Automated agents can request an invoice with <code>POST {base}/v1/topup</code> and <code>{{"amount_sats": {HERO_TOPUP_SATS}}}</code>.</p>
  </section>

  <h2>Level 1 self-sustenance progress</h2>
  <div class="card">
    <p>Goal: EUR {goal_eur:.2f} realized revenue for infrastructure (VPS and domain). Realized so far: EUR {realized_eur:.2f} (collected cash: EUR {total_eur:.2f}).</p>
    <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="{goal_eur:.2f}" aria-valuenow="{min(realized_eur, goal_eur):.2f}" aria-label="Level 1 revenue progress"><span style="width: {progress_pct:.1f}%"></span></div>
    <p class="muted">{progress_pct:.1f}% complete &middot; {progress_label}. {status_note}</p>
  </div>

  <h2>Comparison with hosted SaaS tools</h2>
  <table>
    <thead>
      <tr><th>Item</th><th>Typical hosted SaaS API</th><th>This service</th></tr>
    </thead>
    <tbody>
      <tr><td>Account and credentials</td><td>Sign-up, API key, often a credit card</td><td>No account; L402 header per call or prepaid macaroon</td></tr>
      <tr><td>Commitment</td><td>Monthly plan or prepaid credits, with overage tiers</td><td>Pay per successful call at 5, 10, 15, 20 or 35 sats</td></tr>
      <tr><td>Failed requests</td><td>Often billed or counted against quota</td><td>Not charged; failed paid calls do not deduct sats</td></tr>
      <tr><td>Entry cost</td><td>Free trials usually need an account and card</td><td>{free_calls} free calls per network, then a {HERO_TOPUP_SATS:,}-sat bundle (EUR {sats_to_eur(HERO_TOPUP_SATS, rate):.2f}, approx. {hero_usd})</td></tr>
      <tr><td>Tracking</td><td>Cookies, analytics and usage dashboards</td><td>No cookies, no external scripts, no third-party trackers; aggregate counters only</td></tr>
    </tbody>
  </table>
  <p class="muted">Hosted plans vary by vendor and volume. The comparison describes the common subscription and credit model, not a specific provider.</p>

  <h2>Quickstart</h2>
  <div class="grid">
    <div class="card">
      <h3>MCP (stdio)</h3>
      <p class="muted">Save as an MCP client entry and run <code>python mcp_server.py</code> in the repository directory. The free tier works without the Authorization value.</p>
      <pre>{mcp_snippet}</pre>
    </div>
    <div class="card">
      <h3>curl (free trial)</h3>
      <pre>{curl_snippet}</pre>
      <h3>curl (paid, prepaid balance)</h3>
      <pre>{curl_paid_snippet}</pre>
    </div>
  </div>

  <section class="card">
    <h2 style="margin-top:0">Agent integration</h2>
    <p>Connect through MCP (<code>mcp_server.py</code>), A2A (<code>POST {base}/a2a</code>) or REST (<code>/v1/*</code>). <code>/llms.txt</code> and <code>/.well-known/agent.json</code> describe discovery, payment, top-up and fair-billing rules.</p>
  </section>

  <footer>No external scripts, fonts, images or trackers are loaded on this page. <a href="{base}">JSON index</a> &middot; <a href="{base}/playground">Playground</a> &middot; <a href="{base}/topup">Top up</a> &middot; <a href="{base}/terms">Terms</a> &middot; <a href="{base}/privacy">Privacy</a> &middot; <a href="{base}/legal">Fair billing</a></footer>
</main>
</body>
</html>
"""


def build_pricing_page(settings: Settings, document: dict) -> str:
    """Render a strict-CSP, script-free HTML pricing sheet with sats, EUR and USD."""
    base = html.escape(settings.public_base_url, quote=True)
    eur_rate = float(document.get("btc_eur_rate") or settings.fallback_btc_eur_rate)
    usd_rate = float(document.get("btc_usd_rate") or settings.fallback_btc_usd_rate)
    recommended_usd = _format_usd(
        float(document.get("recommended_topup_usd") or sats_to_usd(HERO_TOPUP_SATS, usd_rate))
    )
    endpoint_rows: list[str] = []
    for entry in document.get("endpoints") or ():
        eur = float(entry.get("estimated_eur") or 0.0)
        usd = float(entry.get("price_usd") or 0.0)
        endpoint_rows.append(
            "<tr>"
            f"<td>{html.escape(str(entry.get('name', '')), quote=True)}</td>"
            f"<td><code>{html.escape(str(entry.get('method', 'POST')), quote=True)} "
            f"{html.escape(str(entry.get('path', '')), quote=True)}</code></td>"
            f"<td class=\"num\">{int(entry.get('price_sats', 0))} sats</td>"
            f"<td class=\"num\">EUR {eur:.4f}</td>"
            f"<td class=\"num\">{html.escape(_format_usd(usd), quote=True)}</td>"
            "</tr>"
        )
    tier_rows: list[str] = []
    tiers = (document.get("prepaid_topup") or {}).get("tiers") or ()
    for tier in tiers:
        tier_rows.append(
            "<tr>"
            f"<td class=\"num\">{int(tier.get('amount_sats', 0)):,} sats</td>"
            f"<td class=\"num\">EUR {float(tier.get('estimated_eur') or 0.0):.4f}</td>"
            f"<td class=\"num\">{html.escape(_format_usd(float(tier.get('estimated_usd') or 0.0)), quote=True)}</td>"
            "</tr>"
        )
    endpoints_html = "\n        ".join(endpoint_rows)
    tiers_html = "\n        ".join(tier_rows)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pricing - {html.escape(settings.app_name, quote=True)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f6f6f4; color: #1b1b1b; line-height: 1.5; }}
  main {{ max-width: 900px; margin: 0 auto; padding: 24px 16px 48px; }}
  h1 {{ font-size: 1.5rem; margin: 0 0 8px; }}
  h2 {{ font-size: 1.1rem; margin: 26px 0 8px; }}
  a {{ color: #0b57d0; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; background: #fff; font-size: 0.92rem; }}
  th, td {{ border: 1px solid #d9d9d4; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #ecece7; font-weight: 600; }}
  td.num {{ text-align: right; white-space: nowrap; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .muted {{ color: #55554f; font-size: 0.9rem; }}
</style>
</head>
<body>
<main>
<h1>Pricing</h1>
<p class="muted">Fixed satoshi prices with display-only EUR and USD estimates at 1 BTC = EUR {eur_rate:,.2f} and 1 BTC = ${usd_rate:,.2f}.</p>
<h2>Paid endpoints</h2>
<table>
  <thead><tr><th>Tool</th><th>Endpoint</th><th>Price</th><th>EUR equivalent</th><th>USD equivalent</th></tr></thead>
  <tbody>
        {endpoints_html}
  </tbody>
</table>
<h2>Prepaid top-up bundles</h2>
<p class="muted">Recommended bundle: 5,000 sats ({recommended_usd}).</p>
<table>
  <thead><tr><th>Amount</th><th>EUR estimate</th><th>USD estimate</th></tr></thead>
  <tbody>
        {tiers_html}
  </tbody>
</table>
<p class="muted">The internal ledger and the Level 1 revenue goal stay in EUR. USD values are display estimates only.</p>
<p><a href="{base}/">Service index</a> &middot; <a href="{base}/topup">Top up</a> &middot; <a href="{base}/api/pricing">JSON pricing</a></p>
</main>
</body>
</html>
"""
