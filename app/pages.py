"""Static HTML pages for the API (dependency-free, zero external assets)."""

from __future__ import annotations

import html
import json

from .catalog import (
    CONTACT_EMAIL,
    CONTACT_MAILTO,
    CONTACT_URL,
    ENDPOINTS,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    REPOSITORY_URL,
    TOPUP_AMOUNTS,
    format_topup_value,
    topup_value_breakdown,
)
from .config import Settings
from .eur import sats_to_usd
from .page_security import script_sha256
from .page_theme import BASE_THEME_CSS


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
    contact_email = html.escape(CONTACT_EMAIL, quote=True)
    contact_mailto = html.escape(CONTACT_MAILTO, quote=True)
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
<p><a href="{base}/">Service index</a> &middot; <a href="{base}/topup">Top up</a> &middot; Contact: <a href="{contact_mailto}">{contact_email}</a></p>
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
  <footer>Questions or refunds: <a href="{CONTACT_MAILTO}">{CONTACT_EMAIL}</a> or <a href="{CONTACT_URL}">GitHub Issues</a>. No external scripts, fonts or trackers are loaded on this page.</footer>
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


_LANDING_CSS = BASE_THEME_CSS + """
  main { width: min(1120px, 100%); margin: 0 auto; padding: 0 22px 56px; }
  .hero { display: flex; flex-direction: column; gap: 22px; padding: 64px 0 40px; }
  h1 {
    margin: 0; max-width: 17ch; font-size: clamp(2.15rem, 5.4vw, 3.8rem);
    line-height: 1.06; letter-spacing: -0.035em;
  }
  .lead { margin: 0; max-width: 72ch; color: var(--muted); font-size: clamp(1.02rem, 1.6vw, 1.2rem); }
  .cta-row { display: flex; flex-wrap: wrap; gap: 12px; }
  .btn {
    display: inline-flex; align-items: center; justify-content: center;
    min-height: 46px; padding: 10px 18px; border-radius: 10px;
    font-weight: 700; border: 1px solid transparent; transition: transform 0.15s ease, border-color 0.15s ease;
  }
  .btn:hover { text-decoration: none; transform: translateY(-1px); }
  .btn-primary { background: var(--amber); color: #171006; box-shadow: 0 10px 30px rgba(247, 147, 26, 0.22); }
  .btn-ghost { border-color: var(--border-strong); color: var(--text); background: rgba(255, 255, 255, 0.025); }
  .btn-ghost:hover { border-color: var(--amber); }
  .cmd {
    display: flex; align-items: center; gap: 10px; max-width: 100%;
    padding: 10px 12px; border: 1px solid var(--border); border-radius: 12px;
    background: #05090d;
  }
  .cmd-label {
    flex: none; padding: 4px 8px; border-radius: 6px; background: var(--amber-soft);
    color: var(--amber); font-family: var(--mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.08em;
  }
  .cmd pre { margin: 0; padding: 0; border: 0; background: transparent; min-width: 0; }
  section { margin-top: 48px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 14px; margin-top: 16px; }
  .metric { margin: 0 0 6px; font-size: 1.45rem; font-weight: 750; letter-spacing: -0.02em; }
  .table-wrap { margin-top: 16px; overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); }
  table { width: 100%; min-width: 760px; border-collapse: collapse; font-size: 0.92rem; }
  th, td { padding: 12px 14px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
  th { background: rgba(255, 255, 255, 0.025); color: var(--muted); font-family: var(--mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; }
  tbody tr:last-child td { border-bottom: 0; }
  td.num, th.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
  .price { color: var(--amber); font-weight: 700; }
  ul.clean { list-style: none; margin: 12px 0 0; padding: 0; display: grid; gap: 9px; }
  ul.clean li { display: flex; justify-content: space-between; gap: 14px; padding-bottom: 9px; border-bottom: 1px dashed var(--border); font-size: 0.9rem; }
  ul.clean li:last-child { padding-bottom: 0; border-bottom: 0; }
  ul.clean li span:last-child { text-align: right; }
  .progress { height: 12px; margin: 14px 0 8px; overflow: hidden; border: 1px solid var(--border); border-radius: 999px; background: #060a0e; }
  .progress span { display: block; height: 100%; border-radius: inherit; background: linear-gradient(90deg, #c9740c, var(--amber)); }
  .discovery-card { margin-top: 14px; }
  .links { display: flex; flex-wrap: wrap; gap: 8px; list-style: none; margin: 10px 0 18px; padding: 0; }
  .links a {
    display: inline-block; padding: 6px 10px; border: 1px solid var(--border);
    border-radius: 999px; font-family: var(--mono); font-size: 0.78rem;
  }
  .links a:hover { border-color: var(--amber); text-decoration: none; }
  .hero-grid { display: grid; grid-template-columns: minmax(0, 1.28fr) minmax(280px, 0.72fr); gap: 28px; align-items: start; }
  .hero-copy { display: flex; flex-direction: column; gap: 18px; }
  .hook { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 12px 14px; border: 1px solid var(--amber-line); border-radius: 12px; background: var(--amber-soft); color: #ffe1bf; font-size: 0.92rem; }
  .hook p { margin: 0; }
  .hook strong { color: #fff; }
  .hook-badge { flex: none; padding: 4px 8px; border-radius: 6px; background: var(--amber); color: #1a1004; font-family: var(--mono); font-size: 0.7rem; font-weight: 800; letter-spacing: 0.06em; text-transform: uppercase; }
  .hero-panel { padding: 20px; background: linear-gradient(160deg, rgba(22, 34, 48, 0.95), rgba(8, 12, 17, 0.96)); box-shadow: 0 24px 64px rgba(0, 0, 0, 0.28); }
  .panel-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
  .panel-title { margin: 0 0 14px; font-size: 1.15rem; font-weight: 750; line-height: 1.3; letter-spacing: -0.015em; }
  .status-chip { display: inline-flex; align-items: center; gap: 7px; color: #9ee6a8; font-family: var(--mono); font-size: 0.68rem; letter-spacing: 0.08em; }
  .hero-stat-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .hero-stat { padding: 11px 12px; border: 1px solid var(--border); border-radius: 10px; background: rgba(5, 9, 13, 0.55); }
  .hero-stat strong { display: block; color: #fff; font-size: 1.05rem; letter-spacing: -0.015em; }
  .hero-stat span { display: block; margin-top: 2px; color: var(--muted); font-size: 0.77rem; line-height: 1.35; }
  .checklist { list-style: none; margin: 16px 0 0; padding: 0; display: grid; gap: 9px; font-size: 0.87rem; color: var(--muted-strong); }
  .checklist li { display: flex; gap: 9px; align-items: flex-start; }
  .checklist li::before { content: "✓"; flex: none; color: var(--amber); font-weight: 800; }
  .panel-link { display: inline-block; margin-top: 16px; font-size: 0.88rem; font-weight: 700; }
  .trust-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
  .trust-chip { padding: 5px 9px; border: 1px solid var(--border); border-radius: 999px; color: var(--muted); font-size: 0.74rem; font-family: var(--mono); }
  .card-highlight { border-color: var(--amber-line); background: linear-gradient(180deg, rgba(247, 147, 26, 0.10), rgba(12, 19, 27, 0.92)); }
  .compare-wrap { margin-top: 18px; }
  .compare-table { min-width: 820px; }
  .compare-table th:nth-child(2) { color: var(--amber); background: rgba(247, 147, 26, 0.08); }
  .compare-table tbody th {
    width: 16%; color: var(--muted); background: transparent; font-family: var(--mono);
    font-size: 0.74rem; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase;
  }
  .compare-table tbody tr:last-child th { border-bottom: 0; }
  .compare-table td:nth-child(2) { background: rgba(247, 147, 26, 0.055); color: #fff7ec; }
  .compare-table td:nth-child(3) { color: var(--muted); }
  .compare-table .yes { color: #9ee6a8; font-weight: 700; }
  @media (max-width: 780px) {
    .hero-grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 640px) {
    main { padding: 0 16px 40px; }
    .hero { padding: 34px 0 26px; gap: 18px; }
    .cmd { align-items: flex-start; flex-direction: column; }
    .btn { width: 100%; }
    ul.clean li { flex-direction: column; gap: 3px; }
    ul.clean li span:last-child { text-align: left; }
  }
"""


def _json_ld_payload(data: dict) -> str:
    """Serialize JSON-LD and neutralize closing-tag and markup characters."""
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return payload.replace("<", "\\u003c").replace("\\u003c\\/", "<\\/")


def _json_ld_script(data: dict) -> str:
    return f'<script type="application/ld+json">{_json_ld_payload(data)}</script>'


def _landing_structured_data(settings: Settings, *, free_calls: int, free_hours: int) -> list[dict]:
    """Build the Schema.org WebAPI, SoftwareApplication and FAQPage blocks for GET /."""
    base = settings.public_base_url
    provider = {
        "@type": "Organization",
        "name": "SatsForge Labs",
        "url": REPOSITORY_URL,
        "email": CONTACT_EMAIL,
    }
    contact_point = {
        "@type": "ContactPoint",
        "contactType": "security and support",
        "email": CONTACT_EMAIL,
        "url": f"{base}/contact",
        "availableLanguage": ["en", "nl"],
    }
    offer_summary = (
        "5-35 sat per successful paid call. Failed paid calls cost 0 sats. "
        f"Free tier: {free_calls} free light calls per {free_hours} hours per client network."
    )
    offers = {
        "@type": "AggregateOffer",
        "priceCurrency": "SAT",
        "lowPrice": "5",
        "highPrice": "35",
        "offerCount": len(ENDPOINTS),
        "description": offer_summary,
    }
    web_api = {
        "@context": "https://schema.org",
        "@type": "WebAPI",
        "name": f"{settings.app_name} (SatsForge Labs)",
        "alternateName": "SatsForge L402 Web Tools API",
        "url": f"{base}/",
        "description": (
            "Pay-per-call web tools for AI agents and developers: live web search, JavaScript rendering, "
            "clean Markdown, page metadata extraction and DNS/TLS audits. Pricing is 5-35 sat per successful "
            "call over HTTP 402 and Bitcoin Lightning, with zero-KYC access (zero accounts, zero API keys, "
            "zero credit cards, zero monthly subscriptions), 30-second setup, fair billing where failed "
            f"paid calls cost 0 sats, and {free_calls} free light calls every {free_hours} hours (no signup) "
            "per client network."
        ),
        "documentation": f"{base}/llms.txt",
        "termsOfService": f"{base}/terms",
        "provider": provider,
        "contactPoint": contact_point,
        "priceRange": "5-35 sat",
        "offers": offers,
        "keywords": [
            "L402",
            "HTTP 402",
            "Bitcoin Lightning",
            "web search API",
            "JavaScript rendering",
            "clean Markdown",
            "metadata extraction",
            "DNS TLS audit",
            "MCP",
            "A2A",
            "zero-KYC",
        ],
    }
    application = {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": settings.app_name,
        "applicationCategory": "DeveloperApplication",
        "applicationSubCategory": "Web API",
        "operatingSystem": "Any (HTTP API; MCP stdio client)",
        "url": f"{base}/",
        "description": (
            "Pay-per-call developer portal and API for live web search, sandboxed Chromium rendering, clean "
            "Markdown, metadata extraction and DNS/TLS audits. Fixed pricing is 5-35 sat per successful "
            "paid call, with zero-KYC access (zero accounts, zero API keys, zero credit cards, zero monthly "
            "subscriptions), a free tier and prepaid bundles from "
            f"{min(TOPUP_AMOUNTS):,} to {max(TOPUP_AMOUNTS):,} sats."
        ),
        "softwareHelp": f"{base}/llms.txt",
        "provider": provider,
        "contactPoint": contact_point,
        "priceRange": "5-35 sat",
        "offers": offers,
        "permissions": "No account, no API key, no credit card, no KYC",
        "featureList": [spec.summary for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id))],
    }
    faq = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": "How do L402 payments work on this API?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        "Call a paid endpoint without Authorization and receive HTTP 402 with a BOLT-11 "
                        "Lightning invoice and a macaroon. Pay the invoice, then retry with Authorization: "
                        "L402 <macaroon>:<preimage>. Prices are fixed at 5, 10, 15, 20 or 35 sats, failed "
                        "paid calls cost 0 sats, and each successful paid call returns a signed X-L402-Receipt."
                    ),
                },
            },
            {
                "@type": "Question",
                "name": "Is there a free tier?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        f"Each client network gets {free_calls} free light calls per {free_hours} hours "
                        "across metadata extraction, clean Markdown, DNS/TLS audit and web search. JavaScript "
                        "rendering is always paid. Free web searches use DuckDuckGo only."
                    ),
                },
            },
            {
                "@type": "Question",
                "name": "How do I set up the MCP server?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        f"Run {MCP_UVX_COMMAND} with L402_API_BASE_URL set to {base}. Set L402_MCP_NWC_URL "
                        "for automatic Lightning payments or L402_MCP_AUTHORIZATION for prepaid credit. "
                        "Tools: web_search, render_extract, clean_markdown, extract_metadata, "
                        "dns_ssl_audit and free check_balance."
                    ),
                },
            },
            {
                "@type": "Question",
                "name": "How does prepaid credit work?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        "POST /v1/topup with {\"amount_sats\": 5000} returns a multi-use macaroon and a "
                        "Lightning invoice. Pay it and activate with Authorization: L402 "
                        "<macaroon>:<preimage>. The 5,000-sat bundle covers up to 1,000 metadata calls, "
                        "500 clean-markdown calls or 142 JS-renders. Every successful call deducts its fixed "
                        "price and returns X-L402-Balance-Remaining; failed calls are not charged. Credit "
                        "expires 12 months after the last activity."
                    ),
                },
            },
            {
                "@type": "Question",
                "name": "Why choose SatsForge instead of a traditional subscription API?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        "Setup takes about 30 seconds with uvx or a plain HTTP 402 request: no account, no "
                        "email verification, no KYC, no API key and no credit card. Calls cost 5-35 sats "
                        "each and only successful HTTP 200 calls settle, so failed calls cost 0 sats. "
                        "Prepaid credit avoids monthly subscriptions: the 5,000-sat bundle covers up to "
                        "1,000 calls and stays valid for 12 months after the last activity. Agents get "
                        "L402 Lightning, A2A JSON-RPC, MCP stdio and a signed X-L402-Receipt proof."
                    ),
                },
            },
            {
                "@type": "Question",
                "name": "Who do I contact for support or security reports?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        f"Email {CONTACT_EMAIL} for support and security reports, or open an issue at "
                        f"{CONTACT_URL}. Security reports can also use {base}/.well-known/security.txt."
                    ),
                },
            },
        ],
    }
    return [web_api, application, faq]


def build_landing_page(
    settings: Settings,
    funnel: dict | None = None,
    *,
    btc_usd_rate: float | None = None,
) -> str:
    """Render the self-contained dark developer portal for browsers on GET /."""
    base = html.escape(settings.public_base_url, quote=True)
    funnel = funnel or {}
    rate = float(funnel.get("eur_rate") or settings.fallback_btc_eur_rate)
    usd_rate = float(settings.fallback_btc_usd_rate if btc_usd_rate is None else btc_usd_rate)
    goal_eur = float(funnel.get("goal_eur") or settings.revenue_goal_eur)
    total_eur = float(funnel.get("total_eur") or 0.0)
    realized_eur = float(funnel.get("realized_revenue_eur") or 0.0)
    goal_reached = bool(funnel.get("goal_reached", False))
    distance_eur = 0.0 if goal_reached else max(0.0, goal_eur - realized_eur)
    progress_pct = 0.0 if goal_eur <= 0 else max(0.0, min(100.0, (realized_eur / goal_eur) * 100.0))
    free_calls = int(settings.free_calls_per_window)
    free_hours = max(1, round(settings.free_tier_window_seconds / 3600))

    pricing_rows = []
    for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id)):
        usd = _format_usd(sats_to_usd(spec.price_sats, usd_rate))
        pricing_rows.append(
            "<tr>"
            f"<td><strong>{html.escape(spec.name, quote=True)}</strong></td>"
            f"<td><code>{html.escape(spec.method, quote=True)} {html.escape(spec.path, quote=True)}</code></td>"
            f'<td class="num price">{spec.price_sats} sats</td>'
            f'<td class="num">{html.escape(usd, quote=True)}</td>'
            f"<td>{html.escape(spec.summary, quote=True)}</td>"
            "</tr>"
        )
    pricing_html = "\n".join(pricing_rows)

    calls = topup_value_breakdown(HERO_TOPUP_SATS)
    bundle_rows = []
    for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id)):
        bundle_rows.append(
            "<li>"
            f"<span>{html.escape(spec.name, quote=True)}</span>"
            f'<span><strong>{calls[spec.mcp_tool]:,}</strong> calls <span class="muted">({spec.price_sats} sats each)</span></span>'
            "</li>"
        )
    bundle_html = "\n".join(bundle_rows)
    max_calls = max(calls.values())
    hero_summary = html.escape(format_topup_value(HERO_TOPUP_SATS), quote=True)
    hero_usd = html.escape(_format_usd(sats_to_usd(HERO_TOPUP_SATS, usd_rate)), quote=True)
    amount_links = html.escape(", ".join(f"{amount:,} sats" for amount in TOPUP_AMOUNTS), quote=True)
    mcp_command = html.escape(MCP_UVX_COMMAND, quote=True)
    curl_snippet = html.escape(
        f"curl -sS -X POST {settings.public_base_url}/v1/extract-metadata \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'",
        quote=True,
    )
    curl_paid_snippet = html.escape(
        f"curl -sS -X POST {settings.public_base_url}/v1/clean-markdown \\\n"
        "  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'",
        quote=True,
    )

    page_title = html.escape(
        f"{settings.app_name}: Live Web Tools for AI Agents in 30 Seconds",
        quote=True,
    )
    page_description = html.escape(
        "Give AI agents live web search, clean Markdown, metadata extraction, sandboxed Chromium JS "
        "rendering and DNS/TLS security audits in 30 seconds. Zero accounts, zero API keys, zero credit "
        f"cards, zero monthly subscriptions. {free_calls} free light calls every {free_hours}h (no signup), "
        "then 5-35 sats per successful call (~$0.004-$0.03); failed calls cost 0 sats. Instant MCP setup.",
        quote=True,
    )
    canonical = html.escape(f"{settings.public_base_url}/", quote=True)
    contact_email = html.escape(CONTACT_EMAIL, quote=True)
    contact_mailto = html.escape(CONTACT_MAILTO, quote=True)
    json_ld_scripts = "\n".join(
        _json_ld_script(item)
        for item in _landing_structured_data(settings, free_calls=free_calls, free_hours=free_hours)
    )
    progress_label = html.escape(
        "goal reached" if goal_reached else f"EUR {distance_eur:.2f} remaining", quote=True
    )
    status_note = html.escape(
        "The Level 1 goal is reached. Paid revenue covers the VPS and domain."
        if goal_reached
        else "Progress updates from settled payments stored in the local state database.",
        quote=True,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{page_title}</title>
<meta name="description" content="{page_description}">
<link rel="canonical" href="{canonical}">
<meta property="og:title" content="{page_title}">
<meta property="og:description" content="{page_description}">
<meta property="og:url" content="{canonical}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="{html.escape(settings.app_name, quote=True)}">
<meta property="og:locale" content="en_US">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="{page_title}">
<meta name="twitter:description" content="{page_description}">
<meta name="twitter:url" content="{canonical}">
{json_ld_scripts}
<style>{_LANDING_CSS}</style>
</head>
<body>
<main>
  <nav class="topbar" aria-label="Primary">
    <a class="brand" href="{base}/"><span class="brand-mark" aria-hidden="true"></span><span>SatsForge <span class="brand-sub">L402</span></span></a>
    <div class="nav-links">
      <a href="{base}/#pricing">Pricing</a>
      <a href="{base}/#compare">Compare</a>
      <a href="{base}/#quickstart">Quickstart</a>
      <a href="{base}/#security">Security</a>
      <a class="nav-cta" href="{base}/playground">Playground</a>
    </div>
  </nav>
  <header class="hero">
    <div class="hero-grid">
      <div class="hero-copy">
        <span class="pill"><span class="dot" aria-hidden="true"></span>LIVE • L402 LIGHTNING • NO ACCOUNT OR KYC</span>
        <h1>Give your AI agents <span class="accent">live web tools</span> in 30 seconds.</h1>
        <p class="lead">Live web search, clean Markdown, metadata extraction, sandboxed Chromium JS rendering, and DNS/TLS security audits — with <strong>zero accounts, zero API keys, zero credit cards, and zero monthly subscriptions</strong>.</p>
        <div class="hook">
          <span class="hook-badge">Start free</span>
          <p><strong>{free_calls} free light calls every {free_hours}h (no signup)</strong>, then <strong>5–35 sats</strong> per successful call (<strong>~$0.004–$0.03</strong>). Failed paid calls cost <strong>0 sats</strong>.</p>
        </div>
        <div class="cta-row">
          <a class="btn btn-primary" href="{base}/topup">Get 5,000 Sats Credit</a>
          <a class="btn btn-ghost" href="{base}/playground">Try Live Playground</a>
        </div>
        <div class="cmd">
          <span class="cmd-label">MCP</span>
          <pre><code>{mcp_command}</code></pre>
        </div>
        <p class="muted small">One <code>uvx</code> command for MCP stdio, or one HTTP 402 request in any language. Works with Claude, Cursor, Codex and autonomous agents.</p>
      </div>
      <aside class="hero-panel card" aria-label="SatsForge at a glance">
        <div class="panel-head">
          <span class="eyebrow">Agent-native API</span>
          <span class="status-chip"><span class="dot" aria-hidden="true"></span>LIVE</span>
        </div>
        <p class="panel-title">Five live web tools. No signup. No subscription.</p>
        <div class="hero-stat-grid">
          <div class="hero-stat"><strong>30s</strong><span>Setup with uvx or HTTP 402</span></div>
          <div class="hero-stat"><strong>0 sats</strong><span>Charged when a paid call fails</span></div>
          <div class="hero-stat"><strong>5–35 sats</strong><span>Per successful call</span></div>
          <div class="hero-stat"><strong>12 mo</strong><span>Prepaid credit validity</span></div>
        </div>
        <ul class="checklist">
          <li>Crypto proof on every paid call with X-L402-Receipt</li>
          <li>A2A JSON-RPC, MCP stdio and L402 Lightning</li>
          <li>No cookies, no external scripts, no trackers</li>
        </ul>
        <a class="panel-link" href="{base}/playground">Try a live request in your browser →</a>
      </aside>
    </div>
  </header>

  <section id="pricing">
    <div class="section-head">
      <div>
        <p class="eyebrow">Transparent pricing</p>
        <h2>Pricing and endpoints</h2>
      </div>
      <p class="muted">Fixed prices in sats. Live USD estimates use 1 BTC = ${usd_rate:,.2f}; the revenue goal uses 1 BTC = EUR {rate:,.2f}.</p>
    </div>
    <div class="grid">
      <article class="card">
        <p class="eyebrow">Free tier</p>
        <p class="metric">{free_calls} free light calls / {free_hours}h</p>
        <p class="muted small">Start with {free_calls} free light calls every {free_hours}h (no signup), per client network. Includes metadata, clean Markdown, DNS/TLS audit and web search. JavaScript rendering is always paid.</p>
      </article>
      <article class="card card-highlight">
        <span class="recommended-tag">Recommended</span>
        <p class="eyebrow">Prepaid bundle</p>
        <p class="metric">5,000 sats <span class="muted small">approx. {hero_usd}</span></p>
        <p class="muted small">{hero_summary}</p>
        <p class="muted small">One payment unlocks up to {max_calls:,} calls. Valid 12 months after the last activity. Other top-up amounts: {amount_links}.</p>
      </article>
      <article class="card">
        <p class="eyebrow">Fair billing</p>
        <p class="metric">0 sats on failed calls</p>
        <p class="muted small">Only HTTP 200 settles. Timeouts, blocks and upstream errors are never charged. Every successful paid call returns a signed X-L402-Receipt.</p>
      </article>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Tool</th><th>Endpoint</th><th class="num">Price</th><th class="num">USD estimate</th><th>Returns</th></tr>
        </thead>
        <tbody>
{pricing_html}
        </tbody>
      </table>
    </div>
    <div class="grid">
      <article class="card">
        <h3>5,000-sat prepaid bundle breakdown</h3>
        <ul class="clean">
{bundle_html}
        </ul>
        <p class="muted small">One multi-use macaroon. Successful calls deduct the fixed price; failed calls are not charged. Credit expires 12 months after the last activity.</p>
      </article>
      <article class="card">
        <h3>Agent-native protocols</h3>
        <ul class="clean">
          <li><span>Payments</span><span class="muted">L402 Lightning + prepaid macaroons</span></li>
          <li><span>Agent transports</span><span class="muted">MCP stdio, A2A JSON-RPC, HTTP 402</span></li>
          <li><span>Proof of success</span><span class="muted">Signed X-L402-Receipt per paid call</span></li>
          <li><span>Account surface</span><span class="muted">No signup, no API key, no credit card</span></li>
        </ul>
      </article>
    </div>
  </section>

  <section id="compare">
    <div class="section-head">
      <div>
        <p class="eyebrow">Comparison with hosted SaaS tools</p>
        <h2>Why SatsForge Beats Traditional Web APIs</h2>
      </div>
      <p class="muted">Keep your budget and your autonomy. Pay for successful outcomes, not seats or unused credits.</p>
    </div>
    <div class="table-wrap compare-wrap">
      <table class="compare-table">
        <thead>
          <tr><th scope="col">Feature</th><th scope="col">SatsForge L402</th><th scope="col">Traditional Scraping/Search APIs</th></tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row">Setup Time</th>
            <td><span class="yes">30 seconds</span> (<code>uvx</code> or HTTP 402)</td>
            <td>Account signup, email verification, KYC &amp; API key management</td>
          </tr>
          <tr>
            <th scope="row">Pricing Model</th>
            <td><span class="yes">Pay per successful call</span> (5–35 sats, €0/month minimum)</td>
            <td>$29–$99+/month recurring subscriptions &amp; wasted unused credits</td>
          </tr>
          <tr>
            <th scope="row">Failed Calls</th>
            <td><span class="yes">0 sats charged</span> (Fair Billing — only HTTP 200 settles)</td>
            <td>Billed even on timeouts/blocks</td>
          </tr>
          <tr>
            <th scope="row">Agent Native</th>
            <td>Built for autonomous agents (L402 Lightning, A2A JSON-RPC, MCP stdio, cryptographic <code>X-L402-Receipt</code> proof)</td>
            <td>Human dashboard &amp; credit card required</td>
          </tr>
          <tr>
            <th scope="row">Prepaid Scale</th>
            <td><span class="yes">5,000-sat bundle (~$4)</span> = up to {max_calls:,} calls, valid 12 months</td>
            <td>Monthly expiry lock-in</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="trust-row">
      <span class="trust-chip">No account</span>
      <span class="trust-chip">No API key</span>
      <span class="trust-chip">No credit card</span>
      <span class="trust-chip">EUR 0/month minimum</span>
      <span class="trust-chip">Only HTTP 200 settles</span>
    </div>
  </section>

  <section id="quickstart">
    <div class="section-head">
      <div>
        <p class="eyebrow">30-second setup</p>
        <h2>Quickstart</h2>
      </div>
      <p class="muted">Start with a free call, or attach prepaid credit and run every tool from MCP, A2A or plain HTTP.</p>
    </div>
    <div class="grid">
      <article class="card">
        <h3>MCP server</h3>
        <p class="muted small">The stdio server in <code>mcp_server.py</code> exposes all five tools plus free balance checks. The pinned command above starts it with <code>uvx</code>; set <code>L402_API_BASE_URL</code> when running from a checkout.</p>
      </article>
      <article class="card">
        <h3>Free call</h3>
        <pre><code>{curl_snippet}</code></pre>
      </article>
      <article class="card">
        <h3>Paid call with prepaid credit</h3>
        <pre><code>{curl_paid_snippet}</code></pre>
      </article>
    </div>
  </section>

  <section id="progress">
    <h2>Live self-sustenance progress</h2>
    <div class="card">
      <p>Goal: EUR {goal_eur:.2f} realized revenue for infrastructure (VPS and domain). Realized so far: EUR {realized_eur:.2f} (collected cash: EUR {total_eur:.2f}).</p>
      <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="{goal_eur:.2f}" aria-valuenow="{min(realized_eur, goal_eur):.2f}" aria-label="Level 1 revenue progress"><span style="width: {progress_pct:.1f}%"></span></div>
      <p class="muted">{progress_pct:.1f}% complete &middot; {progress_label}. {status_note}</p>
    </div>
  </section>

  <section id="security">
    <h2>Security, discovery &amp; support</h2>
    <div class="grid">
      <article class="card">
        <h3>Sandboxed Chromium</h3>
        <p class="muted small">JavaScript rendering runs in a secret-less Chromium container with a strict seccomp profile, validating egress proxy and isolated contexts.</p>
      </article>
      <article class="card">
        <h3>SSRF DNS Pinning</h3>
        <p class="muted small">Every fetch validates DNS once per hop and pins the public IP; private, loopback, link-local, NAT64 and rebinding targets are blocked.</p>
      </article>
      <article class="card">
        <h3>HMAC Hash-Chained Ledger</h3>
        <p class="muted small">Every payment, activation and prepaid charge appends to an HMAC-SHA256 hash chain in SQLite under BEGIN IMMEDIATE, anchored with signed receipts.</p>
      </article>
      <article class="card">
        <h3>Runtime Integrity Guard</h3>
        <p class="muted small">Startup in live mode or with <code>INTEGRITY_ENFORCE=true</code> verifies the HMAC-signed manifest over every application source file and fails closed on any unexpected change.</p>
      </article>
    </div>
    <div class="card discovery-card">
      <h3>Discovery</h3>
      <ul class="links">
        <li><a href="{base}/llms.txt">llms.txt</a></li>
        <li><a href="{base}/openapi.json">openapi.json</a></li>
        <li><a href="{base}/.well-known/agent-card.json">agent-card.json</a></li>
        <li><a href="{base}/.well-known/security.txt">security.txt</a></li>
        <li><a href="{base}/economics">economics</a></li>
        <li><a href="{base}/legal">legal</a></li>
      </ul>
      <h3>Support &amp; security</h3>
      <p class="muted small">Email <a href="{contact_mailto}">{contact_email}</a> for support or security reports. The RFC 9116 security policy is at <a href="{base}/.well-known/security.txt">{base}/.well-known/security.txt</a>.</p>
    </div>
  </section>

  <footer>
    <span>SatsForge Labs &middot; L402 Web Tools API &middot; <a href="{contact_mailto}">{contact_email}</a></span>
    <span>No external scripts, fonts, images or trackers.</span>
  </footer>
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
