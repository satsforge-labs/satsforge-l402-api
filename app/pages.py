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


_LANDING_CSS = """
  :root {
    color-scheme: dark;
    --bg: #080c11;
    --bg-soft: #0c131b;
    --surface: #111a24;
    --surface-raised: #162230;
    --border: #223244;
    --border-strong: #31465d;
    --text: #e8eef5;
    --muted: #9db0c4;
    --amber: #f7931a;
    --amber-soft: rgba(247, 147, 26, 0.14);
    --green: #3fb950;
    --radius: 14px;
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0;
    background:
      radial-gradient(circle at 12% -8%, rgba(247, 147, 26, 0.16), transparent 36%),
      radial-gradient(circle at 88% 4%, rgba(63, 185, 80, 0.08), transparent 30%),
      var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--amber); text-decoration: none; }
  a:hover, a:focus-visible { text-decoration: underline; }
  main { width: min(1120px, 100%); margin: 0 auto; padding: 0 22px 56px; }
  .hero { display: flex; flex-direction: column; gap: 22px; padding: 64px 0 40px; }
  .pill {
    display: inline-flex; align-items: center; gap: 9px; width: fit-content;
    padding: 7px 13px; border: 1px solid rgba(247, 147, 26, 0.42); border-radius: 999px;
    background: var(--amber-soft); color: #ffd39d; font-family: var(--mono);
    font-size: 0.76rem; font-weight: 700; letter-spacing: 0.06em;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); box-shadow: 0 0 0 4px rgba(63, 185, 80, 0.16); }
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
  h2 { margin: 0 0 10px; font-size: clamp(1.45rem, 2.7vw, 2.05rem); line-height: 1.15; letter-spacing: -0.02em; }
  h3 { margin: 0 0 8px; font-size: 1.02rem; line-height: 1.3; }
  p { margin: 8px 0; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 14px; margin-top: 16px; }
  .card {
    background: linear-gradient(180deg, var(--surface), var(--bg-soft));
    border: 1px solid var(--border); border-radius: var(--radius); padding: 18px;
  }
  .eyebrow { margin: 0 0 6px; color: var(--amber); font-family: var(--mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.09em; text-transform: uppercase; }
  .metric { margin: 0 0 6px; font-size: 1.45rem; font-weight: 750; letter-spacing: -0.02em; }
  .muted { color: var(--muted); }
  .small { font-size: 0.88rem; }
  code, pre { font-family: var(--mono); }
  code { color: #ffd39d; }
  pre {
    margin: 10px 0 0; padding: 12px 14px; overflow-x: auto;
    background: #05090d; border: 1px solid var(--border); border-radius: 10px;
    font-size: 0.8rem; line-height: 1.55; white-space: pre-wrap; word-break: break-word;
  }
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
  footer {
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 18px;
    margin-top: 48px; padding-top: 20px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 0.86rem;
  }
  @media (max-width: 640px) {
    main { padding: 0 16px 40px; }
    .hero { padding: 40px 0 26px; gap: 18px; }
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
            "call over HTTP 402 and Bitcoin Lightning, with zero-KYC access (no account, no API key, no "
            f"credit card) and {free_calls} free light calls per {free_hours} hours per client network."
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
            "Pay-per-call developer portal and API for web search, sandboxed Chromium rendering, clean "
            "Markdown, metadata extraction and DNS/TLS audits. Fixed pricing is 5-35 sat per successful "
            "paid call, with zero-KYC access, a free tier and prepaid bundles from "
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
        f"{settings.app_name}: L402 Pay-Per-Call Web Search, Rendering & Extraction API",
        quote=True,
    )
    page_description = html.escape(
        "Pay-per-call web tools for AI agents and developers: live web search, JavaScript rendering, "
        "clean Markdown, metadata extraction and DNS/TLS audits for 5-35 sats per call over Bitcoin "
        f"Lightning. {free_calls} free light calls per {free_hours} hours, no account or KYC, instant MCP setup.",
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
  <header class="hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>LIVE • L402 LIGHTNING • NO ACCOUNT OR KYC</span>
    <h1>Pay-per-call web tools for AI agents.</h1>
    <p class="lead">Search the live web, render JavaScript pages in sandboxed Chromium, extract metadata and clean Markdown, and audit DNS/TLS. Fixed prices from 5 to 35 sats per successful call over L402 and Bitcoin Lightning, with a free tier and zero-KYC access.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/topup">Get 5,000 Sats Credit</a>
      <a class="btn btn-ghost" href="{base}/playground">Try Live Playground</a>
    </div>
    <div class="cmd">
      <span class="cmd-label">MCP</span>
      <pre><code>{mcp_command}</code></pre>
    </div>
  </header>

  <section id="pricing">
    <h2>Pricing and endpoints</h2>
    <p class="muted">Fixed prices in sats. Live USD estimates use 1 BTC = ${usd_rate:,.2f}; the revenue goal uses 1 BTC = EUR {rate:,.2f}.</p>
    <div class="grid">
      <article class="card">
        <p class="eyebrow">Free tier</p>
        <p class="metric">{free_calls} free light calls / {free_hours}h</p>
        <p class="muted small">Per client network. Includes metadata, clean Markdown, DNS/TLS audit and web search. JavaScript rendering is always paid.</p>
      </article>
      <article class="card">
        <p class="eyebrow">Recommended prepaid bundle</p>
        <p class="metric">5,000 sats <span class="muted small">approx. {hero_usd}</span></p>
        <p class="muted small">{hero_summary}</p>
        <p class="muted small">Other top-up amounts: {amount_links}.</p>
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
        <h3>Comparison with hosted SaaS tools</h3>
        <ul class="clean">
          <li><span>Account and API key</span><span class="muted">None; pay per call with L402</span></li>
          <li><span>Failed paid calls</span><span class="muted">0 sats charged</span></li>
          <li><span>Monthly minimum</span><span class="muted">EUR 0; prepaid from 100 sats</span></li>
          <li><span>Tracking</span><span class="muted">No cookies, no external scripts</span></li>
        </ul>
      </article>
    </div>
  </section>

  <section id="quickstart">
    <h2>Quickstart</h2>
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
    <span>SatsForge Labs &middot; L402 Web Tools API</span>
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
