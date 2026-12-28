"""Self-contained /topup page builder (strict CSP, hashed inline blocks)."""

from __future__ import annotations

import json

from .catalog import (
    CONTACT_EMAIL,
    CONTACT_MAILTO,
    CONTACT_URL,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    TOPUP_AMOUNTS,
    format_topup_value,
    topup_credited_sats,
    topup_value_breakdown,
)
from .config import Settings
from .eur import sats_to_usd
from .page_security import script_sha256
from .seo import faq_html
from .web_ui import cta_row, esc, page_shell


def _format_usd(value: float) -> str:
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"${amount:,.2f}"
    return f"${amount:.4f}"


def topup_script_sha256(settings: Settings) -> str:
    """Return the CSP SHA-256 hash source for the inline script on /topup."""
    return script_sha256(build_topup_page(settings))


def _topup_script(js_base: str, amounts_json: str, demo: str) -> str:
    return f"""

(function () {{
  "use strict";
  var API_BASE = {js_base};
  var AMOUNTS = [{amounts_json}];
  var DEMO = {demo};
  var state = {{ amount: null, macaroon: "", paymentHash: "", invoice: "", activated: false }};
  var authEpoch = 0;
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
  var KEY_STORAGE = "satsforge_l402_key";
  var BALANCE_STORAGE = "satsforge_l402_balance";
  var saldoEl = document.getElementById("saldo");

  function getStoredKey() {{
    try {{
      var value = window.localStorage.getItem(KEY_STORAGE);
      return value && value.indexOf(":") > 0 ? value : "";
    }} catch (err) {{ return ""; }}
  }}

  function renderSaldo(balance) {{
    if (!saldoEl) return;
    if (balance !== null && balance !== undefined && balance !== "") {{
      saldoEl.textContent = "Saldo: " + String(balance) + " sats";
    }} else if (getStoredKey()) {{
      saldoEl.textContent = "Saldo: onbekend";
    }} else {{
      saldoEl.textContent = "Saldo: geen saldo";
    }}
  }}

  function storeKey(macaroon, preimage, balance) {{
    try {{
      window.localStorage.setItem(KEY_STORAGE, macaroon + ":" + preimage);
      window.localStorage.setItem(BALANCE_STORAGE, String(balance));
    }} catch (err) {{}}
  }}

  async function copyValue(value) {{
    var copied = false;
    if (navigator.clipboard && window.isSecureContext) {{
      try {{ await navigator.clipboard.writeText(value); copied = true; }} catch (err) {{ copied = false; }}
    }}
    if (!copied) {{
      var helper = document.createElement("textarea");
      helper.value = value;
      helper.setAttribute("readonly", "");
      helper.className = "visually-hidden";
      document.body.appendChild(helper);
      try {{ helper.select(); copied = document.execCommand("copy") === true; }} catch (err) {{ copied = false; }} finally {{ document.body.removeChild(helper); }}
    }}
    return copied;
  }}

  async function clearLocalBalance() {{
    authEpoch += 1;
    stopPolling();
    state = {{ amount: null, macaroon: "", paymentHash: "", invoice: "", activated: false }};
    try {{
      window.localStorage.removeItem(KEY_STORAGE);
      window.localStorage.removeItem(BALANCE_STORAGE);
    }} catch (err) {{}}
    invoiceBox.hidden = true;
    resultBox.hidden = true;
    qrEl.textContent = "";
    var invoiceTextEl = document.getElementById("invoice-text");
    if (invoiceTextEl) invoiceTextEl.textContent = "";
    preimageInput.value = "";
    activateBtn.disabled = true;
    paymentStatusEl.textContent = "";
    paymentStatusEl.className = "muted";
    resetResult();
    renderSaldo(null);
    copyStatusEl.textContent = "Lokaal saldo gewist.";
    copyStatusEl.className = "muted";
    setStatus("Lokaal saldo gewist. De sleutel en tijdelijke betaalgegevens zijn uit deze browser verwijderd.", "ok");
  }}

  async function copyStoredKey() {{
    var key = getStoredKey();
    if (!key) {{ setStatus("Er is nog geen sleutel. Activeer eerst een top-up.", "err"); return; }}
    var ok = await copyValue("L402 " + key);
    setStatus(ok ? "Sleutel gekopieerd (L402 macaroon:preimage)." : "Kopieren mislukt. Selecteer de sleutel handmatig.", ok ? "ok" : "err");
  }}

  function downloadStoredKey() {{
    var key = getStoredKey();
    if (!key) {{ setStatus("Er is nog geen sleutel. Activeer eerst een top-up.", "err"); return; }}
    var blob = new Blob(["L402 " + key + "\\n"], {{ type: "text/plain;charset=utf-8" }});
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = "satsforge-l402-key.txt";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function () {{ URL.revokeObjectURL(url); }}, 2000);
    setStatus("Sleutel gedownload. Bewaar het bestand veilig.", "ok");
  }}

  async function initSaldo() {{
    var key = getStoredKey();
    var epoch = authEpoch;
    var stored = null;
    try {{ stored = window.localStorage.getItem(BALANCE_STORAGE); }} catch (err) {{ stored = null; }}
    if (stored !== null && stored !== "" && !isNaN(Number(stored))) {{ renderSaldo(Number(stored)); }} else {{ renderSaldo(null); }}
    if (!key) return;
    try {{
      var res = await fetch(API_BASE + "/v1/prepaid/balance", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json", "Authorization": "L402 " + key }},
        body: "{{}}"
      }});
      if (epoch !== authEpoch || getStoredKey() !== key) return;
      if (res.ok) {{
        var data = await res.json().catch(function () {{ return {{}}; }});
        if (epoch !== authEpoch || getStoredKey() !== key) return;
        var balance = Number(data.balance_sats);
        if (isFinite(balance)) {{ renderSaldo(balance); try {{ window.localStorage.setItem(BALANCE_STORAGE, String(balance)); }} catch (err) {{}} }}
      }}
    }} catch (err) {{}}
  }}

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
    var quickCurl = document.getElementById("quick-curl");
    if (quickCurl) {{
      var bs = String.fromCharCode(92);
      var dq = String.fromCharCode(34);
      var sq = String.fromCharCode(39);
      quickCurl.textContent = [
        "curl -sS -X POST " + API_BASE + "/v1/clean-markdown " + bs,
        "  -H " + dq + "Authorization: " + header + dq + " " + bs,
        "  -H " + dq + "Content-Type: application/json" + dq + " " + bs,
        "  -d " + sq + '{{"url":"https://example.com"}}' + sq
      ].join(String.fromCharCode(10));
    }}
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
      helper.className = "visually-hidden";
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
    var epoch = authEpoch;
    var generation = pollGeneration;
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
      if (epoch !== authEpoch || generation !== pollGeneration) return;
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
          if (epoch !== authEpoch || generation !== pollGeneration) return;
          if (qrRes.ok) {{
            var svgText = await qrRes.text();
            if (epoch !== authEpoch || generation !== pollGeneration) return;
            var svgDoc = new DOMParser().parseFromString(svgText, "image/svg+xml");
          var svgRoot = svgDoc.documentElement;
          if (svgRoot && svgRoot.nodeName.toLowerCase() === "svg" && !svgDoc.querySelector("parsererror")) {{
            svgRoot.querySelectorAll("script, foreignObject, iframe, object, embed, use, image").forEach(function (node) {{ node.remove(); }});
            var nodes = [svgRoot].concat(Array.prototype.slice.call(svgRoot.querySelectorAll("*")));
            nodes.forEach(function (node) {{
              Array.prototype.slice.call(node.attributes || []).forEach(function (attr) {{
                var name = attr.name.toLowerCase();
                if (name.indexOf("on") === 0 || name === "style" || name === "src" || name === "href" || name.slice(-5) === ":href") {{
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
    var epoch = authEpoch;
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
      if (epoch !== authEpoch || !state.macaroon) return;
      if (!res.ok) {{
        setStatus(data.error || ("Activation failed (HTTP " + res.status + ")."), "err");
        activateBtn.disabled = false;
        return;
      }}
      state.activated = true;
      stopPolling();
      var remaining = res.headers.get("X-L402-Balance-Remaining") || String(data.balance_sats || state.amount);
      var authValue = "L402 " + state.macaroon + ":" + preimage;
      storeKey(state.macaroon, preimage, remaining);
      renderSaldo(remaining);
      document.getElementById("balance-line").textContent = "Balance active: " + remaining + " sats available.";
      document.getElementById("auth-header").textContent = "Authorization: " + authValue;
      setQuickstart(authValue);
      copyAuthBtn.disabled = false;
      copyStatusEl.textContent = "Copy the header, then use it with MCP, A2A, Python or curl.";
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

  async function payWithWebln() {{
    if (!state.invoice) {{ setStatus("Maak eerst een invoice.", "err"); return; }}
    if (!window.webln) {{ setStatus("WebLN is niet beschikbaar in deze browser. Kopieer de invoice en betaal met je wallet.", "err"); return; }}
    try {{
      var epoch = authEpoch;
      await window.webln.enable();
      var result = await window.webln.sendPayment(state.invoice);
      if (epoch !== authEpoch || !state.macaroon) return;
      if (result && result.preimage) {{
        preimageInput.value = String(result.preimage);
        activateBtn.disabled = false;
        paymentStatusEl.textContent = "WebLN betaling gelukt. Saldo wordt geactiveerd...";
        paymentStatusEl.className = "muted ok";
        await activate();
      }} else {{
        setStatus("WebLN gaf geen preimage terug. Vul de preimage handmatig in.", "err");
      }}
    }} catch (err) {{
      setStatus("WebLN-betaling geannuleerd of mislukt.", "err");
    }}
  }}

  activateBtn.addEventListener("click", activate);
  copyAuthBtn.addEventListener("click", copyAuthorization);
  var clearBtn = document.getElementById("clear-balance");
  if (clearBtn) clearBtn.addEventListener("click", clearLocalBalance);
  var copyKeyBtn = document.getElementById("copy-key");
  if (copyKeyBtn) copyKeyBtn.addEventListener("click", copyStoredKey);
  var downloadKeyBtn = document.getElementById("download-key");
  if (downloadKeyBtn) downloadKeyBtn.addEventListener("click", downloadStoredKey);
  var weblnBtn = document.getElementById("webln-pay");
  if (weblnBtn) weblnBtn.addEventListener("click", payWithWebln);
  initSaldo();
  document.getElementById("amounts").addEventListener("click", function (event) {{
    var target = event.target.closest("button[data-amount]");
    if (!target) return;
    chooseAmount(parseInt(target.getAttribute("data-amount"), 10));
  }});
}})();"""


def build_topup_page(settings: Settings, *, btc_usd_rate: float | None = None) -> str:
    """Render the strict-CSP /topup workspace with Lightning checkout and QR."""
    base = esc(settings.public_base_url)
    js_base = (
        json.dumps(settings.public_base_url, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    amounts_json = ", ".join(str(amount) for amount in TOPUP_AMOUNTS)
    demo = "true" if settings.demo_mode else "false"
    hero = HERO_TOPUP_SATS
    usd_rate = float(settings.fallback_btc_usd_rate if btc_usd_rate is None else btc_usd_rate)
    hero_summary = esc("Recommended bundle: " + format_topup_value())
    hero_usd = _format_usd(sats_to_usd(hero, usd_rate))
    mcp_command = esc(MCP_UVX_COMMAND)
    contact_email = esc(CONTACT_EMAIL)
    contact_mailto = esc(CONTACT_MAILTO)
    contact_url = esc(CONTACT_URL)
    quick_curl = esc(
        f"curl -sS -X POST {settings.public_base_url}/v1/clean-markdown \\\n"
        '  -H "Authorization: L402 <macaroon>:<preimage>" \\\n'
        '  -H "Content-Type: application/json" \\\n'
        "  -d '{\"url\":\"https://example.com\"}'"
    )
    buttons = []
    for amount in (100, 500, HERO_TOPUP_SATS):
        if amount == 100:
            label = "100 sats (quick start)"
        elif amount == 500:
            label = f"500 sats &rarr; {topup_credited_sats(500)} sats (+5% bonus)"
        else:
            label = f"5,000 sats &rarr; {topup_credited_sats(5000):,} sats (+10% bonus)"
        label += f" ({_format_usd(sats_to_usd(amount, usd_rate))})"
        css = "primary" if amount == 500 else ""
        buttons.append(
            f'<button type="button" class="{css}" data-amount="{amount}">{label}</button>'
        )
    buttons_html = "\n        ".join(buttons)
    calls = topup_value_breakdown(HERO_TOPUP_SATS)
    bundle_stats = (
        (calls.get("extract_metadata", 0), "metadata calls"),
        (calls.get("clean_markdown", 0), "clean-markdown"),
        (calls.get("dns_ssl_audit", 0), "DNS audits"),
        (calls.get("web_search", 0), "searches"),
        (calls.get("render_extract", 0), "JS renders"),
    )
    bundle_stats_html = "".join(
        f'<div class="bundle-stat"><strong>{count:,}</strong><span>{esc(label)}</span></div>'
        for count, label in bundle_stats
    )
    topup_faq_html = faq_html(settings, "/topup")
    body = f'''<div class="saldo-wrap" aria-label="Local balance">
    <span id="saldo" aria-live="polite">Saldo: geen saldo</span>
    <button type="button" class="btn btn-small" id="clear-balance">Clear Local Balance</button>
    <button type="button" class="btn btn-small" id="copy-key">Copy key</button>
    <button type="button" class="btn btn-small" id="download-key">Download key</button>
  </div>
  <header class="surface-dark hero" id="topup-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>LIGHTNING CHECKOUT &bull; ZERO KYC &bull; NO ACCOUNT OR EMAIL</span>
    <h1>Top up <span class="accent">prepaid credit</span> in sats.</h1>
    <p class="lead">Pick an amount, scan the Lightning invoice with any wallet, and pay in sats. No account, no email, no cookie. One payment covers repeat agent calls with no subscription.</p>
    <div class="dark-panel">
      <p><strong>Top-up bonus:</strong> 500 sats gives <strong>525 sats (+5%)</strong> and 5,000 sats gives <strong>5,500 sats (+10%)</strong>. One payment, 12 months of credit, zero KYC, and failed calls cost 0 sats.</p>
    </div>
    <div class="bonus-strip">
      <span><strong>Top-up bonus</strong></span>
      <span>500 sats <span class="bonus-emerald">&rarr; 525 sats (+5%)</span></span>
      <span>5,000 sats <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span></span>
      <span>100 sats &rarr; 100 sats</span>
    </div>
    {cta_row(str(settings.public_base_url).rstrip("/"))}
  </header>
  <section class="card plain-card" id="plain-language-guide">
    <p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>
    <h2>Zo werkt sats kopen</h2>
    <ol class="steps">
      <li>Kies <strong>100 sats</strong> of <strong>500 sats</strong> voor een snelle start. 5.000 sats is het beste voordeel.</li>
      <li>Scan de QR-code met je Lightning-wallet of klik op <strong>Betaal met WebLN</strong>.</li>
      <li>De pagina vult je preimage in. Klik op <strong>Activeer saldo</strong>.</li>
      <li>Je sleutel wordt lokaal bewaard als <code>macaroon:preimage</code>. Gebruik hem in de Web App of met de API.</li>
    </ol>
  </section>
  <section class="card bundle-card" id="recommended-bundle" aria-labelledby="bundle-title">
    <div class="bundle-head">
      <div>
        <span class="recommended-tag">Recommended</span>
        <p class="eyebrow">One balance for every tool</p>
        <h2 id="bundle-title">5,000-sat Recommended Bundle</h2>
      </div>
      <div class="bundle-price">
        <strong>{hero:,} sats</strong>
        <span class="muted small">Approx. {hero_usd} at 1 BTC = ${usd_rate:,.2f}</span>
      </div>
    </div>
    <p class="muted"><strong>1,000 metadata calls / 500 clean-markdown / 333 DNS audits / 250 searches / 142 JS renders</strong></p>
    <p class="muted">{hero_summary}</p>
    <div class="bundle-stats" aria-label="5,000-sat bundle value breakdown">
      {bundle_stats_html}
    </div>
    <div class="trust-row">
      <span class="trust-chip">Valid 12 months after the last activity</span>
      <span class="trust-chip">Zero KYC</span>
      <span class="trust-chip">No account or email</span>
      <span class="trust-chip">Failed calls cost 0 sats</span>
      <span class="trust-chip">Only HTTP 200 settles</span>
    </div>
  </section>
  <div class="checkout-grid">
    <section class="card checkout-card" aria-labelledby="amounts-title">
      <div class="section-head">
        <div>
          <p class="eyebrow">Step 1 &bull; Amount</p>
          <h2 id="amounts-title">Choose your top-up</h2>
        </div>
        <span class="trust-chip">100 / 500 / 5,000 sats</span>
      </div>
      <div class="buttons" id="amounts" role="group" aria-label="Top-up amount">
        {buttons_html}
      </div>
      <div class="status" id="status" aria-live="polite"></div>
      <div id="invoice-box" class="invoice-box" hidden>
        <p class="eyebrow">Lightning invoice</p>
        <h3>Scan the QR code or copy the invoice</h3>
        <p class="muted">Invoice (expires in {settings.invoice_expiry_seconds} seconds):</p>
        <div class="invoice" id="invoice-text"></div>
        <div id="qr"></div>
        <p class="muted" id="payment-status" aria-live="polite">Waiting for payment...</p>
        <div class="activate-box">
          <p class="eyebrow">Activate prepaid balance</p>
          <label for="preimage">Preimage from your wallet (64 hex characters)</label>
          <input id="preimage" type="text" autocomplete="off" spellcheck="false" placeholder="paste preimage after paying">
          <div class="buttons">
            <button type="button" class="btn btn-primary" id="activate" disabled>Activate balance</button>
            <button type="button" class="btn btn-secondary" id="webln-pay">Pay with WebLN</button>
          </div>
          <p class="muted small">After activation this page stores your key locally in the browser (localStorage as macaroon:preimage). Use "Clear Local Balance" to remove it.</p>
        </div>
      </div>
      <div id="result" hidden>
        <p class="ok" id="balance-line"></p>
        <h3>Authorization header</h3>
        <p class="muted small">One-click copy for MCP, A2A, Python or curl. Keep the preimage private; it is the bearer secret for this balance.</p>
        <pre id="auth-header"></pre>
        <h3>curl example</h3>
        <pre id="curl-example"></pre>
        <h3>MCP configuration</h3>
        <pre id="mcp-config"></pre>
      </div>
    </section>
    <section class="card quickstart-card" id="quickstart">
      <div class="section-head">
        <div>
          <p class="eyebrow">Step 2 &bull; Agent quickstart</p>
          <h2>1-Minute Agent Quickstart</h2>
        </div>
      </div>
      <ol class="steps">
        <li><strong>Human buyer:</strong> choose 100 or 500 sats for a quick start (5,000 sats is best value) and scan the Lightning invoice QR code with any wallet, or pay with WebLN.</li>
        <li>Paste the 64-character preimage from the wallet (or let WebLN fill it) to activate the prepaid balance.</li>
        <li><strong>MCP, A2A or Python agent:</strong> copy the <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code> header with one click and send it with each paid request.</li>
      </ol>
      <div class="quick-grid">
        <div class="snippet-box">
          <div class="snippet-head"><strong>MCP</strong><span class="trust-chip">@v1.2.0</span></div>
          <pre id="quick-mcp">L402_MCP_AUTHORIZATION=L402 &lt;macaroon&gt;:&lt;preimage&gt;</pre>
          <p class="muted small">Pinned server: <code>{mcp_command}</code></p>
        </div>
        <div class="snippet-box">
          <div class="snippet-head"><strong>A2A</strong><span class="trust-chip">JSON-RPC 2.0</span></div>
          <pre id="quick-a2a">POST {base}/a2a
Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</pre>
        </div>
        <div class="snippet-box">
          <div class="snippet-head"><strong>Python</strong><span class="trust-chip">requests / httpx</span></div>
          <pre id="quick-python">headers = {{"Authorization": "L402 &lt;macaroon&gt;:&lt;preimage&gt;"}}</pre>
        </div>
        <div class="snippet-box">
          <div class="snippet-head"><strong>curl</strong><span class="trust-chip">HTTP 402 / L402</span></div>
          <pre id="quick-curl">{quick_curl}</pre>
        </div>
      </div>
      <div class="copy-box">
        <p class="eyebrow">One-click copy</p>
        <h3>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</h3>
        <div class="buttons">
          <button type="button" class="btn btn-primary" id="copy-auth" disabled>Copy Authorization header</button>
        </div>
        <p class="muted" id="copy-status">Activate a balance to enable one-click copy of the full header.</p>
      </div>
    </section>
  </div>
  <section class="card support-card">
    <div class="section-head">
      <div>
        <p class="eyebrow">Support &amp; fair billing</p>
        <h2>Questions or refunds?</h2>
      </div>
    </div>
    <p class="muted">Failed paid calls cost 0 sats. Only HTTP 200 settles. Prepaid credit is valid for 12 months after the last activity.</p>
    <p class="muted">Questions or refunds: <a href="{contact_mailto}">{contact_email}</a> or <a href="{contact_url}">GitHub Issues</a>. No external scripts, fonts or trackers are loaded on this page.</p>
    <p class="resources"><a href="{base}/v1/topup">{base}/v1/topup</a> (GET is free) <a href="{base}/pricing">pricing</a> <a href="{base}/terms">terms</a> <a href="{base}/privacy">privacy</a> <a href="{base}/legal">fair billing</a> <a href="{base}/llms.txt">llms.txt</a></p>
  </section>
  <p class="muted small">API: <a href="{base}/v1/topup">{base}/v1/topup</a> (GET is free). Same-sats prepaid credit works with MCP, A2A, Python and plain HTTP 402 clients.</p>
  {topup_faq_html}
  '''
    script = _topup_script(js_base, amounts_json, demo)
    return page_shell(
        settings,
        path="/topup",
        title="Top up prepaid credit - L402 Web Tools",
        body=body,
        scripts=script,
    )
