"""Central design system, layout shell and safe quickstart components for SatFetch HTML.

All public HTML pages share this module.  Colors are paired explicitly:
dark surfaces use light text, light surfaces use dark text.  Server-side values
must always pass through :func:`esc` before they enter HTML.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
from typing import Any

from .catalog import (
    CONTACT_EMAIL,
    CONTACT_MAILTO,
    ENDPOINTS,
    EXPIRY_POLICY,
    FIAT_DISCLAIMER,
    HERO_TOPUP_SATS,
    REPOSITORY_URL,
    TOPUP_AMOUNTS,
    topup_credited_sats,
    topup_value_breakdown,
)
from .config import Settings
from .seo import (
    SEO_ROUTES,
    breadcrumb_html,
    json_ld_scripts,
    seo_meta_html,
    structured_data,
)
from .vault_css import VAULT_CSS


def esc(value: object) -> str:
    """Escape a value for HTML text or quoted attributes."""
    return html.escape("" if value is None else str(value), quote=True)


def sha256_source(content: str) -> str:
    """Return a CSP hash source for one inline style/script block."""
    digest = base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")
    return f"sha256-{digest}"


# Bank-vault dark theme is the single active design system.
DESIGN_CSS = VAULT_CSS


QUICKSTART_TABS: tuple[tuple[str, str], ...] = (
    ("claude-code", "Claude Code"),
    ("cursor", "Cursor"),
    ("cline", "Cline"),
    ("openclaw", "OpenClaw"),
    ("curl", "cURL"),
    ("python", "Python"),
    ("typescript", "TypeScript"),
)


def _mcp_config(base_url: str) -> str:
    return json.dumps(
        {
            "mcpServers": {
                "satfetch": {
                    "command": "uvx",
                    "args": ["satsforge-mcp"],
                    "env": {"L402_API_BASE_URL": base_url},
                }
            }
        },
        indent=2,
    )


def quickstart_samples(base_url: str) -> dict[str, str]:
    """Return the seven copy-ready quickstart snippets for humans and agents."""
    base = base_url.rstrip("/")
    return {
        "claude-code": (
            "claude mcp add --transport stdio satfetch -- uvx satsforge-mcp\n"
            f"# Optional: export L402_API_BASE_URL={base}"
        ),
        "cursor": _mcp_config(base),
        "cline": _mcp_config(base),
        "openclaw": _mcp_config(base),
        "curl": (
            f"curl -sS -X POST {base}/v1/extract-metadata \\\n"
            "  -H 'Content-Type: application/json' \\\n"
            "  -d '{\"url\":\"https://example.com\"}'\n"
            "# Lightning L402: -H 'Authorization: L402 <macaroon>:<preimage>'\n"
            "# USDC on Base x402: -H 'X-PAYMENT: 0x<transaction_hash>'"
        ),
        "python": (
            "import requests\n"
            f"BASE = {base!r}\n"
            "r = requests.post(f\"{BASE}/v1/try/extract-metadata\", timeout=30)\n"
            "print(r.status_code, r.json())\n"
            "# Paid calls use: headers={'Authorization': 'L402 <macaroon>:<preimage>'}"
        ),
        "typescript": (
            f"const BASE = {json.dumps(base)};\n"
            "const res = await fetch(`${BASE}/v1/try/extract-metadata`, { method: \"POST\" });\n"
            "console.log(await res.json()); // free sample, 0 sats\n"
            "// Paid call: add header Authorization: L402 <macaroon>:<preimage>"
        ),
    }


def quickstart_tabs_html(base_url: str) -> str:
    """Render the 1-click IDE and code quickstart switcher."""
    samples = quickstart_samples(base_url)
    tabs = "".join(
        f'<button type="button" class="code-tab{" active" if index == 0 else ""}" '
        f'role="tab" aria-selected="{"true" if index == 0 else "false"}" '
        f'aria-controls="code-panel-{esc(key)}" data-code-tab="{esc(key)}">{esc(label)}</button>'
        for index, (key, label) in enumerate(QUICKSTART_TABS)
    )
    panels = "".join(
        f'<div class="code-panel" id="code-panel-{esc(key)}" role="tabpanel" '
        f'data-code-panel="{esc(key)}"{" hidden" if index else ""}>'
        f'<div class="code-panel-toolbar">'
        f'<button type="button" class="copy-btn" data-copy-target="code-{esc(key)}" '
        f'aria-label="Copy {esc(label)} quickstart">Copy</button></div>'
        f'<pre id="code-{esc(key)}"><code>{esc(samples[key])}</code></pre>'
        "</div>"
        for index, (key, label) in enumerate(QUICKSTART_TABS)
    )
    return (
        '<div class="code-tabs" id="ide-quickstart">'
        '<p class="eyebrow">1-Click IDE &amp; Code Quickstart</p>'
        '<h2>Connect your AI agent in 30 seconds</h2>'
        f'<div class="code-tablist" role="tablist" aria-label="IDE and code quickstarts">{tabs}</div>'
        f"{panels}"
        '<p class="muted small">Copy a snippet, run a free sample, or add prepaid credit for paid calls.</p>'
        "</div>"
    )


def quickstart_script() -> str:
    """Return the CSP-safe quickstart tab and copy script."""
    return """
(function () {
  "use strict";
  var tabs = Array.prototype.slice.call(document.querySelectorAll("[data-code-tab]"));
  var panels = Array.prototype.slice.call(document.querySelectorAll("[data-code-panel]"));
  function selectTab(name) {
    tabs.forEach(function (tab) {
      var active = tab.getAttribute("data-code-tab") === name;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });
    panels.forEach(function (panel) {
      panel.hidden = panel.getAttribute("data-code-panel") !== name;
    });
  }
  tabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      selectTab(String(tab.getAttribute("data-code-tab") || ""));
    });
  });
  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(String(text)).then(function () { return true; }).catch(function () { return false; });
    }
    return Promise.resolve(false);
  }
  Array.prototype.forEach.call(document.querySelectorAll(".copy-btn"), function (button) {
    button.addEventListener("click", function () {
      var target = document.getElementById(String(button.getAttribute("data-copy-target") || ""));
      if (!target) { return; }
      var original = String(button.textContent || "Copy");
      copyText(target.textContent || "").then(function (ok) {
        button.textContent = ok ? "Copied" : "Copy failed";
        window.setTimeout(function () { button.textContent = original; }, 1500);
      });
    });
  });
  if (tabs.length) { selectTab(String(tabs[0].getAttribute("data-code-tab") || "")); }
})();
"""


def _fmt_usd(value: float) -> str:
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"${amount:,.2f}"
    return f"${amount:.4f}"


def _fmt_eur(value: float) -> str:
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"~€{amount:,.2f}"
    return f"~€{amount:.4f}"


def bundle_calculator_html(
    usd_rate: float,
    eur_rate: float,
    *,
    heading: str = "Interactive prepaid bundle calculator",
) -> str:
    """Render a CSP-safe interactive prepaid bundle calculator with all three bundles."""
    from .eur import sats_to_eur, sats_to_usd

    amounts = sorted(TOPUP_AMOUNTS)
    breakdowns = {amount: topup_value_breakdown(amount) for amount in amounts}
    default_amount = HERO_TOPUP_SATS if HERO_TOPUP_SATS in breakdowns else amounts[-1]
    default_credited = topup_credited_sats(default_amount)
    buttons = []
    for amount in amounts:
        credited = topup_credited_sats(amount)
        bonus = max(0, credited - amount)
        percent = 0 if amount <= 0 else round((bonus / amount) * 100)
        label = f"{amount:,} sats"
        if credited > amount:
            label += f" &rarr; {credited:,} sats (+{percent}%)"
        border = " btn-primary" if amount == default_amount else ""
        usd_label = esc(_fmt_usd(sats_to_usd(amount, usd_rate)))
        eur_label = esc(_fmt_eur(sats_to_eur(amount, eur_rate)))
        buttons.append(
            f'<button type="button" class="bundle-option{border}" data-bundle-amount="{amount}" '
            f'data-credited="{credited}" data-bonus-percent="{percent}" '
            f'data-usd="{usd_label}" data-eur="{eur_label}" '
            f'data-metadata-calls="{breakdowns[amount].get("extract_metadata", 0)}" '
            f'data-render-calls="{breakdowns[amount].get("render_extract", 0)}" '
            f'aria-pressed="{"true" if amount == default_amount else "false"}">{label}</button>'
        )
    rows = []
    for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id)):
        cells = "".join(
            f'<td class="num">{breakdowns[amount][spec.mcp_tool]:,}</td>' for amount in amounts
        )
        rows.append(
            "<tr>"
            f"<td><strong>{esc(spec.name)}</strong></td>"
            f'<td class="num price">{spec.price_sats} sats</td>'
            f"{cells}"
            "</tr>"
        )
    headers = "".join(
        f'<th class="num">{amount:,} sats&rarr;{topup_credited_sats(amount):,}</th>' for amount in amounts
    )
    default_usd = esc(_fmt_usd(sats_to_usd(default_amount, usd_rate)))
    default_eur = esc(_fmt_eur(sats_to_eur(default_amount, eur_rate)))
    default_metadata = breakdowns[default_amount].get("extract_metadata", 0)
    default_render = breakdowns[default_amount].get("render_extract", 0)
    return (
        '<section class="card calc-card" id="bundle-calculator" aria-labelledby="bundle-calculator-title">'
        '<p class="eyebrow">Bundle calculator</p>'
        f'<h2 id="bundle-calculator-title">{esc(heading)}</h2>'
        f'<p class="muted">{esc(FIAT_DISCLAIMER)}</p>'
        f'<p class="muted small">Expiry: {esc(EXPIRY_POLICY)}.</p>'
        f'<div class="calc-controls" role="group" aria-label="Choose a prepaid bundle">{"".join(buttons)}</div>'
        '<div class="status info" id="bundle-calc-summary" aria-live="polite">'
        f'<strong id="calc-credited">{default_credited:,} credited sats</strong> &middot; '
        f'<span id="calc-calls">{default_metadata:,} metadata calls or {default_render:,} JS renders</span> &middot; '
        f'Indicative estimate: <span id="calc-usd">{default_usd}</span> / <span id="calc-eur">{default_eur}</span>'
        "</div>"
        '<div class="table-wrap calc-table"><table>'
        f'<thead><tr><th>Tool</th><th class="num">Price</th>{headers}</tr></thead>'
        f'<tbody>{"".join(rows)}</tbody>'
        "</table></div>"
        '<p class="muted small">All USD and EUR values are indicative spot-rate estimates; settlement is exact in sats or locked USDC micro-units. '
        f'Credit expiry: {esc(EXPIRY_POLICY)}.</p>'
        "</section>"
    )


def bundle_calculator_script() -> str:
    """Return the CSP-safe bundle calculator script (textContent only, no HTML-string DOM injection)."""
    return """
(function () {
  "use strict";
  var buttons = Array.prototype.slice.call(document.querySelectorAll("[data-bundle-amount]"));
  var creditedEl = document.getElementById("calc-credited");
  var callsEl = document.getElementById("calc-calls");
  var usdEl = document.getElementById("calc-usd");
  var eurEl = document.getElementById("calc-eur");
  function selectBundle(button) {
    buttons.forEach(function (item) {
      var active = item === button;
      item.classList.toggle("btn-primary", active);
      item.setAttribute("aria-pressed", active ? "true" : "false");
    });
    if (creditedEl) {
      var amount = String(button.getAttribute("data-bundle-amount") || "");
      var credited = String(button.getAttribute("data-credited") || "");
      var percent = String(button.getAttribute("data-bonus-percent") || "0");
      creditedEl.textContent = Number(credited).toLocaleString("en-US") + " credited sats" +
        (Number(percent) > 0 ? " (from " + Number(amount).toLocaleString("en-US") + " sats, +" + percent + "%)" : " (" + Number(amount).toLocaleString("en-US") + " sats)");
    }
    if (callsEl) {
      var metadata = Number(button.getAttribute("data-metadata-calls") || "0").toLocaleString("en-US");
      var renders = Number(button.getAttribute("data-render-calls") || "0").toLocaleString("en-US");
      callsEl.textContent = metadata + " metadata calls or " + renders + " JS renders";
    }
    if (usdEl) { usdEl.textContent = String(button.getAttribute("data-usd") || ""); }
    if (eurEl) { eurEl.textContent = String(button.getAttribute("data-eur") || ""); }
  }
  buttons.forEach(function (button) {
    button.addEventListener("click", function () { selectBundle(button); });
  });
})();
"""


def public_beta_banner(version: str = "1.3.0") -> str:
    """Return the honest Public Beta banner with feedback channels."""
    v = esc(version)
    return (
        '<div class="beta-bar" role="note">'
        '<span class="beta-tag">Public Beta</span>'
        f"<span><strong>Public Beta (v{v})</strong> &mdash; Feedback, bug reports &amp; security "
        f'disclosures welcome via <a href="{esc(REPOSITORY_URL)}">GitHub</a> or '
        f'<a href="{esc(CONTACT_MAILTO)}">{esc(CONTACT_EMAIL)}</a>.</span>'
        "</div>"
    )


def cta_row(base: str, *, include_pricing: bool = True) -> str:
    """Return the primary conversion buttons."""
    pricing = (
        f'<a class="btn btn-secondary" href="{esc(base)}/pricing">See Pricing</a>'
        if include_pricing
        else ""
    )
    return (
        '<div class="cta-row">'
        f'<a class="btn btn-primary" href="{esc(base)}/app">Open 1-Click Web App</a>'
        f'<a class="btn btn-secondary" href="{esc(base)}/topup">Top up sats</a>'
        f"{pricing}"
        "</div>"
    )


def terminal_demo_html() -> str:
    """Return a static, high-contrast HTML/CSS terminal example (no animation)."""
    return (
        '<div class="terminal-block" role="img" aria-label="Static terminal example: '
        'POST /v1/clean-markdown returns HTTP 402 for 5 sats, Lightning pays, then clean Markdown returns.">'
        '<pre class="terminal-code"><span class="terminal-prompt">$</span> POST /v1/clean-markdown '
        '{"url":"https://example.com/article"}\n'
        '<span class="terminal-prompt">HTTP 402</span> price: 5 sats | invoice: lnbc50n1...\n'
        '<span class="terminal-prompt">paid</span> preimage verified | 200 OK | 5 sats charged\n'
        '# Clean Markdown | content_sha256 verified | no account, no API key</pre>'
        "</div>"
    )


ACTIVE_NAV = {
    "/": "home",
    "/app": "app",
    "/topup": "topup",
    "/playground": "playground",
    "/proofs": "proofs",
    "/pricing": "pricing",
    "/about": "about",
    "/economics": "economics",
    "/contact": "contact",
    "/status": "status",
}

_NAV_ITEMS = (
    ("home", "/", "Home"),
    ("app", "/app", "Web App"),
    ("topup", "/topup", "Top up"),
    ("playground", "/playground", "Playground"),
    ("proofs", "/proofs", "Proofs"),
    ("pricing", "/pricing", "Pricing"),
    ("about", "/about", "About"),
    ("contact", "/contact", "Contact"),
    ("status", "/status", "Status"),
)


def site_topbar(settings: Settings, *, active: str = "") -> str:
    """Return the shared top navigation."""
    base = str(settings.public_base_url).rstrip("/")
    links = []
    for key, path, label in _NAV_ITEMS:
        href = f"{base}/" if path == "/" else f"{base}{path}"
        current = ' class="active" aria-current="page"' if key == active else ""
        links.append(f'<a{current} href="{esc(href)}">{esc(label)}</a>')
    return (
        '<nav class="topbar" aria-label="Primary">'
        f'<a class="brand" href="{esc(base)}/"><span class="brand-mark" aria-hidden="true"></span>'
        '<span>SatFetch <span class="brand-sub">USDC + L402</span></span></a>'
        f'<div class="nav-links">{" ".join(links)}</div>'
        "</nav>"
    )


def site_footer(settings: Settings) -> str:
    """Return the shared bank-vault footer."""
    base = str(settings.public_base_url).rstrip("/")
    version = esc(getattr(settings, "api_version", "1.3.0"))
    return (
        "<footer>"
        f'<p>SatFetch Labs &middot; Dual-Rail Pay-Per-Call API: USDC on Base (x402) &amp; Bitcoin Lightning (L402) &middot; v{version} &middot; '
        f'<a href="{esc(CONTACT_MAILTO)}">{esc(CONTACT_EMAIL)}</a></p>'
        f'<p><a href="{esc(base)}/contact">Contact</a> &middot; '
        f'<a href="{esc(base)}/legal">Fair billing</a> &middot; '
        f'<a href="{esc(base)}/terms">Terms</a> &middot; '
        f'<a href="{esc(base)}/privacy">Privacy</a> &middot; '
        f'<a href="{esc(base)}/proofs">Proof Explorer</a> &middot; '
        f'<a href="{esc(base)}/status">Status</a> &middot; '
        f'<a href="{esc(base)}/changelog">Changelog</a> &middot; '
        f'<a href="{esc(base)}/submit">Submit a tool</a> &middot; '
        "No external scripts, fonts or trackers.</p>"
        "</footer>"
    )


def page_shell(
    settings: Settings,
    *,
    path: str,
    title: str,
    body: str,
    active: str = "",
    scripts: str = "",
    jsonld_items: list[dict[str, Any]] | None = None,
    head_html: str | None = None,
    include_beta: bool = True,
) -> str:
    """Assemble a complete self-contained HTML page with strict CSP-ready blocks."""
    resolved_active = active or ACTIVE_NAV.get(path, "")
    if head_html is not None:
        head = head_html
    else:
        if path in SEO_ROUTES:
            head = seo_meta_html(settings, path)
            items = jsonld_items if jsonld_items is not None else structured_data(settings, path)
        else:
            safe_title = esc(title)
            safe_desc = esc(
                "SatFetch Dual-Rail Pay-Per-Call API: USDC on Base (x402) and Bitcoin Lightning (L402) web tools for AI agents and developers."
            )
            base = esc(str(settings.public_base_url).rstrip("/"))
            head = (
                f"<title>{safe_title}</title>\n"
                f'<meta name="description" content="{safe_desc}">\n'
                '<meta name="robots" content="noindex, nofollow">\n'
                f'<link rel="canonical" href="{base}{esc(path)}">'
            )
            items = jsonld_items or []
        if items:
            head = head + "\n" + json_ld_scripts(items)
    crumb = breadcrumb_html(settings, path) if path in SEO_ROUTES else ""
    beta = public_beta_banner(getattr(settings, "api_version", "1.3.0")) if include_beta else ""
    script_block = f"\n<script>{scripts}</script>" if scripts else ""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="dark">\n'
        f"{head}\n"
        f"<style>{DESIGN_CSS}</style>\n"
        "</head>\n"
        '<body class="surface-vault">\n'
        '<div class="page-wrap">\n'
        f"{site_topbar(settings, active=resolved_active)}\n"
        f"{beta}\n"
        f"{crumb}\n"
        f"{body}\n"
        f"{site_footer(settings)}\n"
        "</div>"
        f"{script_block}\n"
        "</body>\n</html>\n"
    )
