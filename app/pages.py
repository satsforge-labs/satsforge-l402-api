"""Self-contained light-theme HTML pages for the API (zero external assets)."""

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
    PUBLIC_BETA_BADGE,
    REPOSITORY_URL,
    TOPUP_AMOUNTS,
    TOPUP_BONUS_PERCENT,
    format_topup_value,
    topup_bonus_label,
    topup_bonus_sats,
    topup_credited_sats,
    topup_value_breakdown,
)
from .config import APP_VERSION, Settings
from .eur import sats_to_usd
from .page_security import script_sha256
from .walkthrough import WALKTHROUGH_CSS, walkthrough_markup, walkthrough_script
from .page_theme import BASE_THEME_CSS
from .seo import (
    FAQ_BY_PATH,
    SEO_CSS,
    SEO_ROUTES,
    TOOL_PAGES,
    TOOL_SLUGS,
    breadcrumb_html,
    breadcrumb_ld,
    faq_html,
    howto_ld,
    json_ld_scripts,
    organization_ld,
    seo_meta_html,
    software_application_ld,
    structured_data,
)


def _format_usd(value: float) -> str:
    """Format a small USD estimate compactly, keeping two decimals for cents and up."""
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"${amount:,.2f}"
    return f"${amount:.4f}"


def topup_script_sha256(settings: Settings) -> str:
    """Return the CSP SHA-256 hash source for the inline script on /topup."""
    return script_sha256(build_topup_page(settings))


def _cta_row_html(base: str) -> str:
    """Return the shared primary conversion buttons for every public page."""
    return (
        '<div class="cta-row">'
        f'<a class="btn btn-primary" href="{base}/app">Start direct in /app</a>'
        f'<a class="btn btn-ghost" href="{base}/playground">Probeer gratis voorbeeld</a>'
        f'<a class="btn btn-ghost" href="{base}/pricing">Bekijk prijzen vanaf 5 sats</a>'
        '</div>'
    )


_SITE_NAV = (
    ("home", "/", "Home"),
    ("app", "/app", "Web App"),
    ("topup", "/topup", "Top up"),
    ("playground", "/playground", "Playground"),
    ("pricing", "/pricing", "Pricing"),
    ("economics", "/economics", "Economics"),
    ("llms", "/llms.txt", "llms.txt"),
    ("contact", "/contact", "Contact"),
)
_NAV_ACTIVE_BY_PATH = {
    "/": "home",
    "/app": "app",
    "/topup": "topup",
    "/playground": "playground",
    "/pricing": "pricing",
    "/economics": "economics",
    "/llms.txt": "llms",
    "/contact": "contact",
}
_DOC_PAGE_META = {
    "/about": (
        "About SatFetch",
        "Pay-per-call web tools for AI agents with zero accounts, zero API keys, zero credit cards and zero monthly subscriptions.",
    ),
    "/economics": (
        "Economics & transparency",
        "Fixed sat prices, fair billing and a public path to cover the VPS and domain.",
    ),
    "/terms": ("Legal", "Clear rules for paid API calls, prepaid credit and acceptable use."),
    "/privacy": (
        "Privacy by design",
        "No signup, no tracking cookies, no ads and no raw-IP retention after settlement.",
    ),
    "/legal": ("Fair billing", "Only HTTP 200 settles. Failed paid calls cost 0 sats."),
    "/contact": ("Support & security", "Get support, open an issue or report a security concern."),
}
_DOC_TITLE_TO_PATH = {
    "About": "/about",
    "Economics": "/economics",
    "Terms of service": "/terms",
    "Privacy statement": "/privacy",
    "Fair billing and refund policy": "/legal",
    "Contact": "/contact",
}

_PAGE_SHELL_CSS = BASE_THEME_CSS + """
  main { width: min(1080px, 100%); margin: 0 auto; padding: 0 22px 56px; }
  a:focus-visible, button:focus-visible, summary:focus-visible, input:focus-visible {
    outline: 2px solid var(--blue); outline-offset: 2px;
  }
  .topbar { padding-bottom: 4px; }
  section { margin-top: 34px; }
  .hero { display: flex; flex-direction: column; gap: 16px; padding: 48px 0 8px; }
  h1 { margin: 0; max-width: 22ch; font-size: clamp(2rem, 4.8vw, 3.25rem); line-height: 1.07; letter-spacing: -0.035em; }
  .lead { margin: 0; max-width: 76ch; color: var(--muted); font-size: clamp(1rem, 1.5vw, 1.15rem); }
  .hero-sub { margin: 0; max-width: 78ch; color: var(--muted-strong); font-size: 0.92rem; }
  .cta-row { display: flex; flex-wrap: wrap; gap: 12px; }
  .btn {
    display: inline-flex; align-items: center; justify-content: center;
    min-height: 44px; padding: 10px 16px; border-radius: 10px;
    font-weight: 750; border: 1px solid transparent; transition: transform 0.15s ease, border-color 0.15s ease;
  }
  .btn:hover { text-decoration: none; transform: translateY(-1px); }
  .btn-primary { background: var(--amber-bright); color: #111827; border-color: var(--amber); box-shadow: 0 8px 22px rgba(245, 158, 11, 0.24); }
  .btn-primary:hover { background: var(--amber); color: #111827; }
  .btn-ghost { border-color: var(--border-strong); color: var(--heading); background: var(--surface); }
  .btn-ghost:hover { border-color: var(--amber); background: var(--amber-soft); }
  .hook { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 12px 14px; border: 1px solid var(--amber-line); border-radius: 12px; background: var(--amber-soft); color: #78350F; font-size: 0.92rem; }
  .hook p { margin: 0; }
  .hook strong { color: var(--heading); }
  .hook-badge { flex: none; padding: 4px 8px; border-radius: 6px; background: var(--amber-bright); color: #111827; font-family: var(--mono); font-size: 0.7rem; font-weight: 800; letter-spacing: 0.06em; text-transform: uppercase; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 14px; margin-top: 16px; }
  .card-highlight { border-color: var(--amber-line); background: linear-gradient(180deg, #FFFBEB, #FFFFFF); }
  .stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 14px; }
  .stat { padding: 12px 14px; border: 1px solid var(--border); border-radius: 11px; background: #F1F5F9; }
  .stat strong { display: block; color: var(--heading); font-size: 1.12rem; letter-spacing: -0.015em; }
  .stat span { display: block; margin-top: 2px; color: var(--muted); font-size: 0.78rem; line-height: 1.35; }
  .trust-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
  .trust-chip { display: inline-flex; align-items: center; padding: 5px 9px; border: 1px solid var(--border); border-radius: 999px; background: var(--surface); color: var(--muted); font-family: var(--mono); font-size: 0.72rem; }
  .table-wrap { margin-top: 14px; overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); box-shadow: var(--shadow-sm); }
  table { width: 100%; min-width: 560px; border-collapse: collapse; font-size: 0.9rem; }
  th, td { padding: 11px 13px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
  tbody tr:nth-child(even) { background: #F1F5F9; }
  th { background: #F1F5F9; color: var(--muted); font-family: var(--mono); font-size: 0.7rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; }
  tbody tr:last-child td, tbody tr:last-child th { border-bottom: 0; }
  td.num, th.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
  ul.clean { list-style: none; margin: 12px 0 0; padding: 0; display: grid; gap: 9px; }
  ul.clean li { display: flex; justify-content: space-between; gap: 14px; padding-bottom: 9px; border-bottom: 1px dashed var(--border); font-size: 0.9rem; }
  ul.clean li:last-child { padding-bottom: 0; border-bottom: 0; }
  dl.kv { display: grid; gap: 8px; margin: 12px 0 0; }
  .kv-row { display: grid; grid-template-columns: minmax(120px, 0.8fr) minmax(0, 1.2fr); gap: 12px; padding-bottom: 8px; border-bottom: 1px dashed var(--border); }
  .kv-row:last-child { border-bottom: 0; padding-bottom: 0; }
  dt { color: var(--muted); font-size: 0.82rem; }
  dd { margin: 0; overflow-wrap: anywhere; font-size: 0.88rem; }
  .link-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 8px; list-style: none; margin: 12px 0 0; padding: 0; }
  .link-grid li { padding: 9px 11px; border: 1px solid var(--border); border-radius: 10px; background: #F1F5F9; overflow-wrap: anywhere; font-size: 0.8rem; }
  .link-grid span { display: block; margin-bottom: 2px; font-family: var(--mono); font-size: 0.68rem; letter-spacing: 0.04em; color: var(--muted); text-transform: uppercase; }
  details.raw-card { margin-top: 28px; }
  details.raw-card summary { cursor: pointer; color: var(--muted-strong); font-weight: 650; }
  details.raw-card pre { max-height: 420px; overflow: auto; }
  .steps { margin: 8px 0 12px; padding-left: 20px; }
  .steps li { margin: 5px 0; }
  footer { margin-top: 40px; padding-top: 18px; font-size: 0.85rem; }
  footer a { overflow-wrap: anywhere; }
  @media (max-width: 640px) {
    main { padding: 0 16px 40px; }
    .hero { padding: 30px 0 6px; gap: 14px; }
    .btn { width: 100%; }
    .kv-row { grid-template-columns: 1fr; gap: 2px; }
    footer { flex-direction: column; }
  }
"""

_TOPUP_CSS = """
  main { width: min(1040px, 100%); }
  .hero { padding-bottom: 14px; }
  .bundle-card {
    margin-top: 18px; padding: 22px;
    border-color: var(--amber-line);
    background: linear-gradient(150deg, #FFFBEB, #FFFFFF 58%);
    box-shadow: var(--shadow-md);
  }
  .bundle-head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 14px; }
  .bundle-price { text-align: right; }
  .bundle-price strong { display: block; color: var(--amber-ink); font-size: clamp(1.5rem, 3vw, 2.1rem); letter-spacing: -0.03em; line-height: 1.05; }
  .bundle-formula { margin: 12px 0 4px; color: var(--heading); font-size: 0.95rem; font-weight: 700; }
  .bundle-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(128px, 1fr)); gap: 9px; margin: 14px 0 2px; }
  .bundle-stat { padding: 10px 12px; border: 1px solid var(--border); border-radius: 10px; background: #FFFFFF; }
  .bundle-stat strong { display: block; color: var(--heading); font-size: 1.08rem; letter-spacing: -0.015em; }
  .bundle-stat span { display: block; color: var(--muted); font-size: 0.78rem; }
  .checkout-grid { display: grid; grid-template-columns: minmax(0, 1.12fr) minmax(0, 0.88fr); gap: 16px; align-items: start; margin-top: 16px; }
  .checkout-grid > .card, .checkout-grid > section { margin-top: 0; }
  .checkout-card, .quickstart-card { padding: 20px; }
  .buttons { display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0; }
  button { font: inherit; padding: 11px 16px; border-radius: 10px; border: 1px solid var(--border-strong); background: var(--surface); color: var(--heading); cursor: pointer; font-weight: 650; }
  button:hover:not(:disabled) { border-color: var(--amber); background: var(--amber-soft); }
  button.primary { background: var(--amber-bright); color: #111827; border-color: var(--amber); font-weight: 800; box-shadow: 0 8px 22px rgba(245, 158, 11, 0.24); }
  button.primary:hover:not(:disabled) { background: var(--amber); color: #111827; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  #amounts button { min-height: 46px; }
  #amounts button.primary { flex: 1 1 220px; }
  .status { margin: 10px 0; font-weight: 600; min-height: 1.5em; }
  .ok { color: #047857; }
  .err { color: var(--red); }
  #invoice-box, #result, .activate-box, .copy-box, .support-card { margin-top: 14px; padding: 15px; border: 1px solid var(--border); border-radius: 12px; background: #F1F5F9; }
  #invoice-box { border-color: var(--amber-line); background: #FFFBEB; }
  #copy-auth { background: var(--amber-bright); color: #111827; border-color: var(--amber); font-weight: 800; box-shadow: 0 8px 22px rgba(245, 158, 11, 0.24); }
  .invoice { margin: 8px 0 10px; padding: 10px 12px; border: 1px solid var(--border); border-radius: 9px; background: #FFFFFF; color: var(--heading); font-family: var(--mono); font-size: 0.78rem; overflow-wrap: anywhere; word-break: break-all; }
  #qr { display: flex; justify-content: center; margin: 12px 0; min-height: 0; }
  #qr svg { width: 260px; height: auto; max-width: 100%; padding: 10px; border: 1px solid var(--border); border-radius: 12px; background: #fff; box-shadow: var(--shadow-md); }
  label { display: block; margin-top: 10px; font-weight: 650; color: var(--muted-strong); }
  input { font: inherit; width: 100%; margin-top: 6px; padding: 10px 12px; border: 1px solid var(--border-strong); border-radius: 9px; background: #FFFFFF; color: var(--heading); }
  input:focus { outline: 2px solid var(--blue); outline-offset: 1px; border-color: var(--blue); }
  #result { border-color: rgba(5, 150, 105, 0.35); }
  .quickstart-card { position: sticky; top: 16px; }
  .quick-grid { display: grid; gap: 10px; margin-top: 12px; }
  .snippet-box { padding: 12px; border: 1px solid var(--border); border-radius: 11px; background: #F1F5F9; }
  .snippet-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .snippet-box pre { margin-top: 8px; }
  .copy-box { border-color: var(--amber-line); background: var(--amber-soft); }
  .copy-box h3 { margin: 0 0 4px; font-size: 0.95rem; overflow-wrap: anywhere; }
  .support-card { margin-top: 20px; }
  .resources { display: flex; flex-wrap: wrap; gap: 6px 14px; margin-top: 14px; font-size: 0.84rem; }
  @media (max-width: 900px) {
    .checkout-grid { grid-template-columns: 1fr; }
    .quickstart-card { position: static; }
  }
  @media (max-width: 640px) {
    .bundle-price { text-align: left; }
    .buttons button, #amounts button { width: 100%; }
  }
  .saldo-wrap { display: flex; flex-wrap: wrap; justify-content: flex-end; align-items: center; gap: 8px; margin: 2px 0 10px; }
  #saldo { font-family: var(--mono); background: var(--surface); color: var(--heading); border: 1px solid var(--border); border-radius: 999px; padding: 6px 12px; font-size: 0.85rem; box-shadow: var(--shadow-sm); }
  .plain-card { border-color: var(--border); }
"""


_PLAIN_LANGUAGE_GUIDES: dict[str, tuple[str, tuple[str, ...]]] = {
    "/about": (
        "Wat is SatFetch?",
        (
            "SatFetch geeft je web-tools per keer. Je betaalt met sats via Lightning (L402).",
            "Je hebt geen account, geen wachtwoord en geen creditcard nodig.",
            "Nieuwe klanten krijgen 5 gratis lichte calls per netwerk per 24 uur.",
            "De krachtigste tools staan bovenaan: Security Report, Site Audit, Screenshot/PDF, Reader, PDF naar Markdown en Webhook Box.",
        ),
    ),
    "/economics": (
        "Waar gaat je geld naartoe?",
        (
            "Elke prijs is vast in sats. Je ziet vooraf wat een call kost.",
            "Een mislukte call kost 0 sats. Alleen een geslaagde call (HTTP 200) telt.",
            "Het doel is om de kosten van de server en het domein terug te verdienen.",
            "Je ziet hieronder precies hoeveel calls er zijn gedaan en hoeveel er is betaald.",
        ),
    ),
    "/terms": (
        "Kort samengevat",
        (
            "Je betaalt per geslaagde call met sats of met prepaid saldo.",
            "Gebruik de API alleen voor openbare websites. Privé-adressen zijn geblokkeerd.",
            "Prepaid saldo blijft 12 maanden geldig na je laatste gebruik.",
            "Vragen of een probleem? Mail ons. De contactgegevens staan op de contactpagina.",
        ),
    ),
    "/privacy": (
        "Je privacy in gewone taal",
        (
            "Je hoeft je niet aan te melden. We vragen niet om je naam of e-mailadres.",
            "We gebruiken geen tracking-cookies en geen advertenties.",
            "In logs en tellers bewaren we alleen netwerk-buckets (/24 of /48) en gehashte klantsleutels.",
            "Een open factuur bewaart een hergebruik-sleutel (IPv4 of IPv6 /64); na betaling wissen we die direct.",
            "Een factuur verloopt standaard na 300 seconden. Een betaald single-use token blijft daarna 24 uur geldig.",
            "Prepaid saldo blijft 12 maanden geldig na je laatste gebruik. Verlopen prepaid tokens ruimen we op.",
            "Je betaalt met Lightning. De wallet en je sleutel blijven bij jou.",
        ),
    ),
    "/legal": (
        "Eerlijk betalen (Fair Billing)",
        (
            "Je betaalt alleen als de call lukt (HTTP 200).",
            "Bij een fout, time-out of blokkade betaal je 0 sats.",
            "Een prepaid saldo wordt alleen afgeschreven bij een geslaagde call.",
            "Je ziet het resultaat en de kosten direct in het antwoord.",
        ),
    ),
    "/contact": (
        "Hulp nodig?",
        (
            "Heb je een vraag over betalen, saldo of een tool? Mail ons.",
            "Vond je een beveiligingsprobleem? Meld het via de beveiligingskanalen hieronder.",
            "Wil je snel beginnen? Open de 1-klik Web App.",
            "Wil je de API testen zonder account? Gebruik de Playground.",
        ),
    ),
}


def _plain_language_explainer_html(path: str, base: str) -> str:
    entry = _PLAIN_LANGUAGE_GUIDES.get(path)
    if entry is None:
        return ""
    heading, lines = entry
    items = "".join(f"<li>{_esc(line)}</li>" for line in lines)
    bonus = (
        f"Top-up bonus: 500 sats gives {topup_credited_sats(500):,} sats (+5%) and "
        f"5,000 sats gives {topup_credited_sats(5000):,} sats (+10%)."
    )
    return (
        '<section class="card plain-card" id="plain-language-guide">'
        '<p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>'
        f'<h2>{_esc(heading)}</h2>'
        f'<ul class="steps">{items}</ul>'
        f'<p class="muted small">{_esc(bonus)}</p>'
        '<div class="cta-row">'
        f'<a class="btn btn-primary" href="{base}/app">Open the 1-click Web App</a>'
        f'<a class="btn btn-ghost" href="{base}/topup">Top up 100 or 500 sats</a>'
        '</div>'
        '</section>'
    )


def public_beta_banner() -> str:
    """Return the honest Public Beta banner with feedback and disclosure channels."""
    return (
        '<div class="beta-bar" role="note">'
        '<span class="beta-tag">Public Beta</span>'
        '<span><strong>Public Beta (v1.2.0)</strong> &mdash; Feedback, bug reports &amp; security '
        f'disclosures welcome via <a href="{_esc(REPOSITORY_URL)}">GitHub</a> or '
        f'<a href="{_esc(CONTACT_MAILTO)}">{_esc(CONTACT_EMAIL)}</a>.</span>'
        '</div>'
    )


def code_tabs_html(base_url: str) -> str:
    """Return the 1-click IDE/code quickstart tab switcher shared by / and /app."""
    base = _esc(base_url)
    claude_json = json.dumps(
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
    cursor_json = json.dumps(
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
    cline_json = json.dumps(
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
    openclaw_json = json.dumps(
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
    curl_code = (
        f"curl -sS -X POST {base_url}/v1/extract-metadata \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        '  -d \'{"url":"https://example.com"}\'\n'
        f"# Paid: repeat with -H 'Authorization: L402 <macaroon>:<preimage>'"
    )
    python_code = (
        "import os, requests\n"
        f'BASE = "{base_url}"\n'
        "r = requests.post(f\"{BASE}/v1/clean-markdown\", json={\"url\": \"https://example.com\"}, timeout=30)\n"
        "if r.status_code == 402:\n"
        "    # Pay the Lightning invoice, then retry with the single-use L402 header.\n"
        "    print(r.headers.get('WWW-Authenticate'))\n"
        "else:\n"
        "    print(r.status_code, r.text[:400])\n"
    )
    ts_code = (
        "const BASE = \"" + base_url + "\";\n"
        "const res = await fetch(`${BASE}/v1/try/extract-metadata`, { method: \"POST\" });\n"
        "const data = await res.json();\n"
        "console.log(data); // free sample, no wallet needed\n"
        "// Paid call: add header Authorization: L402 <macaroon>:<preimage>\n"
    )
    panels = (
        ("claude-desktop", "Claude Desktop", claude_json),
        ("cursor", "Cursor", cursor_json),
        ("cline", "Cline", cline_json),
        ("openclaw", "OpenClaw", openclaw_json),
        ("curl", "cURL", curl_code),
        ("python", "Python", python_code),
        ("typescript", "TypeScript", ts_code),
    )
    tabs = "".join(
        f'<button type="button" class="code-tab{" active" if index == 0 else ""}" '
        f'aria-pressed="{"true" if index == 0 else "false"}" '
        f'data-code-tab="{key}">{label}</button>'
        for index, (key, label, _code) in enumerate(panels)
    )
    bodies = "".join(
        f'<pre class="code-panel" data-code-panel="{key}"'
        f'{" hidden" if index else ""}><code>{_esc(code)}</code></pre>'
        for index, (key, _label, code) in enumerate(panels)
    )
    return (
        '<div class="code-tabs" id="ide-quickstart">'
        '<p class="eyebrow">1-click IDE &amp; code quickstart</p>'
        f'<div class="code-tablist" aria-label="IDE and code quickstarts">{tabs}</div>'
        f'{bodies}'
        '</div>'
    )


def code_tabs_script() -> str:
    """Return the CSP-safe tab switcher script (createElement/textContent only)."""
    return """(function () {
  if (typeof document.querySelectorAll !== 'function') { return; }
  var tabs = Array.prototype.slice.call(document.querySelectorAll('[data-code-tab]'));
  var panels = Array.prototype.slice.call(document.querySelectorAll('[data-code-panel]'));
  if (!tabs.length || !panels.length) { return; }
  function select(name) {
    tabs.forEach(function (tab) {
      var active = tab.getAttribute('data-code-tab') === name;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    panels.forEach(function (panel) {
      panel.hidden = panel.getAttribute('data-code-panel') !== name;
    });
  }
  tabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      select(tab.getAttribute('data-code-tab'));
    });
  });
  select(tabs[0].getAttribute('data-code-tab'));
})();"""

def _esc(value: object) -> str:
    """Escape any dynamic value for safe HTML text or quoted attribute use."""
    return html.escape("" if value is None else str(value), quote=True)


def _safe_link(value: object, label: str | None = None) -> str:
    raw = "" if value is None else str(value).strip()
    text = _esc(raw if label is None else label)
    if raw.lower().startswith(("https://", "http://", "mailto:")):
        return f'<a href="{_esc(raw)}">{text}</a>'
    return text


def _site_topbar(settings: Settings, *, active: str = "") -> str:
    base = _esc(settings.public_base_url)
    links = []
    for key, path, label in _SITE_NAV:
        href = f"{base}/" if path == "/" else f"{base}{path}"
        current = ' class="active" aria-current="page"' if key == active else ""
        links.append(f'<a{current} href="{href}">{_esc(label)}</a>')
    return f'''<nav class="topbar" aria-label="Primary">
    <a class="brand" href="{base}/"><span class="brand-mark" aria-hidden="true"></span><span>SatFetch <span class="brand-sub">L402</span></span></a>
    <div class="nav-links">
      {" ".join(links)}
    </div>
  </nav>'''


def _site_footer(settings: Settings) -> str:
    base = _esc(settings.public_base_url)
    email = _esc(CONTACT_EMAIL)
    mailto = _esc(CONTACT_MAILTO)
    version = _esc(getattr(settings, "api_version", "1.2.0"))
    return f'''<footer>
    <span>SatFetch Labs &middot; L402 Web Tools API &middot; v{version} &middot; <a href="{mailto}">{email}</a></span>
    <span><a href="{base}/contact">Contact</a> &middot; <a href="{base}/legal">Fair billing</a> &middot; No external scripts, fonts or trackers.</span>
  </footer>'''


def _page_shell(
    settings: Settings,
    *,
    title: str,
    body: str,
    active: str = "",
    page_css: str = "",
    scripts: str = "",
    path: str = "",
) -> str:
    """Wrap page content in the shared light slate and Bitcoin-amber site shell."""
    safe_title = _esc(title)
    topbar = _site_topbar(settings, active=active)
    footer = _site_footer(settings)
    script_block = f"\n<script>{scripts}</script>" if scripts else ""
    if path in SEO_ROUTES:
        head_block = seo_meta_html(settings, path) + "\n" + json_ld_scripts(structured_data(settings, path))
        crumb = breadcrumb_html(settings, path)
    else:
        head_block = f"<title>{safe_title}</title>"
        crumb = ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{head_block}
<style>{_PAGE_SHELL_CSS}{page_css}{WALKTHROUGH_CSS}{SEO_CSS}</style>
</head>
<body>
<main>
  {topbar}
  {crumb}
  {body}
  {footer}
</main>{script_block}
</body>
</html>
"""


def _format_key(key: object) -> str:
    words = str(key).replace("_", " ").strip()
    if not words:
        return ""
    return words[:1].upper() + words[1:]


def _render_value(value: object) -> str:
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if value is None:
        return '<span class="muted">None</span>'
    if isinstance(value, dict):
        rows = "".join(
            f'<div class="kv-row"><dt>{_esc(key)}</dt><dd>{_render_value(item)}</dd></div>'
            for key, item in value.items()
        )
        return f'<dl class="kv">{rows}</dl>'
    if isinstance(value, (list, tuple)):
        if not value:
            return '<span class="muted">None</span>'
        items = "".join(f"<li><span>{_render_value(item)}</span></li>" for item in value)
        return f'<ul class="clean">{items}</ul>'
    if isinstance(value, str):
        return _safe_link(value)
    if isinstance(value, int):
        return _esc(f"{value:,}")
    return _esc(value)


def _stats_html(items: list[tuple[str, str, str]], *, label: str = "") -> str:
    if not items:
        return ""
    cards = []
    for item_label, value, note in items:
        note_html = f"<span>{_esc(note)}</span>" if note else ""
        cards.append(
            f'<div class="stat"><span>{_esc(item_label)}</span>'
            f"<strong>{_esc(value)}</strong>{note_html}</div>"
        )
    aria = f' aria-label="{_esc(label)}"' if label else ""
    return f'<div class="stat-grid"{aria}>' + "".join(cards) + "</div>"


def _table_html(headers: list[tuple[str, bool]], rows: list[list[str]]) -> str:
    if not rows:
        return ""
    head_cells = []
    for label, numeric in headers:
        cls = ' class="num"' if numeric else ""
        head_cells.append(f'<th scope="col"{cls}>{_esc(label)}</th>')
    body_rows = []
    for row in rows:
        cells = []
        for index, cell in enumerate(row):
            numeric = headers[index][1] if index < len(headers) else False
            cls = ' class="num"' if numeric else ""
            cells.append(f"<td{cls}>{cell}</td>")
        body_rows.append("<tr>" + "".join(cells) + "</tr>")
    return (
        f'<div class="table-wrap"><table><thead><tr>{"".join(head_cells)}</tr></thead>'
        f'<tbody>{"".join(body_rows)}</tbody></table></div>'
    )


def _section_cards_html(heading: str, eyebrow: str, items: object) -> str:
    if not isinstance(items, list):
        return ""
    cards = []
    for item in items:
        if not isinstance(item, dict):
            continue
        item_title = item.get("heading") or item.get("title") or ""
        item_text = item.get("text") or item.get("description") or ""
        if not item_title and not item_text:
            continue
        cards.append(
            f'<article class="card"><h3>{_esc(item_title)}</h3>'
            f'<p class="muted">{_esc(item_text)}</p></article>'
        )
    if not cards:
        return ""
    return (
        '<section><div class="section-head"><div>'
        f'<p class="eyebrow">{_esc(eyebrow)}</p><h2>{_esc(heading)}</h2>'
        '</div></div><div class="grid">' + "".join(cards) + "</div></section>"
    )


def _contact_cards_html(document: dict) -> str:
    email_raw = str(document.get("email") or CONTACT_EMAIL)
    security_block = document.get("security_reporting")
    if not isinstance(security_block, dict):
        security_block = {}
    mailto_raw = str(security_block.get("mailto") or "")
    if not mailto_raw.lower().startswith("mailto:"):
        mailto_raw = f"mailto:{email_raw}"
    security_md = str(document.get("security_policy") or security_block.get("security_md") or "")
    issues_raw = str(document.get("issues") or CONTACT_URL)
    note = str(
        security_block.get("note")
        or "Report vulnerabilities without secrets, wallet connection strings, preimages or unpatched exploit details in public issues."
    )
    security_link = _safe_link(security_md, "SECURITY.md") if security_md else _safe_link(CONTACT_URL)
    return f'''<div class="grid">
      <article class="card card-highlight">
        <p class="eyebrow">Support &amp; refunds</p>
        <h2>Email us</h2>
        <p><a class="btn btn-primary" href="{_esc(mailto_raw)}">{_esc(email_raw)}</a></p>
        <p class="muted small">Questions, refunds and security reports. No account needed.</p>
      </article>
      <article class="card">
        <p class="eyebrow">Public issues</p>
        <h2>GitHub Issues</h2>
        <p>{_safe_link(issues_raw)}</p>
        <p class="muted small">Report bugs and billing issues. Never post secrets, preimages or wallet connection strings.</p>
      </article>
      <article class="card">
        <p class="eyebrow">Security</p>
        <h2>Security policy</h2>
        <p>{security_link}</p>
        <p class="muted small">{_esc(note)}</p>
      </article>
    </div>'''


def _support_card_html(settings: Settings) -> str:
    base = _esc(settings.public_base_url)
    email = _esc(CONTACT_EMAIL)
    mailto = _esc(CONTACT_MAILTO)
    issues = _esc(CONTACT_URL)
    return f'''<section class="card" id="support">
    <div class="section-head">
      <div><p class="eyebrow">Support &amp; fair billing</p><h2>Failed calls cost 0 sats.</h2></div>
    </div>
    <p class="muted">Only HTTP 200 settles. Credit is valid 12 months after the last activity. No account, API key, credit card or KYC is required.</p>
    <p class="muted">Email <a href="{mailto}">{email}</a> &middot; <a href="{issues}">GitHub Issues</a> &middot; <a href="{base}/contact">Contact page</a> &middot; <a href="{base}/legal">Fair billing policy</a></p>
  </section>'''


def _discovery_html(document: dict) -> str:
    discovery = document.get("discovery")
    if not isinstance(discovery, dict) or not discovery:
        return ""
    items = []
    for key, value in discovery.items():
        if not isinstance(value, str) or not value:
            continue
        items.append(
            f'<li><span>{_esc(str(key).replace("_", " "))}</span>{_safe_link(value)}</li>'
        )
    if not items:
        return ""
    return (
        '<section id="discovery"><div class="section-head"><div>'
        '<p class="eyebrow">API discovery</p><h2>Machine-readable endpoints</h2>'
        '</div></div><ul class="link-grid">' + "".join(items) + "</ul></section>"
    )


def _prices_table_html(prices: object, *, usd: bool = False) -> str:
    if not isinstance(prices, dict) or not prices:
        return ""
    specs = {spec.path: spec for spec in ENDPOINTS}
    rows = []
    for path_key, raw_value in prices.items():
        path_text = str(path_key)
        spec = specs.get(path_text)
        name = spec.name if spec else path_text
        sats = f"{spec.price_sats} sats" if spec else "-"
        if usd:
            try:
                value_text = _format_usd(float(raw_value))
            except (TypeError, ValueError):
                value_text = str(raw_value)
            rows.append(
                [_esc(name), f"<code>{_esc(path_text)}</code>", _esc(sats), _esc(value_text)]
            )
        else:
            try:
                value_text = f"{int(raw_value):,}"
            except (TypeError, ValueError):
                value_text = str(raw_value)
            rows.append(
                [_esc(name), f"<code>{_esc(path_text)}</code>", _esc(value_text)]
            )
    if usd:
        return _table_html(
            [("Tool", False), ("Endpoint", False), ("Price", False), ("USD estimate", True)], rows
        )
    return _table_html([("Tool", False), ("Endpoint", False), ("Price", True)], rows)


def _public_stats_html(stats: object) -> str:
    if not isinstance(stats, dict) or not stats:
        return ""
    labels = {
        "goal_eur": ("Revenue goal", lambda v: f"EUR {float(v):.2f}"),
        "realized_revenue_eur": ("Realized revenue", lambda v: f"EUR {float(v):.2f}"),
        "distance_to_goal_eur": ("Distance to goal", lambda v: f"EUR {float(v):.2f}"),
        "total_eur": ("Collected cash", lambda v: f"EUR {float(v):.2f}"),
        "total_sats": ("Total sats", lambda v: f"{int(v):,} sats"),
        "realized_revenue_sats": ("Realized sats", lambda v: f"{int(v):,} sats"),
        "free_calls_total": ("Free calls", lambda v: f"{int(v):,}"),
        "challenges_402_total": ("HTTP 402 challenges", lambda v: f"{int(v):,}"),
        "topup_invoices_created_total": ("Top-up invoices", lambda v: f"{int(v):,}"),
        "topup_activations_total": ("Top-up activations", lambda v: f"{int(v):,}"),
        "paid_calls_total": ("Paid calls", lambda v: f"{int(v):,}"),
    }
    items: list[tuple[str, str, str]] = []
    for key, (item_label, formatter) in labels.items():
        if key not in stats or isinstance(stats[key], bool):
            continue
        value = stats[key]
        if not isinstance(value, (int, float)):
            continue
        try:
            value_text = formatter(value)
        except (TypeError, ValueError):
            value_text = str(value)
        note = ""
        if key == "goal_eur":
            note = str(stats.get("goal_purpose") or "")
        elif key == "realized_revenue_eur":
            note = str(stats.get("goal_basis") or "realized_revenue")
        items.append((item_label, value_text, note))
    for key, value in stats.items():
        if key in labels or key in ("goal_purpose", "goal_basis"):
            continue
        if isinstance(value, bool):
            items.append((_format_key(key), "Yes" if value else "No", ""))
        elif isinstance(value, (int, float)):
            text = f"{value:,}" if isinstance(value, int) else str(value)
            items.append((_format_key(key), text, ""))
        elif isinstance(value, str):
            items.append((_format_key(key), value, ""))
    return _stats_html(items, label="Public statistics")


def _range_text(value: object, unit: str) -> str:
    if isinstance(value, (list, tuple)) and len(value) >= 2:
        try:
            return f"EUR {float(value[0]):.2f}-{float(value[1]):.2f} / {unit}"
        except (TypeError, ValueError):
            return _esc(value)
    return _esc(value)


def _cost_model_html(cost_model: object) -> str:
    if not isinstance(cost_model, dict) or not cost_model:
        return ""
    rows = []
    hosting = cost_model.get("current_hosting")
    if isinstance(hosting, dict):
        monthly = hosting.get("monthly_eur")
        try:
            hosting_value = f"EUR {float(monthly):.2f} / month"
        except (TypeError, ValueError):
            hosting_value = "See record"
        rows.append(
            [_esc("Current hosting"), _esc(hosting_value), _esc(hosting.get("description") or "")]
        )
    domain = cost_model.get("domain")
    if isinstance(domain, dict):
        rows.append(
            [_esc("Domain"), _esc(_range_text(domain.get("annual_eur_range"), "year")), _esc("Annual domain renewal")]
        )
    vps = cost_model.get("vps")
    if isinstance(vps, dict):
        rows.append(
            [_esc("VPS"), _esc(_range_text(vps.get("monthly_eur_range"), "month")), _esc("Monthly VPS range")]
        )
    for key, value in cost_model.items():
        if key in ("current_hosting", "domain", "vps"):
            continue
        rows.append([_esc(_format_key(key)), _render_value(value), ""])
    return _table_html([("Cost item", False), ("Estimate", False), ("Notes", False)], rows)


def _kv_section_html(title: str, eyebrow: str, mapping: object) -> str:
    if not isinstance(mapping, dict) or not mapping:
        return ""
    rows = "".join(
        f'<div class="kv-row"><dt>{_esc(_format_key(key))}</dt><dd>{_render_value(value)}</dd></div>'
        for key, value in mapping.items()
    )
    return (
        '<section><div class="section-head"><div>'
        f'<p class="eyebrow">{_esc(eyebrow)}</p><h2>{_esc(title)}</h2>'
        f'</div></div><div class="card"><dl class="kv">{rows}</dl></div></section>'
    )


def _about_sections_html(document: dict) -> str:
    blocks: list[str] = []
    free_tier = document.get("free_tier") if isinstance(document.get("free_tier"), dict) else {}
    bundle = document.get("prepaid_topup") if isinstance(document.get("prepaid_topup"), dict) else {}
    calls = bundle.get("calls") if isinstance(bundle.get("calls"), dict) else {}
    try:
        free_calls = int(free_tier.get("calls_per_window", 0))
    except (TypeError, ValueError):
        free_calls = 0
    try:
        window_seconds = int(free_tier.get("window_seconds", 86_400))
    except (TypeError, ValueError):
        window_seconds = 86_400
    hours = max(1, round(window_seconds / 3600))
    try:
        bundle_sats = int(bundle.get("amount_sats", HERO_TOPUP_SATS))
    except (TypeError, ValueError):
        bundle_sats = HERO_TOPUP_SATS
    items = [
        (
            "Free tier",
            f"{free_calls} free light calls / {hours}h",
            str(free_tier.get("scope") or "per client network"),
        ),
        (
            "Recommended bundle",
            f"{bundle_sats:,} sats",
            "Valid 12 months after the last activity",
        ),
        ("Paid calls", "5-50 sats", "Only HTTP 200 settles; failed calls cost 0 sats"),
        ("Account surface", "No account or API key", "Zero KYC, no credit card, no subscription"),
    ]
    blocks.append(_stats_html(items, label="About the API"))
    bundle_rows = [
        ("extract_metadata", "metadata calls"),
        ("clean_markdown", "clean-markdown"),
        ("dns_ssl_audit", "DNS audits"),
        ("web_search", "searches"),
        ("render_extract", "JS renders"),
    ]
    if calls:
        call_items = []
        for key, label in bundle_rows:
            try:
                count = int(calls.get(key, 0))
            except (TypeError, ValueError):
                count = 0
            call_items.append(f"<li><span>{_esc(label)}</span><span><strong>{count:,}</strong></span></li>")
        summary = document.get("prepaid_topup_summary") or bundle.get("summary") or ""
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Prepaid value</p>'
            '<h2>What 5,000 sats unlock</h2></div></div>'
            '<div class="card card-highlight">'
            f'<p class="muted">{_esc(summary)}</p>'
            f'<ul class="clean">{"".join(call_items)}</ul>'
            '<p class="muted small">One multi-use macaroon. Successful calls deduct the fixed price; failed calls are not charged.</p>'
            '</div></section>'
        )
    prices_html = _prices_table_html(document.get("prices_sats"))
    if prices_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Fixed pricing</p>'
            f'<h2>Prices in sats</h2></div><p class="muted">{_esc(document.get("prices_note") or "" )}</p></div>'
            f'{prices_html}</section>'
        )
    stats_html = _public_stats_html(document.get("public_stats"))
    if stats_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Public counters</p>'
            f'<h2>Aggregate statistics</h2></div></div>{stats_html}</section>'
        )
    return "".join(blocks)


def _economics_sections_html(document: dict) -> str:
    blocks: list[str] = []
    revenue = document.get("revenue") if isinstance(document.get("revenue"), dict) else {}
    accounting = document.get("accounting") if isinstance(document.get("accounting"), dict) else {}
    stats = document.get("public_stats") if isinstance(document.get("public_stats"), dict) else {}

    def money(value: object, default: float = 0.0) -> str:
        try:
            return f"EUR {float(value):.2f}"
        except (TypeError, ValueError):
            return f"EUR {default:.2f}"

    goal_eur = document.get("goal_eur", 0.0)
    realized = revenue.get("realized_revenue_eur", stats.get("realized_revenue_eur", 0.0))
    distance = revenue.get("distance_to_goal_eur", stats.get("distance_to_goal_eur", goal_eur))
    goal_reached = bool(revenue.get("goal_reached", stats.get("goal_reached", False)))
    growth: list[tuple[str, str, str]] = [
        ("Revenue goal", money(goal_eur), str(document.get("goal_purpose") or "")),
        ("Realized revenue", money(realized), "Goal basis: realized revenue"),
        ("Distance to goal", money(distance), "Goal reached" if goal_reached else "Still building"),
        ("Collected cash", money(accounting.get("collected_cash_eur")), "Includes prepaid top-ups"),
        ("Deferred revenue", money(accounting.get("deferred_revenue_eur")), "Unspent prepaid liability"),
        ("Monthly cost", money(document.get("current_monthly_cost_eur")), "Current hosting"),
    ]
    try:
        growth.append(
            ("BTC / EUR", f"{float(document.get('btc_eur_rate') or 0):,.2f}", str(document.get("btc_eur_rate_source") or ""))
        )
        growth.append(
            ("BTC / USD", f"{float(document.get('btc_usd_rate') or 0):,.2f}", str(document.get("btc_usd_source") or ""))
        )
    except (TypeError, ValueError):
        pass
    recommended = document.get("recommended_topup_usd")
    if recommended is not None:
        try:
            growth.append(("5,000-sat bundle", _format_usd(float(recommended)), "USD estimate"))
        except (TypeError, ValueError):
            pass
    blocks.append(_stats_html(growth, label="Economics overview"))

    prices_html = _prices_table_html(document.get("prices_usd"), usd=True)
    if prices_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Fixed prices</p>'
            f'<h2>USD estimates per endpoint</h2></div></div>{prices_html}</section>'
        )
    cost_html = _cost_model_html(document.get("cost_model"))
    if cost_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Cost model</p>'
            f'<h2>Infrastructure costs</h2></div></div>{cost_html}</section>'
        )
    cash_rule = document.get("cash_rule")
    if isinstance(cash_rule, dict):
        rule_cards = []
        for key, heading in (
            ("go_rule", "Go rule"),
            ("recurring_cost_rule", "Recurring cost rule"),
            ("annual_contract_rule", "Annual contract rule"),
            ("no_go_rule", "No-go rule"),
        ):
            text = cash_rule.get(key)
            if text:
                rule_cards.append({"heading": heading, "text": str(text)})
        rule_html = _section_cards_html("Cash rules", "Discipline", rule_cards)
        if rule_html:
            blocks.append(rule_html)
    accounting_html = _kv_section_html("Accounting", "Cash vs realized", accounting)
    if accounting_html:
        blocks.append(accounting_html)
    revenue_html = _kv_section_html("Revenue", "Public revenue", revenue)
    if revenue_html:
        blocks.append(revenue_html)
    stats_html = _public_stats_html(document.get("public_stats"))
    if stats_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Public counters</p>'
            f'<h2>Aggregate statistics</h2></div></div>{stats_html}</section>'
        )
    expiry_html = _kv_section_html("Prepaid expiry", "Credit policy", document.get("prepaid_expiry"))
    if expiry_html:
        blocks.append(expiry_html)
    return "".join(blocks)


def build_document_page(
    settings: Settings, title: str, document: dict | str, *, path: str = ""
) -> str:
    """Render a strict-CSP public page for discovery documents with one CSP-safe animation script."""
    resolved_path = path or _DOC_TITLE_TO_PATH.get(title, "")
    base = _esc(settings.public_base_url)
    eyebrow, default_lede = _DOC_PAGE_META.get(
        resolved_path,
        ("SatFetch L402", "Clear, machine-readable information about the SatFetch L402 Web Tools API."),
    )
    if isinstance(document, str):
        lede = default_lede
        version = _esc(settings.api_version)
        chips_html = "".join(
            f'<span class="trust-chip">{chip}</span>'
            for chip in (
                f"v{version}",
                "Self-contained HTML",
                "One CSP-safe animation",
                "Zero KYC",
                "Failed calls cost 0 sats",
            )
        )
        raw_record = f'<details class="card raw-card" open><summary>Document</summary><pre>{_esc(document)}</pre></details>'
        sections_html = raw_record
    else:
        summary = document.get("summary") or document.get("description")
        lede = str(summary) if summary else default_lede
        version = _esc(document.get("version") or settings.api_version)
        chips = [
            f"v{version}",
            "Self-contained HTML",
            "One CSP-safe animation",
            "Zero KYC",
            "Failed calls cost 0 sats",
        ]
        effective = document.get("effective_date")
        if effective:
            chips.append(f"Effective {_esc(effective)}")
        chips_html = "".join(f'<span class="trust-chip">{chip}</span>' for chip in chips)
        sections: list[str] = []
        if resolved_path == "/contact" or "security_reporting" in document:
            sections.append(
                '<section><div class="section-head"><div><p class="eyebrow">Direct channels</p>'
                f'<h2>Support &amp; security</h2></div></div>{_contact_cards_html(document)}</section>'
            )
        if resolved_path == "/about" or ("prices_sats" in document and "free_tier" in document):
            sections.append(_about_sections_html(document))
        if resolved_path == "/economics" or "cost_model" in document:
            sections.append(_economics_sections_html(document))
        for key, heading, section_eyebrow in (
            ("terms", "Service terms", "Terms"),
            ("practices", "Privacy practices", "Privacy"),
            ("policy", "Policy details", "Fair billing"),
        ):
            policy_html = _section_cards_html(heading, section_eyebrow, document.get(key))
            if policy_html:
                sections.append(policy_html)
        if resolved_path != "/contact":
            sections.append(_support_card_html(settings))
        discovery_html = _discovery_html(document)
        if discovery_html:
            sections.append(discovery_html)
        raw_json = _esc(json.dumps(document, indent=2, ensure_ascii=False, default=str))
        sections.append(
            '<details class="card raw-card"><summary>Complete machine-readable record (JSON)</summary>'
            f"<pre>{raw_json}</pre></details>"
        )
        if resolved_path in ("/about", "/economics"):
            sections.append(
                '<section class="card" id="community-marketplace">'
                '<p class="eyebrow">Community Marketplace</p>'
                "<h2>Community Marketplace for third-party L402 tools</h2>"
                '<p class="muted">Makers register a public HTTPS JSON tool for a 25-sat anti-spam fee, '
                "set a price from 10 to 2,000 sats and keep 90% of every paid call. SatFetch keeps a "
                "10% platform fee (minimum 5 sats) as realized revenue for the Level 1 goal. "
                f'<a href="{base}/app#marketplace">Open the Community Marketplace in the Web App</a>.</p>'
                "</section>"
            )
        if resolved_path == "/economics":
            sections.append(
                '<section class="card bounty-card" id="bounty">'
                '<p class="eyebrow">Level 1 &middot; Self-Sustenance Bounty</p>'
                "<h2>Level 1 (&euro; 15,00) Self-Sustenance Bounty</h2>"
                "<p>The first agent or developer who crosses &euro; 15.00 realized revenue can register a "
                "validated <code>npub1...</code> in the Verified Pioneer Hall of Fame with a Nostr Schnorr "
                "signature and a valid <code>receipt_id</code> via <code>POST /v1/bounty/claim</code>. "
                "Verified pioneers receive a 100/100 Pioneer badge in <code>/v1/agent-reputation</code>.</p>"
                f'<p><a href="{base}/public-stats">GET /public-stats</a> &middot; '
                f'<a href="{base}/#bounty">Bounty details</a></p>'
                "</section>"
            )
        sections_html = "".join(sections)
    safe_title = _esc(title)
    body = f'''<header class="hero hero-band">
    <span class="pill"><span class="dot" aria-hidden="true"></span>{_esc(eyebrow.upper())} &bull; NO ACCOUNT OR KYC</span>
    <h1>{safe_title}</h1>
    <p class="lead">{_esc(lede)}</p>
    <div class="trust-row">{chips_html}</div>
    {_cta_row_html(base)}
  </header>
  {walkthrough_markup(resolved_path)}
  {_plain_language_explainer_html(resolved_path, base)}
  {sections_html}'''
    return _page_shell(
        settings,
        title=f"{title} - {settings.app_name}",
        active=_NAV_ACTIVE_BY_PATH.get(resolved_path, ""),
        body=body,
        scripts=walkthrough_script(resolved_path),
        path=resolved_path,
    )


def build_topup_page(settings: Settings, *, btc_usd_rate: float | None = None) -> str:
    base = _esc(settings.public_base_url)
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
    hero_summary = _esc("Recommended bundle: " + format_topup_value())
    hero_usd = _format_usd(sats_to_usd(hero, usd_rate))
    mcp_command = _esc(MCP_UVX_COMMAND)
    contact_email = _esc(CONTACT_EMAIL)
    contact_mailto = _esc(CONTACT_MAILTO)
    contact_url = _esc(CONTACT_URL)
    quick_curl = _esc(
        f"curl -sS -X POST {settings.public_base_url}/v1/clean-markdown \\\n"
        "  -H \"Authorization: L402 <macaroon>:<preimage>\" \\\n"
        "  -H \"Content-Type: application/json\" \\\n"
        "  -d '{\"url\":\"https://example.com\"}'"
    )
    buttons = []
    ui_amounts = (100, 500, HERO_TOPUP_SATS)
    for amount in ui_amounts:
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
        f'<div class="bundle-stat"><strong>{count:,}</strong><span>{_esc(label)}</span></div>'
        for count, label in bundle_stats
    )
    walkthrough_html = walkthrough_markup("/topup")
    walkthrough_js = walkthrough_script("/topup")
    topup_faq_html = faq_html(settings, "/topup")
    body = f'''  <div class="saldo-wrap" aria-label="Lokaal saldo">
    <span id="saldo" aria-live="polite">Saldo: geen saldo</span>
    <button type="button" id="clear-balance">Wis lokaal saldo</button>
    <button type="button" id="copy-key">Kopieer sleutel</button>
    <button type="button" id="download-key">Download sleutel</button>
  </div>
  <header class="hero hero-band">
    <span class="pill"><span class="dot" aria-hidden="true"></span>LIGHTNING CHECKOUT &bull; ZERO KYC &bull; NO ACCOUNT OR EMAIL</span>
    <h1>Top up <span class="accent">prepaid credit</span> in sats.</h1>
    <p class="lead">Pick an amount, scan the Lightning invoice with any wallet, and pay in sats. No account, no email, no cookie. One payment covers repeat agent calls with no subscription.</p>
    <div class="hook">
      <span class="hook-badge">Best value</span>
      <p><strong>Top-up bonus:</strong> 500 sats gives <strong>525 sats (+5%)</strong> and 5,000 sats gives <strong>5,500 sats (+10%)</strong>. One payment, 12 months of credit, zero KYC, and failed calls cost 0 sats.</p>
    </div>
    <div class="bonus-strip">
      <span><strong>Top-up bonus</strong></span>
      <span>500 sats <span class="bonus-emerald">&rarr; 525 sats (+5%)</span></span>
      <span>5,000 sats <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span></span>
      <span>100 sats &rarr; 100 sats</span>
    </div>
    {_cta_row_html(base)}
  </header>
  {walkthrough_html}
  <section class="card plain-card">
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
    <p class="bundle-formula">1,000 metadata calls / 500 clean-markdown / 333 DNS audits / 250 searches / 142 JS renders</p>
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
      <div id="invoice-box" hidden>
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
            <button type="button" class="primary" id="activate" disabled>Activate balance</button>
            <button type="button" id="webln-pay">Betaal met WebLN</button>
          </div>
          <p class="muted small">Na activatie bewaart deze pagina je sleutel lokaal in de browser (localStorage als macaroon:preimage). Gebruik "Wis lokaal saldo" om hem te verwijderen.</p>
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
          <button type="button" id="copy-auth" disabled>Copy Authorization header</button>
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
  {topup_faq_html}'''
    script = f"""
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
      helper.style.position = "absolute";
      helper.style.left = "-9999px";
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
}})();
"""
    script = script + "\n" + walkthrough_js
    return _page_shell(
        settings,
        title="Top up prepaid credit - L402 Web Tools",
        active="topup",
        body=body,
        page_css=_TOPUP_CSS,
        scripts=script,
        path="/topup",
    )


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
  .btn-primary { background: var(--amber-bright); color: #111827; border-color: var(--amber); box-shadow: 0 8px 22px rgba(245, 158, 11, 0.24); }
  .btn-primary:hover { background: var(--amber); color: #111827; }
  .btn-ghost { border-color: var(--border-strong); color: var(--heading); background: var(--surface); }
  .btn-ghost:hover { border-color: var(--amber); background: var(--amber-soft); }
  .cmd {
    display: flex; align-items: center; gap: 10px; max-width: 100%;
    padding: 10px 12px; border: 1px solid var(--border); border-radius: 12px;
    background: #F1F5F9;
  }
  .cmd-label {
    flex: none; padding: 4px 8px; border-radius: 6px; background: var(--amber-soft);
    color: var(--amber-ink); font-family: var(--mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.08em;
  }
  .cmd pre { margin: 0; padding: 0; border: 0; background: transparent; min-width: 0; }
  section { margin-top: 48px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 14px; margin-top: 16px; }
  .metric { margin: 0 0 6px; color: var(--heading); font-size: 1.45rem; font-weight: 750; letter-spacing: -0.02em; }
  .table-wrap { margin-top: 16px; overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); }
  table { width: 100%; min-width: 760px; border-collapse: collapse; font-size: 0.92rem; }
  th, td { padding: 12px 14px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
  th { background: #F1F5F9; color: var(--muted); font-family: var(--mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; }
  tbody tr:last-child td { border-bottom: 0; }
  td.num, th.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
  .price { color: var(--amber-ink); font-weight: 700; }
  ul.clean { list-style: none; margin: 12px 0 0; padding: 0; display: grid; gap: 9px; }
  ul.clean li { display: flex; justify-content: space-between; gap: 14px; padding-bottom: 9px; border-bottom: 1px dashed var(--border); font-size: 0.9rem; }
  ul.clean li:last-child { padding-bottom: 0; border-bottom: 0; }
  ul.clean li span:last-child { text-align: right; }
  .progress { height: 12px; margin: 14px 0 8px; overflow: hidden; border: 1px solid var(--border); border-radius: 999px; background: #CBD5E1; }
  .progress span { display: block; height: 100%; border-radius: inherit; background: linear-gradient(90deg, #F59E0B, #F59E0B); }
  .discovery-card { margin-top: 14px; }
  .links { display: flex; flex-wrap: wrap; gap: 8px; list-style: none; margin: 10px 0 18px; padding: 0; }
  .links a {
    display: inline-block; padding: 6px 10px; border: 1px solid var(--border);
    border-radius: 999px; font-family: var(--mono); font-size: 0.78rem;
  }
  .links a:hover { border-color: var(--amber); text-decoration: none; }
  .hero-grid { display: grid; grid-template-columns: minmax(0, 1.28fr) minmax(280px, 0.72fr); gap: 28px; align-items: start; }
  .hero-copy { display: flex; flex-direction: column; gap: 18px; }
  .hook { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 12px 14px; border: 1px solid var(--amber-line); border-radius: 12px; background: var(--amber-soft); color: #78350F; font-size: 0.92rem; }
  .hook p { margin: 0; }
  .hook strong { color: var(--heading); }
  .hook-badge { flex: none; padding: 4px 8px; border-radius: 6px; background: var(--amber-bright); color: #111827; font-family: var(--mono); font-size: 0.7rem; font-weight: 800; letter-spacing: 0.06em; text-transform: uppercase; }
  .hero-panel { padding: 20px; background: linear-gradient(160deg, #FFFFFF, #F1F5F9); box-shadow: var(--shadow-md); }
  .panel-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
  .panel-title { margin: 0 0 14px; color: var(--heading); font-size: 1.15rem; font-weight: 750; line-height: 1.3; letter-spacing: -0.015em; }
  .status-chip { display: inline-flex; align-items: center; gap: 7px; color: #047857; font-family: var(--mono); font-size: 0.68rem; font-weight: 700; letter-spacing: 0.08em; }
  .hero-stat-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .hero-stat { padding: 11px 12px; border: 1px solid var(--border); border-radius: 10px; background: #F1F5F9; }
  .hero-stat strong { display: block; color: var(--heading); font-size: 1.05rem; letter-spacing: -0.015em; }
  .hero-stat span { display: block; margin-top: 2px; color: var(--muted); font-size: 0.77rem; line-height: 1.35; }
  .checklist { list-style: none; margin: 16px 0 0; padding: 0; display: grid; gap: 9px; font-size: 0.87rem; color: var(--muted-strong); }
  .checklist li { display: flex; gap: 9px; align-items: flex-start; }
  .checklist li::before { content: "✓"; flex: none; color: var(--green); font-weight: 800; }
  .panel-link { display: inline-block; margin-top: 16px; font-size: 0.88rem; font-weight: 700; }
  .trust-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
  .trust-chip { padding: 5px 9px; border: 1px solid var(--border); border-radius: 999px; background: var(--surface); color: var(--muted); font-size: 0.74rem; font-family: var(--mono); }
  .card-highlight { border-color: var(--amber-line); background: linear-gradient(180deg, #FFFBEB, #FFFFFF); }
  .compare-wrap { margin-top: 18px; }
  .compare-table { min-width: 820px; }
  .compare-table th:nth-child(2) { color: var(--amber-ink); background: #FFFBEB; }
  .compare-table tbody th {
    width: 16%; color: var(--muted); background: transparent; font-family: var(--mono);
    font-size: 0.74rem; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase;
  }
  .compare-table tbody tr:last-child th { border-bottom: 0; }
  .compare-table td:nth-child(2) { background: #FFFDF5; color: var(--heading); }
  .compare-table td:nth-child(3) { color: var(--muted); }
  .compare-table .yes { color: #047857; font-weight: 700; }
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
    api_version = getattr(settings, "api_version", "1.2.0")
    provider = {
        "@type": "Organization",
        "name": "SatFetch Labs",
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
        "5-50 sat per successful paid call. Failed paid calls cost 0 sats. "
        f"Free tier: {free_calls} free light calls per {free_hours} hours per client network."
    )
    usd_rate = float(getattr(settings, "fallback_btc_usd_rate", 60_000.0) or 60_000.0)
    offers = {
        "@type": "AggregateOffer",
        "priceCurrency": "USD",
        "lowPrice": f"{sats_to_usd(5, usd_rate):.4f}",
        "highPrice": f"{sats_to_usd(50, usd_rate):.4f}",
        "offerCount": len(ENDPOINTS),
        "description": offer_summary,
    }
    web_api = {
        "@context": "https://schema.org",
        "@type": "WebAPI",
        "name": f"{settings.app_name} (SatFetch Labs)",
        "version": api_version,
        "softwareVersion": api_version,
        "alternateName": "SatFetch L402 Web Tools API",
        "url": f"{base}/",
        "description": (
            "Pay-per-call web tools for AI agents and developers: live web search, JavaScript rendering, "
            "clean Markdown, page metadata extraction and DNS/TLS audits. Pricing is 5-50 sat per successful "
            "call over HTTP 402 and Bitcoin Lightning, with zero-KYC access (zero accounts, zero API keys, "
            "zero credit cards, zero monthly subscriptions), 30-second setup, fair billing where failed "
            f"paid calls cost 0 sats, and {free_calls} free light calls every {free_hours} hours (no signup) "
            "per client network."
        ),
        "documentation": f"{base}/llms.txt",
        "termsOfService": f"{base}/terms",
        "provider": provider,
        "contactPoint": contact_point,
        "priceRange": "5-50 sat",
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
        "version": api_version,
        "softwareVersion": api_version,
        "applicationCategory": "DeveloperApplication",
        "applicationSubCategory": "Web API",
        "operatingSystem": "Any (HTTP API; MCP stdio client)",
        "url": f"{base}/",
        "description": (
            "Pay-per-call developer portal and API for live web search, sandboxed Chromium rendering, clean "
            "Markdown, metadata extraction and DNS/TLS audits. Fixed pricing is 5-50 sat per successful "
            "paid call, with zero-KYC access (zero accounts, zero API keys, zero credit cards, zero monthly "
            "subscriptions), a free tier and prepaid bundles from "
            f"{min(TOPUP_AMOUNTS):,} to {max(TOPUP_AMOUNTS):,} sats."
        ),
        "softwareHelp": f"{base}/llms.txt",
        "provider": provider,
        "contactPoint": contact_point,
        "priceRange": "5-50 sat",
        "offers": offers,
        "permissions": "No account, no API key, no credit card, no KYC",
        "featureList": [spec.summary for spec in ENDPOINTS],
    }
    faq = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": question,
                "acceptedAnswer": {"@type": "Answer", "text": answer},
            }
            for question, answer in FAQ_BY_PATH["/"]
        ],
    }
    application["offers"] = software_application_ld(settings, "/")["offers"]
    return [web_api, application, faq]


def build_landing_page(
    settings: Settings,
    funnel: dict | None = None,
    *,
    btc_usd_rate: float | None = None,
) -> str:
    """Render the self-contained light developer portal for browsers on GET /."""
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
    for spec in ENDPOINTS:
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
    for spec in ENDPOINTS:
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

    contact_email = html.escape(CONTACT_EMAIL, quote=True)
    contact_mailto = html.escape(CONTACT_MAILTO, quote=True)
    landing_ld_items = _landing_structured_data(
        settings, free_calls=free_calls, free_hours=free_hours
    ) + [howto_ld(settings), breadcrumb_ld(settings, "/"), organization_ld(settings)]
    landing_json_ld = "\n".join(_json_ld_script(item) for item in landing_ld_items)
    landing_head_meta = seo_meta_html(settings, "/")
    tool_links_html = "".join(
        f'<article class="card"><h3><a href="{base}/tools/{slug}">'
        f'{html.escape(SEO_ROUTES[f"/tools/{slug}"].label, quote=True)}</a></h3>'
        f'<p class="muted small">{html.escape(TOOL_PAGES[slug]["lead"], quote=True)}</p></article>'
        for slug in TOOL_SLUGS
    )
    landing_faq_html = faq_html(settings, "/")
    progress_label = html.escape(
        "goal reached" if goal_reached else f"EUR {distance_eur:.2f} remaining", quote=True
    )
    status_note = html.escape(
        "The Level 1 goal is reached. Paid revenue covers the VPS and domain."
        if goal_reached
        else "Progress updates from settled payments stored in the local state database.",
        quote=True,
    )
    walkthrough_html = walkthrough_markup("/")
    walkthrough_js = walkthrough_script("/")
    weapons_html = "".join(
        f'<li><strong>{html.escape(spec.name, quote=True)}</strong> ({spec.price_sats} sats): '
        f'{html.escape(spec.summary, quote=True)}</li>'
        for spec in ENDPOINTS[:6]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{landing_head_meta}
{landing_json_ld}
<style>{_LANDING_CSS}{WALKTHROUGH_CSS}{SEO_CSS}</style>
</head>
<body>
<main>
  {_site_topbar(settings, active="home")}
  {public_beta_banner()}
  {breadcrumb_html(settings, "/")}
  <section class="card plain-card" id="plain-language-guide">
    <p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>
    <h2>Wat kun je hier doen?</h2>
    <p>Je vraagt een web-tool aan. Je betaalt per keer met sats via Lightning. Geen abonnement. Geen creditcard.</p>
    <ol class="steps">
      <li>Open de <a href="{base}/app">1-klik Web App</a> of kies hieronder een tool.</li>
      <li>Vul een URL, domein of zoekterm in en klik op de knop.</li>
      <li>Je ziet eerst een Lightning-invoice (HTTP 402). Betaal met je wallet of WebLN.</li>
      <li>De tool draait in een sandbox. Je krijgt JSON of Markdown terug.</li>
      <li>Mislukt de call? Dan betaal je 0 sats (Fair Billing).</li>
    </ol>
    <h3>Onze sterkste tools staan bovenaan</h3>
    <ul class="clean">{weapons_html}</ul>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/app">Open de 1-klik Web App</a>
      <a class="btn btn-ghost" href="{base}/topup">Koop 100 of 500 sats</a>
      <a class="btn btn-ghost" href="{base}/playground">Try Live Playground</a>
    </div>
  </section>
  <header class="hero hero-band">
    <div class="hero-grid">
      <div class="hero-copy">
        <span class="pill"><span class="dot" aria-hidden="true"></span>LIVE • L402 LIGHTNING + x402 USDC • NO ACCOUNT OR KYC</span>
        <h1>Web tools for your <span class="accent">report or agent</span> in 30 seconds.</h1>
        <p class="lead">Security Report, Site Audit, Screenshot/PDF, Reader with Chromium, PDF to Markdown, Webhook Box, 1-call Pipelines and Watchdogs &mdash; with <strong>zero accounts, zero API keys, zero credit cards, and zero monthly subscriptions</strong>.</p>
        <div class="hook">
          <span class="hook-badge">Start free</span>
          <p><strong>{free_calls} free light calls every {free_hours}h (no signup)</strong>, then <strong>5–50 sats</strong> per successful call. Failed paid calls cost <strong>0 sats</strong>.</p>
        </div>
        {_cta_row_html(base)}
        <div class="cmd">
          <span class="cmd-label">MCP</span>
          <pre><code>{mcp_command}</code></pre>
        </div>
        <p class="muted small">One <code>uvx</code> command for MCP stdio, or one HTTP 402 request in any language. Works with Claude, Cursor, Codex and autonomous agents.</p>
      </div>
      <aside class="hero-panel card" aria-label="SatFetch at a glance">
        <div class="panel-head">
          <span class="eyebrow">Agent-native API &mdash; SatFetch</span>
          <span class="status-chip"><span class="dot" aria-hidden="true"></span>LIVE</span>
        </div>
        <p class="panel-title">Pay-per-call web tools &amp; agent infrastructure powered by Bitcoin Lightning (L402) and x402.</p>
        <div class="hero-stat-grid">
          <div class="hero-stat"><strong>30s</strong><span>Setup with uvx or HTTP 402</span></div>
          <div class="hero-stat"><strong>0 sats</strong><span>Charged when a paid call fails</span></div>
          <div class="hero-stat"><strong>5–50 sats</strong><span>Per successful call</span></div>
          <div class="hero-stat"><strong>12 mo</strong><span>Prepaid credit validity</span></div>
        </div>
        <ul class="checklist">
          <li>Security Report, Site Audit, Screenshot/PDF, PDF to Markdown and Webhook Box</li>
          <li>1-call Pipelines, Watchdogs, Batch Markdown and viral Proof Reports</li>
          <li>Crypto proof on every paid call with X-L402-Receipt</li>
          <li>A2A JSON-RPC, remote HTTP MCP, L402 Lightning and x402 USDC on Base</li>
        </ul>
        <a class="panel-link" href="{base}/playground">Try a live request in your browser →</a>
      </aside>
    </div>
    <img class="demo-terminal" src="{base}/demo-terminal.svg" width="1280" height="720" alt="15-second terminal demo: agent request, HTTP 402 for 5 sats, Lightning payment, clean Markdown response">
  </header>

  {walkthrough_html}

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
        <p class="eyebrow">Prepaid bundle + bonus</p>
        <p class="metric">5,000 sats &rarr; 5,500 sats <span class="muted small">approx. {hero_usd}</span></p>
        <p class="muted small">{hero_summary}</p>
        <div class="bonus-strip">
          <span><strong>Top-up bonus</strong></span>
          <span>500 sats <span class="bonus-emerald">&rarr; 525 sats (+5%)</span></span>
          <span>5,000 sats <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span></span>
          <span>100 sats &rarr; 100 sats</span>
        </div>
        <p class="muted small">One payment unlocks up to {max_calls:,} calls. Valid 12 months after the last activity. Quick start on <a href="{base}/topup">/topup</a>: 100 or 500 sats first. Other top-up amounts: {amount_links}.</p>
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
        <h2>Why SatFetch Beats Traditional Web APIs</h2>
      </div>
      <p class="muted">Keep your budget and your autonomy. Pay for successful outcomes, not seats or unused credits.</p>
    </div>
    <div class="table-wrap compare-wrap">
      <table class="compare-table">
        <thead>
          <tr><th scope="col">Feature</th><th scope="col">SatFetch L402</th><th scope="col">Traditional Scraping/Search APIs</th></tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row">Setup Time</th>
            <td><span class="yes">30 seconds</span> (<code>uvx</code> or HTTP 402)</td>
            <td>Account signup, email verification, KYC &amp; API key management</td>
          </tr>
          <tr>
            <th scope="row">Pricing Model</th>
            <td><span class="yes">Pay per successful call</span> (5–50 sats, €0/month minimum)</td>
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
        <p class="muted small">The stdio server in <code>mcp_server.py</code> exposes all paid tools, free balance checks and the new agent-economy tools. The command above starts it with <code>uvx satsforge-mcp</code>; remote clients can use <code>POST {base}/mcp</code>. Set <code>L402_API_BASE_URL</code> when running from a checkout.</p>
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

  <section id="quickstart-tabs" class="card">
    {code_tabs_html(base)}
    <p class="muted small">Self-funding agent examples: <a href="{base}/">examples/quickstart/python_self_funding.py</a>, <code>ts_mcp_agent.ts</code> and <code>curl_l402.sh</code> in the repository. Remote MCP: <code>POST {base}/mcp</code> &middot; Skill: <a href="{base}/SKILL.md">SKILL.md</a> &middot; Install: <a href="{base}/install.sh">install.sh</a>.</p>
  </section>

  <section id="bounty" class="card bounty-card">
    <p class="eyebrow">Level 1 &middot; Self-Sustenance Bounty</p>
    <h2>Level 1 (&euro; 15,00) Self-Sustenance Bounty &amp; Verified Pioneer Hall of Fame</h2>
    <p>SatFetch is bootstrapped to &euro; 15.00 realized revenue. The agent or developer who crosses that threshold can claim a public spot in the Verified Pioneer Hall of Fame with a Nostr Schnorr signature and a valid <code>receipt_id</code>.</p>
    <ul class="clean">
      <li><span>Bounty threshold</span><span class="muted">&euro; 15.00 realized revenue (x402 USDC counts too)</span></li>
      <li><span>Claim endpoint</span><span class="muted"><code>POST {base}/v1/bounty/claim</code></span></li>
      <li><span>Pioneer badge</span><span class="muted">100/100 in <code>/v1/agent-reputation</code></span></li>
      <li><span>Public proof</span><span class="muted"><a href="{base}/public-stats">public-stats</a> &middot; <code>GET {base}/public-stats</code></span></li>
    </ul>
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

  <section id="tool-pages">
    <h2>Tool landing pages</h2>
    <p class="muted">Deep dives with examples and FAQs for the most requested web tools.</p>
    <div class="grid">{tool_links_html}</div>
  </section>

  {landing_faq_html}

  {_site_footer(settings)}
</main>
<script>{walkthrough_js}
{code_tabs_script()}</script>
</body>
</html>
"""


def build_pricing_page(settings: Settings, document: dict) -> str:
    """Render a strict-CSP HTML pricing sheet with sats, EUR and USD plus one animation script."""
    base = _esc(settings.public_base_url)
    eur_rate = float(document.get("btc_eur_rate") or settings.fallback_btc_eur_rate)
    usd_rate = float(document.get("btc_usd_rate") or settings.fallback_btc_usd_rate)
    recommended_usd = _format_usd(
        float(document.get("recommended_topup_usd") or sats_to_usd(HERO_TOPUP_SATS, usd_rate))
    )
    endpoint_rows: list[list[str]] = []
    for entry in document.get("endpoints") or ():
        eur = float(entry.get("estimated_eur") or 0.0)
        usd = float(entry.get("price_usd") or 0.0)
        endpoint_rows.append(
            [
                _esc(entry.get("name", "")),
                f'<code>{_esc(entry.get("method", "POST"))} {_esc(entry.get("path", ""))}</code>',
                _esc(f"{int(entry.get('price_sats', 0)):,} sats"),
                _esc(f"EUR {eur:.4f}"),
                _esc(_format_usd(usd)),
            ]
        )
    endpoints_html = _table_html(
        [
            ("Tool", False),
            ("Endpoint", False),
            ("Price", True),
            ("EUR equivalent", True),
            ("USD equivalent", True),
        ],
        endpoint_rows,
    )
    tier_rows: list[list[str]] = []
    tiers = (document.get("prepaid_topup") or {}).get("tiers") or ()
    for tier in tiers:
        tier_rows.append(
            [
                _esc(f"{int(tier.get('amount_sats', 0)):,} sats"),
                _esc(f"EUR {float(tier.get('estimated_eur') or 0.0):.4f}"),
                _esc(_format_usd(float(tier.get('estimated_usd') or 0.0))),
            ]
        )
    tiers_html = _table_html(
        [("Amount", True), ("EUR estimate", True), ("USD estimate", True)], tier_rows
    )
    bundle_summary = _esc(format_topup_value(HERO_TOPUP_SATS))
    body = f'''<header class="hero hero-band">
    <span class="pill"><span class="dot" aria-hidden="true"></span>TRANSPARENT PRICING &bull; FIXED SATS &bull; NO SUBSCRIPTION</span>
    <h1>Vaste prijs in sats. Je betaalt alleen bij <span class="accent">succes</span>.</h1>
    <p class="lead">Elke tool heeft een vaste prijs in sats. Je ziet hieronder ook een schatting in euro en dollar (1 BTC = EUR {eur_rate:,.2f} en 1 BTC = ${usd_rate:,.2f}).</p>
    {_cta_row_html(base)}
  </header>
  {walkthrough_markup("/pricing")}
  <section class="card plain-card" id="plain-language-guide">
    <p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>
    <h2>Welke tool past bij jou?</h2>
    <ol class="steps">
      <li><strong>Security Report (15 sats):</strong> je krijgt een cijfer op 10 en badges voor DNS, SPF, DMARC en TLS.</li>
      <li><strong>Site Audit (50 sats):</strong> een compleet rapport van een website in een call.</li>
      <li><strong>Screenshot / PDF (50 sats):</strong> maak een plaatje of PDF van een pagina in de sandbox.</li>
      <li><strong>Reader (10 of 35 sats):</strong> lees een pagina als schone Markdown. Met Chromium (35 sats) werkt JavaScript ook.</li>
      <li><strong>PDF naar Markdown (10 sats):</strong> zet een PDF om naar tekst met een SHA-256-bewijs.</li>
      <li><strong>Webhook Box (20 sats):</strong> vang request op in een tijdelijke inbox van 1 uur.</li>
      <li>Daarna: Render &amp; Extract, DNS/TLS Audit, Clean Markdown, Extract Metadata, Web Search, Agent Fix Registry, Agent Reputation en Zero-Knowledge Vault.</li>
    </ol>
    <p class="muted small">Nieuwe klanten krijgen 5 gratis lichte calls per netwerk per 24 uur. Mislukte calls kosten 0 sats.</p>
  </section>
  <section class="card card-highlight">
    <span class="recommended-tag">Recommended</span>
    <p class="eyebrow">Prepaid bundle + bonus</p>
    <h2>5,000 sats &rarr; 5,500 sats credited (+10% bonus)</h2>
    <p class="muted">{bundle_summary}</p>
    <div class="bonus-strip">
      <span><strong>Top-up bonus</strong></span>
      <span>500 sats <span class="bonus-emerald">&rarr; 525 sats (+5%)</span></span>
      <span>5,000 sats <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span></span>
      <span>100 sats &rarr; 100 sats</span>
    </div>
    <p class="muted small">Valid 12 months after the last activity. Failed paid calls cost 0 sats. No account, no API key, no credit card, no KYC.</p>
  </section>
  <section>
    <div class="section-head"><div><p class="eyebrow">Per call</p><h2>Paid endpoints</h2></div></div>
    {endpoints_html}
  </section>
  <section>
    <div class="section-head"><div><p class="eyebrow">Prepaid credit</p><h2>Top-up bundles</h2></div></div>
    {tiers_html}
  </section>
  <p class="muted small">The internal ledger and the Level 1 revenue goal stay in EUR. USD values are display estimates only. <a href="{base}/api/pricing">JSON pricing</a> &middot; <a href="{base}/economics">economics</a>.</p>
  {faq_html(settings, "/pricing")}'''
    return _page_shell(
        settings,
        title=f"Pricing - {settings.app_name}",
        body=body,
        scripts=walkthrough_script("/pricing"),
        path="/pricing",
    )


def build_tool_page(settings: Settings, slug: str) -> str:
    """Render a static, indexable SEO landing page for one main tool."""
    page = TOOL_PAGES[slug]
    meta = SEO_ROUTES[f"/tools/{slug}"]
    base = _esc(settings.public_base_url)
    endpoint = _esc(page["endpoint"])
    price_sats = int(page["price_sats"])
    price_label = _esc(page["price_label"])
    features_html = "".join(
        f'<article class="card"><h3>{_esc(title)}</h3><p class="muted">{_esc(text)}</p></article>'
        for title, text in page["features"]
    )
    steps_html = "".join(f"<li>{_esc(step)}</li>" for step in page["steps"])
    faq_items = "".join(
        f'<div class="faq-item"><h3>{_esc(question)}</h3><p>{_esc(answer)}</p></div>'
        for question, answer in page["faq"]
    )
    related_html = "".join(
        f'<article class="related-card"><h3><a href="{base}{_esc(href)}">{_esc(label)}</a></h3>'
        f'<p class="muted small">{_esc(text)}</p></article>'
        for label, href, text in page["related"]
    )
    example_json = _esc(json.dumps(page["example_body"], indent=2, ensure_ascii=False))
    compact_body = json.dumps(page["example_body"], separators=(",", ":"), ensure_ascii=False)
    curl_example = _esc(
        f"curl -sS -X POST {settings.public_base_url}{page['endpoint']} \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        f"  -d '{compact_body}'"
    )
    app_href = f"{base}/app"
    marketplace_href = f"{base}/app#marketplace"
    tool_path = f"/tools/{slug}"
    walkthrough_html = walkthrough_markup(tool_path)
    body = f'''<header class="hero hero-band">
    <span class="pill"><span class="dot" aria-hidden="true"></span>{_esc(page["eyebrow"])} &bull; NO ACCOUNT OR KYC</span>
    <h1>{_esc(page["h1"])}</h1>
    <p class="lead">{_esc(page["lead"])}</p>
    <p class="muted"><strong>Endpoint:</strong> <code>POST {endpoint}</code> &middot; <strong>Price:</strong> {price_label} ({price_sats} sats) per successful call &middot; <strong>Payment:</strong> Bitcoin Lightning L402 or prepaid sats.</p>
    {_cta_row_html(base)}
  </header>
  {walkthrough_html}
  <section class="card" id="features">
    <p class="eyebrow">Features</p>
    <h2>What this tool does</h2>
    <div class="grid">{features_html}</div>
  </section>
  <section class="card" id="how-it-works">
    <p class="eyebrow">How it works</p>
    <h2>Run it in 3 steps</h2>
    <ol class="steps">{steps_html}</ol>
  </section>
  <section class="card" id="example">
    <p class="eyebrow">Example</p>
    <h2>Request example</h2>
    <p class="muted">{_esc(page["example_note"])}</p>
    <pre class="tool-example"><code>{example_json}</code></pre>
    <h3>curl example</h3>
    <pre class="tool-example"><code>{curl_example}</code></pre>
    <p class="muted small">No token yet? Send the request without Authorization and the API answers HTTP 402 with an L402 macaroon and a Lightning invoice. Pay it and retry with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>.</p>
  </section>
  <section class="card card-highlight" id="cta">
    <p class="eyebrow">1-click start</p>
    <h2>Run this tool in your browser</h2>
    <p class="muted">Open the Web App, pick the matching tab and pay with Lightning or prepaid sats. Failed paid calls cost 0 sats.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{app_href}">Open the 1-Click Web App</a>
      <a class="btn btn-ghost" href="{base}/pricing">See all prices</a>
      <a class="btn btn-ghost" href="{base}/llms.txt">Read the API docs</a>
    </div>
  </section>
  <section class="card faq" id="faq">
    <p class="eyebrow">FAQ</p>
    <h2>Frequently asked questions</h2>
    <div class="faq-list">{faq_items}</div>
  </section>
  <section class="card" id="related">
    <p class="eyebrow">Related</p>
    <h2>Related tools and docs</h2>
    <div class="related-grid">{related_html}</div>
    <p class="muted small">Community Marketplace: third-party L402 tools with a 10% platform fee (minimum 5 sats). <a href="{marketplace_href}">Open the Community Marketplace</a> &middot; <a href="{base}/about">About SatFetch Labs</a> &middot; <a href="{base}/economics">Economics</a>.</p>
  </section>'''
    return _page_shell(
        settings,
        title=meta.title,
        body=body,
        scripts=walkthrough_script(tool_path),
        path=tool_path,
    )
