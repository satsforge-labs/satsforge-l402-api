"""Self-contained public HTML pages built on the central web_ui design system.

Everything here is server-rendered with strict escaping (``html.escape(...,
quote=True)``), zero external assets, zero inline event handlers and zero
animations/walkthroughs.  Interactive pages load only their hashed scripts.
"""

from __future__ import annotations

import html
import json

from .catalog import (
    CONTACT_EMAIL,
    CONTACT_MAILTO,
    CONTACT_URL,
    ENDPOINTS,
    EXPIRY_POLICY,
    FIAT_DISCLAIMER,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    REPOSITORY_URL,
    TOPUP_AMOUNTS,
    format_topup_value,
    topup_credited_sats,
    topup_value_breakdown,
)
from .config import APP_VERSION, Settings
from .eur import sats_to_eur, sats_to_usd
from .page_security import script_sha256
from .seo import (
    FAQ_BY_PATH,
    SEO_ROUTES,
    TOOL_PAGES,
    TOOL_SLUGS,
    breadcrumb_ld,
    faq_html,
    howto_ld,
    organization_ld,
    software_application_ld,
)
from .topup_page import build_topup_page, topup_script_sha256
from .web_ui import (
    DESIGN_CSS,
    bundle_calculator_html,
    bundle_calculator_script,
    cta_row,
    esc,
    page_shell,
    public_beta_banner as _public_beta_banner,
    quickstart_script,
    quickstart_tabs_html,
    sha256_source,
    site_footer,
    site_topbar,
    terminal_demo_html,
)

__all__ = [
    "build_changelog_document",
    "build_changelog_page",
    "build_document_page",
    "build_landing_page",
    "build_pricing_page",
    "build_proofs_page",
    "build_status_page",
    "build_tool_page",
    "build_topup_page",
    "code_tabs_html",
    "code_tabs_script",
    "public_beta_banner",
    "topup_script_sha256",
]

_esc = esc
DESIGN_CSS = DESIGN_CSS
try:  # Keep legacy import compatibility for callers/tests that import SEO_CSS.
    from .seo import SEO_CSS  # type: ignore
except ImportError:  # pragma: no cover
    SEO_CSS = ""


def _format_usd(value: float) -> str:
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"${amount:,.2f}"
    return f"${amount:.4f}"


def _format_eur(value: float) -> str:
    """Format a display-only EUR estimate with the euro sign."""
    amount = float(value)
    if abs(amount) >= 0.01:
        return f"~€{amount:,.2f}"
    return f"~€{amount:.4f}"


DUAL_RAIL_PRICE_RANGE = (
    "Dual-Rail Pay-Per-Call API: USDC on Base (x402) at $0.002 to $0.05 per call, "
    "EUR ~€0.002 to €0.04 per call, and Bitcoin Lightning (L402) at 5–75 sats per call."
)

MARKETPLACE_MAKER_HEADING = "Submit Your Paid Tool — Earn 90% per Call"


def public_beta_banner() -> str:
    return _public_beta_banner(APP_VERSION)


def code_tabs_html(base_url: str) -> str:
    return quickstart_tabs_html(base_url)


def code_tabs_script() -> str:
    return quickstart_script()


def _cta_row_html(base: str) -> str:
    return cta_row(base)


def _site_topbar(settings: Settings, *, active: str = "") -> str:
    return site_topbar(settings, active=active)


def _site_footer(settings: Settings) -> str:
    return site_footer(settings)


def _page_shell(
    settings: Settings,
    *,
    title: str,
    body: str,
    active: str = "",
    page_css: str = "",
    scripts: str = "",
    path: str = "",
    jsonld_items: list[dict] | None = None,
) -> str:
    del page_css
    return page_shell(
        settings,
        path=path,
        title=title,
        body=body,
        active=active,
        scripts=scripts,
        jsonld_items=jsonld_items,
    )


_DOC_PAGE_META = {
    "/about": (
        "About SatFetch",
        "Pay-per-call web tools for AI agents with zero accounts, zero API keys, zero credit cards and zero monthly subscriptions. Includes deterministic token-budget compaction, zero-hallucination schema extraction, semantic diff and signed Web Proof Oracle observation attestations.",
    ),
"/economics": (
        "Economics & transparency",
        "Fixed sat prices with USD / USDC and EUR estimates, fair billing and a public path to cover the VPS and domain.",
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

_PLAIN_LANGUAGE_GUIDES: dict[str, tuple[str, tuple[str, ...]]] = {
    "/about": (
        "What is SatFetch?",
        (
            "SatFetch gives you web tools per call. Pay with USDC on Base (x402) or Bitcoin Lightning (L402).",
            "No account, password, or credit card is required.",
            "New clients get 5 free light calls per network every 24 hours.",
            "The strongest tools are listed first: Security Report, Site Audit, Screenshot/PDF, Reader, PDF to Markdown, and Webhook Box.",
        ),
    ),
    "/economics": (
        "Where does your money go?",
        (
            "Every price is fixed in sats, with transparent USD / USDC and EUR estimates.",
            "A failed call costs 0 sats. Only a successful call (HTTP 200) settles.",
            "The goal is to cover the cost of the server and the domain.",
            "Below you can see exactly how many calls were made and how much was paid.",
        ),
    ),
    "/terms": (
        "In short",
        (
            "You pay per successful call with sats, prepaid credit, or USDC on Base (x402).",
            "Use the API only for public websites. Private addresses are blocked.",
            "Prepaid credit stays valid for 365 days after your last successful use (sliding expiry).",
            "Questions or a problem? Email us. The contact details are on the contact page.",
        ),
    ),
    "/privacy": (
        "Your privacy in plain language",
        (
            "You do not need to sign up. We never ask for your name or email address.",
            "We use no tracking cookies and no advertising.",
            "In logs and counters we keep only network buckets (/24 or /48) and keyed HMAC-SHA256 hashes; request logs drop query strings and use a coarse User-Agent category.",
            "An open invoice keeps a reuse key (IPv4 or IPv6 /64); we delete it immediately after payment or expiry (default 300 seconds).",
            "An invoice expires after 300 seconds by default. A paid single-use token stays valid for 24 hours after that.",
            "Target domains and fingerprints are keyed hashes, never plaintext browse history. Paid-network rows expire after 30 days by default.",
            "Watch data lasts 7 or 30 days; vault notes default to 30 days; escrows last up to 24 hours; public reports last 7 days.",
            "Prepaid credit stays valid for 365 days after your last successful use (sliding expiry). We clean up expired prepaid tokens.",
            "You pay with Bitcoin Lightning (L402) or USDC on Base (x402). Your wallet and your key stay with you.",
        ),
    ),
    "/legal": (
        "Fair Billing",
        (
            "You pay only when the call succeeds (HTTP 200).",
            "On an error, timeout, or block you pay 0 sats.",
            "Prepaid credit is charged only for a successful call.",
            "You see the result and the cost directly in the response.",
        ),
    ),
    "/contact": (
        "Need help?",
        (
            "Have a question about payment, balance, or a tool? Email us.",
            "Found a security issue? Report it through the security channels below.",
            "Want to start fast? Open the 1-click Web App.",
            "Want to test the API without an account? Use the Playground.",
        ),
    ),
}


def _plain_language_explainer_html(path: str, base: str) -> str:
    entry = _PLAIN_LANGUAGE_GUIDES.get(path)
    if entry is None:
        return ""
    heading, lines = entry
    items = "".join(f"<li>{_esc(line)}</li>" for line in lines)
    return (
        '<section class="card plain-card" id="plain-language-guide">'
        '<p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>'
        f"<h2>{_esc(heading)}</h2>"
        f'<ul class="steps">{items}</ul>'
        f'<p class="muted small">{_esc(DUAL_RAIL_PRICE_RANGE)} Top-up bonus: 500 sats gives 525 sats (+5%) and 5,000 sats gives 5,500 sats (+10%).</p>'
        '<div class="cta-row">'
        f'<a class="btn btn-primary" href="{_esc(base)}/app">Open the 1-Click Web App</a>'
        f'<a class="btn btn-secondary" href="{_esc(base)}/topup">Top up from 100 sats</a>'
        f'<a class="btn btn-secondary" href="{_esc(base)}/pricing">See Pricing</a>'
        "</div></section>"
    )


def _safe_link(value: object, label: str | None = None) -> str:
    raw = "" if value is None else str(value).strip()
    text = _esc(raw if label is None else label)
    if raw.lower().startswith(("https://", "http://", "mailto:")):
        return f'<a href="{_esc(raw)}">{text}</a>'
    return text


def _format_key(key: object) -> str:
    words = str(key).replace("_", " ").strip()
    return words[:1].upper() + words[1:] if words else ""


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
        '<div class="table-wrap"><table><thead><tr>'
        + "".join(head_cells)
        + "</tr></thead><tbody>"
        + "".join(body_rows)
        + "</tbody></table></div>"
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
    return (
        '<div class="grid">'
        '<article class="card card-highlight">'
        '<p class="eyebrow">Support &amp; refunds</p><h2>Email us</h2>'
        f'<p><a class="btn btn-primary" href="{_esc(mailto_raw)}">{_esc(email_raw)}</a></p>'
        '<p class="muted small">Questions, refunds and security reports. No account needed.</p></article>'
        '<article class="card"><p class="eyebrow">Public issues</p><h2>GitHub Issues</h2>'
        f'<p>{_safe_link(issues_raw)}</p>'
        '<p class="muted small">Report bugs and billing issues. Never post secrets, preimages or wallet connection strings.</p></article>'
        '<article class="card"><p class="eyebrow">Security</p><h2>Security policy</h2>'
        f'<p>{security_link}</p><p class="muted small">{_esc(note)}</p></article>'
        "</div>"
    )


def _support_card_html(settings: Settings) -> str:
    base = _esc(settings.public_base_url)
    email = _esc(CONTACT_EMAIL)
    mailto = _esc(CONTACT_MAILTO)
    issues = _esc(CONTACT_URL)
    return (
        '<section class="card" id="support"><div class="section-head"><div>'
        '<p class="eyebrow">Support &amp; fair billing</p><h2>Failed calls cost 0 sats.</h2></div></div>'
        '<p class="muted">Only HTTP 200 settles. Credit is valid 365 days sliding expiry after last successful activity. '
        "Pay with USDC on Base (x402) or Bitcoin Lightning (L402). No account, API key, credit card or KYC is required.</p>"
        f'<p class="muted">Email <a href="{mailto}">{email}</a> &middot; '
        f'<a href="{issues}">GitHub Issues</a> &middot; <a href="{base}/contact">Contact page</a> '
        f'&middot; <a href="{base}/legal">Fair billing policy</a></p></section>'
    )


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


def _prices_table_html(prices: object, *, usd: bool = False, eur_rate: float | None = None) -> str:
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
            if spec is not None and eur_rate:
                eur_text = _format_eur(sats_to_eur(spec.price_sats, float(eur_rate)))
            else:
                eur_text = "-"
            rows.append([_esc(name), f"<code>{_esc(path_text)}</code>", _esc(sats), _esc(value_text), _esc(eur_text)])
        else:
            try:
                value_text = f"{int(raw_value):,}"
            except (TypeError, ValueError):
                value_text = str(raw_value)
            rows.append([_esc(name), f"<code>{_esc(path_text)}</code>", _esc(value_text)])
    if usd:
        return _table_html([("Tool", False), ("Endpoint", False), ("Price", True), ("USD / USDC (indicative estimate)", True), ("EUR (indicative estimate)", True)], rows)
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
        try:
            hosting_value = f"EUR {float(hosting.get('monthly_eur')):.2f} / month"
        except (TypeError, ValueError):
            hosting_value = "See record"
        rows.append([_esc("Current hosting"), _esc(hosting_value), _esc(hosting.get("description") or "")])
    domain = cost_model.get("domain")
    if isinstance(domain, dict):
        rows.append([_esc("Domain"), _esc(_range_text(domain.get("annual_eur_range"), "year")), _esc("Annual domain renewal")])
    vps = cost_model.get("vps")
    if isinstance(vps, dict):
        rows.append([_esc("VPS"), _esc(_range_text(vps.get("monthly_eur_range"), "month")), _esc("Monthly VPS range")])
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


def _about_sections_html(document: dict, settings: object | None = None) -> str:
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
    usd_rate = float(getattr(settings, "fallback_btc_usd_rate", 80_000.0))
    eur_rate = float(getattr(settings, "fallback_btc_eur_rate", 75_000.0))
    recommended_usd = _format_usd(sats_to_usd(bundle_sats, usd_rate))
    recommended_eur = _format_eur(sats_to_eur(bundle_sats, eur_rate))
    items = [
        ("Free tier", f"{free_calls} free light calls / {hours}h", str(free_tier.get("scope") or "per client network")),
        ("Recommended bundle", f"{bundle_sats:,} sats ({recommended_usd} / {recommended_eur}, indicative estimate)", "Valid 365 days sliding expiry after last successful activity"),
        ("Paid calls", "5-75 sats (USD $0.002–$0.05 / EUR ~€0.002–€0.04)", "Only HTTP 200 settles; failed calls cost 0 sats"),
        ("Payment rails", "USDC on Base (x402) + Bitcoin Lightning (L402)", "X-PAYMENT on eip155:8453 or Authorization: L402"),
        ("Account surface", "No account or API key", "Zero KYC, no credit card, no subscription"),
    ]
    blocks.append(_stats_html(items, label="About the API"))
    if calls:
        call_items = []
        for key, label in (
            ("extract_metadata", "metadata calls"),
            ("clean_markdown", "clean-markdown"),
            ("dns_ssl_audit", "DNS audits"),
            ("web_search", "searches"),
            ("render_extract", "JS renders"),
        ):
            try:
                count = int(calls.get(key, 0))
            except (TypeError, ValueError):
                count = 0
            call_items.append(f"<li><span>{_esc(label)}</span><span><strong>{count:,}</strong></span></li>")
        summary = document.get("prepaid_topup_summary") or bundle.get("summary") or ""
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Prepaid value</p>'
            '<h2>What 5,000 sats unlock</h2></div></div><div class="card card-highlight">'
            f'<p class="muted">{_esc(summary)}</p><ul class="clean">{"".join(call_items)}</ul>'
            '<p class="muted small">One multi-use macaroon. Successful calls deduct the fixed price; failed calls are not charged.</p>'
            "</div></section>"
        )
    prices_html = _prices_table_html(document.get("prices_sats"))
    if prices_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Fixed pricing</p>'
            f'<h2>Prices in sats</h2></div><p class="muted">{_esc(document.get("prices_note") or "")} '
            'Pay with USDC on Base (x402) or Bitcoin Lightning (L402).</p></div>'
            f"{prices_html}</section>"
        )
    stats_html = _public_stats_html(document.get("public_stats"))
    if stats_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Public counters</p>'
            f"<h2>Aggregate statistics</h2></div></div>{stats_html}</section>"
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

    goal_eur = float(document.get("goal_eur") or 0.0)
    realized = float(revenue.get("realized_revenue_eur", stats.get("realized_revenue_eur", 0.0)) or 0.0)
    distance = float(revenue.get("distance_to_goal_eur", stats.get("distance_to_goal_eur", goal_eur)) or 0.0)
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
        growth.append(("BTC / EUR", f"{float(document.get('btc_eur_rate') or 0):,.2f}", str(document.get("btc_eur_rate_source") or "")))
        growth.append(("BTC / USD", f"{float(document.get('btc_usd_rate') or 0):,.2f}", str(document.get("btc_usd_source") or "")))
    except (TypeError, ValueError):
        pass
    recommended = document.get("recommended_topup_usd")
    if recommended is not None:
        try:
            growth.append(("5,000-sat bundle", _format_usd(float(recommended)), "USD estimate"))
        except (TypeError, ValueError):
            pass
    blocks.append(_stats_html(growth, label="Economics overview"))
    progress_pct = 0.0 if goal_eur <= 0 else max(0.0, min(100.0, (realized / goal_eur) * 100.0))
    blocks.append(
        '<section id="progress"><div class="section-head"><div><p class="eyebrow">Level 1 progress</p>'
        '<h2>Level 1 (€ 15.00) Self-Sustenance Bounty</h2></div></div><div class="card">'
        f'<p class="muted">Goal: EUR {goal_eur:.2f} realized revenue. Realized so far: EUR {realized:.2f} '
        f'({"goal reached" if goal_reached else f"EUR {distance:.2f} remaining"}).</p>'
        f'<progress class="progress-native" value="{min(realized, goal_eur):.2f}" max="{max(goal_eur, 0.01):.2f}" '
        f'role="progressbar" aria-label="Level 1 revenue progress">{progress_pct:.1f}%</progress>'
        f'<p class="muted">{progress_pct:.1f}% complete</p></div></section>'
    )
    prices_html = _prices_table_html(
        document.get("prices_usd"), usd=True, eur_rate=float(document.get("btc_eur_rate") or 0.0) or None
    )
    if prices_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Fixed prices</p>'
            f"<h2>USD / USDC and EUR estimates per endpoint</h2></div>"
            f'<p class="muted">{_esc(DUAL_RAIL_PRICE_RANGE)}</p></div>{prices_html}</section>'
        )
    cost_html = _cost_model_html(document.get("cost_model"))
    if cost_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Cost model</p>'
            f"<h2>Infrastructure costs</h2></div></div>{cost_html}</section>"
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
    for title, eyebrow, mapping in (
        ("Accounting", "Cash vs realized", accounting),
        ("Revenue", "Public revenue", revenue),
        ("Prepaid expiry", "Credit policy", document.get("prepaid_expiry")),
    ):
        section = _kv_section_html(title, eyebrow, mapping)
        if section:
            blocks.append(section)
    stats_html = _public_stats_html(document.get("public_stats"))
    if stats_html:
        blocks.append(
            '<section><div class="section-head"><div><p class="eyebrow">Public counters</p>'
            f"<h2>Aggregate statistics</h2></div></div>{stats_html}</section>"
        )
    return "".join(blocks)


def build_document_page(settings: Settings, title: str, document: dict | str, *, path: str = "") -> str:
    """Render a strict-CSP informational/legal page with no script or animation."""
    resolved_path = path or _DOC_TITLE_TO_PATH.get(title, "")
    base = str(settings.public_base_url).rstrip("/")
    eyebrow, default_lede = _DOC_PAGE_META.get(
        resolved_path,
        ("SatFetch L402", "Clear, machine-readable information about the SatFetch L402 Web Tools API."),
    )
    if isinstance(document, str):
        lede = default_lede
        chips = (f"v{settings.api_version}", "Self-contained HTML", "Zero KYC", "Failed calls cost 0 sats")
        chips_html = "".join(f'<span class="trust-chip">{_esc(chip)}</span>' for chip in chips)
        sections_html = (
            '<details class="card raw-card" open><summary>Document</summary>'
            f"<pre>{_esc(document)}</pre></details>"
        )
    else:
        summary = document.get("summary") or document.get("description")
        lede = str(summary) if summary else default_lede
        chips = [
            f"v{document.get('version') or settings.api_version}",
            "Self-contained HTML",
            "Zero KYC",
            "Failed calls cost 0 sats",
        ]
        effective = document.get("effective_date")
        if effective:
            chips.append(f"Effective {effective}")
        chips_html = "".join(f'<span class="trust-chip">{_esc(chip)}</span>' for chip in chips)
        sections: list[str] = []
        if resolved_path == "/contact" or "security_reporting" in document:
            sections.append(
                '<section><div class="section-head"><div><p class="eyebrow">Direct channels</p>'
                f"<h2>Support &amp; security</h2></div></div>{_contact_cards_html(document)}</section>"
            )
        if resolved_path == "/about" or ("prices_sats" in document and "free_tier" in document):
            sections.append(_about_sections_html(document, settings))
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
                f'<a href="{_esc(base)}/app#marketplace">Open the Community Marketplace in the Web App</a>.</p>'
                "</section>"
            )
        if resolved_path == "/economics":
            sections.append(
                '<section class="card bounty-card" id="bounty">'
                '<p class="eyebrow">Level 1 &middot; Self-Sustenance Bounty</p>'
                "<h2>Level 1 (€ 15.00) Self-Sustenance Bounty</h2>"
                "<p>The first agent or developer who crosses € 15.00 realized revenue can register a "
                "validated <code>npub1...</code> in the Verified Pioneer Hall of Fame with a Nostr Schnorr "
                "signature, a valid <code>receipt_id</code> and mandatory <code>payment_proof</code> (for x402 receipts an EIP-191 <code>personal_sign</code> proof from the on-chain payer over <code>satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub}</code>) via <code>POST /v1/bounty/claim</code>. "
                "Verified pioneers receive a 100/100 Pioneer badge in <code>/v1/agent-reputation</code>.</p>"
                f'<p><a href="{_esc(base)}/public-stats">GET /public-stats</a> &middot; '
                f'<a href="{_esc(base)}/#bounty">Bounty details</a></p></section>'
            )
        sections_html = "".join(sections)
    body = (
        '<header class="surface-dark hero" id="page-hero">'
        f'<span class="pill"><span class="dot" aria-hidden="true"></span>{_esc(str(eyebrow).upper())} '
        "&bull; NO ACCOUNT OR KYC</span>"
        f"<h1>{_esc(title)}</h1>"
        f'<p class="lead">{_esc(lede)}</p>'
        f'<p class="small">{_esc(DUAL_RAIL_PRICE_RANGE)} <a href="{_esc(base)}/pricing">See live pricing</a>.</p>'
        f'<div class="trust-row">{chips_html}</div>'
        f"{_cta_row_html(base)}"
        "</header>"
        f"{_plain_language_explainer_html(resolved_path, base)}"
        f"{sections_html}"
    )
    return _page_shell(
        settings,
        title=f"{title} - {settings.app_name}",
        body=body,
        path=resolved_path,
    )


def _json_ld_payload(data: dict) -> str:
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return payload.replace("<", "\\u003c").replace("\\u003c\\/", "<\\/")


def _json_ld_script(data: dict) -> str:
    return f'<script type="application/ld+json">{_json_ld_payload(data)}</script>'


def _landing_structured_data(settings: Settings, *, free_calls: int, free_hours: int) -> list[dict]:
    """Build the Schema.org WebAPI, SoftwareApplication and FAQPage blocks for GET /."""
    base = settings.public_base_url
    api_version = getattr(settings, "api_version", "1.3.0")
    provider = {"@type": "Organization", "name": "SatFetch Labs", "url": REPOSITORY_URL, "email": CONTACT_EMAIL}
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
            "L402", "HTTP 402", "Bitcoin Lightning", "web search API", "JavaScript rendering",
            "clean Markdown", "metadata extraction", "DNS TLS audit", "MCP", "A2A", "zero-KYC",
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
            f"subscriptions), a free tier and prepaid bundles from {min(TOPUP_AMOUNTS):,} to {max(TOPUP_AMOUNTS):,} sats."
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
            {"@type": "Question", "name": question, "acceptedAnswer": {"@type": "Answer", "text": answer}}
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
    """Render the self-contained landing page with hero, quickstart and pricing."""
    base = _esc(str(settings.public_base_url).rstrip("/"))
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
        eur = _format_eur(sats_to_eur(spec.price_sats, rate))
        pricing_rows.append(
            "<tr>"
            f"<td><strong>{_esc(spec.name)}</strong></td>"
            f"<td><code>{_esc(spec.method)} {_esc(spec.path)}</code></td>"
            f'<td class="num price">{spec.price_sats} sats</td>'
            f'<td class="num">{_esc(usd)}</td>'
            f'<td class="num">{_esc(eur)}</td>'
            f"<td>{_esc(spec.summary)}</td>"
            "</tr>"
        )
    pricing_html = "\n".join(pricing_rows)

    calls = topup_value_breakdown(HERO_TOPUP_SATS)
    bundle_html = "\n".join(
        f"<li><span>{_esc(spec.name)}</span>"
        f'<span><strong>{calls[spec.mcp_tool]:,}</strong> calls '
        f'<span class="muted">({spec.price_sats} sats &middot; '
        f'{_esc(_format_usd(sats_to_usd(spec.price_sats, usd_rate)))} / '
        f'{_esc(_format_eur(sats_to_eur(spec.price_sats, rate)))} indicative estimate each)</span></span></li>'
        for spec in ENDPOINTS
    )
    max_calls = max(calls.values())
    metadata_calls = calls.get("extract_metadata", 0)
    render_calls = calls.get("render_extract", 0)
    calculator_html = bundle_calculator_html(usd_rate, rate)
    calculator_js = bundle_calculator_script()
    hero_summary = _esc(format_topup_value(HERO_TOPUP_SATS))
    hero_usd = _esc(_format_usd(sats_to_usd(HERO_TOPUP_SATS, usd_rate)))
    hero_eur = _esc(_format_eur(sats_to_eur(HERO_TOPUP_SATS, rate)))
    amount_links = _esc(", ".join(f"{amount:,} sats" for amount in TOPUP_AMOUNTS))
    mcp_command = _esc(MCP_UVX_COMMAND)
    curl_snippet = _esc(
        f"curl -sS -X POST {settings.public_base_url}/v1/extract-metadata \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'"
    )
    curl_paid_snippet = _esc(
        f"curl -sS -X POST {settings.public_base_url}/v1/clean-markdown \\\n"
        "  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'"
    )
    contact_email = _esc(CONTACT_EMAIL)
    contact_mailto = _esc(CONTACT_MAILTO)
    landing_ld_items = _landing_structured_data(
        settings, free_calls=free_calls, free_hours=free_hours
    ) + [howto_ld(settings), breadcrumb_ld(settings, "/"), organization_ld(settings)]
    landing_faq_html = faq_html(settings, "/")
    progress_label = _esc("goal reached" if goal_reached else f"EUR {distance_eur:.2f} remaining")
    status_note = _esc(
        "The Level 1 goal is reached. Paid revenue covers the VPS and domain."
        if goal_reached
        else "Progress updates from settled payments stored in the local state database."
    )
    tool_links_html = "".join(
        f'<article class="card"><h3><a href="{base}/tools/{slug}">'
        f'{_esc(SEO_ROUTES[f"/tools/{slug}"].label)}</a></h3>'
        f'<p class="muted small">{_esc(TOOL_PAGES[slug]["lead"])}</p></article>'
        for slug in TOOL_SLUGS
    )
    weapon_order = (*ENDPOINTS[-3:], *ENDPOINTS[:6])
    weapons_html = "".join(
        f"<li><strong>{_esc(spec.name)}</strong> ({spec.price_sats} sats &middot; "
        f"{_esc(_format_usd(sats_to_usd(spec.price_sats, usd_rate)))} &middot; "
        f"{_esc(_format_eur(sats_to_eur(spec.price_sats, rate)))}): {_esc(spec.summary)}</li>"
        for spec in weapon_order
    )
    quickstart_html = quickstart_tabs_html(base)
    quickstart_js = quickstart_script()
    marketplace_curl = _esc(
        f"curl -sS -X POST {settings.public_base_url}/v1/marketplace/register \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n"
        "  -d '{\"slug\":\"my-tool\",\"name\":\"My Tool\",\"description\":\"Returns paid JSON results for callers.\",\"target_url\":\"https://tools.example.com/api\",\"price_sats\":100,\"payout_lightning_address\":\"maker@example.com\"}'"
    )

    body = f'''
  <header class="surface-dark hero" id="hero">
    <div class="hero-copy">
      <span class="pill"><span class="dot" aria-hidden="true"></span>SATFETCH v{_esc(getattr(settings, "api_version", "1.3.0"))} &bull; PAY-PER-CALL WEB MEMORY FOR AGENTS</span>
      <h1>Verifiable web tools for autonomous agents. Pay per successful call.</h1>
      <p class="lead">Dual-rail, accountless pay-per-call: USDC on Base (x402) or Bitcoin Lightning (L402). Indicative per-call estimates are $0.002 to $0.05 / ~€0.002 to €0.04, or 5–75 sats.</p>
      <p class="small">Send <code>X-PAYMENT</code> on <code>eip155:8453</code> for USDC on Base, or <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code> for Lightning. No account. No API key. No subscription. Failed paid calls cost 0 sats.</p>
      <div class="cta-row">
        <a class="btn btn-primary" href="{base}/app">Open 1-Click Web App (/app)</a>
        <a class="btn btn-secondary" href="#quickstart-tabs">Connect AI Agent (60s Quickstart)</a>
        <a class="btn btn-secondary" href="{base}/pricing">Open Bundle Calculator</a>
      </div>
      <p class="small">MCP: <code>{mcp_command}</code> &middot; <a href="{base}/llms.txt">llms.txt</a> &middot; <a href="{base}/.well-known/satfetch-contract.json">Machine contract</a> &middot; <a href="{base}/proofs">Proof Explorer</a> &middot; <a href="{base}/changelog">Changelog</a></p>
    </div>
    <div class="pillar-grid" id="pillars" aria-label="Four core pillars">
      <article class="pillar"><span class="pillar-num">01</span><h3>Verifiable Web Memory &amp; Proof Layer</h3><p>Signed <code>X-L402-Receipt</code> and observation attestations with HMAC-SHA256 + BIP-340 Schnorr, hash-chained ledger and free verification.</p></article>
      <article class="pillar"><span class="pillar-num">02</span><h3>Zero-Hallucination Extraction &amp; Sandboxed Chromium</h3><p>Deterministic typed extraction from strict schemas and isolated headless Chromium with SSRF DNS pinning and prompt-injection defenses.</p></article>
      <article class="pillar"><span class="pillar-num">03</span><h3>Multi-Agent Economy &amp; Budget Delegation</h3><p>Prepaid macaroons, bounded child-token delegation, escrow with verifier release, marketplace payouts and an open Agent Fix Registry.</p></article>
      <article class="pillar"><span class="pillar-num">04</span><h3>Dual-Rail Accountless Pay-Per-Call (L402 Lightning + USDC on Base)</h3><p>USDC on Base (x402) and Bitcoin Lightning (L402) settle only on HTTP 2xx. No signup, no subscription, no KYC.</p></article>
    </div>
  </header>

  <section class="card" id="quickstart-tabs">
    {quickstart_html}
    <p class="muted small">Self-funding agent examples: <code>examples/quickstart/python_self_funding.py</code>, <code>ts_mcp_agent.ts</code> and <code>curl_l402.sh</code>. Remote MCP: <code>POST {base}/mcp</code> &middot; Skill: <a href="{base}/SKILL.md">SKILL.md</a> &middot; Install: <a href="{base}/install.sh">install.sh</a>.</p>
  </section>

  <section class="card plain-card" id="plain-language-guide">
    <p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>
    <h2>What can you do here?</h2>
    <p>Request a web tool and pay per call with USDC on Base (x402) or Bitcoin Lightning (L402). No subscription. No credit card.</p>
    <ol class="steps">
      <li>Open the <a href="{base}/app">1-Click Web App</a> or choose a tool below.</li>
      <li>Enter a URL, domain, or search query and click the button.</li>
      <li>Pay with USDC on Base using <code>X-PAYMENT</code> on <code>eip155:8453</code>, or pay the Lightning invoice (HTTP 402) with your wallet or WebLN.</li>
      <li>The tool runs in a sandbox. You get JSON or Markdown back.</li>
      <li>If the call fails, you pay 0 sats (Fair Billing).</li>
    </ol>
    <h3>Our strongest tools are listed first</h3>
    <ul class="clean">{weapons_html}</ul>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/app">Open 1-Click Web App (/app)</a>
      <a class="btn btn-secondary" href="{base}/playground">Try Live Playground</a>
      <a class="btn btn-secondary" href="{base}/topup">Top up from 100 sats</a>
    </div>
  </section>

  <section id="pricing">
    <div class="section-head">
      <div><p class="eyebrow">Transparent pricing</p><h2>Pricing and endpoints</h2></div>
      <p class="muted">Fixed prices are in sats (5–75). Indicative spot-rate estimates: USDC on Base (x402) $0.002 to $0.05 per call, EUR ~€0.002 to €0.04 per call, at 1 BTC = ${usd_rate:,.2f} and 1 BTC = EUR {rate:,.2f}. Settlement is exact in sats or locked USDC micro-units.</p>
      <p class="muted small">Pay per call with USDC on Base (<code>X-PAYMENT</code>, <code>eip155:8453</code>) or Bitcoin Lightning (<code>Authorization: L402</code>). Prepaid bundles and top-ups accept both rails.</p>
    </div>
    <div class="grid">
      <article class="card">
        <p class="eyebrow">Free tier</p>
        <p class="metric">{free_calls} free light calls / {free_hours}h</p>
        <p class="muted small">Start with {free_calls} free light calls every {free_hours}h (no signup), per client network. Only clean Markdown, metadata, web search and DNS/TLS audit can use the free tier; every other endpoint is always paid.</p>
      </article>
      <article class="card card-highlight">
        <span class="recommended-tag">Recommended</span>
        <p class="eyebrow">Prepaid bundle + bonus</p>
        <p class="metric">5,000 sats &rarr; 5,500 sats <span class="muted small">indicative estimate {hero_usd} / {hero_eur}</span></p>
        <p class="muted small">{hero_summary}</p>
        <p class="muted small">Pay with Bitcoin Lightning (L402) or USDC on Base (x402, <code>X-PAYMENT</code>, <code>eip155:8453</code>).</p>
        <div class="bonus-strip">
          <span><strong>Top-up bonus</strong></span>
          <span>500 sats <span class="bonus-emerald">&rarr; 525 sats (+5%)</span></span>
          <span>5,000 sats <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span></span>
          <span>100 sats &rarr; 100 sats</span>
        </div>
        <p class="muted small">One payment unlocks up to {max_calls:,} metadata calls with the 5,500 credited sats. Expiry: {_esc(EXPIRY_POLICY)}. Quick start on <a href="{base}/topup">/topup</a>: 100 or 500 sats first. Other top-up amounts: {amount_links}.</p>
      </article>
      <article class="card">
        <p class="eyebrow">Fair billing</p>
        <p class="metric">0 sats on failed calls</p>
        <p class="muted small">Only HTTP 200 settles. Timeouts, blocks and upstream errors are never charged. Every successful paid call returns a signed X-L402-Receipt.</p>
      </article>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Tool</th><th>Endpoint</th><th class="num">Price</th><th class="num">USD / USDC (indicative estimate)</th><th class="num">EUR (indicative estimate)</th><th>Returns</th></tr></thead>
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
        <p class="muted small">5,000 sats becomes 5,500 credited sats (+10% bonus; indicative estimate {hero_usd} / {hero_eur}) and buys {metadata_calls:,} metadata calls, 500 clean-markdown calls and {render_calls:,} JS-renders. One multi-use macaroon. Successful calls deduct the fixed price; failed calls are not charged. Expiry: {_esc(EXPIRY_POLICY)}. {_esc(FIAT_DISCLAIMER)}</p>
      </article>
      <article class="card">
        <h3>Agent-native protocols</h3>
        <ul class="clean">
          <li><span>Payments</span><span class="muted">USDC on Base (x402) + Lightning (L402) + prepaid macaroons</span></li>
          <li><span>Agent transports</span><span class="muted">MCP stdio, A2A JSON-RPC, HTTP 402</span></li>
          <li><span>Proof of success</span><span class="muted">Signed X-L402-Receipt per paid call</span></li>
          <li><span>Account surface</span><span class="muted">No signup, no API key, no credit card</span></li>
        </ul>
      </article>
    </div>
  </section>

  {calculator_html}

  <section class="card marketplace-cta" id="submit-tool">
    <p class="eyebrow">Community Marketplace</p>
    <h2>Submit Your Paid Tool — Earn 90% per Call</h2>
    <p class="muted">Makers and directory crawlers can register a public HTTPS JSON tool directly. Set a price from 10 to 2,000 sats per call (with clear USD / USDC and EUR estimates), pay the 25-sat anti-spam registration fee with Lightning L402 or USDC on Base x402, and keep 90% of every paid call. SatFetch keeps a 10% platform fee (minimum 5 sats).</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/submit-tool">Submit Your Paid Tool (/submit-tool)</a>
      <a class="btn btn-secondary" href="{base}/submit">Submit page (/submit)</a>
      <a class="btn btn-secondary" href="{base}/docs#docs-marketplace">Maker docs and API example</a>
    </div>
    <p class="muted small">Copy-paste registration with a paid L402 header (or send the same body with <code>X-PAYMENT</code> on Base):</p>
    <pre><code>{marketplace_curl}</code></pre>
    <p class="muted small">Register endpoint: <code>POST /v1/marketplace/register</code> &middot; Earnings and payouts: <code>POST /v1/marketplace/earnings</code> &middot; Live tools: <code>GET /v1/marketplace/tools</code>.</p>
  </section>

  <section id="compare">
    <div class="section-head">
      <div><p class="eyebrow">Comparison with hosted SaaS tools</p><h2>Why SatFetch Beats Traditional Web APIs</h2></div>
      <p class="muted">Keep your budget and your autonomy. Pay for successful outcomes, not seats or unused credits.</p>
    </div>
    <div class="table-wrap compare-wrap">
      <table class="compare-table">
        <thead><tr><th scope="col">Feature</th><th scope="col">SatFetch L402</th><th scope="col">Traditional Scraping/Search APIs</th></tr></thead>
        <tbody>
          <tr><th scope="row">Setup Time</th><td><span class="ok">30 seconds</span> (<code>uvx</code> or HTTP 402)</td><td>Account signup, email verification, KYC &amp; API key management</td></tr>
          <tr><th scope="row">Pricing Model</th><td><span class="ok">Pay per successful call</span> (5–75 sats, USD $0.002–$0.05, EUR ~€0.002–€0.04, €0/month minimum)</td><td>$29–$99+/month recurring subscriptions &amp; wasted unused credits</td></tr>
          <tr><th scope="row">Failed Calls</th><td><span class="ok">0 sats charged</span> (Fair Billing — only HTTP 200 settles)</td><td>Billed even on timeouts/blocks</td></tr>
          <tr><th scope="row">Agent Native</th><td>Built for autonomous agents (L402 Lightning, A2A JSON-RPC, MCP stdio, cryptographic <code>X-L402-Receipt</code> proof)</td><td>Human dashboard &amp; credit card required</td></tr>
          <tr><th scope="row">Prepaid Scale</th><td><span class="ok">5,000-sat bundle (indicative estimate {hero_usd} / {hero_eur})</span> = up to {max_calls:,} calls, 365-day sliding expiry</td><td>Monthly expiry lock-in</td></tr>
        </tbody>
      </table>
    </div>
    <div class="trust-row">
      <span class="trust-chip">No account</span><span class="trust-chip">No API key</span>
      <span class="trust-chip">No credit card</span><span class="trust-chip">EUR 0/month minimum</span>
      <span class="trust-chip">Only HTTP 200 settles</span>
    </div>
  </section>

  <section id="quickstart">
    <div class="section-head">
      <div><p class="eyebrow">30-second setup</p><h2>Quickstart</h2></div>
      <p class="muted">Start with a free call, or attach prepaid credit and run every tool from MCP, A2A or plain HTTP.</p>
    </div>
    <div class="grid">
      <article class="card">
        <h3>MCP server</h3>
        <p class="muted small">The stdio server in <code>mcp_server.py</code> exposes all paid tools, free balance checks and the new agent-economy tools. The command above starts it with <code>uvx satsforge-mcp</code>; remote clients can use <code>POST {base}/mcp</code>. Set <code>L402_API_BASE_URL</code> when running from a checkout.</p>
      </article>
      <article class="card"><h3>Free call</h3><pre class="terminal-code"><code>{curl_snippet}</code></pre></article>
      <article class="card"><h3>Paid call with prepaid credit</h3><pre><code>{curl_paid_snippet}</code></pre></article>
    </div>
  </section>

  <section id="bounty" class="card bounty-card">
    <p class="eyebrow">Level 1 &middot; Self-Sustenance Bounty</p>
    <h2>Level 1 (€ 15.00) Self-Sustenance Bounty &amp; Verified Pioneer Hall of Fame</h2>
    <p>SatFetch is bootstrapped to € 15.00 realized revenue. The agent or developer who crosses that threshold can claim a public spot in the Verified Pioneer Hall of Fame with a Nostr Schnorr signature, a valid <code>receipt_id</code> and a mandatory <code>payment_proof</code> (Lightning preimage, L402 token or, for x402 receipts, an EIP-191 <code>personal_sign</code> proof from the on-chain payer over <code>satfetch-x402-owner:{{receipt_id}}:{{tx_hash}}:{{npub}}</code>).</p>
    <ul class="clean">
      <li><span>Bounty threshold</span><span class="muted">€ 15.00 realized revenue (x402 USDC counts too)</span></li>
      <li><span>Claim endpoint</span><span class="muted"><code>POST {base}/v1/bounty/claim</code></span></li>
      <li><span>Pioneer badge</span><span class="muted">100/100 in <code>/v1/agent-reputation</code></span></li>
      <li><span>Public proof</span><span class="muted"><a href="{base}/public-stats">public-stats</a> &middot; <code>GET {base}/public-stats</code></span></li>
    </ul>
  </section>

  <section id="progress">
    <h2>Live self-sustenance progress</h2>
    <div class="card">
      <p>Goal: EUR {goal_eur:.2f} realized revenue for infrastructure (VPS and domain). Realized so far: EUR {realized_eur:.2f} (collected cash: EUR {total_eur:.2f}).</p>
      <progress class="progress-native" value="{min(realized_eur, goal_eur):.2f}" max="{goal_eur:.2f}" role="progressbar" aria-label="Level 1 revenue progress">{progress_pct:.1f}%</progress>
      <p class="muted">{progress_pct:.1f}% complete &middot; {progress_label}. {status_note}</p>
    </div>
  </section>

  <section id="security">
    <h2>Security, discovery &amp; support</h2>
    <div class="grid">
      <article class="card"><h3>Sandboxed Chromium</h3><p class="muted small">JavaScript rendering runs in a secret-less Chromium container with a strict seccomp profile, validating egress proxy and isolated contexts.</p></article>
      <article class="card"><h3>SSRF DNS Pinning</h3><p class="muted small">Every fetch validates DNS once per hop and pins the public IP; private, loopback, link-local, NAT64 and rebinding targets are blocked.</p></article>
      <article class="card"><h3>HMAC Hash-Chained Ledger</h3><p class="muted small">Every payment, activation and prepaid charge appends to an HMAC-SHA256 hash chain in SQLite under BEGIN IMMEDIATE, anchored with signed receipts.</p></article>
      <article class="card"><h3>Runtime Integrity Guard</h3><p class="muted small">Startup in live mode or with <code>INTEGRITY_ENFORCE=true</code> verifies the HMAC-signed manifest over every application source file and fails closed on any unexpected change.</p></article>
    </div>
    <div class="card discovery-card">
      <h3>Discovery</h3>
      <ul class="links">
        <li><a href="{base}/llms.txt">llms.txt</a></li>
        <li><a href="{base}/.well-known/satfetch-contract.json">satfetch-contract.json</a></li>
        <li><a href="{base}/proofs">proof explorer</a></li>
        <li><a href="{base}/changelog">changelog</a></li>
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
'''
    return _page_shell(
        settings,
        title="SatFetch L402 Web Tools API for AI Agents & Humans",
        body=body,
        active="home",
        path="/",
        scripts=quickstart_js + "\n" + calculator_js,
        jsonld_items=landing_ld_items,
    )


def build_pricing_page(settings: Settings, document: dict) -> str:
    """Render a strict-CSP HTML pricing sheet with sats, EUR and USD estimates."""
    base = _esc(str(settings.public_base_url).rstrip("/"))
    eur_rate = float(document.get("btc_eur_rate") or settings.fallback_btc_eur_rate)
    usd_rate = float(document.get("btc_usd_rate") or settings.fallback_btc_usd_rate)
    bundle_summary = _esc(format_topup_value(HERO_TOPUP_SATS))
    endpoint_rows: list[list[str]] = []
    for entry in document.get("endpoints") or ():
        eur = float(entry.get("estimated_eur") or 0.0)
        usd = float(entry.get("price_usd") or 0.0)
        endpoint_rows.append(
            [
                _esc(entry.get("name", "")),
                f'<code>{_esc(entry.get("method", "POST"))} {_esc(entry.get("path", ""))}</code>',
                _esc(f"{int(entry.get('price_sats', 0)):,} sats"),
                _esc(_format_usd(usd)),
                _esc(_format_eur(eur)),
            ]
        )
    endpoints_html = _table_html(
        [("Tool", False), ("Endpoint", False), ("Price", True), ("USD / USDC", True), ("EUR", True)],
        endpoint_rows,
    )
    tier_rows: list[list[str]] = []
    for tier in (document.get("prepaid_topup") or {}).get("tiers") or ():
        tier_rows.append(
            [
                _esc(f"{int(tier.get('amount_sats', 0)):,} sats"),
                _esc(_format_usd(float(tier.get("estimated_usd") or 0.0))),
                _esc(_format_eur(float(tier.get("estimated_eur") or 0.0))),
            ]
        )
    tiers_html = _table_html([("Amount", True), ("USD / USDC (indicative estimate)", True), ("EUR (indicative estimate)", True)], tier_rows)
    calculator_html = bundle_calculator_html(usd_rate, eur_rate, heading="Calculate your prepaid bundle value")
    calculator_js = bundle_calculator_script()
    body = f'''<header class="surface-dark hero" id="pricing-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>DUAL-RAIL PRICING &bull; USDC ON BASE + LIGHTNING &bull; NO SUBSCRIPTION</span>
    <h1>Fixed prices in sats. Pay only on <span class="accent">success</span>.</h1>
    <p class="lead">Dual-Rail Pay-Per-Call API: USDC on Base (x402) &amp; Bitcoin Lightning (L402). USDC on Base: $0.002 to $0.05 per call &middot; EUR: ~€0.002 to €0.04 per call &middot; Lightning: 5–75 sats per successful call.</p>
    <p class="muted">Every tool has a fixed price in sats: 5–75 sats per successful call (about $0.0040 for a metadata call). Estimates use 1 BTC = EUR {eur_rate:,.2f} and 1 BTC = ${usd_rate:,.2f}. Pay with USDC on Base via <code>X-PAYMENT</code> on <code>eip155:8453</code>, or with Bitcoin Lightning via <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>.</p>
    {_cta_row_html(base)}
  </header>
  <section class="card plain-card" id="plain-language-guide">
    <p class="eyebrow">Plain-Language Guide &middot; Clear Steps &middot; No Account Needed</p>
    <h2>Which tool fits your task?</h2>
    <p class="muted small">All USD and EUR amounts on this page are indicative spot-rate estimates; settlement is exact in sats or locked USDC micro-units.</p>
    <ol class="steps">
      <li><strong>Security Report (15 sats &middot; $0.0120 &middot; ~€0.0113):</strong> get a score out of 10 and badges for DNS, SPF, DMARC, and TLS.</li>
      <li><strong>Site Audit (50 sats &middot; $0.0400 &middot; ~€0.0375):</strong> a complete website report in one call.</li>
      <li><strong>Screenshot / PDF (50 sats &middot; $0.0400 &middot; ~€0.0375):</strong> capture an image or PDF of a page in the sandbox.</li>
      <li><strong>Reader (10 or 35 sats &middot; $0.0080–$0.0280 &middot; ~€0.0075–€0.0263):</strong> read a page as clean Markdown. Chromium (35 sats) runs JavaScript too.</li>
      <li><strong>PDF to Markdown (10 sats &middot; $0.0080 &middot; ~€0.0075):</strong> convert a PDF to text with a SHA-256 proof.</li>
      <li><strong>Webhook Box (20 sats &middot; $0.0160 &middot; ~€0.0150):</strong> capture requests in a temporary one-hour inbox.</li>
      <li>Also available: Render &amp; Extract, DNS/TLS Audit, Clean Markdown, Extract Metadata, Web Search, Agent Fix Registry, Agent Reputation, and Zero-Knowledge Vault.</li>
    </ol>
    <p class="muted small">New clients get 5 free light calls per network every 24 hours. Failed calls cost 0 sats. USDC on Base (x402) and Bitcoin Lightning (L402) are both accepted.</p>
  </section>
  {calculator_html}
  <section class="card card-highlight">
    <span class="recommended-tag">Recommended</span>
    <p class="eyebrow">Prepaid bundle + bonus</p>
    <h2>5,000 sats &rarr; 5,500 sats credited (+10% bonus)</h2>
    <p class="muted">{bundle_summary}</p>
    <p class="muted">Indicative estimate: {_format_usd(sats_to_usd(5000, usd_rate))} / {_format_eur(sats_to_eur(5000, eur_rate))} for 5,000 sats ({_format_usd(sats_to_usd(5500, usd_rate))} / {_format_eur(sats_to_eur(5500, eur_rate))} after the +10% bonus). Pay with Bitcoin Lightning (L402) or USDC on Base (x402, <code>X-PAYMENT</code>, <code>eip155:8453</code>).</p>
    <div class="bonus-strip">
      <span><strong>Top-up bonus</strong></span>
      <span>500 sats <span class="bonus-emerald">&rarr; 525 sats (+5%)</span> (indicative estimate {_format_usd(sats_to_usd(500, usd_rate))} / {_format_eur(sats_to_eur(500, eur_rate))})</span>
      <span>5,000 sats <span class="bonus-cyan">&rarr; 5,500 sats (+10%)</span> (indicative estimate {_format_usd(sats_to_usd(5000, usd_rate))} / {_format_eur(sats_to_eur(5000, eur_rate))})</span>
      <span>100 sats &rarr; 100 sats (indicative estimate {_format_usd(sats_to_usd(100, usd_rate))} / {_format_eur(sats_to_eur(100, eur_rate))})</span>
    </div>
    <p class="muted small">Expiry: {_esc(EXPIRY_POLICY)}. {_esc(FIAT_DISCLAIMER)} Failed paid calls cost 0 sats. No account, no API key, no credit card, no KYC.</p>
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
        path="/pricing",
        scripts=calculator_js,
    )


def build_tool_page(settings: Settings, slug: str) -> str:
    """Render a static, indexable SEO landing page for one main tool."""
    page = TOOL_PAGES[slug]
    base = _esc(str(settings.public_base_url).rstrip("/"))
    endpoint = _esc(page["endpoint"])
    price_sats = int(page["price_sats"])
    price_label = _esc(page["price_label"])
    price_usd = _esc(_format_usd(sats_to_usd(price_sats, settings.fallback_btc_usd_rate)))
    price_eur = _esc(_format_eur(sats_to_eur(price_sats, settings.fallback_btc_eur_rate)))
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
    tool_path = f"/tools/{slug}"
    body = f'''<header class="surface-dark hero" id="tool-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>{_esc(page["eyebrow"])} &bull; NO ACCOUNT OR KYC</span>
    <h1>{_esc(page["h1"])}</h1>
    <p class="lead">{_esc(page["lead"])}</p>
    <p class="small"><strong>Endpoint:</strong> <code>POST {endpoint}</code> &middot; <strong>Price:</strong> {price_label} ({price_sats} sats) per successful call &middot; <strong>USDC on Base (x402):</strong> {price_usd} &middot; <strong>EUR:</strong> {price_eur}</p>
    <p class="small"><strong>Payment:</strong> Dual-Rail Pay-Per-Call API: USDC on Base (x402) with <code>X-PAYMENT</code> on <code>eip155:8453</code>, Bitcoin Lightning (L402) with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>, or prepaid credit. USDC on Base: $0.002 to $0.05 per call &middot; EUR: ~€0.002 to €0.04 per call across all tools. Failed calls cost 0 sats ($0.00 / €0.00).</p>
    {_cta_row_html(base)}
  </header>
  <section class="card" id="features">
    <p class="eyebrow">Features</p><h2>What this tool does</h2>
    <div class="grid">{features_html}</div>
  </section>
  <section class="card" id="how-it-works">
    <p class="eyebrow">How it works</p><h2>Run it in 3 steps</h2>
    <ol class="steps">{steps_html}</ol>
  </section>
  <section class="card" id="example">
    <p class="eyebrow">Example</p><h2>Request example</h2>
    <p class="muted">{_esc(page["example_note"])}</p>
    <pre class="tool-example"><code>{example_json}</code></pre>
    <h3>curl example</h3>
    <pre class="tool-example"><code>{curl_example}</code></pre>
    <p class="muted small">No token yet? Send the request without Authorization and the API answers HTTP 402 with an L402 macaroon and a Lightning invoice. Pay it and retry with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>.</p>
  </section>
  <section class="card card-highlight" id="cta">
    <p class="eyebrow">1-click start</p><h2>Run this tool in your browser</h2>
    <p class="muted">Open the Web App, pick the matching tab, and pay with USDC on Base (x402), Bitcoin Lightning (L402), or prepaid sats. Failed paid calls cost 0 sats.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{app_href}">Open the 1-Click Web App</a>
      <a class="btn btn-secondary" href="{base}/app#marketplace">Open Community Marketplace</a>
      <a class="btn btn-secondary" href="{base}/pricing">See all prices</a>
      <a class="btn btn-secondary" href="{base}/llms.txt">Read the API docs</a>
    </div>
  </section>
  <section class="card faq" id="faq">
    <p class="eyebrow">FAQ</p><h2>Frequently asked questions</h2>
    <div class="faq-list">{faq_items}</div>
  </section>
  <section class="card" id="related">
    <p class="eyebrow">Related</p><h2>Related tools and docs</h2>
    <div class="related-grid">{related_html}</div>
    <p class="muted small">Community Marketplace: submit your paid tool, earn 90% per call, and register via <code>POST /v1/marketplace/register</code>. <a href="{base}/submit-tool">Submit Your Paid Tool — Earn 90% per Call</a> &middot; <a href="{base}/submit">Submit page</a> &middot; <a href="{base}/app#marketplace">Open the Community Marketplace</a> &middot; <a href="{base}/about">About SatFetch Labs</a> &middot; <a href="{base}/economics">Economics</a>.</p>
  </section>'''
    return _page_shell(settings, title=SEO_ROUTES[tool_path].title, body=body, path=tool_path)


def build_status_page(
    settings: Settings,
    *,
    health: dict | None = None,
    funnel: dict | None = None,
) -> str:
    """Render the public /status page from the /healthz payload and funnel data."""
    base = _esc(str(settings.public_base_url).rstrip("/"))
    payload = health or {}
    components = payload.get("components") if isinstance(payload.get("components"), dict) else {}
    integrity = payload.get("integrity") if isinstance(payload.get("integrity"), dict) else {}
    healthy = str(payload.get("status") or "").lower() == "ok" or bool(integrity.get("ok"))
    overall_label = "Operational" if healthy else "Degraded"
    overall_badge = "badge-ok" if healthy else "badge-warn"
    component_cards = []
    for name, up in components.items():
        ok = bool(up)
        badge = "badge-ok" if ok else "badge-warn"
        label = "Operational" if ok else "Degraded"
        component_cards.append(
            f'<article class="card"><h3>{_esc(_format_key(name))}</h3>'
            f'<p><span class="badge {badge}">{label}</span></p>'
            f'<p class="muted small">Live value: {"up" if ok else "down"}</p></article>'
        )
    if not component_cards:
        component_cards.append(
            '<article class="card"><h3>API</h3><p><span class="badge badge-ok">Operational</span></p></article>'
        )
    version = _esc(payload.get("version") or settings.api_version)
    brand = _esc(payload.get("brand_name") or "SatFetch")
    checked_at = _esc(integrity.get("checked_at") or "pending")
    manifest = _esc(payload.get("manifest_sha256") or "not available")
    stats_html = _public_stats_html(funnel.get("public_stats") if isinstance(funnel, dict) else None)
    body = f'''<header class="surface-dark hero" id="status-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>LIVE STATUS &bull; {overall_label.upper()}</span>
    <h1>SatFetch API Status</h1>
    <p class="lead">Live health of the SatFetch L402 Web Tools API. Every check is read-only, accountless and free to inspect.</p>
    <p><span class="badge {overall_badge}">{overall_label}</span> <strong>{brand}</strong> &middot; v{version} &middot; integrity: {"ok" if integrity.get("ok") else "pending"}</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/app">Open 1-Click Web App (/app)</a>
      <a class="btn btn-secondary" href="{base}/healthz">GET /healthz (JSON)</a>
      <a class="btn btn-secondary" href="{base}/contact">Contact support</a>
    </div>
  </header>
  <section id="components">
    <div class="section-head"><div><p class="eyebrow">Components</p><h2>Service availability</h2></div></div>
    <div class="grid">{"".join(component_cards)}</div>
  </section>
  <section class="card" id="integrity">
    <p class="eyebrow">Integrity guard</p><h2>Runtime integrity</h2>
    <dl class="kv">
      <div class="kv-row"><dt>Status</dt><dd>{"ok" if integrity.get("ok") else "pending or degraded"}</dd></div>
      <div class="kv-row"><dt>Quick check</dt><dd>{"ok" if integrity.get("quick_check") else "not reported"}</dd></div>
      <div class="kv-row"><dt>Audit chain</dt><dd>{"ok" if integrity.get("audit_chain") else "not reported"}</dd></div>
      <div class="kv-row"><dt>Last checked</dt><dd>{checked_at}</dd></div>
      <div class="kv-row"><dt>Manifest SHA-256</dt><dd><code>{manifest}</code></dd></div>
    </dl>
  </section>
  <section class="card" id="incidents">
    <p class="eyebrow">Incident notes</p><h2>Incidents and maintenance</h2>
    <p class="muted">No open incidents are reported. Failed paid API calls cost 0 sats, and maintenance windows are announced through the public status page and GitHub.</p>
    <p class="muted small">Machine-readable health: <a href="{base}/healthz">/healthz</a> &middot; public counters: <a href="{base}/public-stats">/public-stats</a> &middot; economics: <a href="{base}/economics">/economics</a>.</p>
  </section>
  {stats_html}'''
    return _page_shell(
        settings,
        title=SEO_ROUTES["/status"].title,
        body=body,
        path="/status",
    )


def build_changelog_document(settings: Settings) -> dict:
    """Return the machine-readable public changelog for v1.2.0 through v1.3.0."""
    base = str(settings.public_base_url).rstrip("/")
    entries = [
        {
            "version": "1.3.0",
            "date": "2027-01-01",
            "title": "2027 Powerhouse Expansion: Workflow Composer, Verified Webhook Box, Table Extractor & Live Proof Explorer",
            "summary": (
                "2027 Powerhouse Expansion Part 1 adds variable-chained workflows with dynamic "
                "pricing, HMAC-verified webhook boxes with bounded long-poll and typed table extraction; "
                "Part 2 adds the public Live Proof & Receipt Explorer and synchronizes discovery and MCP tools."
            ),
            "highlights": [
                "Batch 9 adds the public Live Proof & Receipt Explorer at GET /proofs: verify any X-L402-Receipt token or attestation_id free against POST /v1/verify-receipt and POST /v1/attestation/verify with optional expected_url and response_sha256, and browse the live append-only feed from GET /v1/attestations using createElement and textContent only under a strict hashed CSP.",
                "Workflow and table-extract are synchronized across the catalog, discovery documents, canonical contract, /.well-known/l402.json, /.well-known/x402, MCP server tools and changelog; the contract exposes dynamic workflow pricing and table-extract render_js pricing.",
                "POST /v1/workflow composes 2-4 allowlisted deterministic steps with exact dynamic price equal to the capped sum of step prices (max 250 sats), bounded $step_id.path substitution, HTTP 422 unresolved references, SSRF checks on substituted URLs and pro-rata fair billing with single-use refund tokens.",
                "POST /v1/webhook-box accepts optional hmac_secret and hmac_header, stores only an encrypted secret, verifies sha256=<hex> or raw <hex> signatures with constant-time comparison and records signature_verified per captured request.",
                "GET /v1/webhook-box/{box_id}/wait long-polls with X-Read-Token, since_sequence and a timeout clamped to 1-15 seconds, rate-limited to 20 per minute per network, polls SQLite every 0.4 seconds and wakes immediately when a webhook arrives.",
                "POST /v1/table-extract (20 sats static / 45 sats render_js) returns deterministic typed JSON tables with bounded colspan/rowspan handling, numeric and boolean inference, content_sha256, fetched_at_utc and a signed observation_attestation.",
            ],
        },
        {
            "version": "1.2.3",
            "date": "2026-12-31",
            "title": "First-Party Marketplace, Canonical Machine Contract, Bundle Clarity & Redesign",
            "summary": (
                "SatFetch Official flagship tools now appear in the marketplace, a canonical machine "
                "contract is published, prepaid bundle math uses credited sats, and the public "
                "website and web app are redesigned."
            ),
            "highlights": [
                "GET /v1/marketplace/tools lists 8 SatFetch Official Tools in first_party_tools and merged tools with provider satfetch, verified true, fee_sats 0 and maker_sats equal to price_sats; community third-party tools stay in community_tools with a 10% fee and 90% maker share.",
                "POST /v1/marketplace/call/{slug} remains strictly for third-party Community Maker Tools; official SatFetch tools are called directly at /v1/... endpoints.",
                "GET /.well-known/satfetch-contract.json publishes timeouts, rate limits, idempotency, free tier rules, prepaid bundles, fair billing rules, proof layer, x402 rate lock and the complete error_codes table.",
                "topup_value_breakdown() now uses credited sats: 100 sats gives 100 sats, 500 sats gives 525 sats (+5%) and 5,000 sats gives 5,500 sats (+10%, 1,100 metadata calls or 157 JS renders). Exact breakdowns for all three bundles and a 365-day sliding expiry policy are exposed.",
                "GET /changelog serves HTML and JSON via Accept negotiation and is linked from the footer, sitemap.xml and robots.txt.",
                "60-Second Agent Quickstart at the top of /llms.txt, /SKILL.md and /docs; verifiable receipt and POST /v1/verify-receipt example in /llms-full.txt and /docs.",
                "Redesigned landing page, pricing, topup and web app with four core pillars, interactive CSP-safe prepaid bundle calculator, indicative USD/EUR estimate labels and new Fact Verify, Structured Extract, Semantic / Proof Diff and LLMs Audit tabs.",
            ],
        },
        {
            "version": "1.2.2",
            "date": "2026-12-29",
            "title": "AI-Native Extraction, Proof Layer & Agent Economy",
            "summary": (
                "Commercial AI-agent tools, verifiable observation attestations and agent delegation "
                "landed alongside the dual-rail payment stack."
            ),
            "highlights": [
                "Structured extraction with strict schemas, noise-aware semantic diff and diff monitor, LLMs audit, llms.txt generation, site map extraction and price watch.",
                "Fact verification with exact numeric, currency and date tokens plus deterministic BM25 passages and zero LLM calls.",
                "Web Proof Oracle observation attestations signed with HMAC-SHA256 and BIP-340 Schnorr, append-only hash-chained ledger, free verify and verify-batch endpoints, public commitment feed and chained attestation diff.",
                "Bounded child prepaid token delegation with revocation and refund of unused sats.",
                "Token-budgeted deterministic compaction with max_tokens and focus_query on clean Markdown, render-extract, PDF and batch endpoints.",
                "Single-file Python and TypeScript client SDKs with L402, x402, prepaid token capture, retries and receipt verification helpers.",
                "Strict CSP pages, zero external assets, headless Chromium WCAG contrast audit and 100% English UI.",
            ],
        },
        {
            "version": "1.2.0",
            "date": "2026-12-22",
            "title": "Dual-Rail L402 Lightning + x402 USDC on Base",
            "summary": (
                "SatFetch launched accountless pay-per-call web tools for AI agents and developers with "
                "two settlement rails and no signup."
            ),
            "highlights": [
                "Bitcoin Lightning L402 single-use tokens and prepaid macaroons with 500 sats to 525 sats (+5%) and 5,000 sats to 5,500 sats (+10%) bonuses.",
                "Opt-in x402 USDC on Base (eip155:8453, 6 decimals) with X-PAYMENT and PAYMENT-SIGNATURE transaction hashes, quote TTL and atomic tx_hash rate lock.",
                "Free light tier with 5 calls per 24 hours per network on clean-markdown, extract-metadata, web-search and dns-ssl-audit, plus free samples and dry runs.",
                "Fair billing: only HTTP 2xx settles; 4xx/5xx failures cost 0 sats, with pro-rata billing on multi-source endpoints and waivers for no_fix_match and own_reputation.",
                "Signed X-L402-Receipt on every paid 2xx call, fair billing policy, pricing discovery, Agent Fix Registry, Agent Reputation, encrypted Vault, Escrow, disposable Webhook Box and Community Marketplace.",
                "A2A JSON-RPC 2.0 bridge, remote and stdio MCP servers, public /llms.txt, /llms-full.txt, agent cards, MCP manifests and sitemap.xml.",
            ],
        },
    ]
    return {
        "title": "SatFetch Changelog",
        "version": settings.api_version,
        "base_url": base,
        "entries": entries,
        "links": {
            "changelog": f"{base}/changelog",
            "proofs": f"{base}/proofs",
            "llms_txt": f"{base}/llms.txt",
            "llms_full_txt": f"{base}/llms-full.txt",
            "contract": f"{base}/.well-known/satfetch-contract.json",
            "sitemap": f"{base}/sitemap.xml",
            "docs": f"{base}/docs",
            "repository": REPOSITORY_URL,
        },
    }


def build_changelog_page(settings: Settings, document: dict | None = None) -> str:
    """Render the public HTML changelog page with strict escaping and CSP hashes."""
    doc = document if isinstance(document, dict) else build_changelog_document(settings)
    base = _esc(str(settings.public_base_url).rstrip("/"))
    entries = doc.get("entries") if isinstance(doc.get("entries"), list) else []
    rendered: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        version = _esc(entry.get("version", ""))
        date = _esc(entry.get("date", ""))
        title = _esc(entry.get("title", ""))
        summary = _esc(entry.get("summary", ""))
        highlights = entry.get("highlights") if isinstance(entry.get("highlights"), list) else []
        items = "".join(f"<li>{_esc(item)}</li>" for item in highlights)
        rendered.append(
            '<article class="card changelog-entry">'
            f'<p class="changelog-date">v{version} &middot; {date}</p>'
            f"<h2>v{version} &mdash; {title}</h2>"
            f'<p class="muted">{summary}</p>'
            f'<ul class="clean">{items}</ul>'
            "</article>"
        )
    body = f'''<header class="surface-dark hero" id="changelog-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>PUBLIC CHANGELOG &bull; v1.2.0 &rarr; v1.2.3 &rarr; v1.3.0</span>
    <h1>SatFetch Changelog</h1>
    <p class="lead">Release history for the dual-rail pay-per-call API: USDC on Base (x402) and Bitcoin Lightning (L402). JSON is available from this same URL with <code>Accept: application/json</code>.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/app">Open Web App</a>
      <a class="btn btn-secondary" href="{base}/proofs">Proof Explorer</a>
      <a class="btn btn-secondary" href="{base}/docs">Documentation</a>
      <a class="btn btn-secondary" href="{base}/.well-known/satfetch-contract.json">Machine contract</a>
    </div>
  </header>
  <section id="releases" aria-label="Release history">
    {"".join(rendered)}
  </section>
  <section class="card">
    <h2>Release feeds and discovery</h2>
    <p class="muted">Every release keeps fixed sat prices, fair billing and accountless dual-rail payment. Read the <a href="{base}/llms.txt">agent quickstart</a>, the <a href="{base}/docs">docs</a> or the <a href="{base}/pricing">pricing sheet</a>.</p>
  </section>'''
    return _page_shell(
        settings,
        title=SEO_ROUTES["/changelog"].title,
        body=body,
        path="/changelog",
        active="",
    )


_PROOFS_SCRIPT = r"""
(function () {
  "use strict";
  var receiptForm = document.getElementById("receipt-form");
  var attestationForm = document.getElementById("attestation-form");
  var receiptButton = document.getElementById("verify-receipt-button");
  var attestationButton = document.getElementById("verify-attestation-button");
  var refreshButton = document.getElementById("refresh-feed");
  var olderButton = document.getElementById("feed-older");
  var feedEndpoint = document.getElementById("feed-endpoint");
  var statusEl = document.getElementById("proofs-status");
  var resultEl = document.getElementById("proofs-result");
  var feedStatusEl = document.getElementById("feed-status");
  var feedBody = document.querySelector("#feed-table tbody");
  var feedCursor = null;

  function makeElement(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function clearNode(node) {
    if (!node) { return; }
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  function setStatus(node, message, tone) {
    if (!node) { return; }
    node.textContent = message || "";
    node.className = "status" + (tone ? " " + tone : "");
  }

  function setBusy(button, busy) {
    if (button) { button.disabled = Boolean(busy); }
  }

  function displayValue(value) {
    if (value === undefined || value === null || value === "") { return "-"; }
    if (typeof value === "object") { return JSON.stringify(value); }
    return String(value);
  }

  async function readResponse(response) {
    var raw = "";
    try { raw = await response.text(); } catch (error) { raw = ""; }
    var data = null;
    try { data = raw ? JSON.parse(raw) : null; } catch (error) { data = null; }
    return { response: response, raw: raw, data: data };
  }

  function formatResult(data, raw) {
    if (data !== null && data !== undefined) { return JSON.stringify(data, null, 2); }
    return raw || "";
  }

  function addOptionalFields(payload, prefix, attestationMode) {
    var urlField = document.getElementById(prefix + "-expected-url");
    var hashField = document.getElementById(prefix + "-response-sha256");
    var urlValue = urlField ? urlField.value.trim() : "";
    var hashValue = hashField ? hashField.value.trim() : "";
    if (urlValue) { payload.expected_url = urlValue; }
    if (hashValue) {
      if (attestationMode) { payload.expected_content_sha256 = hashValue; }
      else { payload.response_sha256 = hashValue; }
    }
    return payload;
  }

  async function verifyReceipt() {
    var field = document.getElementById("receipt-token");
    var token = field ? field.value.trim() : "";
    if (!token) {
      setStatus(statusEl, "Enter an X-L402-Receipt token first.", "err");
      return;
    }
    var payload = addOptionalFields({ receipt: token }, "receipt", false);
    setBusy(receiptButton, true);
    setStatus(statusEl, "Checking the receipt signature, ledger anchor and observation attestation...", "info");
    try {
      var response = await fetch("/v1/verify-receipt", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify(payload),
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer"
      });
      var parsed = await readResponse(response);
      resultEl.textContent = formatResult(parsed.data, parsed.raw);
      if (parsed.response.ok && parsed.data && parsed.data.valid === true) {
        setStatus(statusEl, "Verified: receipt signature, ledger anchor and observation attestation are valid.", "ok");
      } else {
        var detail = parsed.data && typeof parsed.data.message === "string" ? parsed.data.message : "HTTP " + parsed.response.status + ".";
        setStatus(statusEl, "Not verified: " + detail, "err");
      }
    } catch (error) {
      setStatus(statusEl, "Receipt verification request failed. Check your connection and try again.", "err");
    } finally {
      setBusy(receiptButton, false);
    }
  }

  async function verifyAttestation() {
    var field = document.getElementById("attestation-id");
    var attestationId = field ? field.value.trim() : "";
    if (!attestationId) {
      setStatus(statusEl, "Enter an attestation ID first.", "err");
      return;
    }
    var payload = addOptionalFields({ attestation_id: attestationId }, "attestation", true);
    setBusy(attestationButton, true);
    setStatus(statusEl, "Checking the attestation signatures, expiry and ledger chain...", "info");
    try {
      var response = await fetch("/v1/attestation/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify(payload),
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer"
      });
      var parsed = await readResponse(response);
      resultEl.textContent = formatResult(parsed.data, parsed.raw);
      if (parsed.response.ok && parsed.data && parsed.data.valid === true) {
        setStatus(statusEl, "Verified: attestation signatures, expiry and ledger chain are valid.", "ok");
      } else {
        var detail = parsed.data && typeof parsed.data.message === "string" ? parsed.data.message : "HTTP " + parsed.response.status + ".";
        setStatus(statusEl, "Not verified: " + detail, "err");
      }
    } catch (error) {
      setStatus(statusEl, "Attestation verification request failed. Check your connection and try again.", "err");
    } finally {
      setBusy(attestationButton, false);
    }
  }

  function appendAttestationRow(item) {
    var entry = item && typeof item === "object" ? item : {};
    var row = document.createElement("tr");

    var idCell = document.createElement("td");
    idCell.appendChild(makeElement("code", "", displayValue(entry.attestation_id)));
    row.appendChild(idCell);

    var endpointCell = document.createElement("td");
    endpointCell.textContent = displayValue(entry.endpoint);
    row.appendChild(endpointCell);

    var hashCell = document.createElement("td");
    hashCell.appendChild(makeElement("code", "", displayValue(entry.content_sha256)));
    row.appendChild(hashCell);

    var fetchedCell = document.createElement("td");
    fetchedCell.textContent = displayValue(entry.fetched_at_utc);
    row.appendChild(fetchedCell);

    var parentCell = document.createElement("td");
    parentCell.textContent = displayValue(entry.chain_parent_id);
    row.appendChild(parentCell);

    var actionCell = document.createElement("td");
    if (typeof entry.attestation_id === "string" && entry.attestation_id) {
      var button = makeElement("button", "btn btn-secondary btn-small", "Verify ID");
      button.setAttribute("type", "button");
      button.addEventListener("click", function () {
        var target = document.getElementById("attestation-id");
        if (target) {
          target.value = entry.attestation_id;
          target.focus();
        }
        verifyAttestation();
      });
      actionCell.appendChild(button);
    } else {
      actionCell.textContent = "-";
    }
    row.appendChild(actionCell);
    if (feedBody) { feedBody.appendChild(row); }
  }

  async function loadFeed(reset) {
    if (!feedBody) { return; }
    setBusy(refreshButton, true);
    if (reset) {
      feedCursor = null;
      setStatus(feedStatusEl, "Loading the newest attestations from the public ledger...", "info");
    }
    var baseUrl = "/v1/attestations?limit=50";
    var query = "";
    var endpointValue = feedEndpoint ? feedEndpoint.value.trim() : "";
    if (endpointValue) { query += "&endpoint=" + encodeURIComponent(endpointValue); }
    if (!reset && feedCursor) { query += "&before=" + encodeURIComponent(feedCursor); }
    try {
      var response = await fetch(baseUrl + query, {
        method: "GET",
        headers: { "Accept": "application/json" },
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer"
      });
      var parsed = await readResponse(response);
      if (!parsed.response.ok || !parsed.data || typeof parsed.data !== "object") {
        setStatus(feedStatusEl, "The live feed request returned HTTP " + parsed.response.status + ".", "err");
        return;
      }
      var items = Array.isArray(parsed.data.attestations) ? parsed.data.attestations : (Array.isArray(parsed.data.items) ? parsed.data.items : []);
      if (reset) { clearNode(feedBody); }
      if (reset && items.length === 0) {
        var emptyRow = document.createElement("tr");
        var emptyCell = makeElement("td", "muted", "No attestations have been recorded yet.");
        emptyCell.setAttribute("colspan", "6");
        emptyRow.appendChild(emptyCell);
        feedBody.appendChild(emptyRow);
      }
      for (var index = 0; index < items.length; index += 1) {
        appendAttestationRow(items[index]);
      }
      feedCursor = parsed.data.next_before ? String(parsed.data.next_before) : null;
      if (olderButton) {
        olderButton.hidden = !(parsed.data.has_more && feedCursor);
      }
      var countValue = typeof parsed.data.count === "number" ? parsed.data.count : items.length;
      if (reset) {
        setStatus(feedStatusEl, "Live feed loaded: " + countValue + " newest attestations from the append-only ledger.", "ok");
      } else {
        setStatus(feedStatusEl, "Loaded " + countValue + " older attestations from the append-only ledger.", "ok");
      }
    } catch (error) {
      setStatus(feedStatusEl, "Live feed unavailable in this preview. Open /proofs on the API origin or select Refresh live feed.", "err");
    } finally {
      setBusy(refreshButton, false);
    }
  }

  if (receiptForm) {
    receiptForm.addEventListener("submit", function (event) {
      event.preventDefault();
      verifyReceipt();
    });
  }
  if (attestationForm) {
    attestationForm.addEventListener("submit", function (event) {
      event.preventDefault();
      verifyAttestation();
    });
  }
  if (refreshButton) {
    refreshButton.addEventListener("click", function () { loadFeed(true); });
  }
  if (olderButton) {
    olderButton.addEventListener("click", function () { loadFeed(false); });
  }
  loadFeed(true);
})();
"""


def proofs_script_sha256(settings: Settings) -> str:
    """Return the CSP SHA-256 hash source for the inline script on /proofs."""
    return script_sha256(build_proofs_page(settings))


def build_proofs_page(settings: Settings) -> str:
    """Render the public Live Proof & Receipt Explorer under a strict hashed CSP."""
    base = _esc(str(settings.public_base_url).rstrip("/"))
    raw_base = str(settings.public_base_url).rstrip("/")
    receipt_example = (
        f"curl -sS -X POST {raw_base}/v1/verify-receipt \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"receipt\":\"<X-L402-Receipt token>\",\"expected_url\":\"https://example.com/page\",\"response_sha256\":\"<optional 64-hex>\"}'"
    )
    attestation_example = (
        f"curl -sS -X POST {raw_base}/v1/attestation/verify \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"attestation_id\":\"<16 lowercase hex>\",\"expected_url\":\"https://example.com/page\",\"expected_content_sha256\":\"<optional 64-hex>\"}'"
    )
    feed_example = f"curl -sS '{raw_base}/v1/attestations?limit=50'"
    faq_block = faq_html(settings, "/proofs") if "/proofs" in FAQ_BY_PATH else ""
    body = f"""
  <header class="surface-dark hero" id="proofs-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>LIVE PROOF LAYER &bull; USDC ON BASE (x402) + BITCOIN LIGHTNING (L402) &bull; FREE VERIFICATION</span>
    <h1>Verify receipts and attestations <span class="accent">in public.</span></h1>
    <p class="lead">Paste any <code>X-L402-Receipt</code> token from a paid response or a 16-character <code>attestation_id</code>. This free explorer calls <code>POST /v1/verify-receipt</code> and <code>POST /v1/attestation/verify</code> directly, and can browse the live append-only feed from <code>GET /v1/attestations</code>.</p>
    <p class="lead">Dual-Rail Pay-Per-Call API: USDC on Base (x402) &amp; Bitcoin Lightning (L402). Verification costs 0 sats, needs no account and never publishes raw URLs or page bodies.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="{base}/app">Open 1-Click Web App</a>
      <a class="btn btn-secondary" href="{base}/docs">Documentation</a>
      <a class="btn btn-secondary" href="{base}/.well-known/satfetch-contract.json">Machine contract</a>
      <a class="btn btn-secondary" href="{base}/changelog">Changelog</a>
    </div>
  </header>
  <section class="card" id="verify-receipt">
    <div class="section-head"><div><p class="eyebrow">Step 1 &middot; Receipt token</p><h2>Verify an L402 receipt</h2></div><span class="value-chip">Free &middot; 0 sats</span></div>
    <p class="muted">Send the exact <code>X-L402-Receipt</code> response header value to <code>POST /v1/verify-receipt</code>. The server checks the HMAC-SHA256 receipt signature, key rotation, ledger anchor and signed observation attestation.</p>
    <form id="receipt-form" action="{base}/proofs" method="get">
      <label for="receipt-token">X-L402-Receipt token</label>
      <input id="receipt-token" name="receipt" type="text" maxlength="4096" placeholder="Paste the X-L402-Receipt header value" autocomplete="off" spellcheck="false">
      <label for="receipt-expected-url">Expected URL (optional)</label>
      <input id="receipt-expected-url" name="expected_url" type="text" maxlength="2048" placeholder="https://example.com/page" autocomplete="off" spellcheck="false">
      <label for="receipt-response-sha256">Response SHA-256 (optional)</label>
      <input id="receipt-response-sha256" name="response_sha256" type="text" maxlength="64" placeholder="64 lowercase hex characters" autocomplete="off" spellcheck="false">
      <div class="cta-row"><button id="verify-receipt-button" class="btn-primary" type="submit">Verify receipt</button><button id="clear-receipt-button" class="btn-secondary" type="reset">Clear receipt form</button></div>
    </form>
  </section>
  <section class="card" id="verify-attestation">
    <div class="section-head"><div><p class="eyebrow">Step 2 &middot; Observation attestation</p><h2>Verify an observation attestation</h2></div><span class="value-chip">Free &middot; 0 sats</span></div>
    <p class="muted">Paste a 16-character lowercase hex <code>attestation_id</code> to call <code>POST /v1/attestation/verify</code>. The optional response SHA-256 field is sent as <code>expected_content_sha256</code> for attestations, and <code>expected_url</code> is checked against the private URL commitment without echoing the URL.</p>
    <form id="attestation-form" action="{base}/proofs" method="get">
      <label for="attestation-id">Attestation ID</label>
      <input id="attestation-id" name="attestation_id" type="text" maxlength="64" placeholder="16-character lowercase hex attestation id" autocomplete="off" spellcheck="false">
      <label for="attestation-expected-url">Expected URL (optional)</label>
      <input id="attestation-expected-url" name="expected_url" type="text" maxlength="2048" placeholder="https://example.com/page" autocomplete="off" spellcheck="false">
      <label for="attestation-response-sha256">Response SHA-256 (optional)</label>
      <input id="attestation-response-sha256" name="response_sha256" type="text" maxlength="64" placeholder="64 lowercase hex characters" autocomplete="off" spellcheck="false">
      <div class="cta-row"><button id="verify-attestation-button" class="btn-primary" type="submit">Verify attestation</button><button id="clear-attestation-button" class="btn-secondary" type="reset">Clear attestation form</button></div>
    </form>
  </section>
  <section class="card" id="verification-result">
    <div class="section-head"><div><p class="eyebrow">Result</p><h2>Verification result</h2></div><span class="value-chip">JSON</span></div>
    <p id="proofs-status" class="status info" role="status" aria-live="polite">Ready. Verify a receipt token or an attestation ID, or browse the live feed below.</p>
    <pre id="proofs-result" class="invoice" aria-live="polite">No verification yet. Enter a receipt token or an attestation ID above.</pre>
  </section>
  <section class="card" id="live-feed">
    <div class="section-head"><div><p class="eyebrow">Public ledger feed</p><h2>Live append-only attestation feed</h2></div><span class="value-chip">GET /v1/attestations</span></div>
    <p class="muted">Browse newest-first commitments and hashes from the append-only proof ledger. Raw URLs, response bodies and IP addresses are never published. Up to 50 attestations load per page.</p>
    <div class="row">
      <div><label for="feed-endpoint">Endpoint filter (optional)</label><input id="feed-endpoint" name="endpoint" type="text" maxlength="128" placeholder="/v1/table-extract" autocomplete="off" spellcheck="false"></div>
      <button id="refresh-feed" class="btn-primary" type="button">Refresh live feed</button>
      <button id="feed-older" class="btn-secondary" type="button" hidden>Load older attestations</button>
    </div>
    <p id="feed-status" class="status info" role="status" aria-live="polite">Live feed ready. Select Refresh live feed to load the newest attestations.</p>
    <div class="table-wrap">
      <table id="feed-table" class="calc-table">
        <caption>Newest observation attestations from the public append-only ledger</caption>
        <thead><tr><th scope="col">Attestation ID</th><th scope="col">Endpoint</th><th scope="col">Content SHA-256</th><th scope="col">Fetched at (UTC)</th><th scope="col">Chain parent</th><th scope="col">Action</th></tr></thead>
        <tbody><tr><td colspan="6" class="muted">Select Refresh live feed to load attestations.</td></tr></tbody>
      </table>
    </div>
  </section>
  <section class="card" id="proofs-api">
    <p class="eyebrow">API examples</p><h2>How the proof layer works</h2>
    <p class="muted">Receipts use HMAC-SHA256. Observation attestations combine HMAC-SHA256 and BIP-340 Schnorr signatures with URL commitments, content hashes and expiry in an append-only hash-chained ledger. Use the free endpoints directly from any script or agent:</p>
    <pre><code>{_esc(receipt_example)}</code></pre>
    <pre><code>{_esc(attestation_example)}</code></pre>
    <pre><code>{_esc(feed_example)}</code></pre>
    <p class="muted small">Verification is read-only and free. Paid API calls settle in USDC on Base (x402) or Bitcoin Lightning (L402), and every successful HTTP 2xx response carries a signed <code>X-L402-Receipt</code> header.</p>
  </section>
  {faq_block}"""
    return _page_shell(
        settings,
        title=SEO_ROUTES["/proofs"].title,
        body=body,
        path="/proofs",
        active="proofs",
        scripts=_PROOFS_SCRIPT,
    )


# Contract markers mirrored by the topup QR sanitizer in app/topup_page.py.
QR_SVG_SANITIZER_MARKERS = (
    'name === "href" || name.slice(-5) === ":href"',
    "foreignObject, iframe, object, embed, use, image",
)
