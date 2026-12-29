"""Public read-only proof report page (GET /report/{report_id})."""

from __future__ import annotations

from typing import Any

from .catalog import BRAND_NAME, BRAND_TAGLINE, CONTACT_EMAIL, CONTACT_MAILTO, REPOSITORY_URL
from .page_security import document_page_csp
from .web_ui import DESIGN_CSS, esc, public_beta_banner

_REPORT_CSS = """
.findings { list-style: none; margin: 10px 0 0; padding: 0; display: grid; gap: 8px; }
.findings li { display: flex; flex-wrap: wrap; align-items: baseline; gap: 7px; padding: 9px 10px; border: 1px solid #475569; border-radius: 9px; background: #0f172a; color: #f8fafc; }
.sev { display: inline-block; min-width: 62px; text-align: center; text-transform: uppercase; font-size: 11px; font-weight: 800; border-radius: 999px; padding: 2px 8px; }
.sev-high { background: #7f1d1d; color: #fee2e2; border: 1px solid #fca5a5; }
.sev-medium { background: #78350f; color: #fef3c7; border: 1px solid #fcd34d; }
.sev-low { background: #0c4a6e; color: #e0f2fe; border: 1px solid #7dd3fc; }
.sev-info { background: #334155; color: #f8fafc; border: 1px solid #94a3b8; }
.meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-top: 12px; }
.meta-item { padding: 11px 12px; border: 1px solid #475569; border-radius: 10px; background: #0f172a; color: #f8fafc; }
.meta-item small { display: block; color: #cbd5e1; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 3px; }
.meta-item code { word-break: break-all; font-size: 13px; background: #111827; color: #f8fafc; border: 1px solid #475569; border-radius: 6px; padding: 2px 6px; display: inline-block; }
.report-footer { max-width: 880px; margin: 0 auto; padding: 0 20px 40px; color: #cbd5e1; font-size: 13px; }
.report-footer a { margin-right: 12px; }
.pill-pass { background: #14532d; color: #dcfce7; border-color: #4ade80; }
.pill-missing { background: #7f1d1d; color: #fee2e2; border-color: #fca5a5; }
.pill-present { background: #78350f; color: #fef3c7; border-color: #fcd34d; }
"""


def _esc(value: Any) -> str:
    return esc(value)


def _report_document(title: str, description: str, body: str) -> str:
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="dark">\n'
        f"<title>{_esc(title)}</title>\n"
        f'<meta name="description" content="{_esc(description)}">\n'
        '<meta name="robots" content="noindex, nofollow">\n'
        f"<style>{DESIGN_CSS}{_REPORT_CSS}</style>\n"
        "</head>\n"
        '<body class="surface-vault">\n'
        f'<div class="page-wrap">\n{public_beta_banner("1.2.2")}\n{body}\n'
        "</div>\n</body>\n</html>\n"
    )


def build_report_page(report: dict[str, Any]) -> str:
    report_id = _esc(report.get("report_id", ""))
    kind_raw = str(report.get("kind", "site")).replace("_", " ").title()
    target_raw = str(report.get("target", ""))
    target = _esc(target_raw)
    title_raw = str(report.get("title") or f"{kind_raw} proof report")
    title = _esc(title_raw)
    score_raw = report.get("score", 0)
    try:
        score_int = max(0, min(100, int(score_raw)))
    except (TypeError, ValueError):
        score_int = 0
    score_ten = f"{score_int / 10.0:.1f}"
    summary = _esc(str(report.get("summary") or f"Verified {kind_raw} report for {target_raw}."))
    content_sha256 = _esc(report.get("content_sha256", ""))
    fetched_at = _esc(report.get("fetched_at_utc", ""))
    expires_at = _esc(report.get("expires_at", ""))
    details_html = ""
    findings = report.get("findings")
    if isinstance(findings, list) and findings:
        items: list[str] = []
        for item in findings[:20]:
            if isinstance(item, dict):
                severity_raw = str(item.get("severity", "info")).lower()
                severity = _esc(severity_raw if severity_raw in ("high", "medium", "low", "info") else "info")
                message = _esc(item.get("message", ""))
                code = _esc(item.get("code", ""))
                items.append(
                    f'<li><span class="sev sev-{severity}">{severity}</span> '
                    f"<code>{code}</code> <span>{message}</span></li>"
                )
            else:
                items.append(f"<li>{_esc(item)}</li>")
        details_html = (
            '<section class="card" id="findings"><h2>Findings</h2>'
            '<ul class="findings">' + "".join(items) + "</ul></section>"
        )
    headers_rows = ""
    headers = report.get("security_headers")
    if isinstance(headers, dict):
        rows: list[str] = []
        for name in (
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
        ):
            entry = headers.get(name)
            if isinstance(entry, dict):
                status = "pass" if entry.get("ok") else ("present" if entry.get("present") else "missing")
                badge_cls = "pill-pass" if status == "pass" else ("pill-present" if status == "present" else "pill-missing")
                rows.append(
                    f"<tr><td><code>{_esc(name)}</code></td>"
                    f'<td><span class="badge {badge_cls}">{_esc(status)}</span></td></tr>'
                )
        if rows:
            headers_rows = (
                '<section class="card" id="headers"><h2>Security headers</h2>'
                '<div class="table-wrap"><table><tbody>' + "".join(rows) + "</tbody></table></div></section>"
            )
    body = f"""
  <header class="surface-dark hero" id="report-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>Verified by {_esc(BRAND_NAME)} L402 + x402 &mdash; Score {score_ten}/10</span>
    <h1>{title}</h1>
    <p class="lead">{target}</p>
    <div class="hero-stat-grid">
      <div class="hero-stat"><strong>{score_ten}/10</strong><span>Verified score</span></div>
      <div class="hero-stat"><strong>{report_id}</strong><span>Report ID (valid 7 days)</span></div>
      <div class="hero-stat"><strong>{fetched_at}</strong><span>Fetched at (UTC)</span></div>
    </div>
  </header>
  <section class="card" id="summary">
    <h2>Summary</h2>
    <p class="muted">{summary}</p>
  </section>
  <section class="card" id="verification">
    <h2>Cryptographic source verification</h2>
    <div class="meta-grid">
      <div class="meta-item"><small>content_sha256</small><br><code>{content_sha256}</code></div>
      <div class="meta-item"><small>fetched_at_utc</small><br><code>{fetched_at}</code></div>
      <div class="meta-item"><small>Report type</small><br><code>{_esc(report.get("kind", ""))}</code></div>
      <div class="meta-item"><small>Read-only report expires (UTC)</small><br><code>{expires_at}</code></div>
    </div>
  </section>
  {details_html}
  {headers_rows}
  <section class="surface-dark" id="report-cta">
    <h2>Scan your own website in 10 seconds (15 sats / $0.0120 / ~€0.0113)</h2>
    <p>No account. Dual-Rail Pay-Per-Call API: USDC on Base (x402) &amp; Bitcoin Lightning (L402). Pay with <code>X-PAYMENT</code> on <code>eip155:8453</code> or with <code>Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;</code>.</p>
    <p>USDC on Base: $0.002 to $0.05 per call &middot; EUR: ~€0.002 to €0.04 per call &middot; Lightning: 5–75 sats per call.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="/app?tool=site-report&amp;share=true">Scan your own website in 10 seconds (15 sats / $0.0120 / ~€0.0113)</a>
      <a class="btn btn-secondary" href="/pricing">See Pricing</a>
    </div>
  </section>
  <footer class="report-footer">
    <p>{_esc(BRAND_TAGLINE)}</p>
    <p><a href="/">Home</a><a href="/app">App</a><a href="/pricing">Pricing</a><a href="/llms.txt">llms.txt</a><a href="{_esc(REPOSITORY_URL)}">GitHub</a><a href="{_esc(CONTACT_MAILTO)}">{_esc(CONTACT_EMAIL)}</a></p>
    <p>This report is read-only and expires after 7 days. Source content is untrusted web data. Public Beta — feedback and security disclosures are welcome.</p>
  </footer>
"""
    return _report_document(
        f"SatFetch Proof Report {report.get('report_id', '')} — {title_raw} — {score_ten}/10",
        f"Verified by {BRAND_NAME} L402 — Score {score_ten}/10. Shareable read-only proof report.",
        body,
    )


def build_report_not_found_page() -> str:
    """Render the self-contained 404 page for missing or expired proof reports."""
    body = """
  <header class="surface-dark hero" id="report-missing-hero">
    <span class="pill"><span class="dot" aria-hidden="true"></span>404 &bull; REPORT NOT FOUND OR EXPIRED</span>
    <h1>Report not found or expired</h1>
    <p class="lead">This proof report does not exist or was valid for 7 days and has expired.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="/app">Scan your own website in 10 seconds (15 sats)</a>
      <a class="btn btn-secondary" href="/">Back to home</a>
    </div>
  </header>
  <section class="card">
    <h2>Create a fresh proof report</h2>
    <p class="muted">Open the 1-Click Web App, run a Website Security Audit or Site Report, and share the new public read-only proof link. Failed calls cost 0 sats ($0.00 / €0.00). Pay per call with USDC on Base (x402) or Bitcoin Lightning (L402).</p>
    <p class="muted small">Public Beta (v1.2.2) &middot; No account, no API key, no subscription.</p>
  </section>
"""
    return _report_document(
        "Report not found or expired — SatFetch",
        "This SatFetch proof report does not exist or has expired. Scan your own website in the 1-Click Web App.",
        body,
    )


def report_page_csp(page: str) -> str:
    return document_page_csp(page)
