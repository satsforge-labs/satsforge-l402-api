"""Public read-only proof report page (GET /report/{report_id})."""

from __future__ import annotations

import html
from typing import Any

from .catalog import BRAND_NAME, BRAND_TAGLINE, CONTACT_EMAIL, CONTACT_MAILTO, REPOSITORY_URL
from .page_security import document_page_csp


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def build_report_page(report: dict[str, Any]) -> str:
    report_id = _esc(report.get("report_id", ""))
    kind = _esc(str(report.get("kind", "site")).replace("_", " ").title())
    target = _esc(report.get("target", ""))
    score_raw = report.get("score", 0)
    try:
        score_int = max(0, min(100, int(score_raw)))
    except (TypeError, ValueError):
        score_int = 0
    score_ten = f"{score_int / 10.0:.1f}"
    summary = _esc(report.get("summary") or f"Verified {kind} report for {target}.")
    content_sha256 = _esc(report.get("content_sha256", ""))
    fetched_at = _esc(report.get("fetched_at_utc", ""))
    expires_at = _esc(report.get("expires_at", ""))
    details_html = ""
    findings = report.get("findings")
    if isinstance(findings, list) and findings:
        items: list[str] = []
        for item in findings[:20]:
            if isinstance(item, dict):
                severity = _esc(item.get("severity", "info"))
                message = _esc(item.get("message", ""))
                code = _esc(item.get("code", ""))
                items.append(f'<li><span class="sev sev-{severity}">{severity}</span> <code>{code}</code> {message}</li>')
            else:
                items.append(f"<li>{_esc(item)}</li>")
        details_html = '<section class="card"><h2>Findings</h2><ul class="findings">' + "".join(items) + "</ul></section>"
    headers_rows = ""
    headers = report.get("security_headers")
    if isinstance(headers, dict):
        rows: list[str] = []
        for name in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"):
            entry = headers.get(name)
            if isinstance(entry, dict):
                status = "pass" if entry.get("ok") else ("present" if entry.get("present") else "missing")
                rows.append(
                    f'<tr><td><code>{_esc(name)}</code></td><td><span class="pill pill-{status}">{_esc(status)}</span></td></tr>'
                )
        if rows:
            headers_rows = '<section class="card"><h2>Security headers</h2><table>' + "".join(rows) + "</table></section>"
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SatFetch Proof Report {report_id} — {score_ten}/10</title>
<meta name="description" content="Verified by {BRAND_NAME} L402 — Score {score_ten}/10. Shareable read-only proof report.">
<meta name="robots" content="index, follow">
<style>
:root{{--hero1:#0B1120;--hero2:#111827;--amber:#F59E0B;--emerald:#10B981;--cyan:#38BDF8;--bg:#F1F5F9;--card:#FFFFFF;--border:#CBD5E1;--ink:#0F172A;--cobalt:#2563EB;--muted:#475569}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.55}}
a{{color:var(--cobalt)}}
.hero{{background:linear-gradient(135deg,var(--hero1),var(--hero2));color:#F8FAFC;padding:36px 20px 44px;border-bottom:1px solid #1F2937}}
.wrap{{max-width:880px;margin:0 auto}}
.brand{{display:flex;align-items:center;gap:10px;font-weight:800;font-size:20px;letter-spacing:-.02em}}
.brand span.mark{{display:inline-grid;place-items:center;width:32px;height:32px;border-radius:9px;background:linear-gradient(135deg,var(--amber),#FBBF24);color:#0B1120;font-weight:900}}
.verified{{display:inline-flex;align-items:center;gap:8px;margin-top:20px;padding:7px 13px;border-radius:999px;background:rgba(16,185,129,.14);border:1px solid rgba(16,185,129,.5);color:#A7F3D0;font-weight:700;font-size:14px}}
.hero h1{{margin:16px 0 6px;font-size:30px;letter-spacing:-.02em;word-break:break-word}}
.hero p.tag{{margin:0;color:#CBD5E1;font-size:15px}}
.score-row{{display:flex;flex-wrap:wrap;gap:14px;margin-top:22px}}
.score-box{{background:rgba(255,255,255,.06);border:1px solid rgba(148,163,184,.3);border-radius:12px;padding:12px 16px;min-width:140px}}
.score-box b{{display:block;font-size:24px;color:var(--amber)}}
.score-box small{{color:#CBD5E1;text-transform:uppercase;letter-spacing:.06em;font-size:11px}}
main{{padding:26px 20px 56px}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px 22px;margin:0 0 16px;box-shadow:0 1px 2px rgba(15,23,42,.05)}}
.card h2{{margin:0 0 10px;font-size:17px}}
.meta-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}}
.meta-item small{{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.05em;margin-bottom:3px}}
.meta-item code{{word-break:break-all;font-size:13px;background:#F8FAFC;border:1px solid var(--border);border-radius:6px;padding:2px 6px;display:inline-block}}
ul.findings{{margin:0;padding-left:18px}}
ul.findings li{{margin:6px 0}}
.sev{{display:inline-block;min-width:62px;text-align:center;text-transform:uppercase;font-size:11px;font-weight:800;border-radius:999px;padding:2px 8px;margin-right:4px}}
.sev-high{{background:#FEE2E2;color:#991B1B}}.sev-medium{{background:#FEF3C7;color:#92400E}}.sev-low{{background:#E0F2FE;color:#075985}}.sev-info{{background:#E2E8F0;color:#334155}}
table{{width:100%;border-collapse:collapse;font-size:14px}}td{{border-top:1px solid var(--border);padding:7px 4px}}
.pill{{display:inline-block;border-radius:999px;padding:2px 9px;font-size:12px;font-weight:700}}
.pill-pass{{background:#D1FAE5;color:#065F46}}.pill-missing{{background:#FEE2E2;color:#991B1B}}.pill-present{{background:#FEF3C7;color:#92400E}}
.cta{{background:linear-gradient(135deg,var(--hero1),var(--hero2));border-radius:16px;padding:24px 26px;color:#F8FAFC;display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between;margin-top:6px}}
.cta h2{{margin:0 0 4px;font-size:20px;color:#FFFFFF}}.cta p{{margin:0;color:#CBD5E1;font-size:14px}}
.btn{{display:inline-block;background:linear-gradient(135deg,var(--amber),#FBBF24);color:#0B1120;text-decoration:none;font-weight:800;padding:12px 18px;border-radius:10px;font-size:15px}}
.btn:hover{{filter:brightness(1.05)}}
footer{{max-width:880px;margin:0 auto;padding:0 20px 40px;color:var(--muted);font-size:13px}}
footer a{{margin-right:12px}}
</style>
</head>
<body>
<header class="hero">
  <div class="wrap">
    <div class="brand"><span class="mark">S</span> {BRAND_NAME} <span style="font-weight:500;color:#94A3B8;font-size:14px">Public Beta · v1.2.0</span></div>
    <div class="verified">✓ Verified by {BRAND_NAME} L402 — Score {score_ten}/10</div>
    <h1>{kind} proof report</h1>
    <p class="tag">{target}</p>
    <div class="score-row">
      <div class="score-box"><b>{score_ten}/10</b><small>Verified score</small></div>
      <div class="score-box"><b>{_esc(report.get("report_id", ""))}</b><small>Report ID (valid 7 days)</small></div>
      <div class="score-box"><b>{fetched_at}</b><small>Fetched at (UTC)</small></div>
    </div>
  </div>
</header>
<main class="wrap">
  <section class="card">
    <h2>Summary</h2>
    <p>{summary}</p>
  </section>
  <section class="card">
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
  <section class="cta">
    <div>
      <h2>Scan your own website in 10 seconds (15 sats)</h2>
      <p>No account. Pay per call with Bitcoin Lightning L402 or USDC on Base (x402).</p>
    </div>
    <a class="btn" href="/app?tool=site-report&amp;share=true">Scan your own website in 10 seconds (15 sats)</a>
  </section>
</main>
<footer>
  <p>{_esc(BRAND_TAGLINE)}</p>
  <p><a href="/">Home</a><a href="/app">App</a><a href="/pricing">Pricing</a><a href="/llms.txt">llms.txt</a><a href="{_esc(REPOSITORY_URL)}">GitHub</a><a href="{_esc(CONTACT_MAILTO)}">{_esc(CONTACT_EMAIL)}</a></p>
  <p>This report is read-only and expires after 7 days. Source content is untrusted web data. Public Beta — feedback and security disclosures are welcome.</p>
</footer>
</body>
</html>
"""
    return page


def report_page_csp(page: str) -> str:
    return document_page_csp(page)
