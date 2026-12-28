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

from .catalog import CONTACT_EMAIL, CONTACT_MAILTO, REPOSITORY_URL
from .config import Settings
from .seo import (
    SEO_ROUTES,
    breadcrumb_html,
    json_ld_scripts,
    seo_meta_html,
    structured_data,
)


def esc(value: object) -> str:
    """Escape a value for HTML text or quoted attributes."""
    return html.escape("" if value is None else str(value), quote=True)


def sha256_source(content: str) -> str:
    """Return a CSP hash source for one inline style/script block."""
    digest = base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")
    return f"sha256-{digest}"


# Explicit color contract:
#   dark surface:  #0B1120 background, #F8FAFC primary, #CBD5E1 secondary,
#                  #F59E0B accent, #E2E8F0 code on #020617.
#   light surface: #F8FAFC background, #FFFFFF cards, #CBD5E1 borders,
#                  #0F172A primary, #334155 secondary.
#   badges:        #FEF3C7/#92400E amber, #DCFCE7/#166534 green, #DBEAFE/#1E40AF blue.
DESIGN_CSS = """
:root {
  color-scheme: light;
  --bg: #F8FAFC;
  --surface: #FFFFFF;
  --line: #CBD5E1;
  --line-strong: #94A3B8;
  --ink: #0F172A;
  --slate: #334155;
  --amber: #F59E0B;
  --amber-soft: #FEF3C7;
  --amber-ink: #92400E;
  --green-soft: #DCFCE7;
  --green-ink: #166534;
  --blue-soft: #DBEAFE;
  --blue-ink: #1E40AF;
  --night: #0B1120;
  --night-soft: #111827;
  --night-line: #334155;
  --light-text: #F8FAFC;
  --light-secondary: #CBD5E1;
  --code-bg: #020617;
  --code-text: #E2E8F0;
  --radius: 16px;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; color-scheme: light; }
body {
  margin: 0;
  background: #F8FAFC;
  color: #0F172A;
  font-family: var(--sans);
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
[hidden] { display: none !important; }
.page-wrap { width: min(1120px, 100%); margin: 0 auto; padding: 0 22px 52px; }
a { color: #1E40AF; text-decoration: none; }
a:hover, a:focus-visible { text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, summary:focus-visible {
  outline: 3px solid #1E40AF;
  outline-offset: 2px;
}
h1, h2, h3, h4 { color: #0F172A; line-height: 1.16; margin: 0 0 10px; }
h1 { font-size: clamp(2rem, 5vw, 3.55rem); letter-spacing: -0.035em; }
h2 { font-size: clamp(1.4rem, 2.7vw, 2rem); letter-spacing: -0.02em; }
h3 { font-size: 1.06rem; }
p { margin: 8px 0; }
code, pre { font-family: var(--mono); }
code { background: #F1F5F9; color: #0F172A; border: 1px solid #CBD5E1; border-radius: 6px; padding: 1px 5px; font-size: 0.9em; }
pre {
  margin: 10px 0 0; padding: 13px 14px; overflow-x: auto;
  background: #F1F5F9; color: #0F172A; border: 1px solid #CBD5E1; border-radius: 11px;
  font-size: 0.82rem; line-height: 1.55; white-space: pre-wrap; word-break: break-word;
}
pre code { background: transparent; color: inherit; border: 0; padding: 0; }

/* Dark surface contract: always light text on #0B1120 and #020617. */
.surface-dark {
  background-color: #0B1120;
  color: #F8FAFC;
  border: 1px solid #334155;
  border-radius: 22px;
  padding: clamp(22px, 4vw, 44px);
  box-shadow: 0 24px 60px rgba(11, 17, 32, 0.24);
}
.surface-dark h1, .surface-dark h2, .surface-dark h3, .surface-dark h4, .surface-dark strong { color: #F8FAFC; }
.surface-dark p, .surface-dark li, .surface-dark small, .surface-dark .muted, .surface-dark .hero-sub, .surface-dark .text-secondary { color: #CBD5E1; }
.surface-dark .accent, .surface-dark .eyebrow { color: #F59E0B; }
.surface-dark a:not(.btn) { color: #F8FAFC; text-decoration: underline; }
.surface-dark code { background: #020617; color: #E2E8F0; border: 1px solid #334155; }
.surface-dark pre, .surface-dark pre code, .surface-dark .terminal-code { background: #020617; color: #E2E8F0; border: 1px solid #334155; }
.surface-dark .btn-primary { background: #F59E0B; color: #0B1120; border-color: #F59E0B; }
.surface-dark .btn-primary:hover { background: #FBBF24; color: #0B1120; }
.surface-dark .btn-secondary, .surface-dark .btn-ghost { background: #111827; color: #F8FAFC; border-color: #475569; }
.surface-dark .btn-secondary:hover, .surface-dark .btn-ghost:hover { background: #1E293B; color: #F8FAFC; border-color: #F59E0B; }
.surface-dark .pill { background: #FEF3C7; color: #92400E; border-color: #F59E0B; }
.surface-dark .dark-panel { background: #111827; color: #F8FAFC; border: 1px solid #334155; border-radius: 14px; padding: 16px; }
.surface-dark .dark-panel p, .surface-dark .dark-panel span { color: #CBD5E1; }
.surface-dark .dark-panel strong { color: #F8FAFC; }

/* Light surface contract: always dark text on #F8FAFC and #FFFFFF. */
.surface-light { background-color: #F8FAFC; color: #0F172A; }
.surface-light h1, .surface-light h2, .surface-light h3, .surface-light h4, .surface-light strong { color: #0F172A; }
.surface-light p, .surface-light li, .surface-light small, .surface-light .muted, .surface-light .hero-sub, .surface-light .text-secondary { color: #334155; }
.surface-light .card { background: #FFFFFF; color: #0F172A; border: 1px solid #CBD5E1; border-radius: var(--radius); padding: 18px; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05); }
.surface-light .card p, .surface-light .card li, .surface-light .card small, .surface-light .card .muted { color: #334155; }

/* Shared components. */
.topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px 18px; padding: 18px 0 12px; }
.brand { display: inline-flex; align-items: center; gap: 10px; color: #0F172A; font-weight: 850; font-size: 1.08rem; letter-spacing: -0.02em; }
.brand:hover { text-decoration: none; }
.brand-mark { width: 18px; height: 18px; border-radius: 5px; background: #F59E0B; box-shadow: 0 0 0 4px rgba(245, 158, 11, 0.18); transform: rotate(45deg); }
.brand-sub { color: #92400E; font-family: var(--mono); font-size: 0.72rem; letter-spacing: 0.08em; }
.nav-links { display: flex; flex-wrap: wrap; gap: 6px 15px; font-size: 0.9rem; }
.nav-links a { color: #334155; font-weight: 650; }
.nav-links a:hover, .nav-links a.active, .nav-links a[aria-current="page"] { color: #1E40AF; }
.beta-bar {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px;
  margin: 0 0 18px; padding: 11px 14px; border-radius: 12px;
  background: #0B1120; color: #F8FAFC; border: 1px solid #334155; font-size: 0.88rem;
}
.beta-bar strong { color: #F8FAFC; }
.beta-bar a { color: #F8FAFC; font-weight: 700; text-decoration: underline; }
.beta-tag { display: inline-flex; align-items: center; padding: 3px 9px; border-radius: 999px; background: #F59E0B; color: #0B1120; font-family: var(--mono); font-size: 0.7rem; font-weight: 800; letter-spacing: 0.04em; text-transform: uppercase; }
.breadcrumb { margin: 0 0 14px; font-size: 0.84rem; color: #334155; }
.breadcrumb ol { list-style: none; display: flex; flex-wrap: wrap; gap: 8px; margin: 0; padding: 0; }
.breadcrumb li + li::before { content: "/"; margin-right: 8px; color: #64748B; }
.breadcrumb a { color: #1E40AF; font-weight: 650; }
.eyebrow { margin: 0 0 7px; color: #1E40AF; font-family: var(--mono); font-size: 0.72rem; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; }
.surface-dark .eyebrow { color: #F59E0B; }
.pill { display: inline-flex; align-items: center; gap: 8px; width: fit-content; padding: 7px 12px; border: 1px solid #FCD34D; border-radius: 999px; background: #FEF3C7; color: #92400E; font-family: var(--mono); font-size: 0.74rem; font-weight: 800; letter-spacing: 0.04em; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #F59E0B; }
.badge { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 800; border: 1px solid transparent; }
.badge-amber { background: #FEF3C7; color: #92400E; border-color: #FCD34D; }
.badge-green { background: #DCFCE7; color: #166534; border-color: #86EFAC; }
.badge-blue { background: #DBEAFE; color: #1E40AF; border-color: #93C5FD; }
.badge-ok { background: #DCFCE7; color: #166534; border-color: #86EFAC; }
.badge-warn { background: #FEF3C7; color: #92400E; border-color: #FCD34D; }
.badge-bad { background: #FEE2E2; color: #991B1B; border-color: #FCA5A5; }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  min-height: 44px; padding: 10px 17px; border-radius: 10px;
  border: 1px solid #CBD5E1; background: #FFFFFF; color: #0F172A;
  font: inherit; font-weight: 750; font-size: 0.94rem; cursor: pointer; text-decoration: none;
}
.btn:hover { text-decoration: none; border-color: #94A3B8; background: #F1F5F9; color: #0F172A; }
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn-primary { background: #F59E0B; color: #0B1120; border-color: #D97706; box-shadow: 0 8px 22px rgba(245, 158, 11, 0.22); }
.btn-primary:hover { background: #FBBF24; color: #0B1120; border-color: #F59E0B; }
.btn-secondary { background: #FFFFFF; color: #0F172A; border-color: #CBD5E1; }
.btn-ghost { background: transparent; color: #0F172A; border-color: #CBD5E1; }
.btn-small { min-height: 34px; padding: 6px 11px; font-size: 0.84rem; }
.btn-link { color: #1E40AF; font-weight: 700; text-decoration: underline; }
.cta-row, .buttons, .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; margin: 14px 0; }
.row > * { flex: 1 1 220px; }
.row > .btn { flex: 0 0 auto; }
.hero { margin: 10px 0 28px; display: flex; flex-direction: column; gap: 16px; }
.hero-grid { display: grid; grid-template-columns: minmax(0, 1.28fr) minmax(280px, 0.72fr); gap: 28px; align-items: start; }
.hero-copy { display: flex; flex-direction: column; gap: 16px; }
.hero h1 { margin: 0; }
.hero .lead { margin: 0; max-width: 74ch; font-size: clamp(1rem, 1.5vw, 1.16rem); color: #CBD5E1; }
.hero .hero-sub { margin: 0; max-width: 78ch; font-size: 0.92rem; color: #CBD5E1; }
.hero .small { color: #CBD5E1; }
.hero-panel { padding: 18px; }
.hero-stat-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-top: 12px; }
.hero-stat { padding: 11px 12px; border: 1px solid #334155; border-radius: 10px; background: #0B1120; }
.hero-stat strong { display: block; color: #F8FAFC; font-size: 1.05rem; }
.hero-stat span { display: block; margin-top: 2px; color: #CBD5E1; font-size: 0.77rem; }
.checklist { list-style: none; margin: 14px 0 0; padding: 0; display: grid; gap: 8px; font-size: 0.88rem; color: #CBD5E1; }
.checklist li { color: #CBD5E1; }
.terminal-block { margin-top: 4px; }
.terminal-code { margin: 0; padding: 16px 18px; font-family: var(--mono); font-size: 0.84rem; line-height: 1.65; white-space: pre-wrap; }
.terminal-prompt { color: #F59E0B; font-weight: 800; }
section { margin-top: 36px; }
.section-head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
.section-head h2 { margin-bottom: 0; }
.section-head p { margin: 0; max-width: 62ch; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin-top: 14px; }
.card-highlight { border-color: #FCD34D; background: #FFFFFF; }
.card h3 { margin-top: 0; }
.muted { color: #334155; }
.small { font-size: 0.88rem; }
.steps { margin: 8px 0 12px; padding-left: 20px; }
.steps li { margin: 5px 0; }
.stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 14px; }
.stat { padding: 12px 14px; border: 1px solid #CBD5E1; border-radius: 11px; background: #F8FAFC; color: #0F172A; }
.stat strong { display: block; color: #0F172A; font-size: 1.12rem; }
.stat span { display: block; margin-top: 2px; color: #334155; font-size: 0.78rem; line-height: 1.35; }
.trust-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
.trust-chip { display: inline-flex; align-items: center; padding: 5px 10px; border: 1px solid #CBD5E1; border-radius: 999px; background: #FFFFFF; color: #334155; font-family: var(--mono); font-size: 0.73rem; }
.table-wrap { margin-top: 14px; overflow-x: auto; border: 1px solid #CBD5E1; border-radius: var(--radius); background: #FFFFFF; }
table { width: 100%; min-width: 560px; border-collapse: collapse; font-size: 0.9rem; color: #0F172A; }
th, td { padding: 11px 13px; border-bottom: 1px solid #CBD5E1; text-align: left; vertical-align: top; }
th { background: #F1F5F9; color: #334155; font-family: var(--mono); font-size: 0.7rem; font-weight: 800; letter-spacing: 0.07em; text-transform: uppercase; }
tbody tr:last-child td, tbody tr:last-child th { border-bottom: 0; }
td.num, th.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
.price { color: #92400E; font-weight: 800; }
ul.clean { list-style: none; margin: 12px 0 0; padding: 0; display: grid; gap: 9px; }
ul.clean li { display: flex; justify-content: space-between; gap: 14px; padding-bottom: 9px; border-bottom: 1px dashed #CBD5E1; font-size: 0.9rem; color: #334155; }
ul.clean li:last-child { padding-bottom: 0; border-bottom: 0; }
dl.kv { display: grid; gap: 8px; margin: 12px 0 0; }
.kv-row { display: grid; grid-template-columns: minmax(120px, 0.8fr) minmax(0, 1.2fr); gap: 12px; padding-bottom: 8px; border-bottom: 1px dashed #CBD5E1; }
.kv-row:last-child { border-bottom: 0; padding-bottom: 0; }
dt { color: #334155; font-size: 0.82rem; }
dd { margin: 0; overflow-wrap: anywhere; font-size: 0.88rem; color: #0F172A; }
.link-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 8px; list-style: none; margin: 12px 0 0; padding: 0; }
.link-grid li { padding: 9px 11px; border: 1px solid #CBD5E1; border-radius: 10px; background: #F8FAFC; color: #0F172A; overflow-wrap: anywhere; font-size: 0.8rem; }
.link-grid span { display: block; margin-bottom: 2px; font-family: var(--mono); font-size: 0.68rem; letter-spacing: 0.04em; color: #334155; text-transform: uppercase; }
details.raw-card { margin-top: 28px; }
details.raw-card summary { cursor: pointer; color: #334155; font-weight: 650; }
details.raw-card pre { max-height: 420px; overflow: auto; }
.progress-native { display: block; width: 100%; height: 16px; margin: 14px 0 8px; accent-color: #F59E0B; }
.bonus-strip { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px; margin: 12px 0; padding: 12px 14px; border-radius: 12px; background: #0B1120; color: #F8FAFC; border: 1px solid #334155; font-size: 0.9rem; }
.bonus-strip strong { color: #F8FAFC; }
.bonus-strip .bonus-emerald { color: #F8FAFC; font-weight: 800; }
.bonus-strip .bonus-cyan { color: #F59E0B; font-weight: 800; }
.recommended-tag { display: inline-block; margin-bottom: 8px; padding: 3px 8px; border-radius: 6px; background: #FEF3C7; color: #92400E; border: 1px solid #FCD34D; font-family: var(--mono); font-size: 0.66rem; font-weight: 800; letter-spacing: 0.06em; text-transform: uppercase; }
.faq-list { display: grid; gap: 10px; margin-top: 12px; }
.faq-item { border: 1px solid #CBD5E1; border-radius: 12px; padding: 13px 15px; background: #F8FAFC; color: #0F172A; }
.faq-item h3 { margin: 0 0 6px; font-size: 1rem; color: #0F172A; }
.faq-item p { margin: 0; color: #334155; }
.tool-example { white-space: pre-wrap; word-break: break-word; }
.related-grid { display: grid; gap: 10px; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); margin-top: 12px; }
.related-card { border: 1px solid #CBD5E1; border-radius: 12px; padding: 13px 15px; background: #F8FAFC; color: #0F172A; }
.related-card h3 a { color: #0F172A; }
.code-tabs { margin-top: 12px; }
.code-tablist { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 10px; }
.code-tab { font: inherit; font-size: 0.82rem; font-weight: 750; cursor: pointer; padding: 8px 12px; border-radius: 8px; border: 1px solid #CBD5E1; background: #FFFFFF; color: #0F172A; }
.code-tab:hover { border-color: #1E40AF; }
.code-tab.active { background: #1E40AF; border-color: #1E40AF; color: #FFFFFF; }
.code-panel { margin-top: 0; }
.code-panel-toolbar { display: flex; justify-content: flex-end; margin-bottom: 6px; }
.copy-btn { font: inherit; font-size: 0.78rem; font-weight: 750; cursor: pointer; padding: 6px 11px; border-radius: 8px; border: 1px solid #CBD5E1; background: #FFFFFF; color: #0F172A; }
.copy-btn:hover { border-color: #F59E0B; background: #FEF3C7; color: #92400E; }
.tabs { display: flex; flex-wrap: wrap; gap: 8px; margin: 16px 0 12px; }
.tab { border: 1px solid #CBD5E1; background: #FFFFFF; color: #0F172A; padding: 10px 13px; border-radius: 999px; font: inherit; font-weight: 750; cursor: pointer; font-size: 0.88rem; }
.tab:hover { border-color: #F59E0B; background: #FEF3C7; color: #92400E; }
.tab.active { background: #F59E0B; color: #0B1120; border-color: #D97706; }
.tab-panel[hidden] { display: none !important; }
label { display: block; font-weight: 750; margin: 10px 0 5px; color: #0F172A; }
input, select, textarea { width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid #94A3B8; background: #FFFFFF; color: #0F172A; font: inherit; }
input:focus, select:focus, textarea:focus { border-color: #1E40AF; }
.status { min-height: 1.4em; font-weight: 700; margin: 10px 0; color: #334155; }
.status.error, .error, .err { color: #B91C1C; }
.status.ok, .ok { color: #166534; }
.status.info { color: #334155; }
.invoice-box { border: 1px dashed #F59E0B; border-radius: 12px; padding: 14px; margin: 12px 0; background: #FEF3C7; color: #0F172A; }
.invoice-box p, .invoice-box label, .invoice-box h3 { color: #0F172A; }
.qr { width: 190px; height: 190px; background: #FFFFFF; border: 1px solid #CBD5E1; border-radius: 10px; padding: 8px; display: block; margin: 10px 0; }
.preview { max-width: 100%; max-height: 420px; border: 1px solid #CBD5E1; border-radius: 10px; display: block; margin-top: 10px; background: #FFFFFF; }
.pdf-frame { width: 100%; height: 420px; border: 1px solid #CBD5E1; border-radius: 10px; margin-top: 10px; background: #FFFFFF; }
.hook-item { border: 1px solid #CBD5E1; border-radius: 10px; padding: 10px; margin: 8px 0; background: #F8FAFC; color: #0F172A; }
.grade { font-size: 2rem; font-weight: 900; color: #92400E; }
.saldo-wrap { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 8px; margin: 2px 0 12px; }
#saldo { font-family: var(--mono); background: #FFFFFF; color: #0F172A; border: 1px solid #CBD5E1; border-radius: 999px; padding: 6px 12px; font-size: 0.85rem; }
.snippet-box { padding: 12px; border: 1px solid #CBD5E1; border-radius: 11px; background: #F8FAFC; color: #0F172A; }
.snippet-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.snippet-box pre { margin-top: 8px; }
.copy-box { margin-top: 14px; padding: 15px; border: 1px solid #FCD34D; border-radius: 12px; background: #FEF3C7; color: #0F172A; }
.copy-box h3 { overflow-wrap: anywhere; }
.checkout-grid { display: grid; grid-template-columns: minmax(0, 1.12fr) minmax(0, 0.88fr); gap: 16px; align-items: start; margin-top: 16px; }
.quickstart-card { position: sticky; top: 16px; }
.bundle-card { border-color: #FCD34D; }
.bundle-head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 14px; }
.bundle-price { text-align: right; }
.bundle-price strong { display: block; color: #92400E; font-size: clamp(1.5rem, 3vw, 2.1rem); letter-spacing: -0.03em; line-height: 1.05; }
.bundle-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(128px, 1fr)); gap: 9px; margin: 14px 0 2px; }
.bundle-stat { padding: 10px 12px; border: 1px solid #CBD5E1; border-radius: 10px; background: #FFFFFF; color: #0F172A; }
.bundle-stat strong { display: block; color: #0F172A; font-size: 1.08rem; }
.bundle-stat span { display: block; color: #334155; font-size: 0.78rem; }
.endpoints { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
.endpoint-btn { font: inherit; padding: 9px 13px; border-radius: 999px; border: 1px solid #CBD5E1; background: #FFFFFF; color: #0F172A; cursor: pointer; font-weight: 700; }
.endpoint-btn.active { background: #F59E0B; color: #0B1120; border-color: #D97706; }
.value-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; margin: 12px 0; }
.value-card { padding: 12px 14px; border: 1px solid #CBD5E1; border-radius: 11px; background: #F8FAFC; color: #0F172A; }
.value-card strong { display: block; color: #0F172A; }
.value-chip { display: inline-flex; padding: 5px 9px; border: 1px solid #CBD5E1; border-radius: 999px; background: #FFFFFF; color: #334155; font-family: var(--mono); font-size: 0.72rem; }
.bundle-offer { margin: 12px 0; padding: 14px; border: 1px solid #FCD34D; border-radius: 12px; background: #FEF3C7; color: #0F172A; }
.bundle-offer p, .bundle-offer h3 { color: #0F172A; }
.invoice { margin: 8px 0 10px; padding: 10px 12px; border: 1px solid #CBD5E1; border-radius: 9px; background: #FFFFFF; color: #0F172A; font-family: var(--mono); font-size: 0.78rem; overflow-wrap: anywhere; word-break: break-all; }
.auth-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin-top: 12px; }
.visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
footer { margin-top: 44px; padding-top: 20px; border-top: 1px solid #CBD5E1; color: #334155; font-size: 0.86rem; }
footer a { color: #1E40AF; }
footer p { color: #334155; }
.platform-list { display: flex; flex-wrap: wrap; gap: 8px 18px; margin: 10px 0 0; padding-left: 18px; }
@media (max-width: 820px) {
  .hero-grid, .checkout-grid { grid-template-columns: 1fr; }
  .quickstart-card { position: static; }
}
@media (max-width: 640px) {
  .page-wrap { padding: 0 15px 40px; }
  .hero { padding: 24px 16px; }
  .btn, .row > .btn { width: 100%; }
  .kv-row { grid-template-columns: 1fr; gap: 2px; }
  .bundle-price { text-align: left; }
  .topbar { align-items: flex-start; flex-direction: column; }
  ul.clean li { flex-direction: column; gap: 3px; }
}
"""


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
            "# Paid call: retry with -H 'Authorization: L402 <macaroon>:<preimage>'"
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


def public_beta_banner(version: str = "1.2.0") -> str:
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
        '<span>SatFetch <span class="brand-sub">L402</span></span></a>'
        f'<div class="nav-links">{" ".join(links)}</div>'
        "</nav>"
    )


def site_footer(settings: Settings) -> str:
    """Return the shared light footer."""
    base = str(settings.public_base_url).rstrip("/")
    version = esc(getattr(settings, "api_version", "1.2.0"))
    return (
        "<footer>"
        f'<p>SatFetch Labs &middot; L402 Web Tools API &middot; v{version} &middot; '
        f'<a href="{esc(CONTACT_MAILTO)}">{esc(CONTACT_EMAIL)}</a></p>'
        f'<p><a href="{esc(base)}/contact">Contact</a> &middot; '
        f'<a href="{esc(base)}/legal">Fair billing</a> &middot; '
        f'<a href="{esc(base)}/terms">Terms</a> &middot; '
        f'<a href="{esc(base)}/privacy">Privacy</a> &middot; '
        f'<a href="{esc(base)}/status">Status</a> &middot; '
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
                "SatFetch L402 Web Tools API: pay-per-call web tools for AI agents and humans."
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
    beta = public_beta_banner(getattr(settings, "api_version", "1.2.0")) if include_beta else ""
    script_block = f"\n<script>{scripts}</script>" if scripts else ""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="light">\n'
        f"{head}\n"
        f"<style>{DESIGN_CSS}</style>\n"
        "</head>\n"
        '<body class="surface-light">\n'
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
