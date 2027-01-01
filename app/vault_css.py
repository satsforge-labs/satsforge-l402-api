"""Bank-vault dark theme for all public SatFetch HTML pages.

One central color contract with explicit foreground/background pairs on every
surface, container, form control, button, badge, alert and link.  Readable text
never uses #475569 or #64748b.  Primary amber CTAs always use #090d16 ink.
"""

from __future__ import annotations

VAULT_CSS = r"""
:root {
  color-scheme: dark;
  --bg: #0b1120;
  --surface: #111827;
  --surface-alt: #0f172a;
  --line: #334155;
  --line-strong: #475569;
  --ink: #f1f5f9;
  --heading: #f8fafc;
  --secondary: #cbd5e1;
  --placeholder: #94a3b8;
  --amber: #f59e0b;
  --amber-bright: #fbbf24;
  --amber-ink: #090d16;
  --link: #fbbf24;
  --link-hover: #fde68a;
  --link-alt: #38bdf8;
  --link-alt-hover: #7dd3fc;
  --code-bg: #0f172a;
  --code-text: #f8fafc;
  --radius: 16px;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
html {
  scroll-behavior: smooth;
  color-scheme: dark;
  background-color: #0b1120;
  color: #f1f5f9;
}
body {
  margin: 0;
  background-color: #0b1120;
  color: #f1f5f9;
  font-family: var(--sans);
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
[hidden] { display: none !important; }
.page-wrap { width: min(1120px, 100%); margin: 0 auto; padding: 0 22px 52px; }
h1, h2, h3, h4 { color: #f8fafc; line-height: 1.16; margin: 0 0 10px; }
h1 { font-size: clamp(2rem, 5vw, 3.55rem); letter-spacing: -0.035em; color: #f8fafc; }
h2 { font-size: clamp(1.4rem, 2.7vw, 2rem); letter-spacing: -0.02em; color: #f8fafc; }
h3 { font-size: 1.06rem; color: #f8fafc; }
p { margin: 8px 0; color: #f1f5f9; }
li, dd, dt, summary, label, legend, figcaption, caption, th, td { color: #f1f5f9; }
small { color: #cbd5e1; }
strong, b { color: #f8fafc; }
.muted { color: #cbd5e1; }
.small { font-size: 0.86rem; }
.lead { color: #cbd5e1; font-size: 1.06rem; }
.accent { color: #fbbf24; }
code, pre { font-family: var(--mono); }
code {
  background-color: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 1px 5px;
  font-size: 0.9em;
}
pre {
  margin: 10px 0 0;
  padding: 13px 14px;
  overflow-x: auto;
  background-color: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 11px;
  font-size: 0.82rem;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-word;
}
pre code { background-color: #0f172a; color: #f8fafc; border: 0; padding: 0; }

/* Links: bright amber or sky blue, never browser-default blue/purple. */
a { color: #fbbf24; text-decoration: none; }
a:hover, a:focus-visible { color: #fde68a; text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, summary:focus-visible {
  outline: 3px solid #38bdf8;
  outline-offset: 2px;
}

/* Cards and containers: explicit dark surface, line and ink on every one. */
.card, .panel, .box, section, article, details, .plain-card, .faq, .faq-item,
.related-card, .raw-card, .bounty-card, .bundle-card, .checkout-card,
.support-card, .discovery-card, .payment-card, .tab-panel, .quickstart-card,
.dark-panel, .hero-panel, .invoice-box, .copy-box, .snippet-box, .hook-item,
.value-card, .stat, .hero-stat, .meta-item, .bundle-offer, .bundle-stat,
.bundle-price, .code-panel, .code-tabs, .terminal-block, .tool-example {
  background-color: #111827;
  color: #f8fafc;
  border: 1px solid #334155;
}
.card, .panel, .box, section, article, details, .dark-panel, .invoice-box,
.copy-box, .snippet-box, .hook-item, .value-card, .bundle-offer, .code-panel {
  border-radius: var(--radius);
  padding: 18px;
}
section { margin: 16px 0; }
article { margin: 0; }
.card p, .card li, .card small, .card .muted, .panel p, .panel li,
section p, section li, section small, section .muted, article p, article li,
details p, details li, details .muted, .hero-stat span, .stat span,
.value-card span, .value-card small, .meta-item small, .faq-item p,
.related-card p, .bundle-price span {
  color: #cbd5e1;
}
.card h1, .card h2, .card h3, .card h4, section h1, section h2, section h3,
section h4, article h1, article h2, article h3, article h4,
details h2, details h3, .hero-stat strong, .stat strong, .value-card strong {
  color: #f8fafc;
}
.card-highlight, .card.card-highlight { border-color: #f59e0b; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin-top: 14px; }
.row { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin: 10px 0; }
.section-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 10px; margin-bottom: 12px; }
.table-wrap { overflow-x: auto; border: 1px solid #334155; border-radius: 12px; background-color: #0f172a; }
table {
  width: 100%;
  border-collapse: collapse;
  background-color: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
}
th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; }
th { color: #f8fafc; background-color: #111827; font-weight: 700; }
td { color: #f1f5f9; background-color: #0f172a; }
tbody tr:nth-child(even) td { background-color: #111827; }
.table-wrap table { border: 0; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.price { color: #f8fafc; font-weight: 700; }

/* Hero and surface-dark blocks. */
.surface-dark, .hero {
  background-color: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 22px;
  padding: clamp(22px, 4vw, 44px);
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.35);
}
.surface-dark h1, .surface-dark h2, .surface-dark h3, .surface-dark h4,
.surface-dark strong, .hero h1, .hero h2, .hero h3, .hero strong { color: #f8fafc; }
.surface-dark p, .surface-dark li, .surface-dark small, .surface-dark .muted,
.surface-dark .hero-sub, .surface-dark .text-secondary, .hero p, .hero li,
.hero small, .hero .muted, .hero .hero-sub, .hero .text-secondary { color: #cbd5e1; }
.surface-dark .accent, .surface-dark .eyebrow, .hero .accent, .hero .eyebrow { color: #fbbf24; }
.surface-dark a:not(.btn), .hero a:not(.btn) { color: #ffbf47; text-decoration: underline; }
.surface-dark a:not(.btn):hover, .surface-dark a:not(.btn):focus-visible,
.hero a:not(.btn):hover, .hero a:not(.btn):focus-visible { color: #fde68a; }
.surface-dark code, .hero code { background-color: #0f172a; color: #f8fafc; border: 1px solid #334155; }
.surface-dark pre, .surface-dark pre code, .surface-dark .terminal-code,
.hero pre, .hero pre code, .hero .terminal-code {
  background-color: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
}
.surface-vault { background-color: #0b1120; color: #f1f5f9; }
.hero-grid { display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); gap: 22px; align-items: start; }
.hero-copy .lead { max-width: 720px; }
.hero-stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin: 12px 0; }
.hero-stat { padding: 12px; border-radius: 12px; background-color: #111827; border: 1px solid #334155; }
.hero-stat strong { display: block; font-size: 1.15rem; color: #f8fafc; }
.hero-stat span { display: block; color: #cbd5e1; font-size: 0.82rem; }
.dark-panel { background-color: #111827; color: #f8fafc; border: 1px solid #334155; border-radius: 14px; padding: 16px; }
.dark-panel p, .dark-panel span, .dark-panel li { color: #cbd5e1; }
.dark-panel strong, .dark-panel h2, .dark-panel h3 { color: #f8fafc; }
.checklist { list-style: none; padding: 0; margin: 10px 0 0; display: grid; gap: 6px; }
.checklist li { color: #cbd5e1; padding-left: 18px; position: relative; }
.checklist li::before { content: "\2713"; position: absolute; left: 0; color: #86efac; font-weight: 800; }

/* Header, navigation, footer and breadcrumbs. */
.topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px 18px; padding: 18px 0 12px; }
.brand { display: inline-flex; align-items: center; gap: 10px; color: #f8fafc; font-weight: 850; font-size: 1.08rem; letter-spacing: -0.02em; }
.brand:hover, .brand:focus-visible { color: #f8fafc; text-decoration: none; }
.brand-mark { width: 18px; height: 18px; border-radius: 5px; background: #f59e0b; box-shadow: 0 0 0 4px rgba(245, 158, 11, 0.24); transform: rotate(45deg); }
.brand-sub { color: #fbbf24; font-family: var(--mono); font-size: 0.72rem; letter-spacing: 0.08em; }
.nav-links { display: flex; flex-wrap: wrap; gap: 6px 15px; font-size: 0.9rem; }
.nav-links a { color: #cbd5e1; font-weight: 650; }
.nav-links a:hover, .nav-links a:focus-visible, .nav-links a.active, .nav-links a[aria-current="page"] { color: #fbbf24; }
.beta-bar {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px;
  margin: 0 0 18px; padding: 11px 14px; border-radius: 12px;
  background-color: #111827; color: #f8fafc; border: 1px solid #334155; font-size: 0.88rem;
}
.beta-bar strong { color: #f8fafc; }
.beta-bar a { color: #fbbf24; font-weight: 700; text-decoration: underline; }
.beta-tag { display: inline-flex; align-items: center; padding: 3px 9px; border-radius: 999px; background: #f59e0b; color: #090d16; font-family: var(--mono); font-size: 0.7rem; font-weight: 800; letter-spacing: 0.04em; text-transform: uppercase; }
.breadcrumb { margin: 0 0 14px; font-size: 0.84rem; color: #cbd5e1; }
.breadcrumb ol { list-style: none; display: flex; flex-wrap: wrap; gap: 8px; margin: 0; padding: 0; }
.breadcrumb li { color: #cbd5e1; }
.breadcrumb li + li::before { content: "/"; margin-right: 8px; color: #cbd5e1; }
.breadcrumb a { color: #fbbf24; font-weight: 650; }
.eyebrow { margin: 0 0 7px; color: #fbbf24; font-family: var(--mono); font-size: 0.72rem; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; }
.surface-dark .eyebrow { color: #fbbf24; }
.pill {
  display: inline-flex; align-items: center; gap: 8px; width: fit-content;
  padding: 7px 12px; border: 1px solid #f59e0b; border-radius: 999px;
  background-color: #f59e0b; color: #090d16; font-family: var(--mono);
  font-size: 0.74rem; font-weight: 800; letter-spacing: 0.04em;
}
.surface-dark .pill, .hero .pill { background-color: #f59e0b; color: #090d16; border-color: #fbbf24; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #090d16; }
footer {
  margin-top: 24px; padding: 18px 20px; border-radius: var(--radius);
  background-color: #111827; color: #cbd5e1; border: 1px solid #334155;
}
footer p { color: #cbd5e1; margin: 6px 0; }
footer a { color: #fbbf24; }

/* Buttons: explicit dark secondary and amber primary with dark ink. */
button, .btn, a.btn, input[type="button"], input[type="submit"], input[type="reset"] {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  min-height: 44px; padding: 10px 17px; border-radius: 10px;
  border: 1px solid #475569; background-color: #1e293b; color: #f8fafc;
  font: inherit; font-weight: 700; font-size: 0.94rem; cursor: pointer; text-decoration: none;
  line-height: 1.2;
}
button:hover, .btn:hover, a.btn:hover, input[type="button"]:hover, input[type="submit"]:hover {
  background-color: #334155; color: #f8fafc; border-color: #f59e0b; text-decoration: none;
}
.btn-primary, a.btn-primary, button.btn-primary, button.primary, .buttons button.primary, .endpoint-btn.active, .code-tab.active, .tab.active {
  background-color: #f59e0b; color: #090d16; border-color: #f59e0b; font-weight: 700;
}
.btn-primary:hover, a.btn-primary:hover, button.btn-primary:hover, button.primary:hover, .buttons button.primary:hover, .endpoint-btn.active:hover, .code-tab.active:hover, .tab.active:hover {
  background-color: #fbbf24; color: #090d16; border-color: #fbbf24;
}
.btn-secondary, a.btn-secondary, .btn-ghost, a.btn-ghost {
  background-color: #1e293b; color: #f8fafc; border-color: #475569; font-weight: 700;
}
.btn-secondary:hover, a.btn-secondary:hover, .btn-ghost:hover, a.btn-ghost:hover {
  background-color: #334155; color: #f8fafc; border-color: #f59e0b;
}
.btn-small { min-height: 36px; padding: 7px 12px; font-size: 0.82rem; }
.btn-link { display: inline; min-height: 0; padding: 0; border: 0; background: transparent; color: #38bdf8; font-weight: 700; }
.btn-link:hover { background: transparent; color: #7dd3fc; text-decoration: underline; }
button:disabled, .btn:disabled, button[disabled] {
  background-color: #334155; color: #cbd5e1; border-color: #475569; cursor: not-allowed;
}
.tab, .code-tab, .endpoint-btn {
  background-color: #1e293b; color: #f8fafc; border: 1px solid #475569; font-weight: 700;
}
.tabs, .code-tablist, .endpoints, .buttons, .cta-row, .trust-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }

/* Forms and selectable controls. */
input, textarea, select, option {
  background-color: #0f172a; color: #f8fafc; border: 1px solid #475569;
  border-radius: 9px; padding: 9px 11px; font: inherit;
}
input::placeholder, textarea::placeholder { color: #94a3b8; opacity: 1; }
input:focus, textarea:focus, select:focus { border-color: #38bdf8; outline: 2px solid #38bdf8; outline-offset: 1px; }
label { display: block; margin: 10px 0 4px; font-weight: 650; color: #f8fafc; }

/* Badges, pills, alerts and statuses: every variant has explicit colors. */
.badge {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
  border-radius: 999px; font-size: 0.78rem; font-weight: 800;
  border: 1px solid #475569; background-color: #1e293b; color: #f8fafc;
}
.badge-amber, .badge.warn, .badge-warning, .badge-paid {
  background-color: #451a03; color: #fde68a; border-color: #f59e0b;
}
.badge-green, .badge-ok, .badge.ok, .badge-success, .badge-free {
  background-color: #052e16; color: #bbf7d0; border-color: #22c55e;
}
.badge-blue, .badge-info, .badge-usdc {
  background-color: #172554; color: #bfdbfe; border-color: #60a5fa;
}
.badge-lightning {
  background-color: #422006; color: #fde68a; border-color: #f59e0b;
}
.badge-warn, .badge.warn { background-color: #451a03; color: #fde68a; border-color: #f59e0b; }
.badge-bad, .badge.bad, .badge-error {
  background-color: #450a0a; color: #fecaca; border-color: #ef4444;
}
.ok { color: #86efac; }
.err { color: #fca5a5; }
.status {
  display: block; margin: 10px 0; padding: 10px 12px; border-radius: 10px;
  border: 1px solid #475569; background-color: #0f172a; color: #f8fafc;
  font-size: 0.9rem;
}
.status:empty { display: none; }
.status.info, .status-info { background-color: #082f49; color: #e0f2fe; border-color: #0ea5e9; }
.status.ok, .status.success, .status-ok { background-color: #052e16; color: #dcfce7; border-color: #22c55e; }
.status.warn, .status.warning { background-color: #451a03; color: #fef3c7; border-color: #f59e0b; }
.status.error, .status.err, .status-bad { background-color: #450a0a; color: #fee2e2; border-color: #ef4444; }
.status.ok, .status.ok strong, .status.ok a { color: #dcfce7; }
.status.err, .status.error, .status.err a, .status.error a { color: #fee2e2; }
.status.info, .status.info a { color: #e0f2fe; }
.status.warn, .status.warn a { color: #fef3c7; }
.muted.ok, .muted.status-ok { color: #bbf7d0; }
.muted.err { color: #fecaca; }
.alert, .alert-success { background-color: #052e16; color: #dcfce7; border: 1px solid #22c55e; padding: 10px 12px; border-radius: 10px; }
.alert-warning { background-color: #451a03; color: #fef3c7; border: 1px solid #f59e0b; padding: 10px 12px; border-radius: 10px; }
.alert-error { background-color: #450a0a; color: #fee2e2; border: 1px solid #ef4444; padding: 10px 12px; border-radius: 10px; }
.alert-info { background-color: #082f49; color: #e0f2fe; border: 1px solid #0ea5e9; padding: 10px 12px; border-radius: 10px; }
.trust-chip, .value-chip, .recommended-tag {
  display: inline-flex; align-items: center; padding: 4px 10px; border-radius: 999px;
  font-size: 0.78rem; font-weight: 800; border: 1px solid #475569;
  background-color: #1e293b; color: #f8fafc;
}
.recommended-tag { background-color: #fbbf24; color: #090d16; border-color: #f59e0b; }
.bonus-emerald { color: #86efac; font-weight: 700; }
.bonus-cyan { color: #7dd3fc; font-weight: 700; }
.bonus-strip {
  display: flex; flex-wrap: wrap; gap: 8px 14px; margin: 10px 0; padding: 10px 12px;
  background-color: #0f172a; color: #cbd5e1; border: 1px solid #334155; border-radius: 10px;
}
.bonus-strip strong { color: #f8fafc; }
.metric { font-size: 1.25rem; font-weight: 800; color: #f8fafc; }

/* Lists, key/value rows, steps and progress. */
.clean, .links, .link-grid, .steps, .findings { margin: 10px 0; padding-left: 1.25rem; }
.clean { list-style: none; padding-left: 0; display: grid; gap: 6px; }
.clean li { display: flex; justify-content: space-between; gap: 12px; border-bottom: 1px solid #334155; padding: 6px 0; color: #f1f5f9; }
.clean li span { color: #cbd5e1; }
.clean li strong { color: #f8fafc; }
.steps li, .links li { color: #f1f5f9; margin: 6px 0; }
.kv { margin: 0; display: grid; gap: 8px; }
.kv-row { display: grid; grid-template-columns: minmax(130px, 0.8fr) minmax(0, 1.6fr); gap: 12px; border-bottom: 1px solid #334155; padding: 7px 0; }
.kv-row dt { color: #cbd5e1; font-weight: 650; }
.kv-row dd { margin: 0; color: #f8fafc; }
.progress-native { width: 100%; height: 14px; accent-color: #f59e0b; }
.qr { max-width: 220px; height: auto; background-color: #f8fafc; padding: 8px; border-radius: 10px; border: 1px solid #334155; }
.grade { font-size: 2rem; font-weight: 800; color: #fbbf24; margin: 0; }
.invoice { background-color: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 10px; padding: 10px; word-break: break-all; font-family: var(--mono); font-size: 0.82rem; }
.preview { max-width: 100%; height: auto; border: 1px solid #334155; border-radius: 10px; background-color: #0f172a; }
.pdf-frame { width: 100%; min-height: 480px; border: 1px solid #334155; border-radius: 10px; background-color: #0f172a; }
.success, .warning, .error { color: #f8fafc; }
.meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-top: 12px; }
.meta-item { padding: 11px 12px; border-radius: 10px; background-color: #0f172a; color: #f8fafc; border: 1px solid #334155; }
.meta-item small { display: block; color: #cbd5e1; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 3px; }
.meta-item code { word-break: break-all; font-size: 13px; background-color: #111827; color: #f8fafc; border: 1px solid #334155; }
.report-footer { max-width: 880px; margin: 0 auto; padding: 14px 20px 30px; color: #cbd5e1; font-size: 13px; }
.report-footer a { margin-right: 12px; color: #fbbf24; }
.sev { display: inline-block; min-width: 62px; text-align: center; text-transform: uppercase; font-size: 11px; font-weight: 800; border-radius: 999px; padding: 2px 8px; }
.sev-high { background-color: #450a0a; color: #fecaca; border: 1px solid #ef4444; }
.sev-medium { background-color: #451a03; color: #fde68a; border: 1px solid #f59e0b; }
.sev-low { background-color: #082f49; color: #bae6fd; border: 1px solid #0ea5e9; }
.sev-info { background-color: #1e293b; color: #e2e8f0; border: 1px solid #475569; }
.pill-pass { background-color: #052e16; color: #bbf7d0; border-color: #22c55e; }
.pill-missing { background-color: #450a0a; color: #fecaca; border-color: #ef4444; }
.pill-present { background-color: #451a03; color: #fde68a; border-color: #f59e0b; }
.docs-nav { display: flex; flex-wrap: wrap; gap: 8px 14px; margin: 14px 0; font-size: 0.88rem; }
.docs-nav a { color: #38bdf8; font-weight: 650; }
.docs-nav a:hover, .docs-nav a:focus-visible { color: #7dd3fc; }
.marketplace-cta { border-color: #f59e0b; }
.marketplace-cta pre { margin-top: 12px; }
.balance-wrap { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 8px; margin: 2px 0 12px; }
.balance-wrap #balance { font-family: var(--mono); background-color: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 999px; padding: 6px 12px; font-size: 0.85rem; }
.docs-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-top: 12px; }
.copy-status, .support-links, .resources { color: #cbd5e1; }
.visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
/* Conversion pillars, bundle calculator and public changelog. */
.pillar-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; margin: 14px 0; }
.pillar { background-color: #111827; color: #f8fafc; border: 1px solid #334155; border-radius: 14px; padding: 16px; }
.pillar h3 { color: #f8fafc; margin-bottom: 6px; }
.pillar p { color: #cbd5e1; margin: 0; }
.pillar .pillar-num { display: inline-block; margin-bottom: 8px; color: #fbbf24; font-family: var(--mono); font-size: 0.78rem; font-weight: 800; letter-spacing: 0.06em; }
.calc-controls { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
.calc-table { margin-top: 12px; }
.calc-table td, .calc-table th { color: #f1f5f9; }
.calc-card .status.info { color: #e0f2fe; }
.changelog-entry { margin: 14px 0; }
.changelog-entry h2 { margin-bottom: 8px; }
.changelog-entry ul { color: #cbd5e1; }
.changelog-date { color: #fbbf24; font-family: var(--mono); font-size: 0.82rem; font-weight: 700; }
@media (max-width: 760px) {
  .hero-grid { grid-template-columns: 1fr; }
  .kv-row { grid-template-columns: 1fr; gap: 2px; }
}
"""
