"""Shared hybrid Midnight-Hero + Pearl-Slate theme for self-contained HTML pages."""

from __future__ import annotations

HYBRID_COMPONENT_CSS = """
  :root {
    --hero-start: #0B1120;
    --hero-end: #111827;
    --amber: #F59E0B;
    --emerald: #10B981;
    --cyan: #38BDF8;
    --cobalt: #2563EB;
    --ink: #0F172A;
    --pearl: #F1F5F9;
    --line: #CBD5E1;
  }
  .beta-bar {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px;
    margin: 0 0 14px; padding: 10px 14px; border-radius: 12px;
    background: linear-gradient(135deg, #0B1120, #111827);
    border: 1px solid #334155; color: #CBD5E1; font-size: 0.88rem;
  }
  .beta-tag {
    display: inline-flex; align-items: center; gap: 6px; flex: none;
    padding: 3px 9px; border-radius: 999px; background: #F59E0B; color: #111827;
    font-family: var(--mono); font-size: 0.7rem; font-weight: 800; letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  .beta-bar strong { color: #F1F5F9; }
  .beta-bar a { color: #38BDF8; font-weight: 700; }
  .hero-band, .hero.hero-band {
    background: linear-gradient(135deg, #0B1120 0%, #111827 100%);
    border: 1px solid #1E293B; border-radius: 22px;
    padding: 40px 32px 34px; margin-top: 22px; color: #CBD5E1;
    box-shadow: 0 24px 60px rgba(11, 17, 32, 0.28);
  }
  .hero-band h1, .hero-band h2, .hero-band h3 { color: #F1F5F9; }
  .hero-band .lead { color: #CBD5E1; }
  .hero-band .hero-sub, .hero-band .muted, .hero-band .small { color: #94A3B8; }
  .hero-band .eyebrow { color: #F59E0B; }
  .hero-band .accent { color: #38BDF8; }
  .hero-band .pill {
    background: rgba(245, 158, 11, 0.12); border-color: rgba(245, 158, 11, 0.45);
    color: #FDE68A;
  }
  .hero-band .card, .hero-band .hero-panel {
    background: rgba(255, 255, 255, 0.05); border-color: #334155; color: #CBD5E1;
  }
  .hero-band .trust-chip { background: rgba(255, 255, 255, 0.06); border-color: #334155; color: #CBD5E1; }
  .hero-band .btn-ghost { background: rgba(255, 255, 255, 0.06); border-color: #475569; color: #F1F5F9; }
  .hero-band .btn-ghost:hover { background: rgba(245, 158, 11, 0.16); border-color: #F59E0B; color: #F1F5F9; }
  .hero-band .btn-primary { background: #F59E0B; color: #0B1120; }
  .hero-band .cmd pre, .hero-band pre {
    background: rgba(11, 17, 32, 0.7); border-color: #334155; color: #CBD5E1;
  }
  .hero-band .hook { background: rgba(16, 185, 129, 0.1); border-color: rgba(16, 185, 129, 0.4); color: #D1FAE5; }
  .hero-band .hook strong { color: #F1F5F9; }
  .demo-terminal {
    display: block; width: 100%; height: auto; margin-top: 22px;
    border-radius: 14px; border: 1px solid #334155; background: #0B1120;
  }
  .plain-card { border-color: #CBD5E1; }
  .bounty-card {
    border-color: #10B981;
    background: linear-gradient(135deg, #ECFDF5 0%, #FFFFFF 70%);
  }
  .bonus-strip {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px;
    margin: 12px 0; padding: 12px 14px; border-radius: 12px;
    background: linear-gradient(135deg, #0B1120, #111827); color: #CBD5E1;
    border: 1px solid #334155; font-size: 0.9rem;
  }
  .bonus-strip strong { color: #FDE68A; }
  .bonus-strip .bonus-emerald { color: #10B981; font-weight: 800; }
  .bonus-strip .bonus-cyan { color: #38BDF8; font-weight: 800; }
  .code-tabs { margin-top: 14px; }
  .code-tablist { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .code-tab {
    font: inherit; font-size: 0.82rem; font-weight: 700; cursor: pointer;
    padding: 7px 12px; border-radius: 8px; border: 1px solid #CBD5E1;
    background: #FFFFFF; color: #0F172A;
  }
  .code-tab:hover { border-color: #2563EB; }
  .code-tab.active { background: #2563EB; border-color: #2563EB; color: #FFFFFF; }
  .code-panel { margin-top: 0; }
  .code-panel[hidden] { display: none !important; }
"""

BASE_THEME_CSS = HYBRID_COMPONENT_CSS + """
  :root {
    color-scheme: light;
    --bg: #F1F5F9;
    --bg-soft: #CBD5E1;
    --surface: #FFFFFF;
    --surface-raised: #FFFFFF;
    --border: #CBD5E1;
    --border-strong: #94A3B8;
    --heading: #0F172A;
    --text: #1E293B;
    --muted: #475569;
    --muted-strong: #334155;
    --amber: #F59E0B;
    --amber-bright: #F59E0B;
    --amber-ink: #B45309;
    --amber-soft: #FFFBEB;
    --amber-line: #FCD34D;
    --blue: #2563EB;
    --blue-ink: #1D4ED8;
    --blue-soft: #EFF6FF;
    --green: #10B981;
    --green-soft: #ECFDF5;
    --cyan: #38BDF8;
    --red: #DC2626;
    --radius: 14px;
    --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
    --shadow-md: 0 1px 2px rgba(15, 23, 42, 0.04), 0 10px 28px rgba(15, 23, 42, 0.07);
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  }
  [hidden] { display: none !important; }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; color-scheme: light; }
  body {
    margin: 0;
    background:
      radial-gradient(circle at 12% -8%, rgba(245, 158, 11, 0.10), transparent 36%),
      radial-gradient(circle at 88% 4%, rgba(37, 99, 235, 0.08), transparent 30%),
      var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }
  h1, h2, h3, h4 { color: var(--heading); }
  a { color: var(--blue-ink); text-decoration: none; }
  a:hover, a:focus-visible { text-decoration: underline; }
  .topbar {
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 18px 0 0;
  }
  .brand { display: inline-flex; align-items: center; gap: 10px; color: var(--heading); font-weight: 800; letter-spacing: -0.01em; }
  .brand:hover { text-decoration: none; }
  .brand-mark { width: 18px; height: 18px; border-radius: 5px; background: linear-gradient(135deg, #F59E0B, #10B981); box-shadow: 0 0 0 4px rgba(245, 158, 11, 0.16); transform: rotate(45deg); }
  .brand-sub { color: var(--amber-ink); font-family: var(--mono); font-size: 0.72rem; letter-spacing: 0.08em; }
  .nav-links { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 16px; font-size: 0.88rem; }
  .nav-links a { color: var(--muted); font-weight: 600; }
  .nav-links a:hover { color: var(--blue); text-decoration: none; }
  .nav-links a[aria-current="page"], .nav-links a.active { color: var(--blue); font-weight: 800; }
  .nav-cta { padding: 7px 12px; border: 1px solid var(--border); border-radius: 8px; color: var(--heading) !important; background: var(--surface); }
  .nav-cta:hover { border-color: var(--blue); background: var(--blue-soft); }
  .pill {
    display: inline-flex; align-items: center; gap: 9px; width: fit-content;
    padding: 7px 13px; border: 1px solid var(--amber-line); border-radius: 999px;
    background: var(--amber-soft); color: #92400E; font-family: var(--mono);
    font-size: 0.74rem; font-weight: 800; letter-spacing: 0.05em;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); box-shadow: 0 0 0 4px rgba(16, 185, 129, 0.18); }
  .accent { color: var(--blue); }
  h2 { margin: 0 0 10px; font-size: clamp(1.45rem, 2.7vw, 2.05rem); line-height: 1.15; letter-spacing: -0.02em; }
  h3 { margin: 0 0 8px; font-size: 1.02rem; line-height: 1.3; }
  p { margin: 8px 0; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border); border-radius: var(--radius); padding: 18px;
    box-shadow: var(--shadow-sm);
  }
  .eyebrow { margin: 0 0 6px; color: var(--blue); font-family: var(--mono); font-size: 0.72rem; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; }
  .muted { color: var(--muted); }
  .small { font-size: 0.88rem; }
  code, pre { font-family: var(--mono); }
  code { color: #0F172A; background: #CBD5E1; border-radius: 5px; padding: 1px 5px; font-size: 0.9em; }
  pre {
    margin: 10px 0 0; padding: 12px 14px; overflow-x: auto;
    background: #F1F5F9; border: 1px solid #CBD5E1; border-radius: 10px;
    color: var(--heading); font-size: 0.8rem; line-height: 1.55; white-space: pre-wrap; word-break: break-word;
  }
  pre code { background: transparent; padding: 0; }
  .recommended-tag { display: inline-block; margin-bottom: 8px; padding: 3px 7px; border-radius: 5px; background: var(--amber-bright); color: #111827; font-family: var(--mono); font-size: 0.66rem; font-weight: 800; letter-spacing: 0.06em; text-transform: uppercase; }
  .section-head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
  .section-head h2 { margin-bottom: 0; }
  .section-head p { margin: 0; max-width: 62ch; }
  footer {
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 18px;
    margin-top: 48px; padding-top: 20px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 0.86rem;
  }
  footer a { color: var(--blue-ink); }
  @media (max-width: 640px) {
    .topbar { padding-top: 16px; align-items: flex-start; flex-direction: column; }
    .hero-band { padding: 26px 18px 24px; }
  }
"""
