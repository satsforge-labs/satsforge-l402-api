"""Shared light, crisp and trustworthy theme for self-contained HTML pages."""

from __future__ import annotations

BASE_THEME_CSS = """
  :root {
    color-scheme: light;
    --bg: #F8FAFC;
    --bg-soft: #F1F5F9;
    --surface: #FFFFFF;
    --surface-raised: #FFFFFF;
    --border: #E2E8F0;
    --border-strong: #CBD5E1;
    --heading: #0F172A;
    --text: #334155;
    --muted: #475569;
    --muted-strong: #334155;
    --amber: #D97706;
    --amber-bright: #F59E0B;
    --amber-ink: #B45309;
    --amber-soft: #FFFBEB;
    --amber-line: #FCD34D;
    --blue: #0284C7;
    --blue-ink: #0369A1;
    --blue-soft: #E0F2FE;
    --green: #059669;
    --green-soft: #ECFDF5;
    --red: #B91C1C;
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
      radial-gradient(circle at 88% 4%, rgba(2, 132, 199, 0.07), transparent 30%),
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
  .brand-mark { width: 18px; height: 18px; border-radius: 5px; background: linear-gradient(135deg, #F59E0B, #D97706); box-shadow: 0 0 0 4px rgba(245, 158, 11, 0.16); transform: rotate(45deg); }
  .brand-sub { color: var(--amber-ink); font-family: var(--mono); font-size: 0.72rem; letter-spacing: 0.08em; }
  .nav-links { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 16px; font-size: 0.88rem; }
  .nav-links a { color: var(--muted); font-weight: 600; }
  .nav-links a:hover { color: var(--amber-ink); text-decoration: none; }
  .nav-links a[aria-current="page"], .nav-links a.active { color: var(--amber-ink); font-weight: 800; }
  .nav-cta { padding: 7px 12px; border: 1px solid var(--border-strong); border-radius: 8px; color: var(--heading) !important; background: var(--surface); }
  .nav-cta:hover { border-color: var(--amber); background: var(--amber-soft); }
  .pill {
    display: inline-flex; align-items: center; gap: 9px; width: fit-content;
    padding: 7px 13px; border: 1px solid var(--amber-line); border-radius: 999px;
    background: var(--amber-soft); color: #92400E; font-family: var(--mono);
    font-size: 0.74rem; font-weight: 800; letter-spacing: 0.05em;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); box-shadow: 0 0 0 4px rgba(5, 150, 105, 0.16); }
  .accent { color: var(--amber-ink); }
  h2 { margin: 0 0 10px; font-size: clamp(1.45rem, 2.7vw, 2.05rem); line-height: 1.15; letter-spacing: -0.02em; }
  h3 { margin: 0 0 8px; font-size: 1.02rem; line-height: 1.3; }
  p { margin: 8px 0; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border); border-radius: var(--radius); padding: 18px;
    box-shadow: var(--shadow-sm);
  }
  .eyebrow { margin: 0 0 6px; color: var(--amber-ink); font-family: var(--mono); font-size: 0.72rem; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; }
  .muted { color: var(--muted); }
  .small { font-size: 0.88rem; }
  code, pre { font-family: var(--mono); }
  code { color: #0F172A; background: var(--bg-soft); border-radius: 5px; padding: 1px 5px; font-size: 0.9em; }
  pre {
    margin: 10px 0 0; padding: 12px 14px; overflow-x: auto;
    background: var(--bg-soft); border: 1px solid var(--border); border-radius: 10px;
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
  }
"""
