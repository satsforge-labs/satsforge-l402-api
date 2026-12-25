"""Shared dark-slate and Bitcoin-amber theme for self-contained HTML pages."""

from __future__ import annotations

BASE_THEME_CSS = """
  :root {
    color-scheme: dark;
    --bg: #080c11;
    --bg-soft: #0c131b;
    --surface: #111a24;
    --surface-raised: #162230;
    --border: #223244;
    --border-strong: #31465d;
    --text: #e8eef5;
    --muted: #9db0c4;
    --muted-strong: #c0cedd;
    --amber: #f7931a;
    --amber-soft: rgba(247, 147, 26, 0.14);
    --amber-line: rgba(247, 147, 26, 0.36);
    --green: #3fb950;
    --radius: 14px;
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  }
  [hidden] { display: none !important; }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0;
    background:
      radial-gradient(circle at 12% -8%, rgba(247, 147, 26, 0.16), transparent 36%),
      radial-gradient(circle at 88% 4%, rgba(63, 185, 80, 0.08), transparent 30%),
      var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--amber); text-decoration: none; }
  a:hover, a:focus-visible { text-decoration: underline; }
  .topbar { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 22px 0 0; }
  .brand { display: inline-flex; align-items: center; gap: 10px; color: var(--text); font-weight: 800; letter-spacing: -0.01em; }
  .brand:hover { text-decoration: none; }
  .brand-mark { width: 18px; height: 18px; border-radius: 5px; background: linear-gradient(135deg, #ffb454, var(--amber)); box-shadow: 0 0 0 4px rgba(247, 147, 26, 0.14); transform: rotate(45deg); }
  .brand-sub { color: var(--amber); font-family: var(--mono); font-size: 0.72rem; letter-spacing: 0.08em; }
  .nav-links { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 16px; font-size: 0.88rem; }
  .nav-links a { color: var(--muted); }
  .nav-links a:hover { color: var(--amber); text-decoration: none; }
  .nav-links a[aria-current="page"], .nav-links a.active { color: var(--amber); font-weight: 700; }
  .nav-cta { padding: 7px 12px; border: 1px solid var(--border-strong); border-radius: 8px; color: var(--text) !important; }
  .nav-cta:hover { border-color: var(--amber); }
  .pill {
    display: inline-flex; align-items: center; gap: 9px; width: fit-content;
    padding: 7px 13px; border: 1px solid var(--amber-line); border-radius: 999px;
    background: var(--amber-soft); color: #ffd39d; font-family: var(--mono);
    font-size: 0.74rem; font-weight: 700; letter-spacing: 0.06em;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); box-shadow: 0 0 0 4px rgba(63, 185, 80, 0.16); }
  .accent { color: var(--amber); }
  h2 { margin: 0 0 10px; font-size: clamp(1.45rem, 2.7vw, 2.05rem); line-height: 1.15; letter-spacing: -0.02em; }
  h3 { margin: 0 0 8px; font-size: 1.02rem; line-height: 1.3; }
  p { margin: 8px 0; }
  .card {
    background: linear-gradient(180deg, var(--surface), var(--bg-soft));
    border: 1px solid var(--border); border-radius: var(--radius); padding: 18px;
  }
  .eyebrow { margin: 0 0 6px; color: var(--amber); font-family: var(--mono); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.09em; text-transform: uppercase; }
  .muted { color: var(--muted); }
  .small { font-size: 0.88rem; }
  code, pre { font-family: var(--mono); }
  code { color: #ffd39d; }
  pre {
    margin: 10px 0 0; padding: 12px 14px; overflow-x: auto;
    background: #05090d; border: 1px solid var(--border); border-radius: 10px;
    font-size: 0.8rem; line-height: 1.55; white-space: pre-wrap; word-break: break-word;
  }
  .recommended-tag { display: inline-block; margin-bottom: 8px; padding: 3px 7px; border-radius: 5px; background: var(--amber); color: #1a1004; font-family: var(--mono); font-size: 0.66rem; font-weight: 800; letter-spacing: 0.06em; text-transform: uppercase; }
  .section-head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
  .section-head h2 { margin-bottom: 0; }
  .section-head p { margin: 0; max-width: 62ch; }
  footer {
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 18px;
    margin-top: 48px; padding-top: 20px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 0.86rem;
  }
  @media (max-width: 640px) {
    .topbar { padding-top: 16px; align-items: flex-start; flex-direction: column; }
  }
"""
