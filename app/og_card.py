"""Self-hosted 1200x630 bank-vault social preview card for the SatFetch dual-rail API.

The SVG is static, has no scripts and loads zero external fonts, images or URLs.
"""

from __future__ import annotations

OG_CARD_WIDTH = 1200
OG_CARD_HEIGHT = 630

OG_CARD_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="og-title og-desc">
  <title id="og-title">SatFetch — Dual-Rail Pay-Per-Call API: USDC on Base (x402) &amp; Bitcoin Lightning (L402)</title>
  <desc id="og-desc">Pay-per-call web tools for AI agents and developers. USDC on Base (x402): $0.002 to $0.05 per call. EUR: ~€0.002 to €0.04 per call. Bitcoin Lightning (L402): 5–75 sats per call. Submit your paid tool and earn 90% per call.</desc>
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#0b1120"/>
      <stop offset="1" stop-color="#111827"/>
    </linearGradient>
    <linearGradient id="amber" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#f59e0b"/>
      <stop offset="1" stop-color="#38bdf8"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" rx="0" fill="url(#bg)"/>
  <rect x="0" y="0" width="1200" height="10" fill="url(#amber)"/>
  <circle cx="1080" cy="120" r="170" fill="#f59e0b" opacity="0.12"/>
  <circle cx="1080" cy="520" r="120" fill="#38bdf8" opacity="0.10"/>
  <rect x="64" y="58" width="1072" height="514" rx="28" fill="#111827" stroke="#334155" stroke-width="2"/>
  <text x="104" y="126" fill="#fbbf24" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="24" font-weight="700" letter-spacing="2">SATFETCH LABS · x402 USDC ON BASE + L402 LIGHTNING</text>
  <text x="104" y="212" fill="#f8fafc" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="60" font-weight="800">Dual-Rail Pay-Per-Call API.</text>
  <text x="104" y="284" fill="#f8fafc" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="60" font-weight="800">USDC on Base + Lightning.</text>
  <text x="104" y="348" fill="#cbd5e1" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="26">USDC on Base (x402): $0.002 to $0.05 per call · EUR: ~€0.002 to €0.04 per call</text>
  <text x="104" y="386" fill="#cbd5e1" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="26">Bitcoin Lightning (L402): 5–75 sats per call · X-PAYMENT on eip155:8453 · MCP · A2A</text>
  <g font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="22" font-weight="700">
    <rect x="104" y="428" width="276" height="54" rx="27" fill="#f59e0b" stroke="#f59e0b"/>
    <text x="242" y="462" fill="#090d16" text-anchor="middle">USDC ON BASE (x402)</text>
    <rect x="400" y="428" width="276" height="54" rx="27" fill="#0f172a" stroke="#38bdf8" stroke-width="2"/>
    <text x="538" y="462" fill="#f8fafc" text-anchor="middle">LIGHTNING (L402)</text>
    <rect x="696" y="428" width="396" height="54" rx="27" fill="#1e293b" stroke="#475569" stroke-width="2"/>
    <text x="894" y="462" fill="#f8fafc" text-anchor="middle">SUBMIT A TOOL · EARN 90%</text>
  </g>
  <text x="104" y="536" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="21">HTTP 402 · USDC on Base · Bitcoin Lightning · $0.002–$0.05 · ~€0.002–€0.04</text>
  <text x="1096" y="536" fill="#fbbf24" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="22" font-weight="800" text-anchor="end">SatFetch Labs</text>
</svg>
"""


def build_og_card_svg() -> str:
    return OG_CARD_SVG
