"""Self-hosted 1200x630 light social preview card for SatsForge L402 Web Tools API.

The SVG is static, has no scripts and loads zero external fonts, images or URLs.
"""

from __future__ import annotations

OG_CARD_WIDTH = 1200
OG_CARD_HEIGHT = 630

OG_CARD_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="og-title og-desc">
  <title id="og-title">SatsForge L402 Web Tools API</title>
  <desc id="og-desc">Pay-per-call web tools for AI agents and humans. Pay with Bitcoin Lightning, no account or KYC.</desc>
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#F8FAFC"/>
      <stop offset="1" stop-color="#E2E8F0"/>
    </linearGradient>
    <linearGradient id="amber" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#F59E0B"/>
      <stop offset="1" stop-color="#D97706"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" rx="0" fill="url(#bg)"/>
  <rect x="0" y="0" width="1200" height="10" fill="url(#amber)"/>
  <circle cx="1080" cy="120" r="170" fill="#F59E0B" opacity="0.12"/>
  <circle cx="1080" cy="520" r="120" fill="#0284C7" opacity="0.08"/>
  <rect x="64" y="58" width="1072" height="514" rx="28" fill="#FFFFFF" stroke="#E2E8F0" stroke-width="2"/>
  <text x="104" y="126" fill="#B45309" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="24" font-weight="700" letter-spacing="3">SATSFORGE LABS · L402 WEB TOOLS API</text>
  <text x="104" y="216" fill="#0F172A" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="64" font-weight="800">Web tools for AI agents</text>
  <text x="104" y="292" fill="#0F172A" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="64" font-weight="800">and humans. Pay per call.</text>
  <text x="104" y="356" fill="#334155" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="27">JavaScript scraping · DNS &amp; SSL audit · PDF to Markdown</text>
  <text x="104" y="394" fill="#334155" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="27">Screenshots · Webhooks · Agent vault &amp; Lightning escrow</text>
  <g font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="23" font-weight="700">
    <rect x="104" y="442" width="220" height="54" rx="27" fill="#F59E0B" stroke="#D97706"/>
    <text x="214" y="477" fill="#111827" text-anchor="middle">LIGHTNING L402</text>
    <rect x="344" y="442" width="220" height="54" rx="27" fill="#F8FAFC" stroke="#CBD5E1"/>
    <text x="454" y="477" fill="#0F172A" text-anchor="middle">NO ACCOUNT · NO KYC</text>
    <rect x="584" y="442" width="240" height="54" rx="27" fill="#F8FAFC" stroke="#CBD5E1"/>
    <text x="704" y="477" fill="#0F172A" text-anchor="middle">5-50 SATS PER CALL</text>
  </g>
  <text x="104" y="544" fill="#475569" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="21">HTTP 402 · Bitcoin Lightning · MCP · A2A · Community Marketplace</text>
  <text x="1096" y="544" fill="#B45309" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="22" font-weight="800" text-anchor="end">SatsForge Labs</text>
</svg>
"""


def build_og_card_svg() -> str:
    return OG_CARD_SVG
