"""Self-hosted 15-second terminal L402 demo as a static animated SVG.

Shown on /, /playground and the README. No scripts, no external assets: pure SVG +
CSS animations that loop through a 5 sats request -> HTTP 402 -> Lightning payment
-> clean Markdown result in 15 seconds.
"""

from __future__ import annotations

TERMINAL_DEMO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 720" width="1280" height="720" role="img" aria-labelledby="title desc">
<title id="title">SatFetch 15-second L402 terminal demo</title>
<desc id="desc">An agent sends a request, receives HTTP 402 for 5 sats, pays over Lightning and gets clean Markdown back.</desc>
<style>
  .bg{fill:#0B1120}
  .win{fill:#111827;stroke:#1F2937;stroke-width:2}
  .bar{fill:#0F172A}
  .dot-r{fill:#EF4444}.dot-y{fill:#F59E0B}.dot-g{fill:#10B981}
  text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
  .title{fill:#94A3B8;font-size:18px}
  .prompt{fill:#38BDF8;font-size:25px}
  .cmd{fill:#F8FAFC;font-size:25px}
  .dim{fill:#64748B;font-size:22px}
  .amber{fill:#F59E0B;font-size:25px;font-weight:700}
  .green{fill:#10B981;font-size:25px;font-weight:700}
  .cyan{fill:#38BDF8;font-size:23px}
  .body{fill:#E2E8F0;font-size:23px}
  .step{opacity:0;animation:step 15s linear infinite}
  .s1{animation-delay:0s}.s2{animation-delay:2.5s}.s3{animation-delay:5s}
  .s4{animation-delay:7.5s}.s5{animation-delay:10s}.s6{animation-delay:12.2s}
  .cursor{fill:#F59E0B;animation:blink 1s steps(2,start) infinite}
  .scan{fill:#10B981;opacity:.0;animation:scan 15s linear infinite}
  @keyframes step{0%{opacity:0;transform:translateY(8px)}3%{opacity:1;transform:translateY(0)}92%{opacity:1}100%{opacity:0}}
  @keyframes blink{0%,49%{opacity:1}50%,100%{opacity:0}}
  @keyframes scan{0%,33%{opacity:0}36%,44%{opacity:.9}47%,100%{opacity:0}}
  @keyframes card{0%{opacity:0}4%{opacity:0}8%{opacity:1}92%{opacity:1}100%{opacity:0}}
  .badge{opacity:0;animation:card 15s linear infinite}
  .progress{animation:prog 15s linear infinite}
  @keyframes prog{0%{width:0}100%{width:924px}}
</style>
<rect class="bg" width="1280" height="720"/>
<rect x="100" y="70" width="1080" height="580" rx="18" class="win"/>
<path d="M118 70h1044a18 18 0 0 1 18 18v40H100V88a18 18 0 0 1 18-18z" class="bar"/>
<circle cx="138" cy="99" r="7" class="dot-r"/><circle cx="162" cy="99" r="7" class="dot-y"/><circle cx="186" cy="99" r="7" class="dot-g"/>
<text x="640" y="106" text-anchor="middle" class="title">SatFetch — pay-per-call web tools for agents · L402</text>
<g class="step s1">
  <text x="140" y="185" class="prompt">$</text>
  <text x="170" y="185" class="cmd">POST /v1/clean-markdown {"url":"https://example.com/article"}</text>
</g>
<g class="step s2">
  <text x="140" y="250" class="dim"># agent has no account, no API key — just a Lightning wallet</text>
  <text x="140" y="300" class="amber">402 Payment Required</text>
  <text x="140" y="340" class="body">WWW-Authenticate: L402 macaroon="...", invoice="lnbc50n1..."</text>
  <text x="140" y="380" class="amber">price: 5 sats</text>
</g>
<g class="step s3">
  <text x="140" y="450" class="cyan">⚡ paying 5 sats over Lightning ...</text>
  <text x="140" y="490" class="body">preimage = 9f2c...e41a   sha256(preimage) == payment_hash ✓</text>
</g>
<g class="step s4">
  <text x="140" y="555" class="green">200 OK   X-L402-Charged-Sats: 5   X-L402-Receipt: signed ✓</text>
  <text x="140" y="595" class="body"># Clean Markdown · 1,240 words · content_sha256 verified</text>
</g>
<g class="step s5">
  <text x="140" y="200" class="prompt">$</text>
  <text x="170" y="200" class="cmd"># total time: 2.1 s · total cost: 5 sats · no signup, no KYC</text>
  <text x="140" y="250" class="cyan">→ Top up 500 sats for 525 sats credit (+5%) or 5,000 for 5,500 (+10%)</text>
  <text x="140" y="295" class="body">→ /v1/pipeline · /v1/watch · /v1/batch-markdown · POST /mcp</text>
  <text x="240" y="200" class="cursor">▌</text>
</g>
<g class="step s6">
  <text x="640" y="380" text-anchor="middle" class="green" style="font-size:44px;font-weight:700">SatFetch</text>
  <text x="640" y="430" text-anchor="middle" class="body">Pay-per-call web tools &amp; agent infrastructure</text>
  <text x="640" y="470" text-anchor="middle" class="cyan">Bitcoin Lightning (L402) + x402 USDC on Base</text>
  <text x="640" y="520" text-anchor="middle" class="dim">satsforge.tail55ceab.ts.net · Public Beta v1.2.0</text>
</g>
<rect x="118" y="618" width="1044" height="6" rx="3" fill="#1F2937"/>
<rect x="118" y="618" height="6" rx="3" fill="#F59E0B" class="progress"/>
<circle cx="118" cy="621" r="5" class="scan"><animate attributeName="cx" values="118;1162" dur="15s" repeatCount="indefinite"/></circle>
</svg>
"""

TERMINAL_DEMO_SVG_PATH = "/demo-terminal.svg"
