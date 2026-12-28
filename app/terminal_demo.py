"""Self-hosted static terminal L402 demo SVG (no animation, high contrast).

Shown on /, /playground and the README. No scripts, no external assets and no
animations: light text on dark terminal surfaces only.
"""

from __future__ import annotations

TERMINAL_DEMO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 720" width="1280" height="720" role="img" aria-labelledby="title desc">
<title id="title">SatFetch L402 static terminal example</title>
<desc id="desc">An agent sends a request, receives HTTP 402 for 5 sats, pays over Lightning and gets clean Markdown back.</desc>
<rect width="1280" height="720" fill="#0B1120"/>
<rect x="100" y="70" width="1080" height="580" rx="18" fill="#111827" stroke="#334155" stroke-width="2"/>
<path d="M118 70h1044a18 18 0 0 1 18 18v40H100V88a18 18 0 0 1 18-18z" fill="#0F172A"/>
<circle cx="138" cy="99" r="7" fill="#F59E0B"/><circle cx="162" cy="99" r="7" fill="#F59E0B"/><circle cx="186" cy="99" r="7" fill="#F59E0B"/>
<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace">
  <text x="640" y="106" text-anchor="middle" fill="#F8FAFC" font-size="18">SatFetch — pay-per-call web tools for agents · L402</text>
  <text x="140" y="180" fill="#F59E0B" font-size="25" font-weight="700">$</text>
  <text x="170" y="180" fill="#F8FAFC" font-size="25">POST /v1/clean-markdown {"url":"https://example.com/article"}</text>
  <text x="140" y="232" fill="#CBD5E1" font-size="21"># agent has no account, no API key — just a Lightning wallet</text>
  <text x="140" y="292" fill="#F59E0B" font-size="26" font-weight="700">HTTP 402 Payment Required</text>
  <text x="140" y="334" fill="#E2E8F0" font-size="22">WWW-Authenticate: L402 macaroon="...", invoice="lnbc50n1..."</text>
  <text x="140" y="374" fill="#F59E0B" font-size="24" font-weight="700">price: 5 sats</text>
  <text x="140" y="440" fill="#F59E0B" font-size="23">paying 5 sats over Lightning ...</text>
  <text x="140" y="480" fill="#E2E8F0" font-size="22">preimage = 9f2c...e41a   sha256(preimage) == payment_hash OK</text>
  <text x="140" y="542" fill="#F8FAFC" font-size="24" font-weight="700">200 OK   X-L402-Charged-Sats: 5   X-L402-Receipt: signed OK</text>
  <text x="140" y="586" fill="#E2E8F0" font-size="22"># Clean Markdown · 1,240 words · content_sha256 verified</text>
  <text x="140" y="626" fill="#CBD5E1" font-size="20">5 sats per successful call · failed calls cost 0 sats · no signup, no KYC</text>
</g>
</svg>
"""

TERMINAL_DEMO_SVG_PATH = "/demo-terminal.svg"
