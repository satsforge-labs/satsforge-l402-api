# Security Policy

Report security issues through GitHub Issues:
https://github.com/satsforge-labs/satsforge-l402-api/issues

Do not include secrets, wallet connection strings, preimages or exploit details for an unpatched issue in a public
report. Open a minimal issue asking for a private channel and wait for a reply before sharing details.

## Scope

This repository covers the API in `app/`, the MCP server and client in `mcp_server.py`, the example agent in
`examples/`, and the Docker/seccomp configuration. Third-party services (Alby NWC, Tavily, Brave, DuckDuckGo,
Kraken, CoinGecko, Tailscale) are outside this scope.

Useful reports include SSRF or DNS rebinding bypasses, proxy-header or Tailscale client-IP spoofing, payment or
macaroon bypasses, free-tier or invoice-quota bypasses, BOLT-11 verification flaws, browser sandbox or worker
escapes, DoS against the public endpoints, and secret leakage in logs or responses.

## Design summary

- Paid endpoints require L402 (HTTP 402) or prepaid credit. Single-use tokens and prepaid holds are charged only
  after HTTP 200.
- Outbound fetches allow public http/https on ports 80/443 only, validate every DNS answer and redirect, pin the
  validated IP, and enforce a total deadline. HTML parsing runs in a bounded process pool.
- Chromium runs sandboxed with isolated contexts, a per-session validating proxy, blocked workers, WebRTC and
  WebSockets, and a fail-closed CDP DOM size check.
- Invoice creation is limited per IP and globally; open invoices are reused. Secrets and preimages are never
  stored or logged.
- The container runs as non-root with a read-only root filesystem, dropped capabilities, `no-new-privileges`,
  `noexec,nosuid,nodev` mounts and a default-deny seccomp allowlist.

## Handling

Reports are reviewed on a best-effort basis. Confirmed issues are fixed before public disclosure; credit is given
in `CHANGELOG.md` unless requested otherwise. There is no bug bounty.
