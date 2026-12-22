# Security Policy

Report issues at https://github.com/satsforge-labs/satsforge-l402-api/issues without secrets, wallet connection
strings, preimages or unpatched exploit details. Open a minimal issue asking for a private channel and wait for a reply.

## Scope

This repository covers `app/`, `mcp_server.py`, `examples/` and the Docker/seccomp configuration. Third-party services
(Alby NWC, LNbits, Tavily, Brave, DuckDuckGo, Kraken, CoinGecko, Tailscale) are outside this scope.

Useful reports include SSRF or DNS rebinding, Unicode/IDN parser desync, client-IP spoofing, payment or macaroon
bypasses, rotation/revocation flaws, free-tier, fingerprint or invoice-quota bypasses, BOLT-11 flaws, browser or
worker escapes, CSP/XSS issues, prompt injection surviving extraction, DoS or schema-fuzzing issues, and secret leakage
in logs or responses.

## Design summary

- L402 (HTTP 402) or prepaid credit is required for paid endpoints. Preimage verification is local
  (`SHA256(preimage) == payment_hash`); failed calls cost nothing. Every rejected L402 credential returns the same
  HTTP 401 body. Macaroons carry an 8-hex `kid`; previous keys verify during rotation, revoked ids are rejected.
- Free-tier and abuse limits share SQLite WAL tables. Free-tier IPv4 buckets are `/24` (paid burst limits `/32`),
  IPv6 buckets are `/48`. Identical free fingerprints are capped at 5 per minute globally; schema errors trigger
  exponential HTTP 429 cooldowns. Calls four and five send `X-L402-Topup-Hint`.
- Outbound fetches allow public http/https on ports 80/443, at most 3 redirects, validate and pin every DNS answer,
  cap compression at 20:1 and enforce a total deadline. URLs and domains are NFC-normalized; mixed-script IDNs, control
  characters and nested selectors are rejected. HTML parsing runs in a bounded process pool.
- Extraction strips HTML comments, zero-width/bidi controls, hidden DOM nodes and fake tool/system delimiters. Request
  models forbid unknown fields; duplicate JSON keys and control characters are rejected.
- Chromium runs sandboxed with isolated contexts, a validating proxy, a 6-second deadline, max 2 parallel renders
  (2-second queue timeout, 503 `Retry-After: 5`), image/media/font aborts, blocked OOB schemes/workers/WebRTC,
  sendBeacon/prefetch removal and a fail-closed DOM size check. The browser recycles every 25 renders.
- Invoice creation is limited per IP and globally; open invoices are reused. A 60-second NWC circuit breaker opens
  after 3 consecutive invoice failures (503 `Retry-After: 30`) while prepaid balances keep working. Optional LNbits is
  the backup provider. Secrets and preimages are never stored or logged.
- Request logs hold only IPv4 `/24` or IPv6 `/48` buckets and skip successful `GET /healthz`. Responses carry strict
  CSP, HSTS on HTTPS and standard security headers. Unexpected errors return only
  `{"error": "internal_error", "request_id": "..."}`.
- Shared SQLite WAL uses `BEGIN IMMEDIATE`; startup and `/healthz` run `PRAGMA quick_check`. Startup and a 6-hour loop
  create verified hot-backups in `data/backups/` (last 14 kept). The container runs as non-root with a read-only root
  filesystem, dropped capabilities, `no-new-privileges`, `noexec,nosuid,nodev` mounts and a default-deny seccomp
  allowlist. MCP registry publishing triggers only on `v*` tags or manual dispatch.

## Handling

Reports are reviewed on a best-effort basis. Confirmed issues are fixed before public disclosure; credit is given in `CHANGELOG.md` unless requested otherwise. There is no bug bounty.
