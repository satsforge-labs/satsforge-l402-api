# Security Policy

Applies to v1.1.5. Report issues at https://github.com/satsforge-labs/satsforge-l402-api/issues without secrets,
wallet connection strings, preimages or unpatched exploit details. Open a minimal issue asking for a private channel.

## Scope

Covers `app/`, `mcp_server.py`, `examples/` and Docker/seccomp configuration. Third-party services (Alby NWC, LNbits, Tavily, Brave, DuckDuckGo, Kraken, CoinGecko, Tailscale) are out of scope.

Useful reports: SSRF/DNS rebinding, Unicode/IDN desync, client-IP spoofing, payment or macaroon bypasses, rotation/revocation flaws, free-tier, fingerprint or invoice-quota bypasses, BOLT-11 flaws, browser or worker escapes, CSP/XSS issues, prompt injection in extraction, DoS or schema fuzzing, and secret leakage in logs or responses.

## Design summary

- L402 (HTTP 402) or prepaid credit is required for paid endpoints. Preimage verification is local (`SHA256(preimage) == payment_hash`); failed calls cost nothing and rejected credentials share one HTTP 401 body. Macaroons carry an 8-hex `kid`; previous keys verify during rotation and revoked ids are rejected.
- Free-tier and abuse limits share SQLite WAL tables. IPv4 buckets are `/24` (paid burst limits `/32`), IPv6 `/48`.
  Identical free fingerprints are capped at 5 per minute; schema errors and more than 5 upstream 502/504 failures in
  10 minutes trigger HTTP 429 cooldowns. Invoice open/hour quotas use client network buckets (IPv4 /24, IPv6 /48)
  and atomic SQLite pending slots purged after 30 s. Prepaid tokens run at most two concurrent handlers per macaroon
  in-process; a concurrent duplicate of a single-use payment id gets the uniform HTTP 401.
- Outbound fetches allow public http/https on ports 80/443, at most 3 redirects, validate and pin every DNS answer, cap compression at 20:1 and enforce a total deadline. NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`) are rejected explicitly. URLs/domains are NFC-normalized; mixed-script IDNs and control characters are rejected.
- Extraction strips HTML comments, zero-width/bidi controls, hidden DOM nodes (`opacity:0`, transparent text) and
  fake system/tool delimiters. Request models forbid unknown fields; duplicate JSON keys and control characters are
  rejected. Selectors allow at most 6 combinator segments and 3 attribute brackets.
- Chromium runs sandboxed with isolated contexts, a validating proxy for every request including loopback (no proxy
  bypass), a 6-second deadline, max 2 parallel renders (503 `Retry-After: 5` queue timeout), media/font aborts,
  blocked OOB schemes/workers/popups/WebRTC and a fail-closed 1.5 MB DOM check. Timed-out extraction workers are
  killed immediately and the browser recycles every 25 renders. The guard shares a pinned public `(host, port)` IP
  cache with the proxy (no second DNS lookup), `Alt-Svc` is stripped and outbound bytes are capped at 256 KiB/session.
- Invoice creation is limited per client network and globally; open invoices are reused and atomic pending slots
  prevent oversubscription across workers. A 60-second NWC circuit breaker opens after 3 consecutive failures
  (503 `Retry-After: 30`) while prepaid balances keep working. Secrets are never logged.
- Request logs hold only IPv4 `/24` or IPv6 `/48` buckets and skip successful `GET /healthz`. Responses carry strict
  CSP, HSTS on HTTPS and standard security headers. Unexpected errors return only
  `{"error": "internal_error", "request_id": "..."}`.
- `/sitemap.xml` uses a fixed path list with XML escaping of `PUBLIC_BASE_URL`; `/contact` and `/` serve script-free
  HTML for `Accept: text/html` and JSON otherwise. 402 bodies include `quick_topup`. Free calls 4 and 5 add
  `_billing` to the JSON body (or A2A artifact `data`) without changing payment or auth checks.
- `/topup` keeps one inline script covered by a SHA-256 CSP hash, loads no external assets and offers one-click copy.
  `python -m app.revenue --digest` is local CLI output only; there is no public `/metrics` endpoint and rolling
  24-hour counts use local `metric_events` rows with 7-day retention.
- Shared SQLite WAL uses `BEGIN IMMEDIATE`; startup and `/healthz` run `PRAGMA quick_check`. Startup and a 6-hour loop create verified hot-backups in `data/backups/` (last 14 kept). The container runs non-root, read-only, without capabilities, with `no-new-privileges`, `noexec,nosuid,nodev` mounts and a default-deny seccomp allowlist.

## Handling

Reports are reviewed on a best-effort basis. Confirmed issues are fixed before public disclosure; credit is given in `CHANGELOG.md` unless requested otherwise. There is no bug bounty.
