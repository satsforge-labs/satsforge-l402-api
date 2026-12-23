# Security Policy

Applies to v1.1.5. Report issues at https://github.com/satsforge-labs/satsforge-l402-api/issues without secrets,
wallet connection strings, preimages or unpatched exploit details. Open a minimal issue asking for a private channel.

## Scope

Covers `app/`, `mcp_server.py`, `examples/` and Docker/seccomp configuration. Third-party services (Alby NWC,
LNbits, Tavily, Brave, DuckDuckGo, Kraken, CoinGecko, Tailscale) are out of scope.

Useful reports: SSRF/DNS rebinding, Unicode/IDN desync, client-IP spoofing, payment or macaroon bypasses,
rotation/revocation flaws, free-tier, fingerprint or invoice-quota bypasses, BOLT-11 flaws, browser or worker
escapes, CSP/XSS issues, prompt injection in extraction, DoS or schema fuzzing, and secret leakage in logs or
responses.

## Design summary

- L402 (HTTP 402) or prepaid credit is required for paid endpoints. Preimage verification is local (`SHA256(preimage) == payment_hash`); failed calls cost nothing and rejected credentials share one HTTP 401 body. Macaroons carry an 8-hex `kid`; previous keys verify during rotation and revoked ids are rejected. Prepaid macaroons expire 12 months after their last activity; activation and every successful paid call renew the expiry in SQLite.
- Free-tier and abuse limits share SQLite WAL tables. IPv4 buckets are `/24` (paid burst limits `/32`), IPv6 `/48`. Paid calls add a per-registrable-domain hourly limit (`PAID_PER_DOMAIN_HOURLY_LIMIT`, default 60) and a daily paid search cap (`PAID_WEB_SEARCH_DAILY_CAP`, default 500); denials return HTTP 429 and release the reserved token or hold without charging. Identical free fingerprints are capped at 5/minute; upstream 502/504 bursts trigger HTTP 429 cooldowns. Invoice open/hour quotas use atomic pending slots purged after 30 s. Prepaid tokens allow at most two concurrent handlers per macaroon in-process; a concurrent duplicate single-use payment id gets HTTP 401.
- Outbound fetches allow public http/https on ports 80/443, at most 3 redirects, validate and pin every DNS answer, cap compression at 20:1 and enforce a total deadline. NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`) are rejected. URLs/domains are NFC-normalized; mixed-script IDNs and control characters are rejected. Plain `http://` render URLs without a port are upgraded to `https://` before SSRF validation; explicit non-standard ports stay rejected.
- Extraction strips HTML comments, zero-width/bidi controls, hidden DOM nodes (`opacity:0`, transparent text) and fake system/tool delimiters. Request models forbid unknown fields; duplicate JSON keys and control characters are rejected. Selectors allow at most 6 combinator segments and 3 attribute brackets. Linux extraction workers enforce memory, CPU and file-size limits; `MemoryError` and worker crashes release the reservation without charge.
- Chromium runs only in the secret-less `l402-renderer` container on the internal Docker network `internal_renderer`.
  The API calls `POST /internal/render` with a shared header token (empty token fails closed); the renderer has no
  `/app/data`, no `.env` and no wallet/signing secrets. Both containers run read-only with dropped capabilities and
  `no-new-privileges`; the renderer uses `seccomp-chrome.json` and runs Chromium with its own sandbox. Chromium uses
  isolated contexts, a validating proxy for every request including loopback (no bypass), a 6-second deadline, max 2
  parallel renders, media/font aborts, blocked OOB schemes/workers/popups/WebRTC, a fail-closed DOM check and a
  256 KiB/session outbound cap. The browser recycles every 25 renders. The seccomp allowlist blocks terminal
  injection ioctls and filters process-control options while keeping what Chromium's sandbox needs.
- Invoice creation is limited per client network and globally; open invoices are reused and atomic pending slots prevent oversubscription across workers. A 60-second NWC circuit breaker opens after 3 consecutive failures (503 `Retry-After: 30`) while prepaid balances keep working. Optional `ALERT_WEBHOOK_URL` sends a small JSON alert (no secrets) when the breaker opens or `PRAGMA quick_check` / `verify_audit_chain()` fails. Secrets are never logged.
- Financial events append to a SHA-256 hash-chained SQLite ledger (`prev_hash`, `row_hash`) under `BEGIN IMMEDIATE`, with `btc_eur_rate` and EUR amount stored at receipt time and no raw IPs. Startup, `/healthz` and `python -m app.revenue` run `verify_audit_chain()`; `--export-csv` exports the chain. Revenue reporting separates collected cash, deferred revenue (unspent prepaid) and realized revenue (single-use plus consumed prepaid calls).
- Request logs hold only IPv4 `/24` or IPv6 `/48` buckets and skip successful `GET /healthz`. Responses carry strict CSP, HSTS on HTTPS, standard security headers and `X-Powered-By: SatsForge-L402`; scraped Markdown/JSON bodies have no advertising footers. Unexpected errors return only `{"error": "internal_error", "request_id": "..."}`.
- `/sitemap.xml` uses a fixed path list with XML escaping; `/contact` and `/` serve script-free HTML for `Accept: text/html` and JSON otherwise. `/topup` and `/playground` each keep one inline script covered by a SHA-256 CSP hash (`/playground` also uses `form-action 'self'`), render API output with `textContent`, and load no external assets. Local `python -m app.revenue --digest` is CLI output only; there is no public `/metrics` endpoint.
- Shared SQLite WAL uses `BEGIN IMMEDIATE`; startup and `/healthz` run `PRAGMA quick_check`. Startup and a 6-hour loop create verified hot-backups in `data/backups/` (last 14 kept). Containers run non-root, read-only, without capabilities, with `no-new-privileges`, `noexec,nosuid,nodev` mounts and the default-deny seccomp allowlist.

## 15-minute disaster recovery

1. **Minutes 0-3 - Lightning failover:** keep Alby/Coinos NWC as primary. If it fails, activate the LNbits backup
   in `.env` (`LNBITS_URL`, `LNBITS_INVOICE_KEY`) or set `LIGHTNING_PROVIDER=lnbits` for invoice creation and
   payment checks. Restart the API; existing prepaid macaroons stay valid.
2. **Minutes 3-8 - State restore:** restore the newest verified `data/backups/*.sqlite3` into the `api_data` volume,
   start `docker compose up -d`, then run `python -m app.revenue --verify` and check `/healthz`. Rotate any exposed
   key (`L402_SECRET_KEY`, `LNBITS_*`, `ALBY_NWC_URL`, `TAVILY_API_KEY`) and update `L402_REVOKED_KEY_IDS` only
   after rotation.
3. **Minutes 8-15 - Tailscale recovery:** sign in to the tailnet admin console, bring the host back with
   `tailscale up`, then restore the funnel with `tailscale funnel --bg 8000` pointing at `127.0.0.1:8000`. Verify
   the public `https://satsforge.tail55ceab.ts.net/healthz` and `/badge/sustainability.svg`, confirm
   `docker compose ps` shows only loopback publishing, and record the incident plus any restored backup timestamp.

## Handling

Reports are reviewed on a best-effort basis. Confirmed issues are fixed before public disclosure; credit is given in `CHANGELOG.md` unless requested otherwise. There is no bug bounty.
