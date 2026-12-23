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

- L402 (HTTP 402) or prepaid credit is required for paid endpoints. Preimage verification is local (`SHA256(preimage) == payment_hash`); failed calls cost nothing and rejected credentials share one HTTP 401 body. Macaroons carry an 8-hex `kid`; previous keys verify during rotation and revoked ids are rejected, including legacy macaroons without a `kid` caveat (the server always derives the key id from the verified signing key). Prepaid macaroons expire 12 months after their last activity; activation and every successful paid call renew the expiry in SQLite.
- Free-tier and abuse limits share SQLite WAL tables. IPv4 buckets are `/24` (paid burst limits `/32`), IPv6 `/48`. Paid calls add a per-registrable-domain hourly limit (`PAID_PER_DOMAIN_HOURLY_LIMIT`, default 60) and a daily paid search cap (`PAID_WEB_SEARCH_DAILY_CAP`, default 500); denials return HTTP 429 and release the reserved token or hold without charging. Identical free fingerprints are capped at 5/minute and enter a global 300-second cooldown across `/24` boundaries; upstream 502/504 bursts trigger HTTP 429 cooldowns. Invoice open/hour quotas use atomic pending slots purged after 30 s and a global token bucket for new pending invoices (default burst 60, sustained 120/hour); open reusable challenges and token holders pass, and an alert fires at 80% use. Prepaid tokens allow at most two concurrent handlers per macaroon in-process; a concurrent duplicate single-use payment id gets HTTP 401.
- Outbound fetches allow public http/https on ports 80/443, at most 3 redirects, validate and pin every DNS answer, cap compression at 20:1 and enforce a total deadline. NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`) are rejected. URLs/domains are NFC-normalized; mixed-script IDNs and control characters are rejected. Plain `http://` render URLs without a port are upgraded to `https://` before SSRF validation; explicit non-standard ports stay rejected.
- Extraction strips HTML comments, zero-width/bidi controls, hidden DOM nodes (`opacity:0`, transparent text) and fake system/tool delimiters. Scrape responses carry the HTTP-only header `X-Content-Trust: untrusted`; JSON response shapes are unchanged. Output caps keep Markdown at 500 KB, JSON-LD at 128 KB and 1,500 nodes, and external links at 100 entries with bounded field sizes. Request models forbid unknown fields; duplicate JSON keys and control characters are rejected. Selectors allow at most 6 combinator segments and 3 attribute brackets. Linux extraction workers enforce memory, CPU and file-size limits; `MemoryError` and worker crashes release the reservation without charge.
- Chromium runs only in the secret-less `l402-renderer` container on the internal Docker network `internal_renderer`.
  The API calls `POST /internal/render` with a shared header token (empty token fails closed), HMAC-SHA256 replay headers (`X-Renderer-Timestamp`, `X-Renderer-Nonce`, `X-Renderer-Signature`) and a shared pooled HTTP client with DNS-based least-busy replica selection, failover and a 3-failure circuit breaker; the sidecar rejects timestamps older than 30 seconds and replayed nonces.
  The renderer has no `/app/data`, no `.env` and no wallet/signing secrets. Both containers run read-only with dropped capabilities, `no-new-privileges`, `cpus`, `memswap_limit`, `ulimits.nofile` and `stop_grace_period: 15s`; the renderer has an internal `/healthz` healthcheck and uses `seccomp-chrome.json` with Chromium's own sandbox. `python -m app.seccomp` validates the allowlist and process-control filters.
  Chromium uses isolated contexts, a validating proxy for every request including loopback (no bypass), a 6-second deadline, max 2 parallel renders, media/font aborts, blocked OOB schemes/workers/popups/WebRTC, a fail-closed DOM check and a 256 KiB/session outbound cap. The browser recycles every 25 renders. The seccomp allowlist blocks terminal injection ioctls and filters process-control options while keeping what Chromium's sandbox needs.
- Invoice creation is limited per client network and globally through a token bucket; open invoices are reused and atomic pending slots prevent oversubscription across workers. `GET /topup/status` resolves known payment hashes from SQLite first (404 otherwise), caches paid results, coalesces concurrent polls, rate-limits 10/min per network and has its own lookup circuit breaker; it writes no per-poll metric row. An expired top-up token whose invoice was settled is still activated once through the normal settlement check. A 60-second NWC circuit breaker opens after 3 consecutive failures (503 `Retry-After: 30`) while prepaid balances keep working. Optional `ALERT_WEBHOOK_URL` sends a small JSON alert (no secrets) when a breaker opens, `PRAGMA quick_check` / `verify_audit_chain()` fails, the invoice bucket reaches 80%, a slow operation exceeds its threshold or a backup fails. Secrets are never logged.
- Financial events append to an HMAC-SHA256 hash-chained SQLite ledger (`prev_hash`, `row_hash`, key derived from `L402_SECRET_KEY`, legacy SHA-256 rows keep verifying) under `BEGIN IMMEDIATE`, with `btc_eur_rate` and EUR amount stored at receipt time and no raw IPs. Verification runs in one read snapshot; `ledger_revision` (`max_id`, row hash, row count, bound to the current key) enables incremental checks and immediate deletion detection. Startup and a 10-minute background worker run `verify_audit_chain()` and `PRAGMA quick_check`; `GET /healthz` is DB-free O(1) and reports the cached result and timestamp. `python -m app.revenue --export-csv` exports the chain, and `--drill` restores the newest backup into a temp directory and verifies its SHA-256 manifest, `PRAGMA quick_check`, audit chain and row counts. Revenue reporting separates collected cash, deferred revenue (unspent prepaid) and realized revenue (single-use plus consumed prepaid calls).
- Request logs hold only IPv4 `/24` or IPv6 `/48` buckets and skip successful `GET /healthz`. Responses carry strict CSP, HSTS on HTTPS, standard security headers and `X-Powered-By: SatsForge-L402`; scraped Markdown/JSON bodies have no advertising footers. Unexpected errors return only `{"error": "internal_error", "request_id": "..."}`.
- `/sitemap.xml` uses a fixed path list with XML escaping; `/contact` and `/` serve script-free HTML for `Accept: text/html` and JSON otherwise. `/topup` and `/playground` each keep one inline script covered by a SHA-256 CSP hash (`/playground` also uses `form-action 'self'`), render API output with `textContent`, and load no external assets. Local `python -m app.revenue --digest` is CLI output only; there is no public `/metrics` endpoint.
- Shared SQLite WAL uses `BEGIN IMMEDIATE`, fresh connections per operation confined to the calling thread, retry with jitter on `SQLITE_BUSY`, `wal_autocheckpoint`, a 64 MB `journal_size_limit`, periodic `PRAGMA optimize` and `wal_checkpoint(PASSIVE)`, plus indexes for challenge, payment-kind, ledger-time and metric queries. Old `metric_events` and expired `rate_limits` rows are archived to `data/archive.sqlite3`. Startup and a 10-minute worker run `PRAGMA quick_check`; startup and a 6-hour loop create verified hot-backups in `data/backups/` (last 14 kept), each with a SHA-256 manifest sidecar. Containers run non-root, read-only, without capabilities, with `no-new-privileges`, `noexec,nosuid,nodev` mounts and the default-deny seccomp allowlist.

## 15-minute disaster recovery

1. **Minutes 0-3 - Lightning failover:** keep Alby/Coinos NWC as primary. If it fails, activate the LNbits backup
   in `.env` (`LNBITS_URL`, `LNBITS_INVOICE_KEY`) or set `LIGHTNING_PROVIDER=lnbits` for invoice creation and
   payment checks. Restart the API; existing prepaid macaroons stay valid.
2. **Minutes 3-8 - State restore:** restore the newest verified `data/backups/*.sqlite3` into the `api_data` volume,
   start `docker compose up -d`, then run `python -m app.revenue --drill` (temp restore, manifest, quick check, chain
   and row counts), `python -m app.revenue --verify` and check `/healthz`. Rotate any exposed
   key (`L402_SECRET_KEY`, `LNBITS_*`, `ALBY_NWC_URL`, `TAVILY_API_KEY`) and update `L402_REVOKED_KEY_IDS` only
   after rotation.
3. **Minutes 8-15 - Tailscale recovery:** sign in to the tailnet admin console, bring the host back with
   `tailscale up`, then restore the funnel with `tailscale funnel --bg 8000` pointing at `127.0.0.1:8000`. Verify
   the public `https://satsforge.tail55ceab.ts.net/healthz` and `/badge/sustainability.svg`, confirm
   `docker compose ps` shows only loopback publishing, and record the incident plus any restored backup timestamp.

## Handling

Reports are reviewed on a best-effort basis. Confirmed issues are fixed before public disclosure; credit is given in `CHANGELOG.md` unless requested otherwise. There is no bug bounty.
