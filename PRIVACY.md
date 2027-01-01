# Privacy Statement

This statement matches the fields and retention times used by the SatFetch L402 Web Tools API (version 1.3.0). The live machine-readable version is served at `/privacy`. Raw client IP addresses are not stored permanently.

## No accounts or cookies

There is no sign-up, no login, no tracking cookie and no advertising or analytics script. The API never asks for an email address. Preimages and wallet secrets are never stored or logged.

## Network identifiers we store

- Logs: Uvicorn access logging is disabled. The structured request log contains only the IPv4 `/24` or IPv6 `/48` network bucket, never the raw client IP. Request paths are logged without any query string, and the `User-Agent` is reduced to one coarse category: `browser`, `mcp-client`, `bot-crawler`, `script-client` or `other`.
- Network buckets: `challenges.network` and `challenges.network_prefix`, `free_calls.client_ip`, `paid_networks.network`, `invalid_requests.network_bucket`, `upstream_failures.network_bucket` and `honeypot_blocks.network` store only IPv4 `/24` or IPv6 `/48` buckets (invoice prefixes use IPv4 `/16` or IPv6 `/32`).
- Hashed keys: `rate_limits.key` burst, read and `/topup/status` keys store a server-side HMAC-SHA256 hash of the client key, truncated to a 32-character hex prefix. Exact client keys in `invalid_requests.network` and `upstream_failures.network` store a keyed HMAC-SHA256 hash of the IPv4 `/32` or IPv6 `/64`.
- Keyed hashing: every identifier hash uses `HMAC-SHA256(L402_SECRET_KEY, value)`, so a SQLite database or archive copy cannot be turned into a rainbow-table lookup of IP addresses. The fixed demo fallback key is used only when `DEMO_MODE=true`; live mode requires the server secret and never stores an unkeyed static SHA-256 identifier.
- Domain and request-fingerprint hashing: `paid:domain:token` and `paid:domain:global` counter keys in `paid_quota_reservations`, `free_calls.target_domain`, `free_calls.fingerprint` and every key in `fingerprint_cooldowns` store only keyed `HMAC-SHA256(L402_SECRET_KEY, ...)` values. No plaintext browse history, URL, target domain or payload fingerprint is stored in SQLite or the archive.
- Challenge reuse key: `challenges.client_ip` stores the IPv4 address or IPv6 `/64` reuse key only while an invoice is open or a token is unconsumed. Settling a single-use token or activating a prepaid token clears `client_ip` in that row immediately. When an open invoice expires after `INVOICE_EXPIRY_SECONDS` (default 300 seconds), cleanup executes `SET client_ip = ''` immediately instead of keeping the exact IPv4 `/32` reuse key for 24 hours. The coarse `network` (`/24` or `/48`) and `network_prefix` (`/16` or `/32`) buckets stay in that row until cleanup deletes it at `expires_at`.
- `paid_networks` keeps only the `/24` or `/48` bucket with first and last payment timestamps and a settled-call counter. Rows expire after `PAID_NETWORK_RETENTION_DAYS` (default 30 days, 2,592,000 seconds) from the last payment and are deleted by cleanup and before new inserts.
- Payment, token, prepaid charge and ledger receipt rows contain payment identifiers, amounts and accounting data without network identifiers.

## Endpoint data and retention

- `/v1/watch`: stores the monitored public URL and normalized domain, a SHA-256 `read_token_hash`, optional notification target (`notify`, `webhook_url`, `nostr_npub`), duration/price and payment rail, `status`, timestamps (`created_at`, `expires_at`, `next_check_at`, `last_checked_at`, `last_change_at`), check state (`last_status`, `last_content_sha256`, `last_tls_days`, `last_error`, `check_count`, `max_checks`, `checks_completed`, `consecutive_failures`) and webhook delivery counters. Each check records `checked_at`, `http_status`, `content_sha256`, `tls_days_remaining`, `changed` and `error`, with only the latest 200 check rows kept per watch. Watches run for 7 days (604,800 seconds, 50 sats; up to 28 checks) or 30 days (2,592,000 seconds, 150 sats; up to 120 checks), checking every 6 hours (21,600 seconds). Expired watches stop checking and are marked `expired`; cleanup deletes expired watch rows and their check history 30 days (2,592,000 seconds) after `expires_at`.
- `/v1/vault/put`: stores only the client-encrypted vault note: `pubkey`, `note_id`, base64 `ciphertext` (maximum 64 KB plaintext/ciphertext payload; request cap 90,000 base64 characters), `alg` (`AES-256-GCM` or `ChaCha20-Poly1305`), `size_bytes`, `content_sha256`, `created_at` and `expires_at`. The server cannot read the plaintext. TTL is 60 to 2,592,000 seconds (default 30 days, 2,592,000 seconds); at most 50 notes per pubkey. Expired notes are deleted by vault operations and by cleanup at `expires_at` (row lifetime = TTL).
- `/v1/escrow/*`: stores `escrow_id`, client and executor payment IDs, `amount_sats`, `fee_sats`, `funded_sats`, `description`, `expected_sha256`, `verifier_pubkey`, `verifier_token_hash` (SHA-256), `status`, the submitted `result` (maximum 64 KB), `result_sha256`, `created_at`, `expires_at` and `updated_at`. Escrow lifetime is 60 to 86,400 seconds (default 3,600 seconds); at `expires_at` open/submitted escrows are refunded and marked expired, and settled rows are marked released/refunded. Open or submitted escrow payment IDs protect the linked prepaid macaroon from deletion until settlement/expiry. Escrow rows remain as accounting history without network identifiers.
- `/v1/report/share`: stores `report_id`, `kind`, `target` (requested URL), `score`, `content_sha256`, `fetched_at_utc`, the signed `report_json` document, `created_at` and `expires_at`. Reports expire after `REPORT_TTL_SECONDS` (7 days, 604,800 seconds), with at most 2,000 stored reports, and are deleted by cleanup and before new inserts at `expires_at`.

## Retention times

| Data | Default retention |
| --- | --- |
| Pending invoice slots | Deleted 30 seconds after creation |
| Open lightning invoice | `INVOICE_EXPIRY_SECONDS`, default 300 seconds; exact `challenges.client_ip` is cleared at expiry |
| Single-use token grace | `SINGLE_USE_TOKEN_GRACE_SECONDS`, default 86,400 seconds (24 hours) after the invoice expires |
| Open or consumed single-use challenge row | `invoice expiry + grace`, default 86,700 seconds (24 hours 5 minutes) from creation, then deleted by cleanup |
| Prepaid token validity | `PREPAID_MACAROON_EXPIRY_SECONDS`, default 31,536,000 seconds (365 days sliding expiry after last successful activity), sliding from activation and every successful prepaid charge |
| Prepaid challenge and macaroon rows | Deleted at `expires_at` by cleanup; expired prepaid holds are deleted with their macaroon, except payment IDs locked in an open or submitted escrow (kept until settlement/expiry) and expired rows referenced by the accounting ledger (`prepaid_charges`), which are kept as non-authenticating accounting history |
| Paid-network rows (`paid_networks`) | `PAID_NETWORK_RETENTION_DAYS`, default 30 days (2,592,000 seconds) from `last_paid_at`, then deleted by cleanup |
| Watch rows and check history (`watches`, `watch_checks`) | Active 7 or 30 days by plan; expired rows deleted by cleanup 30 days (2,592,000 seconds) after `expires_at`; latest 200 checks per watch |
| Vault notes (`vault_notes`) | Client-selected TTL 60 to 2,592,000 seconds (default 30 days), deleted at `expires_at` |
| Escrows (`escrows`) | Lifetime 60 to 86,400 seconds (default 3,600 seconds); expired open escrows refunded at `expires_at`; rows kept as accounting history |
| Public reports (`public_reports`) | 7 days (604,800 seconds), deleted at `expires_at`; maximum 2,000 reports |
| Free-tier rows | 24-hour rolling free-tier window |
| In-flight token and prepaid holds | 600 seconds |
| Metric events | 7 days, then archived |
| Rate-limit rows | 24 hours, then archived |
| Invalid-request and upstream-failure rows | 1 hour |
| Archived metric and rate-limit rows | 30 days |
| Signature replay guard rows | 600 seconds (`SIGNATURE_REPLAY_TTL_SECONDS`), deleted at `expires_at` |

## Other data

Optional `GOOGLE_SITE_VERIFICATION` only renders a Google Search Console verification meta tag on the homepage when the operator sets it. It adds no cookie, font, CDN, analytics script or tracker, and public HTML pages use only self-hosted CSS/JS with exact CSP hashes. Proof report pages send `noindex, nofollow` so shared reports are not indexed.

Top-up challenges use the same invoice expiry for activation and a 12-month token validity bound. URLs requested through tools are processed to deliver the result and are kept only inside transient rate-limit, free-tier and request-fingerprint windows; target domains and request fingerprints are keyed-hashed, not stored in plaintext. Request bodies and results are not sold or shared. Public counters at `/` and `/economics` are aggregate and anonymous.
