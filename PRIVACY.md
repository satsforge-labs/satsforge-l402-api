# Privacy Statement

This statement matches the fields and retention times used by the SatFetch L402 Web Tools API (version 1.2.2). The live machine-readable version is served at `/privacy`. Raw client IP addresses are not stored permanently.

## No accounts or cookies

There is no sign-up, no login, no tracking cookie and no advertising or analytics script. The API never asks for an email address. Preimages and wallet secrets are never stored or logged.

## Network identifiers we store

- Logs: Uvicorn access logging is disabled. The structured request log contains only the IPv4 `/24` or IPv6 `/48` network bucket, never the raw client IP.
- Network buckets: `challenges.network` and `challenges.network_prefix`, `free_calls.client_ip`, `paid_networks.network`, `invalid_requests.network_bucket`, `upstream_failures.network_bucket` and `honeypot_blocks.network` store only IPv4 `/24` or IPv6 `/48` buckets (invoice prefixes use IPv4 `/16` or IPv6 `/32`).
- Hashed keys: `rate_limits.key` burst, read and `/topup/status` keys store a SHA-256 hash of the client key. Exact client keys in `invalid_requests.network` and `upstream_failures.network` store a SHA-256 hash of the IPv4 `/32` or IPv6 `/64`.
- Challenge reuse key: `challenges.client_ip` stores the IPv4 address or IPv6 `/64` reuse key only while an invoice is open or a token is unconsumed. Settling a single-use token or activating a prepaid token clears `client_ip` in that row immediately. The coarse `network` (`/24` or `/48`) and `network_prefix` (`/16` or `/32`) buckets stay in that row until cleanup deletes it at `expires_at`.
- `paid_networks` keeps only the `/24` or `/48` bucket with first and last payment timestamps and a settled-call counter. These rows do not expire automatically.
- Payment, token, prepaid charge and ledger receipt rows contain payment identifiers, amounts and accounting data without network identifiers.

## Retention times

| Data | Default retention |
| --- | --- |
| Pending invoice slots | Deleted 30 seconds after creation |
| Open lightning invoice | `INVOICE_EXPIRY_SECONDS`, default 300 seconds |
| Single-use token grace | `SINGLE_USE_TOKEN_GRACE_SECONDS`, default 86,400 seconds (24 hours) after the invoice expires |
| Open or consumed single-use challenge row | `invoice expiry + grace`, default 86,700 seconds (24 hours 5 minutes) from creation, then deleted by cleanup |
| Prepaid token validity | `PREPAID_MACAROON_EXPIRY_SECONDS`, default 31,536,000 seconds (12 months), sliding from activation and every successful prepaid charge |
| Prepaid challenge and macaroon rows | Deleted at `expires_at` by cleanup; expired prepaid holds are deleted with their macaroon, except payment IDs locked in an open or submitted escrow (kept until settlement/expiry) and expired rows referenced by the accounting ledger (`prepaid_charges`), which are kept as non-authenticating accounting history |
| Free-tier rows | 24-hour rolling free-tier window |
| In-flight token and prepaid holds | 600 seconds |
| Metric events | 7 days, then archived |
| Rate-limit rows | 24 hours, then archived |
| Invalid-request and upstream-failure rows | 1 hour |
| Archived metric and rate-limit rows | 30 days |

## Other data

Optional `GOOGLE_SITE_VERIFICATION` only renders a Google Search Console verification meta tag on the homepage when the operator sets it. It adds no cookie, font, CDN, analytics script or tracker, and public HTML pages use only self-hosted CSS/JS with exact CSP hashes. Proof report pages send `noindex, nofollow` so shared reports are not indexed.

Top-up challenges use the same invoice expiry for activation and a 12-month token validity bound. URLs requested through tools are processed to deliver the result and are kept only inside transient rate-limit, free-tier and request-fingerprint windows. Request bodies and results are not sold or shared. Public counters at `/` and `/economics` are aggregate and anonymous.
