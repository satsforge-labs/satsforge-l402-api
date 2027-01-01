# Changelog

Notable changes to the L402 Web Tools API are documented here.

## [1.3.0] - 2027-01-01
- Batch 8 2027 Powerhouse Expansion Part 1: always-paid `POST /v1/workflow` composes 2-4 allowlisted deterministic read/extract/verify steps (`web_search`, `clean_markdown`, `extract_metadata`, `structured_extract`, `table_extract`, `fact_verify`) with an exact dynamic price equal to the capped sum of selected step prices (maximum 250 sats), pre-payment validation, sequential execution, bounded `$step_id.path` variable substitution (unresolved references return HTTP 422), SSRF validation on substituted URLs, and pro-rata fair billing (`partial`, `charged_sats`, `refunded_sats` and a single-use `X-L402-Prepaid-Token` refund) when a later step fails after an earlier success; a first-step upstream failure returns HTTP 502 at 0 sats. `POST /v1/webhook-box` accepts optional `hmac_secret` and `hmac_header`, stores only an encrypted secret in SQLite for the 1-hour box TTL and never logs it; `POST /hook/{box_id}` verifies `sha256=<hex>` or raw `<hex>` signatures with constant-time `hmac.compare_digest` and records `signature_verified` per captured request. New free `GET /v1/webhook-box/{box_id}/wait` accepts `X-Read-Token`, `since_sequence` and a timeout clamped to 1-15 seconds, is rate-limited to 20 requests per minute per network, polls SQLite every 0.4 seconds and wakes immediately when a webhook arrives. Always-paid `POST /v1/table-extract` (20 sats static / 45 sats `render_js`) deterministically extracts typed JSON `tables` (`headers`, `rows`, `row_count`, `caption`), `table_count`, `content_sha256` and `fetched_at_utc` from HTML `<table>` structures with safely bounded `colspan`/`rowspan` expansion and numeric/boolean cell inference, and returns a signed `observation_attestation` in `X-L402-Receipt`.
- Batch 9 2027 Powerhouse Expansion Part 2: new public strict-CSP interactive `GET /proofs` Live Proof & Receipt Explorer verifies any `X-L402-Receipt` token via free `POST /v1/verify-receipt` or any `attestation_id` via free `POST /v1/attestation/verify` with optional `expected_url` and `response_sha256` checks (mapped to `expected_content_sha256` for attestations), and browses the live append-only feed from `GET /v1/attestations?limit=50`; all dynamic rendering uses `createElement` and `textContent` with no external assets or inline handlers, and the page is registered in `sitemap.xml`, `robots.txt`, topbar and footer navigation, and the canonical contract. `POST /v1/workflow` and `POST /v1/table-extract` are synchronized across the catalog, discovery documents, `/.well-known/satfetch-contract.json` (including an `endpoints` list plus workflow dynamic pricing and table-extract `render_js` pricing), `/.well-known/l402.json`, `/.well-known/x402` pricing entries, `mcp_server.py` tools `workflow` and `table_extract` plus the server manifest, and `GET /changelog`; version 1.3.0 is unified across code, docs, manifests and pinned commands.
- Red-team coverage adds workflow dynamic pricing, variable chaining, SSRF checks on substituted URLs and partial pro-rata refunds; webhook HMAC true/false verification, encrypted-at-rest secrets and bounded long-poll timeout/wakeup; deterministic bounded table extraction with attestation verification; and `/proofs` strict CSP hash parity, DOM sink safety, contract/discovery sync, MCP tool registration and full Playwright WCAG contrast and English gates across all public HTML pages including `/proofs` and `/changelog`.

## [1.2.3] - 2026-12-31
- Batch 7 first-party marketplace, canonical machine contract, bundle clarity, public changelog and redesign: `GET /v1/marketplace/tools` now returns 8 SatFetch Official Tools (`site-report`, `fact-verify`, `attestation-diff`, `render-extract`, `structured-extract`, `llms-audit`, `price-watch`, `site-map-extract`) in `first_party_tools` and merged into `tools` with `provider: satfetch`, `verified: true`, `fee_sats: 0`, `maker_sats` equal to `price_sats` and `call_path: /v1/...`, alongside `community_tools` with `provider: third-party` and the 10% fee / 90% maker share; `/v1/marketplace/call/{slug}` stays strictly third-party and reserved slugs are rejected. New `GET /.well-known/satfetch-contract.json` publishes timeouts, rate limits, idempotency, free tier rules, prepaid bundles, fair billing rules, proof layer, x402 rate lock and the complete `error_codes` table, linked from `/`, `llms.txt`, `/.well-known/l402.json` and `sitemap.xml`. `topup_value_breakdown()` now uses credited sats: 100 sats gives 100 sats, 500 sats gives 525 sats (+5%) and 5,000 sats gives 5,500 sats (+10%, 1,100 metadata calls or 157 JS renders), with exact per-tool breakdowns for all three bundles, `expiry_policy: "365 days sliding expiry after last successful activity"` and the fiat disclaimer; duplicate schema hint keys and duplicate `X-L402-Price-Sats` CORS header entries are removed. The 60-Second Agent Quickstart is at the top of `/llms.txt`, `/SKILL.md` and `/docs`, with verifiable receipt and `POST /v1/verify-receipt` examples in `/llms-full.txt` and `/docs`. Public `GET /changelog` serves HTML and JSON via Accept negotiation for v1.2.0 -> v1.2.2 -> v1.2.3, is in `sitemap.xml`, `robots.txt` and the footer, and the website, pricing, topup and web app are redesigned with four core pillars, a CSP-safe interactive prepaid bundle calculator, indicative USD/EUR estimate labels, and new Fact Verify & Proof, Structured Extract, Semantic / Proof Diff and LLMs Audit & Generator tabs.
- Batch 6 AI-native weapons part 2: always-paid `POST /v1/llms-generate` (40 sats) fetches the root plus up to five deduplicated same-origin key pages via `SafeFetcher.fetch_same_origin` under `asyncio.Semaphore(3)` with a hard 10.0-second budget and deterministically generates spec-compliant `llms_txt` Markdown, a valid A2A `agent_card` (`agent.json`) skeleton, `discovered_pages`, `ai_readiness_score` from the llms-audit scorer, `content_sha256` and `fetched_at_utc`. Always-paid `POST /v1/site-map-extract` (60 sats) discovers same-origin documentation URLs from a bounded, XXE-safe `/sitemap.xml` (max 256 KB, no DTDs or external entities) or root anchors, extracts up to `max_pages` (1-10, default 6) pages under `asyncio.Semaphore(3)` with a 12.0-second deadline, applies deterministic `compact_markdown` when `max_tokens_per_page` or `focus_query` is provided, and returns `pages`, `succeeded`, `failed`, `bundle_sha256` plus pro-rata fair billing (`partial`, `charged_sats`, `refunded_sats`; HTTP 502 at 0 sats when every page fails). Always-paid `POST /v1/price-watch` (30 sats static / 55 sats `render_js`) combines deterministic structured extraction (`price`, `currency`, `plan`, `title`, `in_stock`, `sku`, offers/prices and availability) with canonicalized semantic diffing (`numeric_changes`, `price_changes`) and optional ledger `baseline_attestation_id` verification and child attestation chaining. New zero-dependency single-file client SDKs are served at `GET /sdk/satfetch.py` (`text/x-python; charset=utf-8`) and `GET /sdk/satfetch.ts` (`text/typescript; charset=utf-8`) with `Cache-Control: public, max-age=300`, automatic L402 invoice payer callbacks, reusable `X-L402-Prepaid-Token` storage, x402 `X-PAYMENT` + `X-X402-Quote` preservation, automatic `Idempotency-Key`, bounded 429/503 retries honoring `Retry-After`, local HMAC receipt format checks, `/v1/verify-receipt` helpers and an `[UNTRUSTED EXTERNAL CONTENT]` sandbox wrapper; both SDK paths are in the sitemap, robots allowlist and discovery links.
- Batch 5 AI-native verifiable memory proof layer: `canonicalize_diff_markdown()` applies NFKC, CRLF-to-LF, zero-width/bidi stripping, whitespace normalization and deterministic noise filtering; `/v1/diff` and `/v1/diff-monitor` verify supplied `baseline_markdown` against `baseline_sha256` (raw or canonical digest) with HTTP 422 `baseline_hash_mismatch`, canonicalize both sides identically, and return raw `current_sha256` plus `canonical_sha256` so hash-only `ignore_noise=True` diffing works accurately. Observation attestations now include `aud` (`satfetch:observation:v1`), `usage` (`escrow_or_receipt_verify`), `expires_at_utc` (+7 days), `canonical_sha256`, `domain_commitment`, optional `chain_parent_id` and optional `subject_commitment` (HMAC of valid `X-Agent-Npub` or payer), never raw URLs, bodies or IPs, and every issued attestation is appended to the HMAC hash-chained `observation_attestations` ledger under `BEGIN IMMEDIATE` including paid `/v1/web-search`. Escrow binding is generalized into `attestation_consumptions(attestation_id, scope, consumer_ref, bound_at)` so cross-scope replay is rejected. New endpoints: free `POST /v1/attestation/verify` (30/min per network) and `POST /v1/attestation/verify-batch` (15/min, max 20), public `GET /v1/attestations`, always-paid `POST /v1/attestation/diff` (20 sats static / 45 sats `render_js`; 422 `attestation_url_mismatch` / `attestation_content_mismatch`, chained child attestation) and deterministic always-paid `POST /v1/fact-verify` (25 sats static / 50 sats `render_js`; 1-10 claims with exact numeric/currency/date tokens, normalized substring and BM25 passages in a 250 ms worker budget, zero LLM calls and verbatim quotes <=300 chars). Prepaid multi-agent delegation: `POST /v1/prepaid/delegate` charges a 5-sat fee and atomically transfers bounded `max_sats` (10-5000, `ttl_seconds` 60-86400) to a child L402 sub-token with optional `allowed_endpoints` (`403 delegated_endpoint_forbidden`) and `allowed_domains` (`403 delegated_domain_forbidden`), forbids nested delegation, and returns unused child balance on explicit revoke while preserving `collected_cash_sats == realized_revenue_sats + deferred_revenue_sats`.
- Batch 4 adversarial load hardening: watches enforce 5,242,880-byte (7d) and 20,971,520-byte (30d) cumulative budgets with a 262,144-byte per-check cap (`status: budget_exhausted` at the limit), `consecutive_changes` churn backoff 6h -> 12h -> 24h -> 48h after 3 changed checks (`churn_throttled`), and `GET /v1/watch/{id}` exposes `bytes_used`, `max_total_bytes` and `churn_throttled`; the watch worker processes at most 15 due watches per cycle with an 8.0-second per-check deadline and webhook caps of 15 (7d) / 30 (30d). `/v1/url-safety` uses 20-bit (5 leading hex zero) proof-of-work bound to the requesting network bucket via HMAC, a 120-second challenge TTL and 6/minute plus 30/hour per-network rate limits. `/v1/try/{tool}` caches only successful responses, backs off refresh failures 60s -> 120s -> 300s and enforces a 3.5-second stale refresh timeout; LLMs Audit wraps its four probes in one 4.0-second timeout. Compaction caps combining marks at 2 per base character, deduplicates focus terms and never returns empty text for non-empty Markdown. Structured-extract and render selectors cap at 4 combinator segments and 2 attribute brackets, reject `*=`, `~=`, `|=`, `:has()`, `:not()`, `:is()` and `:where()`, deduplicate per call, cap the DOM at 15,000 nodes and selector evaluation at 250ms.
- Batch 3 partial settlement policy: all-or-nothing single-target endpoints and `POST /v1/pipeline` mode `domain_deep_dive` return HTTP 502 with `charged_sats: 0` and `X-L402-Fair-Billing: all_parts_failed` on any sub-step failure and release the full reservation, hold, token or x402 transaction. Multi-source `POST /v1/batch-markdown` and `POST /v1/pipeline` mode `research_brief` return HTTP 502 with zero charge when all parts fail, and HTTP 200 with `partial: true`, `charged_sats = max(1, (price * succeeded) // total)`, `refunded_sats`, `fair_billing_reason: "partial_pro_rata"`, `X-L402-Fair-Billing: partial_pro_rata` and `X-L402-Refunded-Sats` on partial success. Single-use L402 and x402 refunds automatically mint a prepaid macaroon returned in `X-L402-Prepaid-Token` and `X-L402-Balance-Remaining`.
- Batch 3 abort safety: `build_billing_send_wrapper` buffers the complete bounded response body (16 MiB cap) before settlement and response emission, so truncated or aborted streams never settle or issue a receipt. Remote `POST /mcp` cancels the inner tool call when a client disconnects without `Idempotency-Key` so the billing release path refunds the token, prepaid hold or x402 reservation; with `Idempotency-Key` the shielded call persists the completed 2xx response and receipt/relay headers in `mcp_idempotency` for retry without double charging.
- Batch 3 checkout protection: a protected 20% global invoice bucket floor is reserved exclusively for `POST /v1/topup` and prepaid activation (first-time payer checkout), and networks without a settled payment are capped at 3 open and 12 new unpaid invoices per hour (IPv4 /24, IPv6 /48). A settled payment on any rail, including x402, lifts the strict unpaid caps. A rate-limited `invoice_bucket_low` alert fires at most once per 15 minutes when bucket capacity falls below 15%. When Lightning invoice creation returns 429 or 503 while x402 is enabled, the API returns HTTP 402 with valid x402 USDC-on-Base `accepts`, a signed `x402_quote` and `lightning_status: "unavailable"` for immediate x402 checkout.

## [1.2.2] - 2026-12-29
- Batch G AI-native capabilities: deterministic, LLM-free token-budget compaction (`max_tokens` 250-16000 + `focus_query` max 256 chars, no regex, 250 ms deadline) on `/v1/clean-markdown`, `/v1/render-extract`, `/v1/pdf-to-markdown` and `/v1/batch-markdown`, returning `full_content_sha256`, `returned_tokens`, `truncated` and `X-Content-Trust: untrusted`.
- `POST /v1/diff` (20 sats static, 45 sats `render_js`, always paid) shares the stateless semantic diff engine with `/v1/diff-monitor`: deterministic noise filtering for ISO timestamps, relative times, UUIDs, hex nonces and cookie/footer lines, plus `changed`, `added_sections`, `removed_sections`, `numeric_changes`, `current_sha256` and `baseline_markdown`/`baseline_sha256` inputs.
- Web Proof Oracle observation attestations on every paid 2xx receipt and `/v1/verify-receipt`: `attestation_id`, `kid` with `L402_PREVIOUS_SECRET_KEYS` rotation, `endpoint`, HMAC-SHA256 `url_commitment` (never the raw URL/query/IP), `content_sha256` and `fetched_at_utc`, signed with HMAC-SHA256 and BIP-340 Schnorr and verifiable free with optional `expected_url`. `/v1/escrow/verify` verifies and atomically binds `(attestation_id, escrow_id)` under `BEGIN IMMEDIATE` to block reuse across escrows.
- Zero-hallucination `schema` + `selectors` extraction (Batch E 1-25 field contract) on `/v1/render-extract` and `/v1/clean-markdown`: each field returns `{"value": ..., "found": true}` or `{"value": null, "found": false}`, never guesses; schema mode on `/v1/clean-markdown` is 25 sats and always paid.
- Batch G sync: catalog, discovery (`llms.txt`, `llms-full.txt`, `openapi.json`, `agent.json`, `mcp.json`, x402), MCP tools with Glama TDQS descriptions, English WCAG tool pages and playground, README/SECURITY/THREAT_MODEL, `scripts/verify_live.py` and `tests/test_v122_ai_native.py`.
- Batch E commercial AI-agent endpoints (always paid): `POST /v1/structured-extract` (25 sats) extracts typed JSON from a strict 1-25 field schema (string, number, boolean, array, url) with optional 256-char CSS selectors and isolated `render_js`; `POST /v1/diff-monitor` (20 sats) statelessly compares live clean Markdown with `previous_markdown` (max 100,000 chars) and `previous_sha256` using bounded 200-line diffs; `POST /v1/llms-audit` (30 sats) scores AI-readiness and GEO discoverability 0-100 from six weighted checks with concrete recommendations and optional public `/report/{id}` share report (`script-src 'none'`).
- Batch E ecosystem integration: catalog/always-paid paths, main routes with `X-Content-Trust: untrusted` and `Cache-Control: no-store`, A2A skills and safe examples, MCP stdio tools `structured_extract`, `diff_monitor` and `llms_audit`, discovery manifests, English high-contrast tool landing pages in the sitemap, docs, README/SECURITY/THREAT_MODEL and `scripts/verify_live.py`, plus `tests/test_v122_new_weapons.py`.
- EVM wallet ownership proof: pure-Python secp256k1 recovery, Keccak-256 and EIP-191 personal_sign verification for x402 bounty claims; mismatched payer returns 403 receipt_not_owned.
- Atomic SQLite signature replay guard for signed vault, escrow, marketplace earnings and agent reputation actions; strict expires_at SQL checks, 144-bit report IDs and marketplace TOCTOU SSRF protection.
- Stricter free-tier User-Agent filter for bare HTTP libraries and headless runners, CGNAT XFF hardening behind TRUST_TAILSCALE_PROXY_HOPS, Base RPC fallback, full security headers on honeypot 404s and no X-Powered-By header.
- MCP registry mcp-name, automated GitHub Release workflow, upgraded MCP tool descriptions and input schemas, reliable A2A examples, /submit routes, /health alias, 180x180 Apple touch icon and modernized live verification.

## [1.2.1] - 2026-12-28

### Security, reliability and accounting fixes
- Remote MCP (`POST /mcp`) now preserves the original ASGI client address and forwards trusted proxy headers to the internal tool call, so per-IP rate limits, quotas and audit logs resolve the real visitor IP instead of `127.0.0.1`.
- Remote MCP relays `X-L402-Receipt`, `X-L402-Prepaid-Token`, `X-L402-Prepaid-Expires-At`, `X-L402-Balance-Remaining`, `X-L402-Price-Sats`, `X-L402-Topup-Url`, `X-Content-Trust`, `X-Marketplace-Provider`, `WWW-Authenticate` and `Retry-After` on successful and error responses with `Cache-Control: no-store`.
- `parse_and_validate_url` blocks the API's own `PUBLIC_BASE_URL` host (plus optional `EXTRA_SELF_HOSTS`) case-insensitively on any port or path with an explicit SSRF self-target error, covering prevalidation and URL/watchdog endpoints while keeping marketplace `self_target` rejection consistent.
- `/v1/try/{tool}` uses a per-key singleflight lock with waiter-counted cleanup so concurrent cache misses share one Chromium or upstream call and waiters read the filled cache.
- x402 overpayments book the full received value (`received_sats`, derived from paid micro-USDC) in the payment record, ledger and cash reporting for single calls and top-ups; `x402_payments.received_sats` records the exact received amount. Single-call overpayment credit is marked realized so spending it later does not double-count revenue or deferred balance.
- x402 `tx_hash` values are reserved atomically under `BEGIN IMMEDIATE` with a 180-second lease before any Base RPC call or downstream execution; parallel duplicates get `409 x402_tx_in_flight` or `409 x402_tx_already_used` without extra RPC or render work, and failures release the reservation.
- x402 RPC validation requires an HTTPS URL without credentials, rejects private/loopback hosts unless the explicit test override or a mock fetcher is used, binds receipt `transactionHash` to the requested hash, and enforces `leftover_sats`/`received_sats` accounting invariants in single-call and top-up settlement.
- Watchdog targets and webhook URLs reject private, loopback and own `PUBLIC_BASE_URL` hosts through `parse_and_validate_url`; webhook POSTs use the SSRF-safe fetcher without following redirects, allow at most one successful delivery per 900 seconds and 50 per watch lifetime, and `create_watch` expires stale rows before enforcing the 250-watch cap in the same transaction.
- Pipeline and batch-markdown sub-fetches share a global 8-slot concurrency limiter in addition to per-call semaphores, protecting the shared fetcher and Chromium renderer; `/report/{id}` escapes title, target, summary and findings under `script-src 'none'`.
- Bounty claims cryptographically enforce payment ownership: every paid receipt stores the underlying `payment_id`, `payment_hash`, x402 `tx_hash`/`payer` and optional valid `X-Agent-Npub` header internally; `/v1/verify-receipt` returns only public fields, and `POST /v1/bounty/claim` requires `payment_proof` (preimage, L402 token or x402 `tx_hash`), rejects mismatched bound npub or proof with `403 receipt_not_owned`, and keeps `409 receipt_already_used` for reuse.
- Manifest regression tests use a deterministic temporary manifest and test secret without touching the repository manifest; bounty reuse remains documented as `409 receipt_already_used` on an already claimed `receipt_id`.
- Free-tier routing uses a strict allowlist limited to the four documented light endpoints (`/v1/clean-markdown`, `/v1/extract-metadata`, `/v1/web-search`, `/v1/dns-ssl-audit`). Every other catalog endpoint and marketplace path is classified in `_ALWAYS_PAID_PATHS` and returns `402 missing_authorization` without valid L402 or x402 authorization regardless of `User-Agent`; unknown paths fail closed as paid and an architecture-invariant test enforces complete endpoint classification.
- Agent Fix Registry vouchers carry deterministic token-value tiers: cleaned `error_pattern` plus `solution` length divided by 4 (minimum 1) gives `standard` at <=600 estimated tokens and `deep` above 600; `POST /v1/fix-contribute` returns `tier` and `estimated_tokens`, stores them with the fix and voucher, and accepts solutions up to 12,000 characters. Voucher-only `POST /v1/fix-lookup` consumes a voucher only for an allowed match: deep vouchers open both tiers, standard vouchers open only standard fixes, and a standard voucher on a deep best match returns `402 voucher_tier_insufficient` with `required_tier="deep"`, `voucher_tier="standard"`, `estimated_tokens` and normal L402/x402 payment fields without consuming the voucher or releasing the solution; valid no-match lookups do not consume vouchers, and paid L402/x402/prepaid calls open every fix regardless of tier.
- Incoming NIP-90 DVM job events must match the canonical NIP-01 event hash `sha256([0,pubkey,created_at,kind,tags,content]) == id` and carry a valid BIP-340 Schnorr signature from `pubkey`; unsigned or forged events are rejected before tool dispatch.
- Version `1.2.1` is synchronized across code, docs, manifests and pinned commands.

### Google SEO, structured data and AI-agent discovery
- Every public page (`/`, `/app`, `/playground`, `/topup`, `/pricing`, `/status`, `/about`, `/contact`, `/economics`, `/legal`, `/privacy`, `/terms`, `/docs` and all six `/tools/{slug}` pages) has a unique title and description, canonical URL, `index, follow` robots meta with `max-snippet:-1` and `max-image-preview:large`, full OpenGraph and Twitter Card tags, one breadcrumb navigation and JSON-LD (`WebAPI`, `SoftwareApplication`, `HowTo`, `BreadcrumbList`, `Organization`, plus `FAQPage` on FAQ pages). Every script block, JSON-LD included, is covered by an exact SHA-256 CSP hash under `default-src 'none'`.
- `/docs` is now an always-public, self-contained documentation hub with quickstarts, L402 flow, endpoint prices, voucher tiers and FAQ. It uses no CDN or external assets; FastAPI ReDoc remains opt-in at `/redoc` with `ENABLE_API_DOCS`.
- Report pages (`/report/{id}` and missing/expired report HTML) render `<meta name="robots" content="noindex, nofollow">` and send `X-Robots-Tag: noindex, nofollow`, alongside existing HTML error noindex headers, so proof reports are never indexed.
- Optional `GOOGLE_SITE_VERIFICATION` (default empty, documented in `.env.example`) adds an escaped `<meta name="google-site-verification">` tag to the homepage only; the value is stripped and HTML-escaped with quote=True.
- `/robots.txt` explicitly allows public pages, tools and discovery routes for Googlebot, Bingbot, OAI-SearchBot, ChatGPT-User, ClaudeBot, Claude-Web, PerplexityBot, GPTBot, Google-Extended and Applebot-Extended, including `/docs`, `/llms.txt`, `/llms-full.txt`, `/openapi.json`, `/.well-known/*` and `/tools/*`, while disallowing `/report/`, `/v1/`, `/hook/` and `/topup/status`; it keeps the `Sitemap:` line.
- `/sitemap.xml` lists every public HTML page, tool page, `/llms.txt`, `/llms-full.txt` and `/openapi.json` with `lastmod`, `changefreq` and `priority`.
- Homepage `GET /` and `HEAD /` send standard HTTP `Link` headers for `/llms.txt` (`alternate`), `/openapi.json` (`service-desc`), `/.well-known/mcp.json` and `/.well-known/agent.json` (`describedby`) and `/.well-known/x402` (`payment`).
- `/llms.txt`, `/llms-full.txt`, `/.well-known/agent.json`, `/.well-known/mcp.json`, `/.well-known/mcp/server-card.json` and `/.well-known/x402` now state sats and display USDC on Base prices for all paid endpoints, the four free light endpoints, fix-voucher standard/deep tiers, remote Streamable HTTP MCP (`POST /mcp`) and copy-paste examples. OpenAPI metadata describes the same discovery routes.
- Added `tests/test_v121_seo.py` regression coverage for public metadata, CSP-hashed JSON-LD, report noindex, AI crawler rules, sitemap entries, homepage Link headers and discovery-document synchronization.

## [1.2.0] - 2026-12-27

### SatFetch rebrand, hybrid design and docs hub
- Public brand renamed to **SatFetch** (`BRAND_NAME`, tagline "Pay-per-call web tools & agent infrastructure powered by Bitcoin Lightning (L402) and x402."); internal env vars, container names, package name `satsforge-mcp`, repository URL and crypto prefixes stay compatible.
- New hybrid Midnight-Hero + Pearl-Slate palette (`#0B1120` to `#111827` hero, amber `#F59E0B`, emerald `#10B981`, cyan `#38BDF8`, workspace `#F1F5F9`, cards `#FFFFFF`, borders `#CBD5E1`, ink `#0F172A`, cobalt `#2563EB`) on every public HTML route.
- Public Beta banner (`v1.2.0`) on `/`, `/app` and README; self-hosted 15-second terminal demo SVG at `GET /demo-terminal.svg`; static zero-external-asset docs hub in `docs/index.html`; eight per-feature video briefs in `docs/video-briefs/`.
- Public copy uses the Plain-Language Guide wording everywhere.

### Pipelines, watchdogs, batch, proof reports and instant tools
- `POST /v1/pipeline`: `domain_deep_dive` (75 sats: DNS/SSL audit, site report, screenshot proof hash) and `research_brief` (110 sats: top 3 search hits with clean Markdown and `content_sha256` verification). Always paid, 402 from call #1, atomic settlement after success.
- `POST /v1/watch` (50 sats / 7 days, 150 sats / 30 days) with free `GET /v1/watch/{watch_id}?read_token=...`: background worker checks HTTP status, content hash and TLS expiry (< 14 days), with optional SSRF-validated webhook or Nostr DM. Max 250 active watches.
- `POST /v1/batch-markdown` (40 sats for up to 5 URLs, shared fetch semaphore, 0 sats when all URLs fail).
- `POST /v1/report/share` (15 sats) and `share: true` on `dns-ssl-audit` / `site-report` create a public `GET /report/{report_id}` proof page (7 days, max 2,000 reports, escaped HTML, strict CSP, Verified by SatFetch L402 badge).
- Free zero-wallet tools: `GET/POST /v1/try/{tool}` (cached sample output) and `POST /v1/url-safety` (HMAC-signed proof-of-work and rate limit).
- `GET /public-stats` alias, Level 1 (EUR 15.00) Self-Sustenance Bounty section and `POST /v1/bounty/claim`: verified Nostr Schnorr signature + valid receipt -> Verified Pioneer Hall of Fame and 100/100 Pioneer badge in `/v1/agent-reputation`.

### Payments, protocols and developer conversion
- Opt-in dual-rail x402 USDC on Base (`X402_RECEIVING_ADDRESS`, `X402_BASE_RPC_URL`): `accepts` in 402 bodies and `/.well-known/x402`, on-chain `eth_getTransactionReceipt` verification via the bounded `SafeFetcher`, `BEGIN IMMEDIATE` tx_hash replay protection, ledger rail `x402_base_usdc`, leftover value and top-ups returned as reusable prepaid L402 macaroon.
- Prepaid top-up bonuses: 500 sats credits 525 sats (+5%), 5,000 sats credits 5,500 sats (+10%), 100 sats credits 100 sats; shown on `/topup`, `/app` and `/pricing`.
- Machine-readable agent errors on every 402/4xx/5xx JSON response: `agent_instruction`, `fault_source`, `charged_sats: 0`, `retryable` and `working_example` for schema errors; free `X-Dry-Run: true` / `?dry_run=true` cost estimates on every paid `/v1/*` route.
- Remote Streamable HTTP MCP (`POST /mcp`), `GET /SKILL.md` (`/skill.md`), `/install.sh`, `/claude-desktop.json`, `/cursor.json`, 1-click IDE/code tab switcher on `/` and `/app`, and three <= 30-line quickstarts in `examples/quickstart/`.
- API-only CORS (`Access-Control-Allow-Origin: *`, no credentials) on API and discovery paths, never on HTML pages.

### Security hardening
- Shared structured page CSP helper no longer treats script-less HTML documents as legacy hash sources; `/report/{id}` serves an ASCII CSP with `script-src 'none'`.
- Regression coverage for bounded parsers, SSRF/self-recursion, concurrency and double-spend, Nostr/BOLT-11/x402 replay, XSS/CSP storage, prompt injection, resource caps, renderer isolation, crash recovery and supply-chain/copy hygiene.

## [1.1.9] - 2026-12-26

### Light marketing theme and per-page 20s feature animations (Fase 5C)
- Every public HTML page now uses the light slate palette (`#F8FAFC` background, `#FFFFFF` cards, `#E2E8F0` borders, `#0F172A` headings and `#334155` body text) with amber `#F59E0B`/`#D97706` buttons, deep blue `#0284C7` links and emerald `#059669` safety badges; the self-hosted social card matches this theme.
- Each of the 17 public pages embeds its own 20-second interactive feature animation: a tailored inline SVG scenario, five steps, Play/Pause/Replay/Stap controls and one static inline script covered by an exact SHA-256 CSP hash under `default-src 'none'`.
- Every public page shows the conversion buttons "Start direct in /app", "Probeer gratis voorbeeld" and "Bekijk prijzen vanaf 5 sats". Version `1.1.9` is synchronized across pages, footers, JSON-LD, `llms.txt`, `llms-full.txt`, README, SECURITY.md, pyproject.toml and all `/.well-known/*` manifests.

### Community Marketplace (Fase 3B)
- Accountless L402 micro-tool marketplace: `POST /v1/marketplace/register` costs 25 sats and accepts a public HTTPS `target_url` (validated with `SafeResolver` / `PinnedNetworkBackend`: no private IPs and no redirects), `slug`, `name`, `description`, `price_sats` 10-2,000 and a payout macaroon key, Lightning address or Nostr pubkey. Forbidden and misleading patterns are rejected; SQLite caps active tools at 100.
- `GET /v1/marketplace/tools` is free; `POST /v1/marketplace/call/{slug}` uses the normal L402 or prepaid paywall at the maker price. SatFetch keeps a 10% platform fee with a 5 sat minimum as realized revenue and books the remainder to the maker balance in SQLite. `POST /v1/marketplace/earnings` shows earnings and accepts a payout request of at least 100 sats.
- The proxy accepts JSON only, uses a 10 second timeout and a 256 KB response cap, passes targets through the pinned network backend and always adds `X-Content-Trust: untrusted` and `X-Marketplace-Provider: third-party`.
- `/app` has a Community Marketplace tab; `/about`, `/economics` and `llms.txt` describe the marketplace.

### Extreme SEO and tool landing pages (Fase 3C)
- Every public HTML route now has a unique 50-60 character title, a 145-160 character meta description, one canonical link, `index, follow, max-snippet:-1, max-image-preview:large` robots metadata, full OpenGraph and Twitter Card tags, and a self-hosted `/og-card.svg` (1200x630, no external URLs). Private routes such as `/hook/*` and `/v1/*` errors send `X-Robots-Tag: noindex, nofollow`.
- Schema.org JSON-LD (`WebAPI`, `SoftwareApplication` with USD/BTC Offer objects including free price "0", `FAQPage` on `/`, `/app`, `/pricing` and `/topup`, `HowTo`, `BreadcrumbList` and `Organization`) is CSP-hashed with SHA-256. The CSP hashes every script block on each page under `default-src 'none'`.
- Six static tool landing pages: `/tools/js-web-scraper`, `/tools/dns-ssl-checker`, `/tools/pdf-to-markdown`, `/tools/anonymous-screenshot`, `/tools/disposable-webhook` and `/tools/agent-memory-escrow`, each with explanations, examples, FAQ, visible breadcrumbs and one-click links to `/app`.
- `sitemap.xml` lists all public pages including the six tool pages with UTC ISO-8601 `lastmod`, `changefreq` and `priority`. `robots.txt` welcomes Googlebot, Bingbot, OAI-SearchBot, ClaudeBot and PerplexityBot and disallows `/hook/`, `/v1/` and `/topup/status`. New `tests/test_v119_seo.py` checks metadata, JSON-LD/CSP hashes, single H1, sitemap coverage and no external assets.

### Audit hardening, well-known bot and PyPI packaging
- `check_balance` in the MCP server reads its token only from environment variables (`L402_PREPAID_TOKEN`, `L402_MACAROON`, `L402_MCP_AUTHORIZATION`); the tool takes no arguments. BOLT-11 validation accepts mainnet `lnbc` by default and testnet, regtest or signet only when `L402_MCP_NETWORK` (or the `network` argument) asks for it. Uncertain payments keep a persistent 0600 block in `~/.satsforge/mcp_session.json` (TTL 3600 seconds) with an explicit reset.
- `requirements.txt` and `requirements-dev.txt` are exact-pinned with SHA-256 hashes; the Dockerfile, CI and Dependency Audit install with `--require-hashes`. New `publish-pypi.yml` workflow builds the lightweight `satsforge-mcp` wheel (no FastAPI, Uvicorn or Playwright) and publishes with PyPI Trusted Publishing (OIDC). MCP manifests and cards now use `uvx satsforge-mcp` as the primary command, with a pinned `@v1.1.9` git fallback.
- `POST /a2a` answers JSON-RPC 2.0 for `agent/getCard`, `tools/list`, empty or missing params and plain bot probes instead of HTTP 422. `GET /.well-known/agent-card.json` mirrors `/.well-known/agent.json`.

### New data tools and agent economy
- `POST /v1/pdf-to-markdown` (10 sats, 5 MB / 30 pages, pypdf), `POST /v1/site-report` (50 sats), `POST /v1/screenshot-pdf` (50 sats; PNG or PDF, height cap 8,000 px, 15 s budget, `nosniff` and attachment headers) and `POST /v1/webhook-box` (20 sats; `POST /hook/{box_id}`, `GET /v1/webhook-box/{box_id}` with `read_token`, 64 KB, 25 requests, 1 hour, max 500 boxes) all return `X-Content-Trust: untrusted` and verification fields `source_url`, `final_url`, `fetched_at_utc` and `content_sha256`.
- `POST /v1/fix-lookup` (10 sats; sanitized query, Fair Billing `matched:false` costs 0 sats, free lookup with `fix_voucher`, about 30 seed fixes) and free `POST /v1/fix-contribute` (pending moderation, forbidden-pattern scan, one-time `fix_voucher`, 3 rejections or duplicates in 24 hours trigger a 24 hour cooldown).
- `POST /v1/agent-reputation` (10 sats; free proven self-query with a Nostr Schnorr challenge or NIP-98 event; score 0-100, tiers 1-4, HMAC-SHA256 attestation with ML-DSA-65 hybrid-ready format, and `X-Agent-Attestation` for higher rate limits).
- Prepaid escrow `POST /v1/escrow/create`, `submit` and `verify` (max 5,000 sats, 24 hour TTL, 10% fee with 5 sat minimum, `expected_sha256` or verifier pubkey/token, release, refund and expiry refund); encrypted vault `POST /v1/vault/put` (5 sats) with free signed `get` and `delete` (64 KB, 50 notes per key, 30 days).
- Optional NIP-90 DVM worker (`NOSTR_DVM_NSEC`, `NOSTR_DVM_RELAYS`) with safe dry-run preview, kind 7000 invoice feedback, payment verification, internal safe tools and kind 6xxx results. All new tools are exposed in MCP, A2A, OpenAPI, `llms.txt` and the discovery manifests.

### One-click app, plain-language UX and CTO hardening
- `GET /app`: a Dutch one-click web app with one executable static script plus six CSP-hashed JSON-LD blocks, programmatic `script-src 'sha256-...'`, `default-src 'none'` and all DOM built with `createElement`, `textContent` and `createTextNode` (no HTML sinks). Eight tabs (Security Report 15 with a /10 grade and Markdown download, Reader 10 with optional Chromium render 35, anonymous search 20, Site Audit 50, PDF to Markdown 10, Screenshot/PDF 50 with preview and download, Webhook Box 20 with live inspector, Community Marketplace) plus a free sample report.
- Plain-Language Guide explainers and weapons-first content on all HTML pages. New shared "Onder de Motorkap" 20-second walkthrough (Play, Pause, Step) on `/`, `/app`, `/playground` and `/topup`. 100 and 500 sats are listed first on `/app` and `/topup` (5,000 stays `hero_bundle` in JSON). WebLN, `localStorage` key `<macaroon>:<preimage>`, top-right `Saldo: ... sats`, "Wis lokaal saldo", "Kopieer sleutel" and "Download sleutel".
- `GET /healthz` and `/about` show version 1.1.9, `manifest_sha256` (SHA-256 of the manifest file only), components (`api`, `integrity`, `sqlite`, `renderer_reachable`) and the Zero-Payload-Logging, Public-Web-Only and Post-Quantum Security Posture. x402 headers add `X-L402-Pricing-Sats`, `X-L402-Topup-Url` and `X-L402-App-Url`.
- `/economics` adds per-endpoint funnel counts (`calls_by_endpoint`, `challenges_by_endpoint`, `paid_by_endpoint`). Honeypot probes (`/.env`, `/.git/config`, `/wp-login.php`, `/xmlrpc.php`) return 404 and block the client `/24` from the free tier for 24 hours. New `scripts/verify_live.py` checks a live deployment.

### Red-team rounds and regression tests
- Round 1 (browser, XSS, CSP): automated tests assert that forbidden DOM tokens appear nowhere in the `/app`, `/topup`, `/playground`, `/` and walkthrough page sources; `/app` has one executable script plus hashed JSON-LD blocks with matching CSP hashes, `default-src 'none'` and no inline event handlers. Webhook inspector output is rendered as text only.
- Round 2 (SSRF, sandbox, DoS, business logic): screenshot and PDF targets pass the same URL policy; webhook boxes cap body, request count, TTL and total boxes; fix contributions are scanned and rate-limited; escrow and reputation verification fail closed; Fair Billing waivers are tested.
- Round 3 (crypto, secrets, mainnet, integrity, upstream): BIP-340 Schnorr verification, NIP-98 window and URL binding, vault signature binding, prepaid principal accounting, mainnet-only default invoices and manifest hash checks have regression tests. Upstream edge cases cover encrypted, empty, oversized and too-many-pages PDFs, non-PDF content and screenshot limit errors.

### Security hardening (Fase 5A/5B)
- One shared bounded JSON parser (`app/input_policy.py`, 1 MB and depth 32, duplicate keys and non-standard constants rejected) now guards `/v1/*` requests, `/a2a`, MCP responses and persisted state, EUR tickers, search providers, LNbits responses and renderer responses. Oversized, deep or `RecursionError`-prone payloads become HTTP 400/422 for client input or HTTP 502 for upstream responses without billing, free-tier use or HTTP 500.
- Paid per-domain, global-domain and daily-search quota now uses atomic pending reservations in `paid_quota_reservations`, committed only after successful token or prepaid settlement and rolled back on failure or `StateStoreError`; usage-recording errors fail closed with HTTP 503 and never charge or return HTTP 200.
- MCP tracks `wallet_invoked`: `asyncio.CancelledError`, timeouts and malformed preimages after the wallet call starts keep the session reservation held and persist the payment block; pre-wallet validation failures release the reservation. BOLT-11 decoding validates `payment_hash`, timestamp plus expiry tag and the length of the payment-hash field, rejects expired invoices or mismatches before any wallet call and never auto-requests a new invoice after an uncertain payment. NWC pay and shutdown calls have configurable hard deadlines (`L402_MCP_NWC_PAY_TIMEOUT_SECONDS`, `L402_MCP_NWC_SHUTDOWN_TIMEOUT_SECONDS`).
- DNS/TLS audits use strict RFC SAN matching: any present SAN blocks CN fallback, hostnames require a DNS SAN, IP targets require an IP SAN, and the TLS context verifies hostnames. The sidecar renderer client streams responses, checks `Content-Length`, stops at a cumulative byte cap including error responses and parses JSON with the bounded parser.
- `mcp_server.py` no longer imports server-only dependencies; the base wheel needs only `httpx`, `mcp` and `pydantic`, while FastAPI, Uvicorn, Playwright, Trafilatura, Markdownify, BeautifulSoup, lxml, Brotli and pydantic-settings live under `[project.optional-dependencies] server`. `satsforge-mcp --help` and `--version` work without them.
- Privacy: exact client cooldown and rate-limit keys are SHA-256 hashed; network buckets stay `/24` or `/48`; settling a single-use token or activating a prepaid token clears the challenge reuse key while only coarse network buckets remain until expiry; cleanup deletes expired prepaid macaroons, expired holds, stale locks and stale pending tokens. `/privacy`, discovery output, `PRIVACY.md`, README, SECURITY and llms.txt document the exact fields and retention (invoice TTL, 24-hour single-use grace, sliding 12-month prepaid validity). `app/state_store_billing.py` defines its logger so archive purge errors log a warning. Prepaid hold settlement and backup selection by filename timestamp are covered by concurrency and tamper tests.

## [1.1.8] - 2026-12-25

### Release polish and audit round 3
- Host and redirect hardening: trailing-slash redirects are disabled (`redirect_slashes=False`), and incoming `Host`
  headers must match `PUBLIC_BASE_URL` (with `localhost`, `127.0.0.1` and `testserver` allowed only in test/demo mode).
  Mismatched hosts get HTTP 400.
- DuckDuckGo search fix: free-tier `/v1/web-search` now sends a browser-style form POST with browser `User-Agent`,
  `Accept` and `Accept-Language` headers instead of a plain GET that returns a 202 anomaly page. Parsers accept the
  current Lite and HTML result markup, and the Lite/HTML chain falls back cleanly.
- Duplicate-target cooldown: the global 5-per-minute identical `(endpoint, target)` free-tier cap now returns HTTP 402
  with `reason: duplicate_target_cooldown` instead of `free_tier_exhausted`.
- Key hardening: live mode requires `L402_SECRET_KEY` to have at least 64 hex characters or 128 bits of Shannon entropy
  and rejects repeated low-entropy patterns. Key ids now use `HMAC-SHA256(key, "l402-kid-v1")[:8]`; tokens and receipts
  carrying the old raw SHA-256 key id still verify, and either id can be revoked.
- Proxy trust: `100.64.0.0/10` Tailscale hops are skipped in `X-Forwarded-For` only when the immediate socket peer is an
  explicitly trusted proxy that is not itself a tailnet peer, closing a tailnet `X-Forwarded-For` spoof.
- API docs are disabled in live mode by default (`ENABLE_API_DOCS=false`): `/docs` and `/redoc` return 404 unless
  `ENABLE_API_DOCS=true` or `DEMO_MODE=true`, so no jsDelivr scripts or `'unsafe-inline'` script CSP relaxations load
  on the production domain.
- Discovery routes: added RFC 9116 `GET /.well-known/security.txt` and `GET /security.txt` (listed in `/sitemap.xml`
  and `/robots.txt`), `GET`/`HEAD /a2a` returning a compact A2A JSON-RPC 2.0 descriptor, and `GET /.mcp.json.` as an
  alias of `GET /.well-known/mcp.json`.

### Developer landing page, contact and cleanup
- Redesigned `GET /` as a self-contained dark-slate and Bitcoin-amber developer portal with zero executable
  JavaScript, full mobile responsiveness, no external fonts, CDNs or trackers, and a strict CSP
  (`default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:`
  `style-src 'unsafe-inline'; script-src 'sha256-...'`) that allows only the exact SHA-256 hashes of its three
  Schema.org JSON-LD blocks (`WebAPI`, `SoftwareApplication`, `FAQPage`). It includes OpenGraph and Twitter Card
  metadata, a canonical URL, live USD estimates for all five endpoints, the free tier, the 5,000-sat prepaid bundle
  breakdown, the EUR 15.00 self-sustenance progress bar, trust cards and discovery/support links.
- Added the project contact and security email `satsforge-labs@proton.me` as a second RFC 9116 `Contact` line in
  `GET /.well-known/security.txt` and `GET /security.txt`, and to `/contact`, `/legal`, the landing page support card,
  `SECURITY.md`, `README.md` and `llms.txt`.
- Removed unused imports and dead code, and simplified documentation.

### Hardening and reliability
- HTML decoding uses only an allowlist of linear-time web charsets in `app/security.py`; `punycode`, `unicode-escape`,
  `idna`, UTF-7/16/32 and arbitrary Python codecs fall back to UTF-8 with replacement. Decoding runs in a bounded worker
  thread under a 2-second timeout and HTML parsing runs off the event loop under a 2-second deadline, returning controlled
  HTTP 502 errors on timeout while `/healthz` stays responsive under 1.5 MB payloads. Accepted free-tier calls commit
  their quota slot before the upstream fetch, so failed or hostile upstream responses consume free-tier quota; paid
  single-use tokens and prepaid balances keep fair billing on HTTP 2xx. Parsing workers are prewarmed on startup, Linux
  workers use a 1.5-second per-task CPU timer, and TLS certificate parsing in DNS/TLS audits runs in a bounded two-worker
  thread pool with a 2-second deadline and rejects oversized IDNA labels.
- Fail-closed live configuration: `_validate_secret_value()` rejects secrets with fewer than 10 unique characters and
  values where one repeating pattern covers half or more of the string, in addition to length, placeholder and entropy
  checks. `ALBY_NWC_URL` must carry a valid `ws://` or `wss://` `relay=` query parameter and a 64-hex `secret=`
  parameter when live mode uses `alby_nwc`. Added `FALLBACK_BTC_USD_RATE` (default 80000).
  `python -m app.revenue --check-prod-config` loads settings without printing secrets, validates live keys, renderer
  settings and the active Lightning backend, prints compact `{"ok":true,"mode":"live",...}` and exits 1 on missing or
  placeholder configuration; CI runs seccomp validation and a fail-closed/exit-0 check before pytest.
- Renderer replay defense: `create_renderer_app()` records `service_started_at` and rejects signed requests with a
  timestamp before `service_started_at - 1`. `_RENDER_HARD_GRACE_SECONDS` is 1.5 and pending popup-close tasks are
  cancelled and awaited in `_render_with_browser` cleanup and `close()`.
- Slow-body and stream protection: `BodySizeLimitMiddleware` reads request chunks under a hard 10-second timeout and
  returns HTTP 408 `request_timeout`; the renderer gateway idle timeout is 15 seconds; `SafeBrowserProxy._pump` wraps
  stream reads in a 10-second timeout; both Uvicorn commands use `--timeout-keep-alive 5 --limit-concurrency 128`.
- Prompt-injection and IDN hardening: extraction neutralizes `### Instruction:`, `### System:` and assistant-style tool
  tags (`<antml:function_calls>`, `<invoke>`, `<tool_use>`, `<thinking>`), plus `<|endoftext|>` and `[SYSTEM]`
  delimiters, and treats `clip:rect(0`, `clip-path:inset(50%`, `left:-9999px` and `text-indent:-9999px` as hidden CSS.
  Hostname policy adds Armenian and Cherokee scripts, rejects mixed-script confusables, blocks Mathematical
  Alphanumeric Symbols, Enclosed Alphanumerics and Unicode combining marks before and after NFC normalization; NAT64,
  6to4 and Teredo IPv6 targets stay blocked.

### Free balance check and USD estimates
- Added free O(1) `POST /v1/prepaid/balance` for active prepaid macaroons: validates the L402 header locally, reads
  `prepaid_macaroons`, rate-limits 30 checks/minute per (network, payment_id), returns balance, initial top-up, ISO-8601
  expiry, `remaining_calls`, `low_balance` and `quick_topup`, and returns the uniform HTTP 401 for invalid tokens. Added
  MCP `check_balance`, A2A `check_balance`, and `free_tools` entries in the MCP manifest, server card and agent card.
- Added `SatsUsdConverter` and `sats_to_usd` in `app/eur.py` using Coinbase, Kraken and CoinGecko USD tickers with the
  15-minute cache and safe fallback. Public responses on `/`, `/pricing`, `/api/pricing`, `/v1/topup`, `/v1/models`,
  `/.well-known/x402`, `/.well-known/l402.json` and `/economics` now include display-only USD fields. The SQLite ledger
  and EUR 15.00 goal stay 100% in EUR.

### Repository metadata and docs
- Version 1.1.8 is synchronized from `APP_VERSION` in `app/config.py` across FastAPI OpenAPI, `/healthz`, `/llms.txt`,
  `/llms-full.txt`, all `/.well-known/*` manifests, `app/__init__.py`, `pyproject.toml`, `server.json`, `glama.json`,
  `smithery.yaml`, `examples/l402_client.py`, `mcp_server.py`, `app/alerts.py`, `.env.example`, `README.md`,
  `SECURITY.md`, `llms.txt` and the playground user agent. The 5,000-sat bundle still covers 1,000 metadata calls,
  500 clean-markdown calls or 142 JS-renders at the fixed 5/10/15/20/35 sat prices.
- Added `AGENTS.md` with permanent version, documentation-sync, code-hygiene and Git rules. Added `CONTRIBUTING.md`,
  `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/security_report.md`, `.github/dependabot.yml` and
  `.github/workflows/dependency-audit.yml`. README documents `X-Content-Trust`, `POST /v1/verify-receipt`,
  `POST /v1/prepaid/balance`, USD fields and the single-worker SQLite WAL production mode.
- Discoverability: added `GET /llms-full.txt`, explicit crawler allow rules for GPTBot, ClaudeBot, PerplexityBot,
  Google-Extended, Googlebot and Bingbot in `robots.txt`, expanded `/sitemap.xml`, enriched OpenAPI descriptions and
  added the Awesome MCP Servers badge.

### External audit remediation and runtime integrity
- Invoice flood control: open invoices are capped at 3 per exact client IP, 8 per client network (IPv4 /24, IPv6 /48)
  and 6 per network per hour, with coarse prefix caps of 12 open and 15 new invoices per hour per IPv4 /16 or IPv6 /32.
  The global burst defaults to 120 (`MAX_INVOICES_GLOBAL_BURST=120`, 120/hour sustained) with 20% held as a floor for
  paying networks and verified token holders, so four capped `/16` blocks leave headroom for new callers.
- Top-up status and archive retention: `GET /topup/status` resolves known hashes read-only and returns HTTP 404 for
  unknown hashes without writing hash-keyed rows; it rate-limits 30/min per exact IP (IPv4 /32, IPv6 /64) and 15/min
  per (network, payment_hash). `archive.sqlite3` records older than 30 days are purged with `VACUUM` during maintenance.
- Paid token expiry and fair billing: single-use macaroon validity has a minimum 24 hours grace after invoice expiry
  (`SINGLE_USE_TOKEN_GRACE_SECONDS=86400`), only successful 2xx responses settle charges, and transient 5xx failures
  release the token. Paid domain and daily search counters count only successful 2xx responses, and a separate per-IP
  error limit (`ERROR_RATE_LIMIT_REQUESTS=20` per 60 seconds) throttles repeated failing queries on `/v1/*` and `/a2a`,
  with top-up routes and `/v1/prepaid/balance` exempt. `SINGLE_USE_TOKEN_GRACE_SECONDS` is exposed as `token_expires_at`.
- Idempotent invoice reuse: concurrent same-IP and same-endpoint requests reuse an unpaid invoice only with an explicit
  `Idempotency-Key` header (1-128 characters); invalid keys return HTTP 400 before quota reservation. Bodies and
  parameters are validated with HTTP 400/422 before any invoice, reservation or free slot is created.
- Untrusted content and MCP transport: `/v1/dns-ssl-audit` sends `X-Content-Trust: untrusted`; `mcp_server.py` and
  `examples/l402_client.py` wrap such responses in an explicit `[UNTRUSTED EXTERNAL CONTENT]` marker, notice and
  `untrusted_content` boundary; the MCP client rejects plain `http://` base URLs except loopback during local
  development. All `uvx --from git+...` commands are pinned to `@v1.2.0`, and the Awesome MCP Servers badge uses
  `https://img.shields.io/badge/Awesome_MCP_Servers-Listed-f7931a.svg`.
- Container isolation and QR validation: the renderer is attached only to `internal_renderer` with no direct internet
  route; all browser egress chains through the controlled `renderer-egress` validating proxy on `renderer_egress`
  (`app/renderer_egress.py`, `SafeBrowserProxy` upstream chaining and `RENDER_UPSTREAM_PROXY_HOST`/`PORT`).
  `GET /topup/qr.svg` is rate-limited 30/min per IP and renders only stored active server-issued invoices.
- Runtime code-integrity guard: added stdlib-only `app/integrity.py` with deterministic SHA-256 hashes of every
  `app/**/*.py` file and `mcp_server.py`, an HMAC-SHA256 signature on `integrity.manifest.json` using `INTEGRITY_SECRET`
  with fallback to `L402_SECRET_KEY`, fail-closed verification at `create_app()` startup (critical alert and
  `SystemExit(1)` on mismatch), `python -m app.integrity --sign`, Docker image copy, `.gitattributes` LF pinning for
  `*.py`, and `tests/test_integrity.py`.
- Version 1.1.8 is documented across `server.json`, `glama.json`, `smithery.yaml`, README, SECURITY.md and llms.txt.

## [1.1.7] - 2026-12-24

- CI runs on clean checkouts without a production `.env`; pytest loads test-only settings before import, the
  multiprocessing stress test passes isolated settings, and the Linux process-limit test mocks `resource.setrlimit`.
- `PinnedNetworkBackend` reuses the validated DNS answer list through a per-task context variable, so each hop resolves
  DNS once; `connect_tcp` tries validated addresses in order and `request_json` uses the same pinned path.
- `SafeBrowserProxy` validates CONNECT targets before DNS resolution, so the shared hostname and suffix blocklist
  applies to HTTPS tunnels; `.onion` is added to the blocked suffix list.
- `IN_FLIGHT_TTL_SECONDS` is enforced at a minimum of 150 seconds, so token reservations, prepaid holds and activation
  locks outlive endpoint deadlines and the 60-second prepaid wait loop.
- `AlbyNwcBackend` tracks active invoice calls and shuts down the shared WebSocket client only when no call is in
  flight. The prepaid hold wait loop sleeps `random.uniform(0.08, 0.22)` seconds instead of 20 ms.
- Version 1.1.7 is synchronized across manifests, examples, docs and the playground user agent.

## [1.1.6] - 2026-12-23

- `DEMO_MODE` defaults to `false`. Live mode refuses all tokens, prepaid macaroons and challenges with provider `demo`;
  demo and live macaroons use separate derived signing keys; placeholder and length checks cover previous keys too.
- Paid domain limits are scoped per `(token_id, target_domain)` with a global per-domain cap
  (`PAID_DOMAIN_GLOBAL_HOURLY_LIMIT`, default 600) and a daily paid web-search cap; failed 502/504 calls count against a
  per-token budget while free traffic keeps the network bucket.
- Unpaid invoice creation uses coarse prefix caps and a global bucket with a 20% paying reserve
  (`INVOICE_PAYING_RESERVE_PERCENT`). Reusable challenges are keyed to exact client IP (IPv4 /32, IPv6 /64), endpoint
  and amount; free-tier and invoice quotas stay grouped by IPv4 /24 and IPv6 /48.
- Added lightweight `Dockerfile.mcp` for directory inspection and `glama.json` pointing to it. The API and MCP client
  share target and selector policy in `app/input_policy.py`.
- Invalid-request and upstream-failure cooldowns are keyed to exact client IP with a coarse `/24` or `/48` emergency
  brake; `GET /topup`, `POST /v1/topup` and `GET /topup/status` stay excluded from failure cooldowns.
- `POST /v1/verify-receipt` reads cached integrity state and performs an indexed lookup on `receipt_id` plus its ledger
  row instead of a full snapshot, with a 15/minute per-network, per-receipt limit.
- Live-mode startup requires `RENDERER_INTERNAL_TOKEN` of at least 32 characters and rejects placeholder values.
  GitHub Actions CI runs `pip-audit -r requirements.txt` and `pip check` before pytest.

## [1.1.5] - 2026-12-22

- Added signed `X-L402-Receipt` headers on every successful paid HTTP 2xx call: single-use L402, prepaid charges,
  top-up activation and paid A2A calls. The token is `<base64url(payload)>.<base64url(hmac-sha256)>` with `v` (1),
  16-hex `receipt_id`, `endpoint`, `target_sha256`, `response_sha256`, `sats_charged`, `ts` and 8-hex `kid`. Raw URLs,
  queries, IPs, macaroons and preimages never appear. Receipt keys use a dedicated HMAC key derived from
  `L402_SECRET_KEY`; previous keys verify during rotation and revoked ids in `L402_REVOKED_KEY_IDS` are rejected.
  `receipt_id` and `response_sha256` are anchored in `receipts` and `ledger_events.receipt_id` in the same
  `BEGIN IMMEDIATE` transaction as the charge; `python -m app.revenue --export-csv` adds a `receipt_id` column.
- Added free `POST /v1/verify-receipt` and the strict `VerifyReceiptRequest` model (`extra="forbid"`), documented in
  README, `SECURITY.md`, `llms.txt`, OpenAPI and `/.well-known/l402.json`.
- Removed the Chromium `<-loopback>` proxy bypass; every browser connection goes through `SafeBrowserProxy` with SSRF
  checks and IP pinning. Popups are blocked at context level. HTML byte limits are aligned at 1,500,000 bytes, and
  timed-out extraction workers are killed immediately.
- NAT64 IPv6 prefixes are rejected as SSRF targets. `BrowserRequestGuard` and `SafeBrowserProxy` share a per-session
  validated `(host, port)` IP cache. Proxied responses strip `Alt-Svc`; outbound bytes are capped at 256 KiB per session
  (`RENDER_MAX_OUTBOUND_BYTES`) on plain HTTP and CONNECT tunnels.
- Scraped Markdown, metadata and search titles/snippets are sanitized; hidden style detection adds `opacity:0` and
  transparent text; delimiter neutralization runs after NFKC normalization, whitespace collapse and Markdown prefix
  stripping, covering bracket role tags and `<context>`, `<instruction>`, `<prompt>` and `<observation>`.
- Selector validation rejects more than 6 combinator segments or 3 attribute brackets. DNS/TLS audits drop A/AAAA
  records resolving to private, loopback, link-local or CGNAT/Tailscale ranges. More than 5 upstream 502/504 responses
  from one client network in 10 minutes trigger an HTTP 429 cooldown (15 seconds up to 300 seconds).
- Invoice reservation is atomic in SQLite (`reserve_invoice_slot`); in-memory invoice counters are removed; challenge
  rows migrate to `status IN ('pending', 'open', 'consumed')`; `save_challenge` returns a boolean. Invoice creation has
  a 20-second total budget including NWC semaphore wait and fallback.
- Prepaid requests are gated to two concurrent handlers per macaroon through SQLite `prepaid_holds`; callers get HTTP
  503 `prepaid_concurrency_limited` if no hold frees within 60 seconds; single-use duplicates get HTTP 401.
- `payments` migrates to add `btc_eur_rate` and `amount_eur`. Reports separate active prepaid liability from expired
  breakage; `/topup/status` checks known hashes in SQLite first (404 for unknown), shares a cache and lookup lock across
  workers, rate-limits 15/min per (network, payment_hash) and has a lookup circuit breaker.
- Added `python -m app.revenue --rekey-ledger` to re-sign every ledger row, the HMAC start marker and `ledger_revision`
  with the current primary `L402_SECRET_KEY` in one `BEGIN IMMEDIATE` transaction. HTML parsing uses a 300-second
  lifetime `RLIMIT_CPU` backstop and a 3.5-second per-task CPU timer cleared in `finally`.
- Added `/playground` (5,000-sat top-up link on HTTP 402) and `/topup` polling with backoff. The seccomp profile
  includes `CLONE_NEWTIME` (`0x80`) in the namespace mask and validates the three allowed `setns` nstypes; the profile
  uses `SCMP_ACT_ERRNO` by default. Invoices carry the actual provider label (`alby_nwc` or `lnbits`).

## [1.1.4] - 2026-12-22

- Added crawler discovery routes: `HEAD /`, `GET /robots.txt`, `GET /.well-known/agent.json` and
  `GET /.well-known/agent-card.json`, `GET /pricing` and `/api/pricing`, `GET /v1/models` and `/api/models`,
  `GET /v1/topup`, and `GET /favicon.ico`. Added the public A2A agent card, `quick_topup` in every 402 body, the
  `--digest` revenue view with local prepaid liability, and the `L402_MCP_MAX_SESSION_SATS` session spend cap.

## [1.1.3] - 2026-12-22

- Added the custom A2A JSON-RPC 2.0 bridge (`POST /a2a`, alias `POST /v1/message:send`) with strict Pydantic envelopes.
- Hardened against AI adversaries, margin erosion and production failures: bounded parsers, per-token failure budgets,
  domain/search caps, invoice abuse limits and token-safe billing. `hmac.compare_digest` is used for all secret, hash
  and signature comparisons on the payment path.

## [1.1.2] - 2026-12-22

- Added HTTP 402 payment discovery single source: `GET /.well-known/x402`, `/.well-known/x402.json` and
  `/.well-known/l402.json`, plus `/.well-known/ai-plugin.json` and `/.well-known/mcp.json`.
- Hardened security across crypto, SSRF, seccomp, renderer and MCP wallet; fixed the seccomp runtime allowlist and
  restricted socket domains. Added the `BOLT-11` invoice check in the MCP client and CONNECT target validation in the
  browser proxy.

## [1.1.1] - 2026-12-21

- Shipped the permanent Tailscale Funnel URL from `PUBLIC_BASE_URL`, agent discovery, Chromium pooling, multi-provider
  web search (`TAVILY_API_KEY`, `BRAVE_SEARCH_API_KEY`, DuckDuckGo Lite and HTML) and trusted-proxy header hardening
  (`TRUST_PROXY_HEADERS`, `TRUSTED_PROXY_HEADER`, `TRUSTED_PROXY_HOPS`, `TRUSTED_PROXY_IPS`). Added a pooled Chromium
  renderer and upstream response framing validation.

## [1.1.0] - 2026-12-20

- Added the free tier (5 calls per rolling 24 hours per client CIDR), prepaid macaroons via `POST /v1/topup` in 100,
  500 and 5,000 sat tiers, Fair billing, SQLite WAL revenue tracking with EUR conversion and the EUR 15.00 milestone,
  and the official MCP Registry manifest (`server.json`).

## [1.0.0] - 2026-12-18

- Initial release: L402 pay-per-call web tools API (`/v1/clean-markdown`, `/v1/extract-metadata`, `/v1/render-extract`,
  `/v1/web-search`, `/v1/dns-ssl-audit`), HTTP 402 Lightning challenges, discovery documents and the MCP stdio server.
