# SatFetch Threat Model (v1.3.0)

This document names the assets, trust boundaries and controls that protect SatFetch.
It covers every paid endpoint, the discovery routes, the public HTML pages, the
renderer sidecar and the background workers.

## Assets

- Lightning and x402 revenue, prepaid balances, escrow holds, vault notes and maker earnings.
- L402 macaroons, prepaid tokens, receipt signing keys and payment preimages.
- Integrity manifest signatures and audit-chain records.
- Service secrets: `L402_SECRET_KEY`, `ALBY_NWC_URL`, search API keys, renderer token,
  integrity secret and Nostr keys.
- User-facing HTML, JSON and Markdown output consumed by LLM agents.

## Trust boundaries

1. Client to API: untrusted URL, JSON, headers, query strings, PoW answers and payments.
2. API to upstream sites: untrusted HTTP responses, redirects, DNS answers, TLS certificates
   and decompressed bodies.
3. API to renderer and renderer gateway: untrusted HTML and images passed to Chromium.
4. API to marketplace makers and webhooks: third-party JSON, descriptions and slow responses.
5. API to SQLite and filesystem: shared state, ledgers and manifest files.
6. Repository and CI to production: dependencies, workflow files and build artifacts.

## Threats and controls

### Parser and decompression bombs
JSON depth and size limits, the central bounded JSON parser, strict XML and HTML parsers,
PDF page/object/depth caps, and bounded decompression streams reject bombs before allocation.
Regression tests cover deep JSON, oversized PDFs, nested xref tables, FlateDecode bombs,
encrypted PDFs, HTML nesting and ZIP/Gzip expansion limits.

### SSRF, DNS rebinding and self-recursion
All outbound URLs go through `SafeResolver` and `PinnedNetworkBackend` with public-address
checks. IPv4-mapped IPv6, octal and decimal IPv4, NAT64, `file:`, `data:`, `blob:`, redirect
chains and proxy tunnels are rejected. `parse_and_validate_url` rejects the service's own
`PUBLIC_BASE_URL` host (case-insensitive, any port or path, plus optional `EXTRA_SELF_HOSTS`)
with an SSRF self-target error before any payment, so prevalidation and every URL tool
(`clean-markdown`, `watch`, `batch-markdown`, `pipeline`, render and browser guards) refuse
self-calls. Watchdog targets and webhook URLs reject the same host, loopback, private,
IPv6-mapped/NAT64 and Tailscale ranges; webhook POSTs use the SSRF-safe fetcher without
following redirects, with a 900-second success cooldown and a 50-delivery lifetime cap per
watch. The marketplace route revalidates maker URLs at time of use with `parse_and_validate_url` (including `PUBLIC_BASE_URL`, `EXTRA_SELF_HOSTS`, private/CGNAT/NAT64 blocks) and fetches only through the DNS-pinned `SafeFetcher` without redirects.

### Batch 8 workflows, webhook long-poll and table expansion
`POST /v1/workflow` accepts only allowlisted deterministic read, extract and verify tools,
rejects nested workflow and marketplace calls before payment, resolves the dynamic step-sum
price before payment, and bounds `$step_id.path` substitution by reference count, path depth
and index range. Every substituted URL passes `parse_and_validate_url` before any fetch, so
private, loopback, metadata and self-host targets returned by an earlier search step are
blocked. Unresolved references and invalid substituted inputs return HTTP 422 and release the
payment token; upstream failures after earlier success settle pro-rata with a single-use
prepaid refund token and first-step failures return HTTP 502 at 0 sats. Webhook box HMAC
secrets are encrypted with a key derived from the ledger key and never logged or returned;
signature checks compare all supplied `sha256=<hex>` and raw `<hex>` values with
`hmac.compare_digest`. Long-poll wait requires the hashed read token, clamps timeout to
1-15 seconds, is rate-limited to 20/min per network and polls SQLite every 0.4 seconds.
Table extraction runs in a bounded worker with hard caps on tables, scanned rows, output rows,
columns, cells, colspan (10), rowspan (20), caption length and cell text so hostile span markup
cannot expand memory or CPU, and the result is returned as untrusted content with a signed
observation attestation bound to the fetched HTML hash.

### Concurrency and double-spend
Ledger, escrow, vault, prepaid and payout mutations use `BEGIN IMMEDIATE` transactions.
Optimistic counters plus unique constraints make replay, overdraw and over-limit races fail
atomically. Tests run concurrent escrow verify, vault put, payout and prepaid workers.
`/v1/try/{tool}` cache misses hold a per-key singleflight lock with waiter-counted cleanup,
so concurrent callers share one upstream or Chromium execution. x402 `tx_hash` values are
reserved atomically under `BEGIN IMMEDIATE` with a 180-second lease before RPC checks or
downstream work, so parallel duplicates fail fast with `409` and failed attempts release the
reservation. Watch creation expires stale rows before checking the 250 active-watch cap in
the same transaction, and pipelines/batch Markdown share a global 8-slot fetcher/render
semaphore in addition to per-call limits. Remote MCP internal calls keep the original ASGI
peer and trusted proxy headers, so internal rate limits and logs use the real visitor IP
rather than loopback.

### Verifiable memory proof layer and delegated budgets
Observation attestations are append-only rows in the HMAC hash-chained `observation_attestations`
table written under `BEGIN IMMEDIATE`; `verify` and `verify-batch` recompute the chain/signature
links, expiry and optional URL/content/subject commitments without echoing raw URLs or content,
and `GET /v1/attestations` exposes commitments and hashes only. Consumption is scoped in
`attestation_consumptions(attestation_id, scope, consumer_ref, bound_at)` under `BEGIN IMMEDIATE`,
so an attestation bound to escrow cannot be replayed in another scope. `POST /v1/attestation/diff`
rejects baseline URL/content mismatches with HTTP 422 before work and chains the child attestation
via `chain_parent_id`. `POST /v1/fact-verify` runs deterministic numeric/currency/date token,
normalized substring and BM25 matching inside a 250 ms worker budget with zero LLM calls and
verbatim quotes only from the fetched page. Diff baselines are canonicalized with the same
NFKC/CRLF/zero-width/whitespace/noise pipeline on both live and baseline Markdown; mismatched
`baseline_markdown`/`baseline_sha256` fails `422 baseline_hash_mismatch`. Prepaid delegation
atomically transfers `max_sats` from the parent under `BEGIN IMMEDIATE`, enforces TTL,
endpoint/domain allowlists (`403 delegated_endpoint_forbidden`/`delegated_domain_forbidden`),
forbids nested delegation, refunds unused child balance on revoke, and preserves the double-entry
cash/deferred/realized invariant.

### AI-native site generation, docs mapping, price radar and SDK assets
`POST /v1/llms-generate`, `POST /v1/site-map-extract` and `POST /v1/price-watch` are always
paid, reject self-targets and non-public URLs through `parse_and_validate_url` before payment,
and fetch only via `SafeFetcher.fetch_same_origin` under per-call `asyncio.Semaphore(3)` limits
with hard total deadlines (10.0 s and 12.0 s) and `X-Content-Trust: untrusted` responses.
`site-map-extract` parses `/sitemap.xml` with a 256 KB size cap, 500-URL limit, 64-level depth
cap and 20,000-node cap, rejects DTDs, entity declarations and external entity references via
Expat handlers, filters cross-origin and asset URLs and falls back to root anchors; partial
page success uses pro-rata fair billing, all-fail returns HTTP 502 at 0 sats, and single-use
refunds mint reusable prepaid macaroons. `llms-generate` and `site-map-extract` return only
sanitized deterministic Markdown/JSON generated from same-origin pages and never copy raw
upstream scripts. `price-watch` verifies optional baseline attestations against the ledger
(single-use parent consumption, 404/400/422/409 paths) and records a chained child attestation
bound to the canonical content hash. The public `GET /sdk/satfetch.py` and
`GET /sdk/satfetch.ts` assets are static zero-dependency source with a bounded retry policy,
header-only credential capture, HTTPS defaults, loopback-only plain HTTP and an explicit
`[UNTRUSTED EXTERNAL CONTENT]` sandbox wrapper.

### Cryptography and payment replay
Nostr Schnorr signatures are bound to endpoint, action and a 60-second timestamp window.
Incoming NIP-90 DVM job events must carry an integer `created_at`, string-list `tags` and a
128-hex `sig`. The parser recomputes `sha256([0,pubkey,created_at,kind,tags,content]) == id`
and verifies the BIP-340 Schnorr signature over that event id from `pubkey` before tool
dispatch, rejecting unsigned or forged events.
BOLT-11 parsing rejects testnet and regtest prefixes, expired hashes and wrong amounts.
macaroons are HMAC-verified with key id, expiry and amount checks. x402 receipts are verified
on-chain for chain id 8453, the USDC contract, recipient and minimum amount, and each
transaction hash is reserved before RPC and claimed once in SQLite. The RPC URL must be
HTTPS without credentials and public unless a test override or mock fetcher is used; a
receipt `transactionHash` must match the requested hash case-insensitively. Mock payments
are not accepted in live mode. Settlement enforces that leftover credit never exceeds
`max(0, received_sats - charged_sats)`.
Bounty claims bind receipt ownership: anchored receipt rows keep `payment_id`,
`payment_hash`, x402 `tx_hash`/`payer` and an optional valid `X-Agent-Npub` internally,
protected by tamper-evidence triggers, and lookup requires the receipt `payment_id` to match
its ledger row. `/v1/verify-receipt` returns only whitelisted public fields.
`POST /v1/bounty/claim` requires a matching bound npub and a cryptographic `payment_proof`
(Lightning preimage, valid L402 token or, for x402 receipts, an EIP-191 `personal_sign`
signature from the on-chain payer over `satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub}`
as `evm_sig:0x<130_hex>` or JSON `{"tx_hash":"0x...","signature":"0x..."}`); an invalid,
non-matching or wrong-payer proof returns `403 receipt_not_owned` before the bounty goal
check, while missing or malformed request fields return `422`.
x402 overpayments convert the full paid micro-USDC amount to `received_sats` and book that
amount in `x402_payments`, the ledger, payment rows and cash reporting for single calls and
top-ups; bonus and leftover prepaid credit stay explicit. Single-call leftover credit is
marked as already realized on the prepaid macaroon, so later spending adds no second
realized revenue and no deferred balance, keeping revenue equal to cash received.

### Browser XSS, CSP and storage
Every HTML page uses escaped server output and an exact SHA-256 CSP hash list with
`default-src 'none'`; `/report/{id}` escapes title, target, summary and findings under
`script-src 'none'`. Client scripts use only `createElement`, `textContent` and
`createTextNode`; `innerHTML`, `outerHTML`, `insertAdjacentHTML` and `eval` are absent.
CORS headers appear on API and discovery paths only, never on HTML pages. Local storage keeps
only safe UI state and offers a clear-local-balance action.

### Search indexing, structured data and agent discovery
Public HTML pages (`/`, `/app`, `/playground`, `/topup`, `/pricing`, `/status`, `/about`, `/contact`,
`/economics`, `/legal`, `/privacy`, `/terms`, `/docs` and `/tools/{slug}`) carry unique SEO metadata,
canonical URLs, OpenGraph/Twitter tags and Schema.org JSON-LD. Every inline script, JSON-LD included,
is hashed in the response CSP with `default-src 'none'`; there are no external fonts, CDNs, trackers,
inline event handlers or `javascript:` URIs. `/report/{id}` and report error HTML use
`<meta name="robots" content="noindex, nofollow">` plus `X-Robots-Tag: noindex, nofollow`, so shared
proof reports stay out of search indexes. `/robots.txt` exposes `Allow` rules for Googlebot, Bingbot,
OAI-SearchBot, ChatGPT-User, ClaudeBot, Claude-Web, PerplexityBot, GPTBot, Google-Extended and
Applebot-Extended on public pages, `/tools/*`, `/llms.txt`, `/llms-full.txt`, `/openapi.json` and
`/.well-known/*`, while keeping `/report/`, `/v1/`, `/hook/` and `/topup/status` disallowed and
keeping the `Sitemap:` line. `/sitemap.xml` and homepage `Link` headers list only public pages and
discovery documents. Optional `GOOGLE_SITE_VERIFICATION` is operator-supplied, stripped, escaped with
`html.escape(..., quote=True)`, and rendered only as a `<meta>` tag on `/`; it is not executed, logged
or used for tracking. Discovery documents (`llms.txt`, `llms-full.txt`, agent/mcp/x402/OpenAPI) are
generated from public prices and routes and contain no secrets, preimages or internal tokens.

### Prompt injection and output sanitization
HTML extraction strips hidden CSS patterns, zero-width and bidi controls, homoglyph confusables
and instruction-like system fields. Upstream and marketplace content carries
`X-Content-Trust: untrusted`. Receipt and system-like JSON fields from third parties are ignored.

### Resource exhaustion and free-tier bypass
Per-network rate limits, PoW for free pre-checks, free-call caps, archive limits and storage
ceilings bound database growth. Storage caps exist for fix-contribute (500 pending, 5,000
approved), vault (10,000), escrow (1,000), watch (250), watch webhook deliveries (15 per
7-day watch and 30 per 30-day watch, one per 900 s) and webhook boxes (500). Watches enforce
5,242,880-byte (7d) / 20,971,520-byte (30d) cumulative budgets with a 262,144-byte per-check
cap and `budget_exhausted` status; 3 or more consecutive content changes trigger churn backoff
(6h -> 12h -> 24h -> 48h); each worker cycle handles at most 15 due watches with an 8.0-second
per-check deadline. `/v1/url-safety` requires network-bound 20-bit proof-of-work (5 leading hex
zeros) with a 120-second TTL and 6/minute plus 30/hour rate limits per network. `/v1/try/{tool}`
caches successful responses only, backs off failures 60s -> 120s -> 300s and uses a 3.5-second
stale refresh timeout; LLMs Audit wraps its four probes in one 4.0-second timeout. Compaction
caps combining marks at 2 per base character, deduplicates focus terms and falls back to
non-empty word-boundary head truncation; structured-extract and render selectors cap at 4
combinator segments and 2 attribute brackets, reject `*=`, `~=`, `|=`, `:has()`, `:not()`,
`:is()` and `:where()`, deduplicate per call, cap parsed DOM nodes at 15,000 and cumulative
selector evaluation at 250ms. Pipelines and batch Markdown share a global
8-slot sub-fetch/Chromium limiter. Slowloris timeouts and streamed byte caps bound slow
upstreams. Path normalization rejects `%2e%2e` and encoded `.env` probes before routing.
Free-tier access is a strict allowlist limited to `/v1/clean-markdown`, `/v1/extract-metadata`,
`/v1/web-search` and `/v1/dns-ssl-audit`. Every other catalog endpoint (including render-extract,
screenshot-pdf, site-report, pdf-to-markdown, pipeline, watch, batch-markdown, vault/put,
webhook-box, fix-lookup and agent-reputation) and every marketplace path is classified as always
paid and returns `402 missing_authorization` without valid L402, x402 or (for fix-lookup) a
valid fix voucher; unclassified paths fail closed as paid. On the free tier, empty User-Agents
and default HTTP libraries or headless runners (`curl/`, `python-requests/`, `httpx/`, `aiohttp`,
`node-fetch`, `undici`, `axios/`, `okhttp`, `scrapy`, `playwright`, `puppeteer`, `selenium` and
similar) get `402 missing_authorization`. Tailscale CGNAT hops in `X-Forwarded-For` are kept as
the client network by default and skipped only behind a trusted proxy peer when
`TRUST_TAILSCALE_PROXY_HOPS=true`. An invariant test enforces that every catalog and marketplace
endpoint is classified.
Fix Registry vouchers are tiered by a deterministic token estimate: cleaned `error_pattern`
plus `solution` length divided by 4 (minimum 1), with `standard` at <=600 tokens and `deep`
above 600. Voucher-only `/v1/fix-lookup` validates and consumes the voucher atomically before
returning a match; `deep` vouchers open both tiers, `standard` vouchers open only standard
fixes, and a standard voucher on a deep best match returns `402 voucher_tier_insufficient` with
`required_tier`, `voucher_tier`, `estimated_tokens` and normal L402/x402 challenge fields
without consuming the voucher or releasing the solution. Valid no-match lookups never consume
a voucher and paid L402/x402/prepaid calls always return every approved match regardless of
tier. The free-tier allowlist stays strict: fix-lookup without auth returns `402
missing_authorization` unless a valid fix voucher passes the tier check.

### v1.2.2 commercial AI-agent endpoints
`POST /v1/structured-extract` (25 sats), `POST /v1/diff-monitor` (20 sats) and `POST /v1/llms-audit` (30 sats) are always paid and strict (`extra=forbid`). All three validate targets with `parse_and_validate_url` before work and use only the SSRF-safe `SafeFetcher`; structured-extract with `render_js=true` uses only the isolated renderer, validated before call. Structured extraction runs in the bounded worker pool, caps schemas at 25 fields, selectors at 256 chars with the shared CSS policy and extracts deterministically from JSON-LD, meta tags, selectors, tables, lists and clean text without dynamic regexes. Diff Monitor stores nothing, caps `previous_markdown` at 100,000 chars, bounds SequenceMatcher input to 500 lines per side and emits at most 200 diff lines. LLMs Audit fetches the requested page plus at most four same-origin sub-requests (`/llms.txt`, `/robots.txt`, `/.well-known/agent.json`, `/.well-known/mcp.json`) under `asyncio.Semaphore(4)`; `SafeFetcher.fetch_same_origin` refuses cross-origin redirects before egress, and the audit returns a deterministic 0-100 score. Shared reports use 144-bit IDs, `html.escape(..., quote=True)` and `script-src 'none'`. Responses carry `X-Content-Trust: untrusted` and `Cache-Control: no-store`.

### v1.2.2 Batch G AI-native capabilities
Token-budget compaction (`max_tokens` 250-16000, `focus_query` max 256 chars with control characters rejected) is deterministic and LLM-free with no regex on `focus_query`, at most 32 unique terms and a 250 ms deadline on 1.5 MB input; outputs report `full_content_sha256`, `returned_tokens`, `truncated` and `X-Content-Trust: untrusted`. `POST /v1/diff` (20 sats static, 45 sats `render_js`) is always paid and shares `app/semantic_diff.py` with `/v1/diff-monitor`; `ignore_noise` strips ISO timestamps, relative times, UUIDs, hex nonces and cookie/footer lines deterministically before section and numeric/price comparison, with baseline input capped at 100,000 chars. Observation attestations on paid 2xx receipts and `/v1/verify-receipt` expose only HMAC-SHA256 `url_commitment` (no raw URL, query or IP), `content_sha256`, `fetched_at_utc`, `endpoint`, `attestation_id` and `kid`, signed with HMAC-SHA256 plus BIP-340 Schnorr and verifiable free including optional `expected_url`; `/v1/escrow/verify` checks the signature, `fetched_at_utc >= escrow.created_at` and content hash, then binds `(attestation_id, escrow_id)` atomically under `BEGIN IMMEDIATE` so one attestation cannot be replayed across escrows. Zero-hallucination `schema` extraction reuses the Batch E 1-25 field contract on `/v1/render-extract` and `/v1/clean-markdown` and returns `found: false` with `value: null` instead of guessing; schema-mode clean-markdown is 25 sats and always paid.

### Renderer isolation
Chromium runs in a separate container behind `renderer_gateway.py` with a half-closed socket
policy (`FIRST_COMPLETED`), seccomp profiles for amd64 and arm64, HMAC timestamp/nonce checks
against `l402-renderer`, and hard caps on screenshot dimensions and bytes.

### Crash recovery and accounting
Ledger and manifest writes use a temporary file, fsync and atomic `os.replace`. An audit chain
links entries and is verified by `verify_audit_chain()`; the integrity manifest is verified by
`verify_manifest()`. Deferred escrow holds are separate from realized revenue, so the Level 1
EUR 15.00 bounty counts only settled revenue. Escrow rounding is tested for 1, 5, 10, 17 and
5,000 sats. SIGKILL subprocess tests confirm recovery after interrupted writes.

### Secrets, supply chain and copy hygiene
Secret values never appear in `/healthz`, `/status`, errors, logs or the repository.
`requirements.txt` pins SHA-256 hashes. The `satsforge-mcp` wheel imports without server
dependencies. Copy-hygiene tests block the old internal label and self-referential cleanup
notes, and enforce the SatFetch brand and version across code, docs and manifests.

## Out of scope

- Compromise of the host operating system or Docker daemon.
- Lightning node or Base RPC provider compromise.
- Third-party websites that intentionally change content after fetching.
