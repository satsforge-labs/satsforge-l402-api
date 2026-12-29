# SatFetch — 20s Product Film Brief: Pipelines, Watchdogs & Proof Reports

**File:** `07-pipelines-watchdogs.md`
**Features:** 1-call pipelines, scheduled watchdogs, batch Markdown, shareable
proof reports (`POST /v1/pipeline`, `POST /v1/watch`, `POST /v1/batch-markdown`,
`POST /v1/report/share`, `GET /report/{report_id}`)
**Length:** 20.0 seconds (5 beats × 4 s)
**Landing pages:** `/tools/*`, `/app`, `/`

---

## 1. Objective

Frame SatFetch v1.2.2 as agent infrastructure, not just a list of tools: one
paid call runs a whole workflow, scheduled watchdogs watch sites and certificates,
batch Markdown processes five URLs at once, and public proof reports make results
shareable and verifiable. Every frame reinforces Fair Billing: HTTP 200 settles,
failures cost 0 sats.

**Tagline:** "One call. Always watching. Proof you can share."

**CTA:** Open `/app` or call `POST /v1/pipeline` with `domain_deep_dive` (75 sats)
or `research_brief` (110 sats). Start free with `GET /v1/try/site-report`.

---

## 2. Visual System

- **Hero:** Midnight-Slate `#0B1120` → `#111827` with three orbiting workflow
  rings in amber `#F59E0B`, emerald `#10B981`, cyan `#38BDF8`.
- **Workspace:** Pearl-Slate `#F1F5F9` cards for dashboards and public proof
  pages, `#FFFFFF` surfaces, `#CBD5E1` borders, ink `#0F172A`, Cobalt `#2563EB`
  buttons.
- **Motif:** three floating workflow nodes (pipeline, watchdog, batch) merge into
  one glowing report seal that opens into a public proof page.
- **Typography:** system-ui bold; ui-monospace for paths, prices, hashes and the
  badge text `Verified by SatFetch L402 — Score 9/10`.

---

## 3. Shot List (20.0 s master, 16:9)

| Time | Beat | Picture | On-screen text | Audio / SFX |
| --- | --- | --- | --- | --- |
| 0.0–4.0 | One-call pipelines | Three separate tool cards (`DNS/TLS`, `Site Report`, `Screenshot`) spiral inward to one node: `POST /v1/pipeline`. A second card slides under it: `research_brief`. Price chips flip in: `75 sats` and `110 sats`. | `POST /v1/pipeline` · `domain_deep_dive 75 sats` · `research_brief 110 sats` | Three rising ticks merging into one chord; VO: "Why make five calls? Pipelines do the whole job in one paid request." |
| 4.0–8.0 | Research brief | The `research_brief` card opens: `web-search` returns 3 sources; each source card turns into clean Markdown with a cyan `content_sha256` chip and `X-Content-Trust: untrusted` tag. A dossier outline builds. | `web-search → 3 sources` · `content_sha256 per source` | Typing; three soft page turns; VO: "Search, fetch and verify every source in one call." |
| 8.0–12.0 | Watchdogs | Midnight split: a watchdog radar sweeps every 6 hours across a small site list. Rings pulse emerald for `200 OK`, amber for `content changed`, and red-amber for `TLS expires < 14 days`. Price chips: `50 sats / 7 days`, `150 sats / 30 days`; badge `max 250 active watches`. A notification bell lights (Nostr DM or validated webhook). | `POST /v1/watch · 50 / 7d · 150 / 30d` · `every 6h` · `TLS < 14d alert` | Heartbeat pulse; alert ping; VO: "Watchdogs check status, content changes and certificate expiry around the clock." |
| 12.0–16.0 | Batch Markdown + proof report | Five URL cards fan into `POST /v1/batch-markdown · 40 sats`, expanding in parallel into Markdown panes with hashes (`0 sats if all URLs fail`). The panes fold into a pearl proof page: **Verified by SatFetch L402 — Score 9/10**, `content_sha256`, `fetched_at_utc`, and a Cobalt button **Scan your own website in 10 seconds (15 sats)**. | `POST /v1/batch-markdown · 40 sats` · `GET /report/{report_id}` · `7-day proof` | Parallel swishes; seal stamp; confident chime; VO: "Batch up to five URLs, then share a verified proof report anyone can read." |
| 16.0–20.0 | End card + CTA | Brand mark on midnight; three chips: `Pipelines`, `Watchdogs`, `Proof reports`. Public Beta v1.2.2 pill. Buttons: `Open /app` · `Try free sample` · `Read the docs`. | `SatFetch v1.2.2` · `Only HTTP 200 settles` · `Pay-per-call · L402 + x402` | Resolve chord; VO: "SatFetch. One call, always watching, proof you can share." |

---

## 4. Voiceover Script (20 s, ~52 words)

> Why make five calls? Pipelines do the whole job in one paid request.
> Search, fetch and verify every source in one call.
> Watchdogs check status, content changes and certificate expiry around the clock.
> Batch up to five URLs, then share a verified proof report anyone can read.
> SatFetch. One call, always watching, proof you can share.

---

## 5. 9:16 Vertical Cut (20 s)

- 0–4 s: three cards stack vertically and collapse into one pipeline node; prices
  appear as chips under it.
- 4–8 s: three source rows drop in, each with a cyan hash chip.
- 8–12 s: stack to a single watchdog radar centered; alert bell top-right.
- 12–16 s: five URL chips fan; fold into vertical proof card with badge and
  full-width CTA.
- 16–20 s: brand + Public Beta pill + CTA; captions above bottom 22%.

## 6. 1:1 Square Cut (20 s)

- Central ring cycles through Pipeline → Watchdog → Batch → Proof every 3.5 s;
  each phase shows one crisp stat chip; end card centered with CTA and Public
  Beta pill.

---

## 7. Music & Sound

- Driving-but-clean tech groove, 106 BPM; add a pulse layer at 8 s for the
  watchdog heartbeat; layered swishes at 12 s; seal stamp at 14.6 s; resolve at
  18.2 s.
- Mix −16 LUFS web; VO at −14 LUFS short-term; no siren-like alerts (single soft
  ping only).

## 8. Accessibility & Compliance

- Burned-in captions + SRT/VTT; all prices and limits shown as text, not only
  badges. Alert icons paired with words (`content changed`, `TLS expiring`).
- Public reports are read-only, 7-day expiry, max 2,000 stored reports, strict
  CSP with escaped content. Watchdogs accept public `https://` URLs only and
  notify via Nostr DM or an SSRF-validated webhook.
- Pipelines have zero free calls: HTTP 402 from the first call; settlement is
  atomic after success. Batch Markdown returns 0 sats when all URLs fail.
- Exact prices: pipeline `domain_deep_dive` 75 sats, `research_brief` 110 sats;
  watch 50 sats/7 days or 150 sats/30 days; batch-markdown 40 sats up to 5 URLs;
  proof report via `POST /v1/report/share` or `share: true`, page at
  `GET /report/{report_id}`.

## 9. Deliverables

16:9 master 3840×2160 + 1080p H.264; 9:16 1080×1920; 1:1 1080×1080; SRT/VTT;
1920×1080 poster PNG (three workflow rings around the proof seal on midnight);
8 s silent loop for the `/app` Pipelines tab; optional 12 s cutdown for social
ads using beats 0–4 and 12–20 only.

## 10. Production Notes

- **Beat packing:** This 20-second film carries four features. Keep the VO at
  ~52 words and let on-screen labels carry exact prices and limits; never add
  more than three floating cards per beat.
- **Watchdog alert accuracy:** Show text labels alongside alert colors:
  `200 OK`, `content changed`, `TLS expires < 14 days`. Do not show a siren or
  flashing red frame; use one soft amber bell pulse.
- **Batch behavior:** Show the parallel five-URL fan clearly; include the note
  `0 sats if all URLs fail` in small text under the price chip. `X-Content-Trust:
  untrusted` stays visible on the dossier rows.
- **Proof report frame:** Render the public page on Pearl-Slate `#F1F5F9` with
  the badge text `Verified by SatFetch L402 — Score 9/10`, `content_sha256`,
  `fetched_at_utc` and CTA **Scan your own website in 10 seconds (15 sats)**.
- **Lower third (first 6 s, 16:9 only):** `Pipelines · Watchdogs · Batch · Proof reports`
  in ui-monospace on a midnight pill.
- **Claims to keep accurate:** Pipelines have 0 free calls and atomic
  settlement after success; watchdogs check every 6 hours with max 250 active
  globally and accept only public HTTPS URLs; proof reports expire after 7 days
  and store at most 2,000 reports; batch covers up to 5 URLs for 40 sats.
- **Crop checks:** In 9:16, cap the batch fan to five vertical chips; in 1:1,
  cycle phases on the central ring and keep CTA within the safe square.
- **QA pass:** Captions synced, −16 LUFS mix, no flash above 3 Hz, every price
  matches the live catalog, and end card shows Public Beta (v1.2.2).
