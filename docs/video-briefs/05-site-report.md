# SatFetch — 20s Product Film Brief: All-in-1 Site Report

**File:** `05-site-report.md`
**Feature:** Full site audit in one call (`POST /v1/site-report`, 50 sats)
**Length:** 20.0 seconds (5 beats × 4 s, mirrored by `/tools/js-web-scraper`
sibling animations and the `/` hero walkthrough)
**Landing page:** `/tools` family + `/app` Site Audit tab

---

## 1. Objective

Position Site Report as the flagship bundle: DNS/TLS audit, metadata, clean
Markdown, security headers and link overview in one 50-sat call, with a score, a
summary and `content_sha256` provenance. Then show the 1-call pipeline upsell
(`domain_deep_dive`, 75 sats) and the public proof report.

**Tagline:** "One call. The whole website. 50 sats."

**CTA:** "Run a Site Report — 50 sats" → `/app` Site Audit tab. Secondary:
`POST /v1/pipeline` with `{"mode":"domain_deep_dive","domain":"example.com"}`.

---

## 2. Visual System

- **Hero:** Midnight-Slate `#0B1120`; a wireframe globe made of cyan `#38BDF8`
  meridians resolves into a single dashboard card.
- **Bundle color coding:** five modules in amber `#F59E0B`, emerald `#10B981`,
  cyan `#38BDF8`, and white on slate; never more than three accent colors on
  screen at once.
- **Workspace:** Pearl-Slate `#F1F5F9` report sheet, white `#FFFFFF` cards,
  `#CBD5E1` dividers, ink `#0F172A`, Cobalt `#2563EB` primary buttons.
- **Motif:** five floating feature tiles orbit a central URL chip, then collapse
  into one amber-bordered "report" card stamped with a score badge.

---

## 3. Shot List (20.0 s master, 16:9)

| Time | Beat | Picture | On-screen text | Audio / SFX |
| --- | --- | --- | --- | --- |
| 0.0–4.0 | The stack problem | Five separate tool windows pop up around a browser: DNS checker, meta inspector, Markdown reader, header scanner, link checker. Each asks for a separate call. | `Five tools. Five bills. One website.` | Five overlapping notification pings; VO: "Auditing one site shouldn't take five calls." |
| 4.0–8.0 | One call collapses the stack | A cyan URL chip `https://example.com` drops into `POST /v1/site-report`. The five windows collapse into one amber-bordered card. Price pill: `50 sats`. | `POST /v1/site-report` · `50 sats` · `One call` | Pings stop; clean whoosh; VO: "One call to SatFetch runs the whole audit." |
| 8.0–12.0 | Five modules at work | The report card flips open into five rows, lighting in sequence: `DNS/TLS`, `Metadata`, `Clean Markdown`, `Security headers`, `Links`. Each row shows a status chip (✅ or ⚠) with original placeholder data. | `DNS/TLS · Metadata · Markdown · Headers · Links` | Five ascending ticks; VO: "DNS and TLS, metadata, clean Markdown, security headers and links." |
| 12.0–16.0 | Score + proof | A circular gauge fills to `9/10` in emerald; summary text types in; `content_sha256` ribbon prints; a **Verified by SatFetch L402** badge locks in. | `Score 9/10` · `content_sha256` · `Verified by SatFetch L402` | Gauge sweep; seal stamp; chime; VO: "You get a score, a summary and a hash of the exact source." |
| 16.0–20.0 | Pipeline + CTA | Split flash: `POST /v1/pipeline · domain_deep_dive · 75 sats` adds a full-page screenshot proof hash to the bundle. End card with Public Beta v1.2.2 pill and Cobalt CTA **Run a Site Report — 50 sats**. | `Deep dive pipeline · 75 sats` · `Scan your own website in 10 seconds` | Layered confirm chord; VO: "Or go deeper with a one-call pipeline. Fifty sats, only on success." |

---

## 4. Voiceover Script (20 s, ~49 words)

> Auditing one site shouldn't take five calls.
> One call to SatFetch runs the whole audit.
> DNS and TLS, metadata, clean Markdown, security headers and links.
> You get a score, a summary and a hash of the exact source.
> Or go deeper with a one-call pipeline. Fifty sats, only on success.

---

## 5. 9:16 Vertical Cut (20 s)

- 0–4 s: stacked mini-windows scroll upward; hook: **"Five tools. One site."**
- 4–8 s: URL chip drops into request card; windows collapse.
- 8–13 s: five report rows build vertically; chips align right.
- 13–17 s: score gauge fills; hash ribbon and badge appear.
- 17–20 s: end CTA full width + Public Beta pill; captions above bottom 22%.

## 6. 1:1 Square Cut (20 s)

- Report card centered; five tiles orbit it at 8–12 s; gauge sits inside the card
  at 13 s; CTA button drops in at 17 s. Brand mark top-left.

---

## 7. Music & Sound

- Confident, tidy tech groove, 102 BPM. Five soft ticks at 9–11.5 s aligned to
  the module rows; gauge whoosh at 12.6 s; seal stamp at 14.4 s; clean chord at
  18 s.
- Mix −16 LUFS web; VO clear, no clipping.

## 8. Accessibility & Compliance

- Captions burned in + SRT/VTT; status shown with icon and word (`pass` /
  `warning`), never color alone.
- Score always written as `X/10`. Use placeholder domains/data; do not depict a
  real brand as failing.
- Exact endpoints/prices: `POST /v1/site-report` 50 sats; `POST /v1/pipeline`
  (`domain_deep_dive` 75 sats, `research_brief` 110 sats); free sample at
  `GET /v1/try/site-report`; public proof via `POST /v1/report/share` or
  `share: true`.
- Claims stay within product facts: HTTP 200 settles; failures cost 0 sats.

## 9. Deliverables

16:9 master 3840×2160 + 1080p H.264; 9:16 1080×1920; 1:1 1080×1080; SRT/VTT;
1920×1080 poster PNG (report card with 9/10 gauge on midnight); 8 s silent loop
for the `/app` Site Audit tab header.

## 10. Production Notes

- **Report mock data:** Use an original report sheet with placeholder rows
  (`DNS records: 6`, `TLS days remaining: 74`, `Security headers: 4/5`). Never
  attach real audit findings to a real domain.
- **Module sequence timing:** Light the five rows at 0.4 s intervals starting
  at 8.2 s; keep each row's status chip text explicit (`pass` or `warning`)
  next to the icon so color-blind viewers get the same information.
- **Score lockup:** `Score 9/10` in emerald text; pair with a check icon and
  the summary line `Two low-severity findings`. Use the score gauge only as
  reinforcement, not the sole carrier of meaning.
- **Pipeline flash (16–20 s):** Show `domain_deep_dive` as the 75-sat upgrade
  with the added `screenshot proof hash` chip. Keep `research_brief` (110 sats)
  in the written description rather than crowding the 4-second end beat.
- **Lower third (first 6 s, 16:9 only):** `All-in-1 Site Report · POST /v1/site-report · 50 sats`
  in ui-monospace on a midnight pill.
- **Proof badge:** Render `Verified by SatFetch L402 — Score 9/10` exactly as
  written; link visually to the proof-page concept at `GET /report/{report_id}`.
- **Crop checks:** In 9:16 stack the five report rows as full-width pills; in
  1:1 keep the gauge centered and CTA within the safe square.
- **QA pass:** Captions synced, mix at −16 LUFS, no flash above 3 Hz, sample
  data obviously fictional, and end card shows Public Beta (v1.2.2).
