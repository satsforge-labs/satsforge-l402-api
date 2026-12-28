# SatFetch — 20s Product Film Brief: Render & Extract

**File:** `01-render-extract.md`
**Feature:** JavaScript rendering + clean Markdown (`POST /v1/render-extract`, 35 sats)
**Length:** 20.0 seconds (5 beats × 4 s, mirrored by the `/tools/js-web-scraper`
on-page 20-second walkthrough)
**Landing page:** `/tools/js-web-scraper`

---

## 1. Objective

Make one thing unforgettable: a JavaScript-heavy page that looks empty to a plain
HTTP client becomes clean, LLM-ready Markdown and structured selector JSON in one
paid call. Always paid (no free tier), 35 sats, only HTTP 200 settles.

**Tagline:** "Empty HTML in. Clean Markdown out. 35 sats."

**CTA:** Open `/app` → Reader tab, or run `curl` against `/v1/render-extract`.
Secondary CTA: `GET /v1/try/render-extract` shows a cached real sample with 0 sats.

---

## 2. Visual System

- **Hero frames:** Midnight-Slate `#0B1120` → `#111827` gradient.
- **Workspace reveal:** Pearl-Slate `#F1F5F9`, white card `#FFFFFF`, 1 px border
  `#CBD5E1`, ink text `#0F172A`.
- **Accents:** Amber `#F59E0B` = the 35-sat price and payment; Emerald `#10B981`
  = `200 OK` and extracted content; Cyan `#38BDF8` = DOM nodes becoming Markdown.
- **Typography:** system-ui bold for headlines, ui-monospace for URLs, JSON,
  price (`35 sats`) and the `X-L402-Receipt` chip.
- **Motif:** a browser window whose skeleton is grey until a cyan "render pulse"
  fills the DOM, then the same content folds into clean monospace Markdown.

---

## 3. Shot List (20.0 s master, 16:9)

| Time | Beat | Picture | On-screen text | Audio / SFX |
| --- | --- | --- | --- | --- |
| 0.0–4.0 | The empty page | A sleek browser mock on midnight shows an SPA skeleton: spinners and empty `<div id="root">`. A naive `curl` response flashes: `<div id="root"></div>` in grey. | `curl` sees: `<div id="root"></div>` | Soft empty-room hum; one low thud. VO: "A plain HTTP request sees an empty page." |
| 4.0–8.0 | The request | Terminal card slides in: `POST /v1/render-extract` with `{"url":"https://example.com/app","selectors":{"price":".price"}}`. Amber HTTP 402 tag snaps on: `35 sats`. A cyan DNS shield checks the URL. | `POST /v1/render-extract` · `35 sats` · `SSRF pinned` | Keystroke typing; crisp "lock" click; VO: "Send it to SatFetch. Thirty-five sats, no account." |
| 8.0–12.0 | Sandboxed Chromium renders | Camera pushes into a glowing emerald/cyan browser sandbox. Network graph pulses; a 6-second ring ticks down. The skeleton page hydrates into a full product page, headline and price `$29`. | `Sandboxed Chromium` · `Fresh context` · `6s cap` | Rising synth swell; page "fills in" with a clean shimmer; VO: "A fresh sandboxed browser renders the JavaScript and waits for the network." |
| 12.0–16.0 | Clean Markdown + selectors | The rendered page folds left-to-right into crisp Markdown lines. A JSON chip pops out: `"structured": {"price": "$29"}`. Cyan hash string `content_sha256` seals the output. | `Clean Markdown` · `{"price":"$29"}` · `X-Content-Trust: untrusted` | Paper-fold swish; confirmation chime; VO: "You get clean Markdown, metadata and the exact selectors you asked for." |
| 16.0–20.0 | Fair billing + CTA | Midnight end card: SatFetch mark, `HTTP 200` emerald check, `Failed renders: 0 sats`. Price badge `35 sats`. Buttons: `Open /app` · `Try a live sample` · `Read the docs`. | `Render & Extract · 35 sats` · `Only HTTP 200 settles` · `satfetch.dev-ready` | Music resolves on C major; VO: "Render and Extract. Pay only when it works." |

---

## 4. Voiceover Script (20 s, ~48 words)

> A plain HTTP request sees an empty page.
> Send it to SatFetch. Thirty-five sats, no account.
> A fresh sandboxed browser renders the JavaScript and waits for the network.
> You get clean Markdown, metadata and the exact selectors you asked for.
> Render and Extract. Pay only when it works.

---

## 5. 9:16 Vertical Cut (20 s)

- 0–4 s: top 40% shows skeleton browser; hook text at top: **"JS sites look empty
  to curl."**
- 4–9 s: terminal request stacked vertically; price pill `35 sats` pinned under
  it.
- 9–14 s: Chromium sandbox animation fills the middle; loader ring visible.
- 14–17 s: Markdown lines scroll upward; `{"price":"$29"}` chip pops.
- 17–20 s: end card stacked: **Render & Extract — 35 sats**, emerald `200 OK`,
  CTA arrow to `/app`. Captions kept above the bottom 22% safe zone.

## 6. 1:1 Square Cut (20 s)

- Split frame at 9–15 s: left = rendered page, right = Markdown; selector chip
  bridges both. End card centered with badge **Public Beta (v1.2.1)**.

---

## 7. Music & Sound

- Minimal tech-house pulse, 100 BPM, light arpeggio on the render beat.
- One lock click at 5.0 s, shimmer at 10.0 s, paper swish at 12.5 s, chime at
  15.0 s, chord resolve at 18.0 s.
- Mix: −16 LUFS web; duck music 6 dB under voiceover.

## 8. Accessibility & Compliance

- Burned-in captions (max 42 chars/line) + SRT/VTT sidecar. Emphasize `200 OK`
  and `35 sats` with text, not only color.
- Use only system fonts; no external asset calls; no third-party trademarks.
- Do not claim the renderer bypasses paywalls or logins. Mention SSRF protection
  and untrusted output framing if text expands.
- Prices and endpoint paths must match the live catalog: `POST /v1/render-extract`,
  35 sats, always paid.

## 9. Deliverables

16:9 3840×2160 master + 1080p H.264 web; 9:16 1080×1920; 1:1 1080×1080; SRT/VTT;
1920×1080 poster PNG (midnight skeleton + emerald render glow); 20 s silent loop
variant for landing-page hero use.

## 10. Production Notes

- **Screen recordings:** Use an original placeholder SPA built for the shoot (no
  third-party logos or trademarks). Blur any browser chrome bookmarks.
- **Terminal capture:** Record at 2× pixel density and scale down for crisp
  monospace edges. Keep cursor blink rate at 1 Hz; no rapid typing effects.
- **Lower third (first 6 s, 16:9 only):** `Render & Extract · POST /v1/render-extract · 35 sats`
  in ui-monospace on a translucent `#0B1120` pill with a 1 px `#CBD5E1` border.
- **Transition into end card:** Fold wipe from rendered page to Markdown using
  the same cubic-bezier curve as the on-page 20-second walkthrough so brand
  motion stays consistent between web and video.
- **Localization:** Keep VO English for v1.2.1; reserve 15% text expansion room
  for future subtitles. Do not bake essential info only into tiny corner text.
- **Brand guardrails:** Never say "free unlimited scraping", never imply the
  renderer bypasses authentication, and never show a real person's data.
- **Social crop checks:** Verify the price badge (`35 sats`) and the words
  `clean Markdown` stay inside the central 80% in 9:16 and 1:1 crops.
- **Asset handoff:** Upload master, cuts, captions, poster and a JSON metadata
  sheet (title, description, tags, URL built from `API_BASE`) to the shared
  drive. File names must include `v120` and the ratio.
- **QA pass:** Check audio loudness (−16 LUFS web), caption sync on all five
  beats, legibility of monospace at phone size, and that no frame flashes more
  than three times per second.
