# SatFetch — 20s Product Film Brief: Screenshot / PDF

**File:** `04-screenshot-pdf.md`
**Feature:** Sandboxed full-page PNG or PDF capture (`POST /v1/screenshot-pdf`, 50 sats)
**Length:** 20.0 seconds (5 beats × 4 s, mirrored by `/tools/anonymous-screenshot`)
**Landing page:** `/tools/anonymous-screenshot`

---

## 1. Objective

Prove that SatFetch can capture a public page as a pixel-perfect PNG or PDF from
an isolated Chromium island, without exposing the caller's IP or identity, with a
SHA-256 proof and hard caps (4 MB output, 8000 px height, 15 s timeout).

**Tagline:** "Full-page proof. Your IP stays hidden. 50 sats."

**CTA:** "Capture a page for 50 sats" → `/app` Screenshot tab. Secondary: cached
sample at `GET /v1/try/screenshot-pdf`.

---

## 2. Visual System

- **Hero:** Midnight-Slate `#0B1120` with a vertical "camera viewfinder" frame in
  cyan `#38BDF8`; emerald `#10B981` shutter flash is subtle and single-frame.
- **Privacy motif:** a caller silhouette on the far left stays in shadow while
  requests leave from a SatFetch egress node; a cyan shield locks the private
  network paths shut.
- **Price accent:** amber `#F59E0B` `50 sats` pill.
- **Output reveal:** Pearl-Slate `#F1F5F9` workspace card with white paper-style
  PNG/PDF preview, 1 px `#CBD5E1` border, Cobalt `#2563EB` download button.
- **Typography:** system-ui bold headlines; ui-monospace for the endpoint, size
  caps and hash; no external fonts.

---

## 3. Shot List (20.0 s master, 16:9)

| Time | Beat | Picture | On-screen text | Audio / SFX |
| --- | --- | --- | --- | --- |
| 0.0–4.0 | The ask | A long landing page scrolls at high speed on midnight, motion-blurred. A viewfinder frame snaps around it. | `Need proof of what a page really looks like?` | Quick scroll whoosh; camera focus beep; VO: "You need proof of what a page really looks like." |
| 4.0–8.0 | One call, 50 sats | Terminal card: `POST /v1/screenshot-pdf` with `{"url":"https://example.com","format":"png","full_page":true}`. Amber pill `50 sats`. A shield icon blocks private IPs; label `Public HTTPS only`. | `POST /v1/screenshot-pdf` · `50 sats` · `Public HTTPS only` | Typing; shield lock; VO: "One call to SatFetch. Fifty sats. Public pages only." |
| 8.0–12.0 | Isolated Chromium | The viewfinder enters a glowing sandbox cube. A fresh browser context spins up; network requests are filtered through a single validating egress lane. Counters show `15s timeout` and `8000 px max`. | `Isolated Chromium` · `Fresh context` · `Caps: 4 MB · 8000 px · 15 s` | Servo whirr; filtered packet ticks; VO: "Chromium runs in an isolated sandbox with hard size and time limits." |
| 12.0–16.0 | Capture + proof | Shutter pulses emerald. A full-page PNG rolls out into the pearl workspace, then switches to a PDF preview. A cyan hash ribbon prints `content_sha256` and `fetched_at_utc`. | `PNG or PDF` · `SHA-256 proof` · `X-Content-Trust: untrusted` | Shutter click; paper roll; chime; VO: "Get a PNG or PDF, with a SHA-256 proof of the exact bytes." |
| 16.0–20.0 | Fair billing + CTA | End card: brand mark, `50 sats`, `Failed captures cost 0 sats`, Public Beta v1.2.0 pill, buttons `Open /app` / `View docs`. | `Screenshot / PDF · 50 sats` · `Only HTTP 200 settles` | Resolve chord; VO: "Screenshot or PDF. Fifty sats, only when it works." |

---

## 4. Voiceover Script (20 s, ~50 words)

> You need proof of what a page really looks like.
> One call to SatFetch. Fifty sats. Public pages only.
> Chromium runs in an isolated sandbox with hard size and time limits.
> Get a PNG or PDF, with a SHA-256 proof of the exact bytes.
> Screenshot or PDF. Fifty sats, only when it works.

---

## 5. 9:16 Vertical Cut (20 s)

- 0–4 s: vertical page scroll inside a tall viewfinder; hook text at top.
- 4–8 s: request card and `50 sats` pill.
- 8–13 s: Chromium sandbox cube with cap chips stacked vertically.
- 13–17 s: PNG rolls down, flips to PDF; hash ribbon appears.
- 17–20 s: end card with CTA button full width; Public Beta pill above brand.
- Captions above bottom 22%; frame the viewfinder in the central 80%.

## 6. 1:1 Square Cut (20 s)

- Viewfinder centered; sandbox cube expands from its center at 9 s; output card
  slides over it at 13 s. End card square-safe with brand top-left.

---

## 7. Music & Sound

- Cinematic tech pulse, 100 BPM; subtle sub kick enters at 8 s; clean shutter
  click at 12.5 s; paper roll at 14 s; resolving chord at 18 s.
- Mix −16 LUFS web; VO at −14 LUFS short-term; no harsh shutter repeat (single
  click only, accessibility-safe).

## 8. Accessibility & Compliance

- Burned-in captions + SRT/VTT. Shutter flash is one gentle emerald glow, no
  rapid flashing. All caps stated as text.
- Do not imply bypassing logins or paywalls; show only public HTTPS URLs.
- Mention isolated sandbox, fresh context, SSRF validation, and untrusted output
  framing where copy has room.
- Exact endpoint/price: `POST /v1/screenshot-pdf`, 50 sats; options `format:
  "png" | "pdf"`, `full_page: true | false`; free cached sample at
  `GET /v1/try/screenshot-pdf`.

## 9. Deliverables

16:9 master 3840×2160 + 1080p H.264; 9:16 1080×1920; 1:1 1080×1080; SRT/VTT;
1920×1080 poster PNG (full-page roll inside midnight viewfinder); 6 s silent
viewfinder loop for the tool landing page.

## 10. Production Notes

- **Placeholder page:** Build an original long-scroll landing page for the
  shoot. Do not show real third-party websites or identifiable personal data.
- **Caps legibility:** Show `4 MB max output`, `8000 px max height` and
  `15 s render timeout` as three compact chips under the sandbox cube. They
  must also appear in the voiceover-adjacent captions or on-screen lower third
  so muted viewers get the limits.
- **Shutter flash:** One emerald glow frame only, 80 ms max, with no white
  full-frame flash. Provide a reduced-motion social cut with hard cuts.
- **Lower third (first 6 s, 16:9 only):** `Screenshot / PDF · POST /v1/screenshot-pdf · 50 sats`
  in ui-monospace on a midnight pill.
- **Privacy claim accuracy:** Say the caller's IP is not exposed to the target
  site; do not claim "fully anonymous internet". Avoid implying access to
  private or logged-in pages.
- **Output framing:** Mention `X-Content-Trust: untrusted` in small monospace
  where it fits, especially in the workspace output card.
- **Crop checks:** Keep viewfinder and cap chips inside central 80% for 9:16
  and 1:1; ensure the PNG/PDF toggle chip is readable at mobile size.
- **QA pass:** Captions synced, −16 LUFS mix, no repeated shutter clicks, no
  third-party logos, and the end card shows the Public Beta (v1.2.0) pill.
