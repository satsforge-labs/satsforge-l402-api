# SatFetch — 20s Product Film Brief: PDF to Markdown

**File:** `03-pdf-to-markdown.md`
**Feature:** Public PDF → clean Markdown with SHA-256 proof (`POST /v1/pdf-to-markdown`, 10 sats)
**Length:** 20.0 seconds (5 beats × 4 s, mirrored by `/tools/pdf-to-markdown`)
**Landing page:** `/tools/pdf-to-markdown`

---

## 1. Objective

Show a messy public PDF link becoming clean, LLM-ready Markdown in one call, with
a bounded, SSRF-safe fetch and a `content_sha256` proof. 10 sats per successful
call; failures cost 0 sats.

**Tagline:** "A PDF link in. Clean Markdown with proof out. 10 sats."

**CTA:** "Convert a PDF for 10 sats" → `/app` PDF tab. Secondary: free cached
sample at `GET /v1/try/pdf-to-markdown`.

---

## 2. Visual System

- **Hero:** Midnight-Slate `#0B1120` → `#111827`; paper sheets drift as thin
  white planes with cyan `#38BDF8` edges.
- **Payment accent:** Amber `#F59E0B` — the `10 sats` pill and a single
  progressing cost meter.
- **Success accent:** Emerald `#10B981` — `200 OK` and the verified hash seal.
- **Workspace:** Pearl-Slate `#F1F5F9` preview card showing Markdown in
  ui-monospace, white card, `#CBD5E1` border, Cobalt `#2563EB` download button.
- **Motif:** a PDF page skeleton folds and re-typesets itself into a clean
  Markdown outline, then gets a small amber/emerald hash wax seal.

---

## 3. Shot List (20.0 s master, 16:9)

| Time | Beat | Picture | On-screen text | Audio / SFX |
| --- | --- | --- | --- | --- |
| 0.0–4.0 | The PDF problem | A cluttered two-column PDF mock with charts, headers and footers floats on midnight. Agents can't read it; highlight boxes bounce across columns in the wrong order. | `Agents can't read your PDFs.` | Paper rustle; muffled confusion tone; VO: "PDFs are where agent workflows go to stall." |
| 4.0–8.0 | SSRF-safe fetch | Terminal card: `POST /v1/pdf-to-markdown` with `{"url":"https://example.com/report.pdf"}`. An amber safety rail checks the URL; a download meter fills with caps `5 MB` and `30 pages`. Price pill: `10 sats`. | `POST /v1/pdf-to-markdown` · `10 sats` · `≤ 5 MB · ≤ 30 pages` | Keystroke; scanner beep; VO: "Give SatFetch a public PDF link. Ten sats, no upload." |
| 8.0–12.0 | Bounded parsing | The PDF enters an isolated parser pod (cyan ring). A page counter ticks `1… 30` and stops cleanly. Headings, paragraphs and lists lift off the page as separate layers. | `Isolated parser` · `Caps enforced` · `No JavaScript` | Lock click; calm ticking; VO: "The parser checks the type and size, then extracts headings and text." |
| 12.0–16.0 | Clean Markdown + hash | Layers snap into Markdown lines. A JSON strip appears: `content_sha256: 3f9c…`, `fetched_at_utc`. Emerald `200 OK` sweep. | `Clean Markdown` · `content_sha256` · `HTTP 200` | Paper-fold swish; chime; VO: "Clean Markdown and a SHA-256 proof of the exact source." |
| 16.0–20.0 | Fair billing + CTA | End card: `10 sats` badge, `Failed conversions cost 0 sats`, Public Beta v1.2.0 pill, buttons `Open /app` and `Try free sample`. | `PDF to Markdown · 10 sats` · `Only HTTP 200 settles` | Resolve chord; VO: "PDF to Markdown. Ten sats, only when it works." |

---

## 4. Voiceover Script (20 s, ~46 words)

> PDFs are where agent workflows go to stall.
> Give SatFetch a public PDF link. Ten sats, no upload.
> The parser checks the type and size, then extracts headings and text.
> Clean Markdown and a SHA-256 proof of the exact source.
> PDF to Markdown. Ten sats, only when it works.

---

## 5. 9:16 Vertical Cut (20 s)

- 0–4 s: PDF stack fills top half; hook text **"Agents can't read PDFs."**
- 4–8 s: request card + `10 sats` price pill.
- 8–13 s: page counter `1…30` and layers separating vertically.
- 13–17 s: Markdown preview scrolls; `content_sha256` chip pinned.
- 17–20 s: CTA stack with `Open /app` primary and `Try free sample` ghost.
- Keep captions above bottom 22%; all text ≥ 40 px at 1080×1920.

## 6. 1:1 Square Cut (20 s)

- Center the folding page; request card enters from top-left, hash seal stamps
  bottom-right. End card with CTA centered and brand mark top-left.

---

## 7. Music & Sound

- Gentle, focused pulse, 90 BPM, piano-like plucks with soft pad. Paper swish at
  12 s, seal stamp at 14.5 s, warm resolve at 18 s.
- Mix −16 LUFS web; no harsh high frequencies under VO.

## 8. Accessibility & Compliance

- Burned-in captions + SRT/VTT; captions state `200 OK` and `10 sats` as text.
- Avoid showing real copyrighted documents; use original placeholder PDF art.
- State limits truthfully: up to 5 MB and 30 pages, public URLs only, standard
  ports, SSRF protection; PDFs are parsed with pure Python in an isolated pool.
- Exact endpoint/price: `POST /v1/pdf-to-markdown`, 10 sats; free sample at
  `GET /v1/try/pdf-to-markdown`; output fields include `source_url`, `final_url`,
  `fetched_at_utc`, `content_sha256`, `page_count`, `markdown`.

## 9. Deliverables

16:9 master 3840×2160 + 1080p H.264; 9:16 1080×1920; 1:1 1080×1080; SRT/VTT;
1920×1080 poster PNG (folding PDF on midnight with amber hash seal); 5 s silent
loop for the `/tools/pdf-to-markdown` hero.

## 10. Production Notes

- **Document art:** Create an original, unbranded 4-page placeholder PDF with
  lorem-style headings, one table and one chart. Do not use real contracts,
  invoices, IDs or third-party documents.
- **Caps animation:** Show `≤ 5 MB` and `≤ 30 pages` as persistent small labels
  during beats 2 and 3; pair with a short `15 s fetch timeout` note in the
  lower third for technical accuracy without cluttering the frame.
- **Hash seal:** Render `content_sha256` as a shortened monospace ribbon
  (`content_sha256: 3f9c…`) plus the full-width progress wipe; never fake a
  "blockchain" claim — it is a SHA-256 content hash of the source bytes.
- **Lower third (first 6 s, 16:9 only):** `PDF to Markdown · POST /v1/pdf-to-markdown · 10 sats`
  in ui-monospace on a midnight pill.
- **Software claim discipline:** Say "pure Python parser in an isolated worker"
  only if the VO has room; otherwise keep visual label `Isolated parser`.
  Do not claim OCR for scanned PDFs.
- **Brand guardrails:** No "free PDF converter" framing; the free cached sample
  is `GET /v1/try/pdf-to-markdown`, and paid calls cost 10 sats only on HTTP 200.
- **Crop checks:** Keep the folding page and price pill inside central 80% for
  9:16 and 1:1. Check that the caption block never covers the hash seal.
- **QA pass:** Confirm captions, loudness −16 LUFS, no flash above 3 Hz, and
  that the poster thumbnail shows the amber `10 sats` pill clearly at 320 px wide.
