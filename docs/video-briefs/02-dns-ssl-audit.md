# SatFetch — 20s Product Film Brief: DNS & SSL Audit

**File:** `02-dns-ssl-audit.md`
**Feature:** Domain security report (`POST /v1/dns-ssl-audit`, 15 sats)
**Length:** 20.0 seconds (5 beats × 4 s, mirrored by `/tools/dns-ssl-checker`)
**Landing page:** `/tools/dns-ssl-checker`

---

## 1. Objective

Show how one 15-sat call turns a bare domain into a scored, machine-readable
security report: DNS records, SPF, DMARC, TLS certificate facts, findings and a
0–100 score. Emphasize speed, clarity and the viral proof report.

**Tagline:** "Type a domain. Get the security report. 15 sats."

**CTA:** "Scan your own website in 10 seconds (15 sats)" → `/app` report tab.
Secondary: `POST /v1/report/share` publishes a read-only proof page valid for 7
days.

---

## 2. Visual System

- **Hero:** Midnight-Slate `#0B1120` with a faint cyan `#38BDF8` DNS constellation.
- **Score moment:** Emerald `#10B981` ring fills to `9/10`; amber `#F59E0B` marks
  the 15-sat price and any warning findings.
- **Workspace:** Pearl-Slate `#F1F5F9` report card, white surface `#FFFFFF`,
  1 px `#CBD5E1` border, ink `#0F172A` text, Electric Cobalt `#2563EB` CTA.
- **Motif:** five DNS/TLS packets orbit a domain name, then snap into a clean
  report gauge like a speedometer settling.

---

## 3. Shot List (20.0 s master, 16:9)

| Time | Beat | Picture | On-screen text | Audio / SFX |
| --- | --- | --- | --- | --- |
| 0.0–4.0 | The question | Midnight backdrop. A glowing domain token `example.com` sits in the center. Four faint labels hover: `SPF?`, `DMARC?`, `TLS?`, `Score?`. | `Is your domain safe for agents to trust?` | Soft tick-tock pulse; VO: "What does your domain really say about you?" |
| 4.0–8.0 | One call, 15 sats | Terminal card types `POST /v1/dns-ssl-audit` with `{"domain":"example.com"}`. Amber price pill `15 sats` slides in; a shield scans the domain (SSRF-safe, no account). | `POST /v1/dns-ssl-audit` · `15 sats` · `Zero accounts` | Keyboard clicks; scanner sweep; VO: "One call to SatFetch. Fifteen sats. No account." |
| 8.0–12.0 | DNS + mail auth | Cyan packets fan out and resolve into rows: `A`, `AAAA`, `MX`, `TXT`, `SPF -all ✓`, `DMARC p=reject ✓`. Each row locks in with an emerald check or amber flag. | `A · AAAA · MX · TXT` · `SPF` · `DMARC` | Rising arpeggio per resolved record; VO: "DNS, SPF and DMARC checked in one pass." |
| 12.0–16.0 | TLS + score | A padlock handshake animation on port 443 shows certificate issuer, expiry and hostname match. The gauge sweeps to `9/10` in emerald; a findings card slides in. | `TLS verified` · `Score 9/10` · `Findings + fixes` | Lock click; gauge sweep whoosh; chime; VO: "TLS inspected, findings ranked, and a score out of ten." |
| 16.0–20.0 | Proof report + CTA | A public proof page slides in: badge **Verified by SatFetch L402**, `content_sha256`, timestamp, and a big Cobalt button **Scan your own website in 10 seconds (15 sats)**. End with Public Beta v1.2.1 pill. | `Verified by SatFetch L402` · `GET /report/{id}` · CTA | Confirmation chord; VO: "Share the proof. Or scan your own site in ten seconds." |

---

## 4. Voiceover Script (20 s, ~48 words)

> What does your domain really say about you?
> One call to SatFetch. Fifteen sats. No account.
> DNS, SPF and DMARC checked in one pass.
> TLS inspected, findings ranked, and a score out of ten.
> Share the proof. Or scan your own site in ten seconds.

---

## 5. 9:16 Vertical Cut (20 s)

- 0–4 s: domain token centered; hook text: **"Your domain has a score."**
- 4–8 s: request + `15 sats` pill stacked.
- 8–13 s: records list builds top-to-bottom, large type; SPF/DMARC checks.
- 13–17 s: TLS padlock + score gauge `9/10` fills the screen.
- 17–20 s: proof-badge card and full-width CTA: **Scan your website — 15 sats**.
- Keep captions above bottom 22%; use 40 px minimum text.

## 6. 1:1 Square Cut (20 s)

- Center report gauge; records orbit it. At 16 s the report card morphs into the
  share badge and CTA button centered in the square.

---

## 7. Music & Sound

- Clean, investigative pulse, 96 BPM, plucked synth + soft sub. Each resolved DNS
  record adds a note; gauge sweep uses a filtered whoosh; final chord warm major.
- Target mix −16 LUFS web; VO clear at −14 LUFS short-term.

## 8. Accessibility & Compliance

- Captions burned in + SRT/VTT. Show both icon and label for pass/fail (`✓ valid`,
  `! warning`), never color alone.
- Score always displayed as `X/10` text, not only a gauge.
- System fonts only; no external trackers/CDNs; no real third-party domain
  presented as failing.
- Exact endpoint/price: `POST /v1/dns-ssl-audit`, 15 sats; `GET /v1/try/dns-ssl-audit`
  is the free cached sample; `POST /v1/report/share` or `share: true` creates the
  public report.

## 9. Deliverables

16:9 master 3840×2160 + 1080p H.264; 9:16 1080×1920; 1:1 1080×1080; SRT/VTT;
1920×1080 poster PNG (score gauge on midnight); 6 s silent bumper for the
`/report/{id}` embed.

## 10. Production Notes

- **Data accuracy:** Only display placeholder domains (`example.com`) or
  fictional labels. Never show a real third-party domain as failing. Score text
  must read `9/10` and any sample findings must be clearly illustrative.
- **DNS animation:** Use five fixed packets labeled `A`, `AAAA`, `MX`, `TXT`,
  `SPF` and one TLS row; keep packet paths simple, no busy particle storms.
- **Score gauge:** Sweep from `0/10` to `9/10` over 1.4 s with an emerald arc
  `#10B981` on a `#1E293B` track; always pair with numeric text.
- **Lower third (first 6 s, 16:9 only):** `DNS & SSL Audit · POST /v1/dns-ssl-audit · 15 sats`
  in ui-monospace on a midnight pill.
- **Proof-report end frame:** Show the badge text `Verified by SatFetch L402 —
  Score 9/10` plus `content_sha256` and `fetched_at_utc` labels; the public page
  is read-only, valid 7 days, and escaped under a strict CSP.
- **CTA button:** Must read exactly **Scan your own website in 10 seconds (15
  sats)** and point conceptually to `/app`; do not add a fake URL that disagrees
  with `API_BASE`.
- **Localization:** Keep English VO; leave room for subtitles and avoid text
  baked into animated assets except the burned-in captions.
- **QA pass:** Check caption sync at all five beats, verify the emerald and
  amber accents are distinguishable in grayscale by icon + label, and confirm
  loudness at −16 LUFS.
