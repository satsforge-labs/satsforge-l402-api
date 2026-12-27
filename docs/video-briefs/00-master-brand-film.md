# SatFetch — Master Brand Film Brief

**File:** `00-master-brand-film.md`
**Campaign:** SatFetch v1.2.0 — Public Beta launch
**Film title:** "THE INTERNET WASN'T BUILT FOR AI"
**Length:** 60–90 seconds (hero cut 75 s; short cut 45 s; teaser 15 s)
**Owner:** SatFetch Labs — Brand & Product Marketing

---

## 1. Creative North Star

The internet was built for people clicking with a mouse. Agents do not click. They
request, pay, read, verify and move on. SatFetch is the pay-per-call web tools and
agent infrastructure layer built for that world: Bitcoin Lightning (L402) and
x402 (USDC on Base), zero accounts, zero API keys, zero subscriptions, and
machine-verifiable proof on every paid call.

**One-line concept:** A cinematic split between the "old internet" (cluttered,
gated, human-only) and the "agent internet" (clean, metered, instant, sovereign).

**Mood:** Stripe precision meets Linear clarity, with Bitcoin-amber energy.
Confident, calm, technical, optimistic. No hype, no fear-mongering, no
"AI replacing humans" imagery.

**Public Beta honesty:** The film ends with a clear, proud Public Beta badge for
v1.2.0 and invites feedback, bug reports and security disclosures.

---

## 2. Audience & Message

**Primary:** AI engineers, agent builders, indie developers and automation
operators who need reliable web tools for autonomous systems.
**Secondary:** Technical founders and open-source maintainers evaluating
infrastructure for agents.

**Key messages (in priority order):**
1. The web was not built for AI — SatFetch is.
2. Pay per successful call in sats (or USDC on Base via x402), not per seat.
3. Failed calls cost 0 sats. Only HTTP 200 settles (Fair Billing).
4. One call can replace a stack: 1-call pipelines, watchdogs, batch Markdown,
   shareable proof reports.
5. Start in 30 seconds: MCP over HTTP or `uvx satsforge-mcp`, or plain curl.

---

## 3. Visual Language

### 3.1 Palette (exact hex values)

| Role | Color | Hex |
| --- | --- | --- |
| Midnight hero base | Deep Midnight-Slate | `#0B1120` |
| Midnight hero gradient | Slate-900 | `#111827` |
| Bitcoin-amber primary | Lightning Amber | `#F59E0B` |
| Live emerald accent | Emerald | `#10B981` |
| Data / network cyan accent | Sky Cyan | `#38BDF8` |
| Workspace background | Pearl Slate | `#F1F5F9` |
| Workspace cards | Pure White | `#FFFFFF` |
| Workspace borders | Slate-300 | `#CBD5E1` |
| Workspace text | Ink Slate | `#0F172A` |
| Electric Cobalt CTA | Cobalt | `#2563EB` |

**Color discipline:** Midnight-Slate and Pearl-Slate never mix inside one frame
without a deliberate wipe transition. Amber marks payments and value. Emerald
marks success / HTTP 200. Cyan marks data in motion (requests, markdown, hashes).
Cobalt is reserved for workspace call-to-action buttons.

### 3.2 Typography (system fonts only — no licensed or external fonts)

- **Display / Headlines:** `system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`, weight 800, tight tracking (−0.03em).
- **Body / Voiceover captions:** same stack, weight 500, generous 1.5 line height.
- **Code / Terminal / Hashes:** `ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace`, weight 600.
- All motion-graphics text must remain legible at 9:16 mobile size (minimum 36 px at 1080p master).

### 3.3 Graphical Motifs

- Thin 1 px grid lines fading into the midnight background (agent network).
- HTTP 402 challenge rendered as a glowing amber lock that resolves into a green
  200 check.
- Terminal window with a single blinking cursor; typed code uses monospace only.
- Proof hashes (`sha256:…`) that condense into a shield badge reading
  **"Verified by SatFetch L402"**.
- Badge lockup: **Public Beta (v1.2.0)** in amber outline pill.

### 3.4 Motion Rules

- Easing: cubic-bezier(0.22, 1, 0.36, 1); no cartoon bounce.
- Camera moves are slow, deliberate dolly and parallax; motion never exceeds
  2.5 px per frame drift in text-heavy shots.
- Every cut lands on a beat or a keystroke. No random whip pans.
- Respect reduced-motion guidelines; the 15 s social teaser uses hard cuts only.

---

## 4. Shot-by-Shot Master Timeline (75-second hero cut)

### ACT I — THE OLD INTERNET (0:00–0:18)

**0:00–0:04 | BLACK TO MIDNIGHT**
- Audio: low sub-bass hum, distant modem-like pulse.
- Visual: pure `#0B1120`. A single line of monospace text fades in:
  `> who pays for the web when nobody clicks?`
- On-screen: **THE INTERNET WASN'T BUILT FOR AI** (white, weight 800).
- VO (calm, measured): "The internet wasn't built for AI."

**0:04–0:09 | THE CLUTTER**
- Visual: rapid but readable stack of human-era web UI: cookie banners, signup
  forms, CAPTCHAs, pricing seats, API-key dashboards, rate-limit warnings.
  Rendered flat, desaturated, Pearl-Slate `#F1F5F9` world with slate borders.
- Each click makes a dull wooden "tick" sound that starts to feel heavy.
- On-screen chips stack up: `Sign up`, `Verify email`, `API key`, `$99/mo`,
  `Seat license`, `Credit card`.
- VO: "Signups. Keys. Seats. Subscriptions. For a machine that just needs an
  answer."

**0:09–0:14 | THE AGENT AWAKENS**
- Visual: a clean emerald cursor (`#10B981`) enters from the right, crosses the
  clutter, and every human-era gate glitches into noise.
- The screen wipes upward from Pearl-Slate to Midnight-Slate `#0B1120`.
- SFX: one crystalline chime as the cursor touches the first API line.
- On-screen: `POST /v1/clean-markdown`.
- VO: "Agents don't click. They call."

**0:14–0:18 | TITLE CARD**
- Visual: SatFetch mark (amber diamond/bolt) draws itself in a single stroke,
  centered on `#0B1120` with a faint `#111827` radial glow.
- Wordmark: **SatFetch**; sub-line: *Pay-per-call web tools & agent infrastructure*.
- On-screen pill: **Public Beta v1.2.0**.
- SFX: deep whoosh resolving into a clean rising synth note.

---

### ACT II — THE AGENT LOOP (0:18–0:42)

**0:18–0:25 | REQUEST → 402 → PAY → 200**
- Visual: cinematic terminal on midnight (the same story as `/demo-terminal.svg`):
  1. `POST /v1/dns-ssl-audit` with `{"domain":"example.com"}`.
  2. Response: `HTTP/1.1 402 Payment Required` (amber glow), `5 sats` price tag,
     a BOLT-11 invoice appears as a QR pattern made of cyan particles.
  3. Wallet pulse: a single amber spark travels along a Lightning bolt path.
  4. Retry with `Authorization: L402 <macaroon>:<preimage>`.
  5. `HTTP/1.1 200 OK` (emerald sweep) with a structured JSON report.
- On-screen ticker: `only HTTP 200 settles · failed calls cost 0 sats`.
- VO: "One request. A 402 challenge. A Lightning payment. A clean answer — with
  proof."

**0:25–0:31 | 1-CALL PIPELINES**
- Visual: three tool cards orbit a single `POST /v1/pipeline` node and snap into
  one amber-bordered card.
  - Card A: `domain_deep_dive · 75 sats` — DNS/TLS audit + site report + full-page
    screenshot proof hash.
  - Card B: `research_brief · 110 sats` — web search (top 3) + clean Markdown per
    source with `content_sha256`.
- On-screen: `One call. One price. Full dossier.`
- VO: "Deep dives that used to take five calls now take one."

**0:31–0:36 | WATCHDOGS + BATCH + PROOF REPORTS**
- Visual split screen (midnight left, pearl workspace right):
  - Left: a heartbeat line pings every 6 hours: `watch · 50 sats / 7 days` and
    `150 sats / 30 days`; an alert fires on content-hash change or TLS expiry
    under 14 days.
  - Center: five URL cards fan into `POST /v1/batch-markdown · 40 sats`,
    returning parallel clean Markdown with `content_sha256`.
  - Right (Pearl-Slate `#F1F5F9`): a public report page slides in with the badge
    **"Verified by SatFetch L402 — Score 9/10"** and the CTA
    **"Scan your own website in 10 seconds (15 sats)"**.
- VO: "Watch your sites. Batch your research. Share proof anyone can verify."

**0:36–0:42 | DUAL-RAIL + ZERO-WALLET START**
- Visual: two rails split from a single glowing node:
  - Lightning amber rail: `L402 · sats · instant`.
  - Base blue/cyan rail: `x402 · USDC on Base · eip155:8453`.
- A free token floats in: **"Try it free — 0 sats"**, with `GET /v1/try/site-report`
  and `POST /v1/url-safety` labels.
- On-screen chips: `No account`, `No API key`, `No credit card`, `No KYC`.
- VO: "Pay in sats over Lightning, or USDC on Base. Or start free and see real
  output first."

---

### ACT III — THE WORKSPACE & THE CALL TO ACTION (0:42–1:15)

**0:42–0:52 | THE PEARL WORKSPACE**
- Visual: the SatFetch web app on Pearl-Slate `#F1F5F9` with white cards,
  1 px `#CBD5E1` borders, ink `#0F172A` text and Electric Cobalt `#2563EB`
  buttons. Fast, tasteful UI shots: choosing a tool tab, entering a URL, scanning
  the Lightning QR, downloading a report.
- Show the promos: **Top up 500 sats → 525 usable (+5%)**, **5,000 sats → 5,500
  usable (+10%)**, plus the **Public Beta (v1.2.0)** banner at the top.
- On-screen: `15-second demo · /demo-terminal.svg`.
- VO: "Everything runs in a clean workspace. Top up once, and every tool draws
  from the same balance."

**0:52–1:00 | DEVELOPER MONTAGE**
- Visual: three-up code cards, monospace, cyan typing cursors:
  1. `curl` with `402 → pay → retry`.
  2. Python self-funding agent snippet (≤ 30 lines, from `examples/quickstart/`).
  3. MCP config JSON: `"mcpServers": {"satfetch": {"command": "uvx", "args":
     ["satsforge-mcp"]}}` and remote `POST /mcp`.
- Logos as plain text labels only (no third-party trademarks): Claude Desktop,
  Cursor, Cline, OpenClaw.
- On-screen: `30-second quickstart · /SKILL.md · /install.sh`.
- VO: "Wire it into your agent in thirty seconds. One MCP endpoint, or one curl
  call. Remote HTTP MCP or `uvx satsforge-mcp`."

**1:00–1:08 | SOVEREIGN BY DESIGN**
- Visual: dark security vignette — DNS pinning shield, isolated Chromium island,
  HMAC hash-chained ledger as amber linked blocks, integrity manifest seal.
- On-screen chips: `Zero-Payload-Logging`, `SSRF pinned`, `Sandboxed Chromium`,
  `Signed receipts`.
- VO: "Private by default. SSRF-pinned. Sandboxed. Every payment is anchored in
  a signed, hash-chained ledger."

**1:08–1:15 | END CARD**
- Visual: Midnight-Slate `#0B1120`. SatFetch mark + wordmark. Tagline:
  **"Pay-per-call web tools & agent infrastructure powered by Bitcoin Lightning
  (L402) and x402."**
- Badge: **Public Beta (v1.2.0) — Feedback, bug reports & security disclosures
  welcome via GitHub or satsforge-labs@proton.me**.
- URL (built from `API_BASE`): `https://satsforge.tail55ceab.ts.net` (the single
  env switch later moves this to `https://satfetch.dev`).
- Secondary CTA: `GET /demo-terminal.svg · GET /SKILL.md · POST /mcp`.
- VO: "SatFetch. Public beta. Try it today — and tell us what to build next."

---

## 5. Voiceover Script (full read, 75 s cut)

> The internet wasn't built for AI.
> Signups. Keys. Seats. Subscriptions. For a machine that just needs an answer.
> Agents don't click. They call.
> One request. A 402 challenge. A Lightning payment. A clean answer — with proof.
> Deep dives that used to take five calls now take one.
> Watch your sites. Batch your research. Share proof anyone can verify.
> Pay in sats over Lightning, or USDC on Base. Or start free and see real output first.
> Everything runs in a clean workspace. Top up once, and every tool draws from the same balance.
> Wire it into your agent in thirty seconds. One MCP endpoint, or one curl call.
> Private by default. SSRF-pinned. Sandboxed. Every payment is anchored in a signed, hash-chained ledger.
> SatFetch. Public beta. Try it today — and tell us what to build next.

**Tone notes:** Warm, assured, unhurried. ~135 words per minute. Pause 0.4 s
after "They call." and before the end card.

---

## 6. Music & Sound Design

- **Score:** Minimal cinematic electronic. 92 BPM in A minor, resolving to C
  major at the end card. Layered analog pad + soft arpeggio + restrained kick
  entering at 0:18.
- **Transitions:** Whooshes at 0:09, 0:18 and 0:42; metallic "settle" click at
  0:24; soft confirmation chime at each emerald 200 moment.
- **Mix:** Voice-forward; music −18 LUFS under VO, −14 LUFS integrated master for
  web. No audio branding from third-party libraries.
- **Silence:** Hold 0.6 s of near-silence right before the title card at 0:14.

---

## 7. On-Screen Text & Accessibility

- Burned-in English captions, max 2 lines, max 42 characters per line, high
  contrast (white on `#0B1120`, ink on `#F1F5F9`).
- Provide an SRT/VTT sidecar for all cuts. Do not rely on color alone to signal
  success/failure: pair emerald/amber with icons and the words `200 OK` / `402`.
- Alt-text description per scene for social uploads.
- Flashing: no more than 3 flashes per second; no full-frame strobes.

---

## 8. Deliverables & Specs

| Deliverable | Ratio | Resolution | Length | Notes |
| --- | --- | --- | --- | --- |
| Hero master | 16:9 | 3840×2160 (master) + 1920×1080 | 75 s | ProRes 422 + H.264 web |
| Hero short | 16:9 | 1920×1080 | 45 s | Cut from Act II + end card |
| Vertical social | 9:16 | 1080×1920 | 30 s | Reframe; captions safe-zone top 12%, bottom 20% |
| Square social | 1:1 | 1080×1080 | 30 s | Center-cropped; text kept within 88% |
| Teaser | 16:9 / 9:16 | 1920×1080 / 1080×1920 | 15 s | Matches `/demo-terminal.svg` story |
| Poster / thumbnail | 16:9 | 1920×1080 PNG | — | Midnight hero + amber 402 → emerald 200 |
| Captions | — | SRT + VTT | — | English; also embedded soft subs in MP4 |

**File naming:** `satfetch-v120-master-16x9-75s-v1.mp4`, etc. Export with LF
metadata, no external CDN calls in any end-slate graphic.

---

## 9. Brand Compliance Checklist

- [ ] Only system fonts appear on screen; no third-party logos or trademarks.
- [ ] Palette uses `#0B1120` / `#111827` hero, `#F59E0B` amber, `#10B981`
      emerald, `#38BDF8` cyan, `#F1F5F9` / `#FFFFFF` workspace, `#2563EB` CTA.
- [ ] Public Beta (v1.2.0) badge appears in Act I title card and end card.
- [ ] Contact `satsforge-labs@proton.me` and the GitHub repository URL appear in
      the end card.
- [ ] No claim of "free unlimited"; free tools are `/v1/try/{tool}` and
      `/v1/url-safety`; paid calls settle only on HTTP 200.
- [ ] Prices shown match the live catalog (15 sats DNS/TLS scan CTA, 75/110
      pipeline, 50/150 watchdogs, 40 batch).
- [ ] All URLs are derived from `API_BASE` so a future switch to
      `https://satfetch.dev` is a single environment change.
