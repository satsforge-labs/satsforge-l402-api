# SatFetch — 20s Product Film Brief: Disposable Webhook Box

**File:** `06-webhook-box.md`
**Feature:** Temporary webhook inbox (`POST /v1/webhook-box`, 20 sats)
**Length:** 20.0 seconds (5 beats × 4 s, mirrored by `/tools/disposable-webhook`)
**Landing page:** `/tools/disposable-webhook`

---

## 1. Objective

Show developers and agents how one 20-sat call creates a disposable webhook
inbox: one unique public URL, up to 25 captured requests, 64 KB per body, one
hour TTL, inspectable live with a `read_token`. Emphasize zero permanent
infrastructure and clean expiry.

**Tagline:** "A webhook inbox in one call. Gone in an hour. 20 sats."

**CTA:** "Create a Webhook Box — 20 sats" → `/app` Webhook tab. Secondary: free
cached sample at `GET /v1/try/webhook-box`.

---

## 2. Visual System

- **Hero:** Midnight-Slate `#0B1120` with a cyan `#38BDF8` "inbox funnel" that
  receives glowing request envelopes.
- **Payment accent:** amber `#F59E0B` — `20 sats` pill and the request counter.
- **Live accent:** emerald `#10B981` — each captured request flips a counter and
  a green check.
- **Workspace:** Pearl-Slate `#F1F5F9` inspector cards, white surface, `#CBD5E1`
  borders, monospace headers/body preview, Cobalt `#2563EB` copy button.
- **Motif:** a neon inbox tray that is created, catches packets, then disappears
  in a single clean dissolve at the one-hour mark.

---

## 3. Shot List (20.0 s master, 16:9)

| Time | Beat | Picture | On-screen text | Audio / SFX |
| --- | --- | --- | --- | --- |
| 0.0–4.0 | The need | Developer/agent needs to receive a callback but has no public endpoint. A laptop sits behind a "no public URL" barrier on midnight. | `Need a callback URL right now?` | Soft modem beep; desk ambience; VO: "Need a callback URL right now?" |
| 4.0–8.0 | Create in one call | Terminal card: `POST /v1/webhook-box` with `{}`. Amber price pill `20 sats`. A cyan tray materializes with a unique `hook_url` and a `read_token` chip. | `POST /v1/webhook-box` · `20 sats` · `hook_url + read_token` | Keystroke; tray "pop" sound; VO: "One call to SatFetch opens a disposable inbox for twenty sats." |
| 8.0–12.0 | Requests arrive | Three request envelopes (`POST /hook/{box_id}`) fly into the tray one after another. Counter ticks `1 / 25`, `2 / 25`, `3 / 25`; headers and JSON body snippets appear as neat chips; `max 64 KB` and `1 hour TTL` labels glow. | `POST /hook/{box_id}` · `max 25 requests` · `64 KB each` · `TTL 1 hour` | Three distinct packet pops; counter ticks; VO: "Send any webhook. It captures method, headers, query and body, up to limits." |
| 12.0–16.0 | Live inspect | Cut to pearl workspace: a list of captured requests with timestamps; one expands to show headers and pretty-printed body (original placeholder payload). A green lock shows `read_token` protected. | `GET /v1/webhook-box/{box_id}` · `X-Read-Token` · `Live inspector` | Soft click; paper expand; chime; VO: "Inspect everything live with your read token." |
| 16.0–20.0 | Clean expiry + CTA | The inbox dissolves into cyan particles as a ring closes and `expired` appears. End card: `20 sats`, `Failed calls cost 0 sats`, Public Beta v1.2.1 pill, Cobalt CTA **Create a Webhook Box — 20 sats**. | `Expires in 1 hour` · `Nothing left behind` · CTA | Dissolve shimmer; resolve chord; VO: "After an hour, it's gone. Twenty sats, only when it works." |

---

## 4. Voiceover Script (20 s, ~50 words)

> Need a callback URL right now?
> One call to SatFetch opens a disposable inbox for twenty sats.
> Send any webhook. It captures method, headers, query and body, up to limits.
> Inspect everything live with your read token.
> After an hour, it's gone. Twenty sats, only when it works.

---

## 5. 9:16 Vertical Cut (20 s)

- 0–4 s: phone/laptop behind barrier; hook text.
- 4–8 s: request card + `20 sats` pill; tray appears below.
- 8–13 s: envelopes drop top-to-bottom; counter badge ticks `1/25 → 3/25`.
- 13–17 s: inspector card expands; headers/body in monospace.
- 17–20 s: dissolve to particles; CTA full width; Public Beta pill.
- Captions above bottom 22%; monospace min 36 px at 1080×1920.

## 6. 1:1 Square Cut (20 s)

- Tray centered; envelopes arc into it from top-right; at 13 s the inspector card
  slides up from the bottom; dissolve and CTA centered at 17 s.

---

## 7. Music & Sound

- Playful minimal techno, 104 BPM. Tray "pop" at 5 s; three distinct packet pops
  at 8.4, 9.6 and 10.8 s; soft dissolve noise at 16 s; warm resolve at 18.5 s.
- Mix −16 LUFS web; VO at −14 LUFS short-term.

## 8. Accessibility & Compliance

- Captions burned in + SRT/VTT; counters include text labels (`3 of 25`) beyond
  numerals alone. No strobing from envelope arrivals.
- Show only placeholder data in captured requests; never display real secrets or
  tokens. The `read_token` is shown only as a redacted chip.
- State limits truthfully: 1 hour TTL, max 25 requests, max 64 KB per body, 500
  active boxes; webhook capture is public, inspection requires the read token.
- Exact endpoint/price: `POST /v1/webhook-box`, 20 sats; `POST /hook/{box_id}`;
  `GET /v1/webhook-box/{box_id}`; free sample at `GET /v1/try/webhook-box`.

## 9. Deliverables

16:9 master 3840×2160 + 1080p H.264; 9:16 1080×1920; 1:1 1080×1080; SRT/VTT;
1920×1080 poster PNG (cyan inbox tray catching amber envelopes on midnight);
6 s silent envelope loop for the tool landing page.

## 10. Production Notes

- **Request mock data:** Use three original example payloads (`order.created`,
  `ping`, `form.submitted`) with clearly fake values. Never show real tokens,
  cookies, emails or API keys. Mask the `read_token` as `••••••••`.
- **Counter clarity:** The request counter must show both number and words
  during animation (`3 of 25 captured`) so muted viewers and screen readers get
  the limit. Keep `64 KB`, `1 hour` and `500 active boxes` in the on-screen
  labels where space allows.
- **Inbox dissolve (16–20 s):** A single clean particle dissolve, no strobing;
  show text `expired` and `nothing left behind` after the dissolve.
- **Lower third (first 6 s, 16:9 only):** `Disposable Webhook Box · POST /v1/webhook-box · 20 sats`
  in ui-monospace on a midnight pill.
- **Security framing:** State that capture is public via `POST /hook/{box_id}`
  and inspection requires `X-Read-Token` or `read_token`; do not call the inbox
  "private" or "encrypted".
- **Fair billing:** End card includes `Failed calls cost 0 sats` and `Only HTTP
  200 settles`. The cached free sample is `GET /v1/try/webhook-box`.
- **Crop checks:** Keep the tray centered in 9:16 with envelopes entering from
  the top third; in 1:1 avoid cutting the counter badge during the pop-in.
- **QA pass:** Captions, −16 LUFS loudness, no flash over 3 Hz, no real data,
  and end card shows Public Beta (v1.2.1) pill and CTA.
