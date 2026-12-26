"""Shared 20-second interactive "Onder de Motorkap" walkthrough.

The walkthrough is plain HTML + inline SVG + CSS + one inline script. Every DOM
update uses textContent, classList and setAttribute so the same code runs under
the strict SHA-256 CSP of every page that embeds it.
"""

from __future__ import annotations

WALKTHROUGH_SECONDS = 20
WALKTHROUGH_STEP_SECONDS = 4
WALKTHROUGH_STEP_COUNT = 5

WALKTHROUGH_STEPS: tuple[tuple[str, str], ...] = (
    ("1. Jij stuurt een vraag", "Bijvoorbeeld: maak een Security Report van example.com."),
    ("2. De API vraagt om betaling", "Je krijgt HTTP 402 met een Lightning-invoice. Geen account nodig."),
    ("3. Jij betaalt in sats", "Scan de QR-code of betaal met WebLN. Je krijgt een bewijs: de preimage."),
    ("4. De tool doet het werk", "De API controleert je betaling en start de tool in een sandbox."),
    ("5. Je krijgt je antwoord", "Je ontvangt JSON of Markdown met een handtekening. Mislukt de call? Dan betaal je 0 sats."),
)

WALKTHROUGH_CSS = """
.wt { margin: 22px 0; padding: 16px 18px; border: 1px solid var(--line, var(--border, #263043)); border-radius: 14px; background: rgba(10, 15, 23, 0.72); }
.wt-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
.wt-title { margin: 0; font-size: 1.12rem; }
.wt-sub { margin: 4px 0 0; color: var(--muted, #9aa8c0); font-size: 0.88rem; }
.wt-svg { display: block; width: 100%; height: auto; margin: 12px 0 8px; }
.wt-node rect { fill: #111827; stroke: #334155; stroke-width: 2; transition: fill 0.2s ease, stroke 0.2s ease; }
.wt-node text { fill: #cbd5e1; font-family: system-ui, sans-serif; font-size: 13px; font-weight: 700; text-anchor: middle; }
.wt-node .wt-icon { fill: #94a3b8; font-size: 20px; }
.wt-node.active rect { fill: #3b2606; stroke: var(--amber, #f7931a); stroke-width: 3; }
.wt-node.active text { fill: #fff7ec; }
.wt-node.active .wt-icon { fill: #f7931a; }
.wt-arrow { stroke: #475569; stroke-width: 2; fill: none; marker-end: url(#wt-arrowhead); }
.wt-arrow.active { stroke: var(--amber, #f7931a); }
.wt-caption { min-height: 3.2em; margin: 8px 0; padding: 10px 12px; border-radius: 10px; background: rgba(255, 255, 255, 0.03); border: 1px solid var(--line, var(--border, #263043)); }
.wt-caption strong { display: block; margin-bottom: 2px; }
.wt-caption span { color: var(--muted, #9aa8c0); font-size: 0.92rem; }
.wt-progress { height: 8px; border-radius: 999px; background: #1e293b; overflow: hidden; margin: 10px 0 4px; }
.wt-progress span { display: block; height: 100%; width: 0%; background: linear-gradient(90deg, #c9740c, var(--amber, #f7931a)); transition: width 0.1s linear; }
.wt-controls { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
.wt-buttons { display: flex; flex-wrap: wrap; gap: 8px; }
.wt-buttons button { font: inherit; padding: 8px 12px; border-radius: 9px; border: 1px solid var(--border-strong, #334155); background: rgba(255, 255, 255, 0.04); color: var(--text, #eef2f9); cursor: pointer; font-weight: 700; }
.wt-buttons button.wt-primary { background: var(--amber, #f7931a); color: #171006; border-color: var(--amber, #f7931a); }
.wt-step-label { font-family: var(--mono, monospace); font-size: 0.8rem; color: var(--muted, #9aa8c0); }
@media (prefers-reduced-motion: reduce) { .wt-node rect, .wt-progress span { transition: none; } }
"""


def walkthrough_markup() -> str:
    """Return the walkthrough HTML fragment with an inline SVG diagram."""
    first_title, first_body = WALKTHROUGH_STEPS[0]
    nodes = (
        ("0", 14, 26, "Jij", "&#128100;"),
        ("1", 152, 26, "API", "&#9889;"),
        ("2", 290, 26, "Betaling", "&#8383;"),
        ("3", 428, 26, "Tool", "&#128295;"),
        ("4", 566, 26, "Antwoord", "&#9989;"),
    )
    node_parts = []
    for index, x, y, label, icon in nodes:
        active = " active" if index == "0" else ""
        node_parts.append(
            f'<g class="wt-node{active}" id="wt-node-{index}" transform="translate({x},{y})">'
            '<rect width="120" height="74" rx="12"></rect>'
            f'<text class="wt-icon" x="60" y="30">{icon}</text>'
            f'<text x="60" y="56">{label}</text>'
            "</g>"
        )
    arrows = []
    for index, x in enumerate((134, 272, 410, 548)):
        arrows.append(
            f'<line class="wt-arrow" id="wt-arrow-{index}" x1="{x}" y1="63" x2="{x + 16}" y2="63"></line>'
        )
    svg = (
        '<svg class="wt-svg" viewBox="0 0 700 112" role="img" aria-labelledby="wt-svg-title">'
        '<title id="wt-svg-title">Onder de Motorkap: van vraag naar betaling naar antwoord</title>'
        '<defs><marker id="wt-arrowhead" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">'
        '<path d="M0,0 L8,4 L0,8 z" fill="#f7931a"></path></marker></defs>'
        + "".join(arrows)
        + "".join(node_parts)
        + "</svg>"
    )
    return f"""
<section class="wt" id="walkthrough" aria-labelledby="wt-heading" data-wt-seconds="{WALKTHROUGH_SECONDS}">
  <div class="wt-head">
    <div>
      <h2 class="wt-title" id="wt-heading">Onder de Motorkap</h2>
      <p class="wt-sub">Klik op Play en zie in 20 seconden hoe een L402-call werkt. Gebruik Stap om zelf te bladeren.</p>
    </div>
    <span class="wt-step-label" id="wt-step-label">Stap 1 van 5</span>
  </div>
  {svg}
  <div class="wt-caption" id="wt-caption" aria-live="polite">
    <strong id="wt-caption-title">{first_title}</strong>
    <span id="wt-caption-body">{first_body}</span>
  </div>
  <div class="wt-progress" role="progressbar" aria-label="Voortgang walkthrough" aria-valuemin="0" aria-valuemax="20" aria-valuenow="0" id="wt-progress"><span id="wt-progress-bar"></span></div>
  <div class="wt-controls">
    <div class="wt-buttons">
      <button type="button" class="wt-primary" id="wt-play" aria-pressed="false">Play</button>
      <button type="button" id="wt-step-btn">Stap</button>
    </div>
    <span class="wt-step-label" id="wt-time-label">0 / 20 seconden</span>
  </div>
</section>
"""


def walkthrough_script() -> str:
    """Return the inline script that drives the 20-second walkthrough."""
    steps_js = ", ".join(
        "{{ title: {}, body: {} }}".format(repr_js(title), repr_js(body))
        for title, body in WALKTHROUGH_STEPS
    )
    return f"""
(function () {{
  "use strict";
  var STEPS = [{steps_js}];
  var STEP_SECONDS = {WALKTHROUGH_STEP_SECONDS};
  var TOTAL_SECONDS = {WALKTHROUGH_SECONDS};
  var root = document.getElementById("walkthrough");
  if (!root) {{ return; }}
  var playBtn = document.getElementById("wt-play");
  var stepBtn = document.getElementById("wt-step-btn");
  var titleEl = document.getElementById("wt-caption-title");
  var bodyEl = document.getElementById("wt-caption-body");
  var stepLabel = document.getElementById("wt-step-label");
  var timeLabel = document.getElementById("wt-time-label");
  var progress = document.getElementById("wt-progress");
  var progressBar = document.getElementById("wt-progress-bar");
  var elapsed = 0;
  var playing = false;
  var timer = null;
  var shownStep = -1;
  var nodes = [];
  var arrows = [];
  var i;
  for (i = 0; i < 5; i += 1) {{
    nodes.push(document.getElementById("wt-node-" + String(i)));
  }}
  for (i = 0; i < 4; i += 1) {{
    arrows.push(document.getElementById("wt-arrow-" + String(i)));
  }}

  function stepAt(seconds) {{
    var index = Math.floor(seconds / STEP_SECONDS);
    if (index < 0) {{ index = 0; }}
    if (index >= STEPS.length) {{ index = STEPS.length - 1; }}
    return index;
  }}

  function render() {{
    if (elapsed >= TOTAL_SECONDS) {{ elapsed = 0; }}
    var step = stepAt(elapsed);
    if (step !== shownStep) {{
      shownStep = step;
      titleEl.textContent = STEPS[step].title;
      bodyEl.textContent = STEPS[step].body;
      stepLabel.textContent = "Stap " + String(step + 1) + " van " + String(STEPS.length);
      var n;
      for (n = 0; n < nodes.length; n += 1) {{
        if (!nodes[n]) {{ continue; }}
        if (n === step) {{ nodes[n].classList.add("active"); }}
        else {{ nodes[n].classList.remove("active"); }}
      }}
      for (n = 0; n < arrows.length; n += 1) {{
        if (!arrows[n]) {{ continue; }}
        if (n < step) {{ arrows[n].classList.add("active"); }}
        else {{ arrows[n].classList.remove("active"); }}
      }}
    }}
    var pct = Math.round((elapsed / TOTAL_SECONDS) * 100);
    progressBar.style.width = String(pct) + "%";
    progress.setAttribute("aria-valuenow", String(Math.floor(elapsed)));
    timeLabel.textContent = String(Math.floor(elapsed)) + " / " + String(TOTAL_SECONDS) + " seconden";
  }}

  function tick() {{
    if (!playing) {{ return; }}
    elapsed += 0.1;
    if (elapsed >= TOTAL_SECONDS) {{
      elapsed = 0;
    }}
    render();
  }}

  function start() {{
    if (playing) {{ return; }}
    playing = true;
    playBtn.textContent = "Pauze";
    playBtn.setAttribute("aria-pressed", "true");
    if (timer) {{ window.clearInterval(timer); }}
    timer = window.setInterval(tick, 100);
  }}

  function stop() {{
    playing = false;
    playBtn.textContent = "Play";
    playBtn.setAttribute("aria-pressed", "false");
    if (timer) {{ window.clearInterval(timer); timer = null; }}
  }}

  function nextStep() {{
    stop();
    var current = stepAt(elapsed);
    var next = (current + 1) % STEPS.length;
    elapsed = next * STEP_SECONDS;
    render();
  }}

  playBtn.addEventListener("click", function () {{
    if (playing) {{ stop(); }} else {{ start(); }}
  }});
  stepBtn.addEventListener("click", nextStep);
  render();
}})();
"""


def repr_js(value: str) -> str:
    """Serialize a Python string as a JSON string literal for inline JS."""
    import json

    return json.dumps(value)
