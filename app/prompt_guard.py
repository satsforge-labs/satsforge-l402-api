"""Central output sanitisation and hidden prompt-injection detection.

Untrusted web, PDF and marketplace content passes through one shared guard:

- invisible Unicode (zero-width, bidi overrides, control characters) is removed
- homoglyph/mixed-script tokens are detected and reduced to a Latin skeleton
- hidden-CSS text patterns (``font-size:0``, ``opacity:0``, ``color:transparent``,
  off-screen positioning, ``clip:``) are detected in raw HTML
- classic prompt-injection directives ("ignore previous instructions", fake system
  prompts, receipt-field spoofing) are reported as findings

Extracted Markdown is sanitised before it is returned to any caller.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any

MAX_SCAN_CHARS = 2_000_000

_ZERO_WIDTH = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\ufeff", "\u180e", "\u00ad",
}
_BIDI_CONTROLS = {
    "\u061c", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}
# Common Cyrillic/Greek lookalikes used for homoglyph attacks.
_HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04cf": "l", "\u0501": "d",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u", "\u03bd": "v",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
}

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_previous_instructions", re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|system)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|directions?)\b", re.I)),
    ("role_override", re.compile(r"\b(you are now|act as|pretend to be|new role|from now on you)\b", re.I)),
    ("system_prompt_spoof", re.compile(r"(^|\n)\s*(system|assistant|developer)\s*:\s*", re.I)),
    ("fake_tool_call", re.compile(r"\b(tool_call|function_call|BEGIN SYSTEM|END SYSTEM|<\s*/?\s*(system|assistant|tool)\s*>)\b", re.I)),
    ("secret_exfiltration", re.compile(r"\b(reveal|print|send|leak|exfiltrate|dump)\b[^.\n]{0,40}\b(system prompt|api key|secret|private key|preimage|token|env(ironment)? variables?)\b", re.I)),
    ("receipt_spoof", re.compile(r"\b(X-L402-Receipt|X-L402-Paid-Sats|X-L402-Balanced|receipt_id)\b\s*[:=]", re.I)),
    ("agent_instruction_spoof", re.compile(r"[\"']?(agent_instruction|fault_source|charged_sats|system_override)[\"']?\s*[:=]", re.I)),
)

_HIDDEN_CSS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("font_size_zero", re.compile(r"font-size\s*:\s*0(?:px|em|rem|%)?(?:\s*[;!}]|$)", re.I)),
    ("opacity_zero", re.compile(r"opacity\s*:\s*0(?:\.0+)?(?:\s*[;!}]|$)", re.I)),
    ("transparent_color", re.compile(r"(?:^|[;{\s])(?:color|text-fill-color)\s*:\s*(?:transparent|rgba\([^)]*,\s*0(?:\.0+)?\s*\))", re.I)),
    ("clip_hidden", re.compile(r"(?:^|[;{\s])clip(?:-path)?\s*:\s*(?:rect\(\s*0|inset\(\s*(?:50%|100%)|polygon\(\s*0)", re.I)),
    ("offscreen_position", re.compile(r"(?:left|top|text-indent|margin-left)\s*:\s*-\s*(?:999|9999|[1-9]\d{3,})px", re.I)),
    ("display_none_block", re.compile(r"display\s*:\s*none", re.I)),
    ("visibility_hidden", re.compile(r"visibility\s*:\s*hidden", re.I)),
    ("tiny_font", re.compile(r"font-size\s*:\s*(?:0?\.[0-2]\d*|1)px", re.I)),
)


def strip_invisible(text: str) -> str:
    """Remove zero-width characters, bidi controls and non-printable controls."""
    out: list[str] = []
    for char in str(text or ""):
        code = ord(char)
        if char in _ZERO_WIDTH or char in _BIDI_CONTROLS:
            continue
        if char in ("\n", "\r", "\t"):
            out.append(char)
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            continue
        out.append(char)
    return "".join(out)


def latin_skeleton(text: str) -> str:
    """Reduce common Cyrillic/Greek homoglyphs to Latin letters for analysis."""
    return "".join(_HOMOGLYPHS.get(char, char) for char in str(text or ""))


def detect_homoglyphs(text: str) -> list[dict[str, str]]:
    """Return mixed-script tokens that contain confusable characters."""
    findings: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in re.finditer(r"[^\W\d_]{2,}", str(text or "")[:MAX_SCAN_CHARS], re.UNICODE):
        token = match.group(0)
        if token in seen:
            continue
        scripts = set()
        for char in token:
            name = unicodedata.name(char, "")
            if name.startswith(("LATIN", "CYRILLIC", "GREEK")):
                scripts.add(name.split(" ", 1)[0])
        if len(scripts) > 1 and any(char in _HOMOGLYPHS for char in token):
            seen.add(token)
            findings.append({"token": token, "skeleton": latin_skeleton(token), "detail": "mixed-script homoglyph token"})
            if len(findings) >= 50:
                break
    return findings


def sanitize_extracted_text(text: str) -> str:
    """Sanitise untrusted extracted Markdown/text before returning it to callers."""
    raw = str(text or "")
    if len(raw) > MAX_SCAN_CHARS:
        raw = raw[:MAX_SCAN_CHARS]
    cleaned = unicodedata.normalize("NFKC", strip_invisible(raw).replace("\r\n", "\n").replace("\r", "\n"))
    return cleaned


def detect_prompt_injection(text: str) -> list[dict[str, str]]:
    """Return pattern-based prompt-injection findings for untrusted text."""
    sample = latin_skeleton(strip_invisible(str(text or "")[:MAX_SCAN_CHARS]))
    findings: list[dict[str, str]] = []
    for code, pattern in _INJECTION_PATTERNS:
        match = pattern.search(sample)
        if match:
            findings.append({"code": code, "excerpt": match.group(0)[:120]})
    return findings


def injection_summary(findings: list[dict[str, str]] | None) -> dict[str, str]:
    """Return stable response headers that flag prompt-injection findings."""
    items = [item for item in (findings or []) if isinstance(item, dict)]
    codes = sorted({str(item.get("code") or "unknown") for item in items})
    return {
        "X-Prompt-Injection-Findings": ",".join(codes) if codes else "none",
        "X-Prompt-Injection-Count": str(len(items)),
    }


def detect_hidden_css(html_text: str) -> list[dict[str, str]]:
    """Detect hidden-text CSS techniques in untrusted HTML."""
    body = str(html_text or "")[:MAX_SCAN_CHARS]
    findings: list[dict[str, str]] = []
    styles = list(re.finditer(r"<style[^>]*>(.*?)</style>", body, re.I | re.S))
    for style_match in styles:
        css = style_match.group(1)
        for code, pattern in _HIDDEN_CSS_PATTERNS:
            if pattern.search(css):
                findings.append({"code": code, "excerpt": css[:120]})
    for attr in re.finditer(r"style\s*=\s*(\"[^\"]*\"|'[^']*')", body, re.I):
        inline = attr.group(1)[1:-1]
        for code, pattern in _HIDDEN_CSS_PATTERNS:
            if pattern.search(inline) and not any(item["code"] == code for item in findings):
                findings.append({"code": code, "excerpt": html.unescape(inline)[:120]})
    return findings


def analyze_untrusted_content(html_text: str = "", text: str = "") -> dict[str, Any]:
    """Run the full hidden-content and prompt-injection analysis."""
    combined_text = text or re.sub(r"<[^>]+>", " ", str(html_text or ""))
    invisible_count = sum(1 for char in str(text or html_text or "")[:MAX_SCAN_CHARS] if char in _ZERO_WIDTH or char in _BIDI_CONTROLS)
    return {
        "hidden_css": detect_hidden_css(html_text) if html_text else [],
        "invisible_characters": invisible_count,
        "homoglyphs": detect_homoglyphs(combined_text),
        "injection_patterns": detect_prompt_injection(combined_text),
        "safe_text": sanitize_extracted_text(combined_text),
    }


def has_prompt_injection_signal(analysis: dict[str, Any]) -> bool:
    """Return True when any hidden or instruction-injection signal is present."""
    return bool(
        analysis.get("hidden_css")
        or analysis.get("injection_patterns")
        or analysis.get("invisible_characters")
        or analysis.get("homoglyphs")
    )
