"""Inline SVG sustainability badge (pure Python, no external assets)."""

from __future__ import annotations

import html
import math

from .config import Settings

BADGE_CSP = "default-src 'none'; style-src 'unsafe-inline'"


def sustainability_progress_pct(settings: Settings, funnel: dict | None) -> float:
    goal = float(settings.revenue_goal_eur)
    if goal <= 0:
        return 0.0
    data = funnel or {}
    realized = float(data.get("realized_revenue_eur", 0.0) or 0.0)
    return max(0.0, min(100.0, (realized / goal) * 100.0))


def build_sustainability_svg(settings: Settings, funnel: dict | None = None) -> str:
    """Build a self-contained SVG badge showing live progress to the EUR goal."""
    goal = float(settings.revenue_goal_eur)
    pct_value = sustainability_progress_pct(settings, funnel)
    pct = int(math.floor(pct_value))
    if pct_value >= 100.0:
        pct = 100
    label = f"Self-Sustenance | {pct}% of EUR {goal:.2f}"
    safe_label = html.escape(label, quote=True)
    # Width scales with the label: 6.6px per character is safe for the generic sans stack.
    right_width = max(170, int(len(label) * 6.6) + 20)
    left_width = 104
    total_width = left_width + right_width
    left_text_x = left_width / 2
    right_text_x = left_width + right_width / 2
    filled = max(0, min(right_width, int(right_width * (pct_value / 100.0))))
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20" '
        f'viewBox="0 0 {total_width} 20" role="img" aria-label="{safe_label}">'
        f"<title>{safe_label}</title>"
        f'<rect width="{total_width}" height="20" rx="3" fill="#FFFFFF" stroke="#CBD5E1"/>'
        f'<rect x="{left_width}" width="{right_width}" height="20" rx="3" fill="#F1F5F9"/>'
        f'<rect x="{left_width}" width="{filled}" height="20" fill="#10B981"/>'
        f'<rect width="{left_width}" height="20" rx="3" fill="#0B1120"/>'
        f'<g font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{left_text_x:.1f}" y="14" text-anchor="middle" font-weight="bold" fill="#F59E0B">Self-Sustenance</text>'
        f'<text x="{right_text_x:.1f}" y="14" text-anchor="middle" fill="#0F172A">{pct}% of EUR {goal:.2f}</text>'
        "</g></svg>"
    )
