"""Backward-compatible re-exports for rendering.

The implementation was split into ``app.browser_proxy`` (request guard and local
pinning proxy) and ``app.renderer`` (structured extraction and Playwright renderer).
"""

from .browser_proxy import BrowserRequestGuard, SafeBrowserProxy
from .renderer import PlaywrightRenderer, RenderedPage, extract_structured_data

__all__ = [
    "BrowserRequestGuard",
    "PlaywrightRenderer",
    "RenderedPage",
    "SafeBrowserProxy",
    "extract_structured_data",
]
