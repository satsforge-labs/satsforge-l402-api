"""Size- and depth-bounded JSON parsing facade.

The implementation lives in ``app.input_policy`` so the minimal MCP-only package
(which ships only the shared policy modules) uses the same parser as the API.
"""

from __future__ import annotations

from .input_policy import (
    MAX_JSON_BYTES,
    MAX_JSON_DEPTH,
    BoundedJSONError,
    loads_bounded,
    loads_object_bounded,
)

__all__ = [
    "MAX_JSON_BYTES",
    "MAX_JSON_DEPTH",
    "BoundedJSONError",
    "loads_bounded",
    "loads_object_bounded",
]
