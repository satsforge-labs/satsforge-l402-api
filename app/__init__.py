"""L402 Web Tools API: pay-per-call web data endpoints for AI agents."""

import warnings

warnings.filterwarnings("ignore", message=r".*SOCKS support in urllib3.*", category=Warning)
warnings.filterwarnings("ignore", category=Warning, module=r"urllib3\.contrib\.socks")

try:  # Keep the lightweight MCP-only image free of pydantic-settings.
    from .config import APP_VERSION
except ImportError:  # pragma: no cover - only used by the minimal MCP-only container
    APP_VERSION = "1.2.2"

__version__ = APP_VERSION
