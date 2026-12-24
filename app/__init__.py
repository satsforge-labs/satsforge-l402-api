"""L402 Web Tools API: pay-per-call web data endpoints for AI agents."""

import warnings

warnings.filterwarnings("ignore", message=r".*SOCKS support in urllib3.*", category=Warning)
warnings.filterwarnings("ignore", category=Warning, module=r"urllib3\.contrib\.socks")

__version__ = "1.1.7"
