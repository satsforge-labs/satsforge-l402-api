"""Pytest bootstrap for a clean checkout without a production .env file.

app.main creates the module-level FastAPI app with Settings() at import time.
Live mode is the fail-closed default, so importing the app in CI (where no
.env exists) needs a non-production test configuration. Every test replaces
or isolates these values explicitly through its own fixtures.
"""

from __future__ import annotations

import os

os.environ["DEMO_MODE"] = "true"
os.environ["L402_SECRET_KEY"] = "test-suite-signing-key-" + "0123456789abcdef" * 3
