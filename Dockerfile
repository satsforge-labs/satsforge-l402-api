# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: install Python dependencies into an isolated virtual environment
# ---------------------------------------------------------------------------
FROM python:3.14-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --requirement /tmp/requirements.txt \
    && find /opt/venv -type d -name "__pycache__" -prune -exec rm -rf {} +

# ---------------------------------------------------------------------------
# Stage 2: minimal runtime image, non-root user, no build tools
# ---------------------------------------------------------------------------
FROM python:3.14-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --home-dir /app --shell /usr/sbin/nologin app \
    && mkdir -p /app/data \
    && chown -R app:app /app \
    && chmod 0750 /app/data

WORKDIR /app

# Copy the virtualenv first: it holds the playwright package that installs Chromium below.
COPY --from=builder --chown=root:root /opt/venv /opt/venv

# The Playwright driver bundles its own Node.js, which needs libatomic1 before
# 'playwright install --with-deps' can run. That command then adds the browser libraries.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Headless Chromium for POST /v1/render-extract, plus its system libraries.
# The browser binaries live outside the virtualenv and are readable by the app user.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN python -m playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /root/.cache /tmp/*

COPY --chown=root:root app /app/app
COPY --chown=root:root mcp_server.py /app/mcp_server.py
COPY --chown=root:root requirements.txt /app/requirements.txt

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

# The rate limiter, tokens, prepaid balances, free-tier usage, revenue, request-log
# cooldowns and invalid-request counters live in shared SQLite (WAL mode, BEGIN IMMEDIATE transactions),
# so no state is kept in process memory. One worker still keeps the Chromium pool and
# interpretation of the 768 MB memory cap predictable.
# --no-proxy-headers: client IP trust is controlled by TRUST_PROXY_HEADERS in the app.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-server-header", "--no-proxy-headers", "--no-access-log"]
