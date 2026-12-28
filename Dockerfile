# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: install Python dependencies into an isolated virtual environment
# ---------------------------------------------------------------------------
FROM python:3.14-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --requirement /tmp/requirements.txt \
    && find /opt/venv -type d -name "__pycache__" -prune -exec rm -rf {} +

# ---------------------------------------------------------------------------
# Stage 2 (renderer): isolated Chromium sidecar, no database and no secrets
# ---------------------------------------------------------------------------
FROM python:3.14-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS renderer

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --home-dir /app --shell /usr/sbin/nologin app \
    && mkdir -p /app \
    && chown -R app:app /app

WORKDIR /app

COPY --from=builder --chown=root:root /opt/venv /opt/venv

# The Playwright driver bundles its own Node.js, which needs libatomic1 before
# 'playwright install --with-deps' can run. That command then adds the browser libraries.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Headless Chromium, plus its system libraries. The browser binaries live outside
# the virtualenv and are readable by the app user.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN python -m playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /root/.cache /tmp/*

COPY --chown=root:root app /app/app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

# The renderer has no SQLite state, no macaroon secret and no wallet settings.
# It only answers token-authenticated requests from the API over internal_renderer.
CMD ["uvicorn", "app.renderer_service:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--timeout-keep-alive", "5", "--limit-concurrency", "128", "--no-server-header", "--no-proxy-headers", "--no-access-log"]

# ---------------------------------------------------------------------------
# Stage 3 (api): minimal API runtime without Chromium, database on api_data
# ---------------------------------------------------------------------------
FROM python:3.14-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS api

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

COPY --from=builder --chown=root:root /opt/venv /opt/venv

COPY --chown=root:root app /app/app
COPY --chown=root:root docs /app/docs
COPY --chown=root:root mcp_server.py /app/mcp_server.py
COPY --chown=root:root integrity.manifest.json /app/integrity.manifest.json
COPY --chown=root:root requirements.txt /app/requirements.txt
COPY --chown=root:root pyproject.toml /app/pyproject.toml

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, sys, urllib.parse, urllib.request; host = urllib.parse.urlsplit(os.environ.get('PUBLIC_BASE_URL') or 'https://satsforge.tail55ceab.ts.net').netloc; req = urllib.request.Request('http://127.0.0.1:8000/healthz', headers={'Host': host}); sys.exit(0 if urllib.request.urlopen(req, timeout=4).status == 200 else 1)"]

# Shared SQLite state (WAL, BEGIN IMMEDIATE) keeps rate limits, tokens, prepaid
# balances and the hash-chained ledger durable. One worker keeps billing and the
# renderer HTTP client deterministic.
# --no-proxy-headers: client IP trust is controlled by TRUST_PROXY_HEADERS in the app.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--timeout-keep-alive", "5", "--limit-concurrency", "128", "--no-server-header", "--no-proxy-headers", "--no-access-log"]
