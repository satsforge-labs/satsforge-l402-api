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

COPY --from=builder --chown=root:root /opt/venv /opt/venv
COPY --chown=root:root app /app/app
COPY --chown=root:root mcp_server.py /app/mcp_server.py
COPY --chown=root:root requirements.txt /app/requirements.txt

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

# Single worker on purpose: rate limits, single-use L402 tokens and the revenue
# tracker live in process memory (the ledger itself is persisted on disk).
# --no-proxy-headers: client IP trust is controlled by TRUST_PROXY_HEADERS in the app.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-server-header", "--no-proxy-headers"]
