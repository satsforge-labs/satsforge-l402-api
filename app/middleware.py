"""L402 paywall middleware (free tier, single-use tokens, prepaid credit) and 402 challenge bodies.

Rate limiting, security headers and body size limits live in ``app.http_guards``.
Billing finalization (settle on HTTP 2xx, release otherwise) lives in ``app.billing``.
The ``L402Middleware`` facade combines focused mixins for request routing,
top-up/A2A handling and paid endpoint handling.
"""

from __future__ import annotations

from .http_guards import (
    SECURITY_HEADERS,
    BodySizeLimitMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    get_client_ip,
)
from .middleware_core import CoreMixin
from .middleware_helpers import build_payment_required_body
from .middleware_paid import PaidMixin
from .middleware_topup import TopupMixin

__all__ = [
    "SECURITY_HEADERS",
    "BodySizeLimitMiddleware",
    "L402Middleware",
    "RateLimitMiddleware",
    "SecurityHeadersMiddleware",
    "build_payment_required_body",
    "get_client_ip",
]


class L402Middleware(CoreMixin, TopupMixin, PaidMixin):
    """HTTP 402 / L402 paywall with a free tier, single-use tokens and prepaid credit.

    Billing rules:
    - Free tier: the first ``FREE_CALLS_PER_WINDOW`` accepted calls per client network (IPv4 /24, IPv6 /48) in the
      rolling window are free. Invalid input is rejected before reservation; once accepted, the slot is committed
      before the upstream fetch so failed or hostile upstream responses still consume quota.
    - Single-use token: reserved while the request runs and marked spent only when the
      response is HTTP 2xx. A failed upstream fetch leaves the token unused.
    - Prepaid macaroon: the endpoint price is held during the request and deducted only
      when the response is HTTP 2xx. A failed upstream fetch leaves the balance untouched.
    """
