"""Shared target, selector and paid-input policy for the API and MCP client.

This module uses only the standard library plus app.catalog and app.errors so the
minimal MCP image can run the same validation code as the production API.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from .catalog import (
    FIX_SOLUTION_MAX_CHARS,
    MAX_SELECTOR_KEYS,
    MAX_SELECTORS_PER_KEY,
    TOPUP_AMOUNTS,
    WORKFLOW_TOOL_ALLOWLIST,
)
from .errors import AppError, InvalidDomainError, InvalidURLError, SSRFBlockedError

ALLOWED_SCHEMES_PORTS: dict[str, int] = {"http": 80, "https": 443}
NAT64_WELL_KNOWN_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
NAT64_LOCAL_USE_NETWORK = ipaddress.IPv6Network("64:ff9b:1::/48")

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
    }
)
BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
    ".home",
    ".intranet",
    ".corp",
    ".onion",
)
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SELECTOR_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_SELECTOR_LENGTH = 200
MAX_SELECTOR_SEGMENTS = 4
MAX_ATTRIBUTE_BRACKETS = 2


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True unless the address is a normal, globally routable unicast address."""
    if isinstance(ip, ipaddress.IPv6Address):
        # NAT64 translates IPv4 destinations, including private ones, inside IPv6 space.
        # RFC 6052 well-known and RFC 8215 local-use prefixes are never valid outbound targets.
        if ip in NAT64_WELL_KNOWN_NETWORK or ip in NAT64_LOCAL_USE_NETWORK:
            return True
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return is_blocked_ip(mapped)
        # 6to4 and Teredo can tunnel private IPv4 addresses inside a global-looking IPv6 address.
        if ip.sixtofour is not None or ip.teredo is not None:
            return True
        if getattr(ip, "is_site_local", False):
            return True
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_private
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return not ip.is_global


# Backward-compatible private alias used by app.security.
_is_blocked_ip = is_blocked_ip


def is_ip_blocked(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Public helper: return True if value is not a public unicast IP address."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    return is_blocked_ip(ip)


_SCRIPT_RANGES: tuple[tuple[str, tuple[tuple[int, int], ...]], ...] = (
    ("latin", ((0x0041, 0x024F), (0x1E00, 0x1EFF))),
    ("greek", ((0x0370, 0x03FF), (0x1F00, 0x1FFF))),
    ("cyrillic", ((0x0400, 0x052F), (0x2DE0, 0x2DFF), (0xA640, 0xA69F))),
    ("hebrew", ((0x0590, 0x05FF),)),
    ("arabic", ((0x0600, 0x06FF), (0x0750, 0x077F))),
    ("armenian", ((0x0530, 0x058F),)),
    ("cherokee", ((0x13A0, 0x13FF), (0xAB70, 0xABBF))),
    ("han", ((0x4E00, 0x9FFF), (0x3400, 0x4DBF))),
    ("kana", ((0x3040, 0x30FF),)),
    ("hangul", ((0xAC00, 0xD7AF),)),
)
_CONFUSABLE_SCRIPTS = frozenset({"latin", "greek", "cyrillic", "armenian", "cherokee"})


def _script_of(ch: str) -> str | None:
    code = ord(ch)
    if code < 0x80:
        return "latin" if ch.isalpha() else None
    for name, ranges in _SCRIPT_RANGES:
        if any(start <= code <= end for start, end in ranges):
            return name
    return None


def _reject_hostname_symbols(value: str) -> None:
    """Reject math alphanumerics, enclosed alphanumerics and combining marks."""
    for ch in value:
        code = ord(ch)
        if 0x1D400 <= code <= 0x1D7FF or 0x2460 <= code <= 0x24FF:
            raise SSRFBlockedError("Hostname contains disallowed Unicode alphanumeric symbols.")
        if unicodedata.category(ch).startswith("M"):
            raise SSRFBlockedError("Hostname contains suspicious combining characters.")


def _check_label_scripts(label: str, *, decoded_punycode: bool = False) -> None:
    _reject_hostname_symbols(label)
    scripts = {script for ch in label if (script := _script_of(ch)) is not None}
    if len(scripts & _CONFUSABLE_SCRIPTS) > 1:
        raise SSRFBlockedError("Mixed-script (homograph) hostnames are not allowed.")
    if decoded_punycode:
        # Reject punycode labels that decode to a confusable script (Cyrillic/Greek),
        # even when the label uses only that script, e.g. xn--80ak6aa92e.com.
        if scripts & {"cyrillic", "greek"}:
            raise SSRFBlockedError("Punycode homograph hostnames are not allowed.")
        # Reject control/format characters hidden inside punycode labels.
        if any(unicodedata.category(ch) in ("Cf", "Cs", "Co", "Cn") for ch in label):
            raise SSRFBlockedError("Punycode hostnames with hidden Unicode characters are not allowed.")


def _to_ascii_hostname(hostname: str) -> str:
    """Normalize a hostname or IP literal to lower-case ASCII, enforcing hostname policy."""
    if not isinstance(hostname, str):
        raise InvalidURLError("The hostname is not valid.")
    _reject_hostname_symbols(hostname)
    try:
        host = unicodedata.normalize("NFC", hostname).strip().lower()
    except (TypeError, ValueError) as exc:
        raise InvalidURLError("The hostname is not valid.") from exc
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".")
    if not host:
        raise InvalidURLError("The URL hostname is empty.")
    if len(host) > 253 or any(len(label) > 63 for label in host.split(".")):
        raise InvalidURLError("The hostname contains an invalid label.")
    if "%" in host or "\\" in host:
        raise SSRFBlockedError("Hostnames with zone identifiers or backslashes are not allowed.")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if is_blocked_ip(literal):
            raise SSRFBlockedError("The target is a private, loopback, link-local or reserved IP address.")
        return str(literal).lower()

    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError("Local and internal hostnames are not allowed.")

    if not host.isascii():
        for label in host.split("."):
            if not label:
                continue
            if any(unicodedata.category(ch) in ("Cf", "Cs", "Co", "Cn") for ch in label):
                raise InvalidURLError("The hostname contains hidden or invalid Unicode characters.")
            _check_label_scripts(label)
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise InvalidURLError("The hostname is not valid.") from exc
    for label in ascii_host.split("."):
        if len(label) > 63:
            raise InvalidURLError("The hostname contains an invalid label.")
        if label.startswith("xn--"):
            try:
                decoded = label[4:].encode("ascii").decode("punycode")
            except UnicodeError as exc:
                raise InvalidURLError("The hostname contains an invalid punycode label.") from exc
            # Reject math/enclosed symbols and combining marks before NFC can
            # compose them into an ordinary-looking accented letter.
            _reject_hostname_symbols(decoded)
            _check_label_scripts(unicodedata.normalize("NFC", decoded), decoded_punycode=True)
        else:
            _check_label_scripts(label)

    if not ascii_host or len(ascii_host) > 253:
        raise InvalidURLError("The hostname is empty or too long.")
    if ascii_host in BLOCKED_HOSTNAMES or ascii_host.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError("Local and internal hostnames are not allowed.")
    if "." not in ascii_host:
        raise SSRFBlockedError("Single-label and local hostnames are not allowed.")
    labels = ascii_host.split(".")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise InvalidURLError("The hostname contains an invalid label.")
    # Block shorthand numeric hosts such as 127.1 or 0177.0.0.1 before any resolver sees them.
    if labels[-1].isdigit():
        raise SSRFBlockedError("Hostnames with a numeric top-level label are not allowed.")
    return ascii_host


@dataclass(frozen=True)
class TargetURL:
    original: str
    normalized: str
    scheme: str
    host: str
    port: int


def validate_url_target(url: str) -> TargetURL:
    """Canonical outbound URL policy shared by fetchers, search, browser guard and MCP."""
    if not isinstance(url, str):
        raise InvalidURLError("The URL must be a string.")
    raw_input = url.strip()
    try:
        raw_hostname = urlsplit(raw_input).hostname
    except ValueError:
        raw_hostname = None
    if raw_hostname:
        _reject_hostname_symbols(raw_hostname)
    raw = unicodedata.normalize("NFC", raw_input)
    if not raw:
        raise InvalidURLError("The URL must not be empty.")
    if len(raw) > 2048:
        raise InvalidURLError("The URL is too long (maximum 2048 characters).")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise InvalidURLError("The URL must not contain whitespace or control characters.")
    if "\\" in raw:
        raise InvalidURLError("Backslashes are not allowed in URLs.")

    try:
        parts = urlsplit(raw)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError("The URL is not valid.") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES_PORTS:
        raise InvalidURLError("Only http:// and https:// URLs are allowed.")
    if not hostname or not parts.netloc:
        raise InvalidURLError("The URL must include a hostname.")
    if parts.username is not None or parts.password is not None:
        raise InvalidURLError("URLs with embedded credentials are not allowed.")

    expected_port = ALLOWED_SCHEMES_PORTS[scheme]
    if port is None:
        port = expected_port
    if port != expected_port:
        raise SSRFBlockedError(
            "Only the standard port is allowed for this scheme (80 for http, 443 for https)."
        )

    ascii_host = _to_ascii_hostname(hostname)
    host_for_netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="=&?/:;+,%@!$'()*-._~[]")
    normalized = urlunsplit((scheme, host_for_netloc, path, query, ""))
    return TargetURL(original=raw, normalized=normalized, scheme=scheme, host=ascii_host, port=port)


def validate_domain_target(raw: str) -> tuple[str, str]:
    """Validate a bare domain name. Returns (display_name, ascii_idna_name)."""
    if not isinstance(raw, str):
        raise InvalidDomainError("The domain must be a string.")
    try:
        _reject_hostname_symbols(raw.strip())
    except SSRFBlockedError as exc:
        raise InvalidDomainError(str(exc)) from exc
    display = unicodedata.normalize("NFC", raw).strip().lower()
    while display.endswith("."):
        display = display[:-1]
    if not display:
        raise InvalidDomainError("The domain must not be empty.")
    if len(display) > 253:
        raise InvalidDomainError("The domain is too long (maximum 253 characters).")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in display):
        raise InvalidDomainError("The domain must not contain whitespace or control characters.")
    if any(unicodedata.category(ch) == "Cf" for ch in display):
        raise InvalidDomainError("The domain must not contain hidden Unicode characters.")
    if "://" in display or any(ch in display for ch in ("/", "@", ":", "\\", "%")):
        raise InvalidDomainError(
            "Enter a bare domain name like example.com (no scheme, path, port or credentials)."
        )

    try:
        literal = ipaddress.ip_address(display)
    except ValueError:
        literal = None
    if literal is not None:
        raise InvalidDomainError("IP addresses are not accepted; provide a domain name.")

    if display in BLOCKED_HOSTNAMES or display.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError("Local and internal domains are not allowed.")
    if "." not in display:
        raise InvalidDomainError("The domain must contain at least one dot, for example example.com.")

    if len(display) > 253 or any(len(label) > 63 for label in display.split(".")):
        raise InvalidDomainError("The domain contains an invalid label.")
    try:
        ascii_preview = display.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise InvalidDomainError("The domain name is not valid.") from exc
    preview_labels = ascii_preview.split(".")
    if all(label.isdigit() for label in preview_labels) or preview_labels[-1].isdigit():
        raise InvalidDomainError("IP addresses and numeric-only hostnames are not accepted; provide a domain name.")
    try:
        # Always apply the same hostname policy as validate_url_target(), including for
        # already-ASCII labels such as xn--... punycode homographs.
        ascii_domain = _to_ascii_hostname(display)
    except SSRFBlockedError:
        raise
    except InvalidURLError as exc:
        raise InvalidDomainError(str(exc)) from exc
    if not ascii_domain or len(ascii_domain) > 253:
        raise InvalidDomainError("The domain is too long (maximum 253 characters).")
    if ascii_domain in BLOCKED_HOSTNAMES or ascii_domain.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError("Local and internal domains are not allowed.")
    if "." not in ascii_domain:
        raise InvalidDomainError("The domain must contain at least one dot, for example example.com.")

    labels = ascii_domain.split(".")
    if any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise InvalidDomainError("The domain name contains an invalid label.")
    if all(label.isdigit() for label in labels) or labels[-1].isdigit():
        raise InvalidDomainError("IP addresses and numeric-only hostnames are not accepted; provide a domain name.")
    return display, ascii_domain


def reject_control_chars(value: str, label: str) -> None:
    if "\x00" in value:
        raise ValueError(f"{label} must not contain null bytes.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} must not contain control characters.")
    if any(0x202A <= ord(ch) <= 0x202E or 0x2066 <= ord(ch) <= 0x2069 for ch in value):
        raise ValueError(f"{label} must not contain Unicode bidi control characters.")


def selector_segment_count(selector: str) -> int:
    """Count segment starts separated by whitespace, combinators or comma lists."""
    segments = 0
    in_segment = False
    square_depth = 0
    for char in selector:
        if char == "[":
            square_depth += 1
        elif char == "]" and square_depth > 0:
            square_depth -= 1
        if square_depth == 0 and (char.isspace() or char in ">+~,"):
            in_segment = False
            continue
        if not in_segment:
            segments += 1
            in_segment = True
    return segments


def _balanced_delimiters(selector: str) -> bool:
    stack: list[str] = []
    quote_char: str | None = None
    escaped = False
    pairs = {")": "(", "]": "["}
    for char in selector:
        if quote_char is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote_char:
                quote_char = None
            continue
        if char in ('"', "'"):
            quote_char = char
        elif char in "([":
            stack.append(char)
        elif char in ")]":
            if not stack or stack.pop() != pairs[char]:
                return False
    return quote_char is None and not stack


def _selector_uses_forbidden_operator(selector: str) -> bool:
    """Detect *=, ~= and |= attribute operators outside quoted strings."""
    quote_char: str | None = None
    escaped = False
    length = len(selector)
    index = 0
    while index < length:
        char = selector[index]
        if quote_char is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote_char:
                quote_char = None
            index += 1
            continue
        if char in ('"', "'"):
            quote_char = char
            index += 1
            continue
        if char == "\\":
            index += 2
            continue
        if char in "*~|":
            probe = index + 1
            while probe < length and selector[probe].isspace():
                probe += 1
            if probe < length and selector[probe] == "=":
                return True
        index += 1
    return False


def validate_css_selector_rules(
    selector: str, key: str, *, max_length: int = MAX_SELECTOR_LENGTH
) -> str:
    """Apply the shared selector policy. CSS syntax itself is checked by the API model."""
    if not isinstance(selector, str):
        raise ValueError(f"Selector for '{key}' must be a string.")
    cleaned = selector.strip()
    if not cleaned:
        raise ValueError(f"Selector for '{key}' must not be empty.")
    if len(cleaned) > max_length:
        raise ValueError(
            f"Selector for '{key}' is too long (maximum {max_length} characters)."
        )
    reject_control_chars(cleaned, f"Selector for '{key}'")
    if selector_segment_count(cleaned) > MAX_SELECTOR_SEGMENTS:
        raise ValueError(
            f"Selector for '{key}' has too many combinator segments (maximum {MAX_SELECTOR_SEGMENTS})."
        )
    if cleaned.count("[") > MAX_ATTRIBUTE_BRACKETS:
        raise ValueError(
            f"Selector for '{key}' has too many attribute selectors (maximum {MAX_ATTRIBUTE_BRACKETS})."
        )
    if _selector_uses_forbidden_operator(cleaned):
        raise ValueError(
            f"Selector for '{key}' must not use *=, ~= or |= attribute operators."
        )
    compact = "".join(char for char in cleaned.lower() if not char.isspace())
    for pseudo in (":has", ":not", ":is", ":where"):
        if pseudo in compact:
            raise ValueError(
                f"Selector for '{key}' must not use :has(), :not(), :is() or :where() pseudo-selectors."
            )
    if not _balanced_delimiters(cleaned):
        raise ValueError(f"Selector for '{key}' is not a valid CSS selector.")
    return cleaned


def validate_render_selectors(selectors: Any) -> None:
    if selectors is None:
        return
    if not isinstance(selectors, dict) or len(selectors) > MAX_SELECTOR_KEYS:
        raise AppError(f"selectors must be an object with at most {MAX_SELECTOR_KEYS} keys.")
    for key, value in selectors.items():
        if not isinstance(key, str) or not SELECTOR_KEY_RE.fullmatch(key):
            raise AppError(
                "Selector keys must be 1-64 characters: letters, digits, '_', '-' or '.'."
            )
        if isinstance(value, list):
            values = value
        else:
            values = [value]
        if not values or len(values) > MAX_SELECTORS_PER_KEY or not all(
            isinstance(item, str) for item in values
        ):
            raise AppError(
                f"each selector must be a string or a list of at most {MAX_SELECTORS_PER_KEY} strings."
            )
        for item in values:
            try:
                validate_css_selector_rules(item, key)
            except ValueError as exc:
                raise AppError(str(exc)) from exc


def _require_clean_text(value: str, label: str) -> None:
    try:
        reject_control_chars(value, label)
    except ValueError as exc:
        raise AppError(str(exc)) from exc


def prevalidate_paid_payload(spec: Any, payload: Any) -> None:
    """Validate an already-parsed JSON payload before the MCP client attempts payment."""
    if not isinstance(payload, dict):
        raise AppError("Request body must be a JSON object.")
    field = str(getattr(spec, "input_field", ""))
    if field == "url":
        extra_keys = set(payload) - {"url", "share"}
        if "url" not in payload or extra_keys:
            raise AppError("The request needs url and may contain share.")
        if "share" in payload and not isinstance(payload.get("share"), bool):
            raise AppError("share must be a boolean.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
    elif field == "domain":
        extra_keys = set(payload) - {"domain", "share"}
        if "domain" not in payload or extra_keys:
            raise AppError("The request needs domain and may contain share.")
        if "share" in payload and not isinstance(payload.get("share"), bool):
            raise AppError("share must be a boolean.")
        domain = payload.get("domain")
        if not isinstance(domain, str):
            raise AppError("domain must be a string.")
        _require_clean_text(domain, "The domain")
        validate_domain_target(domain.strip())
    elif field == "render":
        if not set(payload) <= {"url", "selectors"} or "url" not in payload:
            raise AppError("The request needs url and may contain selectors.")
        url = payload["url"]
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
        validate_render_selectors(payload.get("selectors"))
    elif field == "structured_extract":
        extra = set(payload) - {"url", "schema", "selectors", "render_js"}
        if extra or "url" not in payload or "schema" not in payload:
            raise AppError("The request needs url and schema and may contain selectors and render_js.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
        schema = payload.get("schema")
        if not isinstance(schema, dict) or not 1 <= len(schema) <= 25:
            raise AppError("schema must be an object with 1 to 25 fields.")
        allowed_types = {"string", "number", "boolean", "array", "url"}
        for key, value in schema.items():
            if (
                not isinstance(key, str)
                or not 1 <= len(key) <= 64
                or key != key.strip()
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in key)
            ):
                raise AppError(
                    "schema field names must be 1-64 printable characters without leading or trailing whitespace."
                )
            if not isinstance(value, str) or value not in allowed_types:
                raise AppError(f"schema field '{key}' must use one of: array, boolean, number, string, url.")
        selectors = payload.get("selectors")
        if selectors is not None:
            if not isinstance(selectors, dict) or len(selectors) > len(schema):
                raise AppError("selectors must be an object with at most one selector per schema field.")
            for key, value in selectors.items():
                if not isinstance(key, str) or key not in schema:
                    raise AppError(f"selectors contains '{key}' which is not in schema.")
                if not isinstance(value, str):
                    raise AppError(f"Selector for '{key}' must be a string.")
                try:
                    validate_css_selector_rules(value, str(key), max_length=256)
                except ValueError as exc:
                    raise AppError(str(exc)) from exc
        if "render_js" in payload and not isinstance(payload.get("render_js"), bool):
            raise AppError("render_js must be a boolean.")
    elif field == "diff_monitor":
        if not set(payload) <= {"url", "previous_sha256", "previous_markdown"} or "url" not in payload:
            raise AppError("The request needs url and may contain previous_sha256 and previous_markdown.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
        previous_sha256 = payload.get("previous_sha256")
        if previous_sha256 is not None:
            if (
                not isinstance(previous_sha256, str)
                or len(previous_sha256) != 64
                or any(ch not in "0123456789abcdef" for ch in previous_sha256)
            ):
                raise AppError("previous_sha256 must be 64 lowercase hex characters.")
        previous_markdown = payload.get("previous_markdown")
        if previous_markdown is not None:
            if not isinstance(previous_markdown, str) or len(previous_markdown) > 100_000:
                raise AppError("previous_markdown must be a string of at most 100000 characters.")
            if "\x00" in previous_markdown:
                raise AppError("previous_markdown must not contain NUL characters.")
    elif field == "llms_audit":
        if not set(payload) <= {"url", "share"} or "url" not in payload:
            raise AppError("The request needs url and may contain share.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
        if "share" in payload and not isinstance(payload.get("share"), bool):
            raise AppError("share must be a boolean.")
    elif field == "search":
        if not set(payload) <= {"query", "max_results"} or "query" not in payload:
            raise AppError("The request needs query and may contain max_results.")
        query = payload.get("query")
        if not isinstance(query, str):
            raise AppError("query must be a string.")
        query = query.strip()
        _require_clean_text(query, "The query")
        if not 1 <= len(query) <= 200:
            validation_type = "string_too_short" if len(query) < 1 else "string_too_long"
            raise AppError(
                "query must be 1-200 printable characters.",
                details={"loc": "query", "validation_type": validation_type},
            )
        max_results = payload.get("max_results", 5)
        if (
            isinstance(max_results, bool)
            or not isinstance(max_results, int)
            or not 1 <= max_results <= 10
        ):
            raise AppError("max_results must be an integer from 1 to 10.")
    elif field == "amount_sats":
        if not set(payload) <= {"amount_sats", "rail"} or "amount_sats" not in payload:
            raise AppError("The request needs amount_sats and may contain rail.")
        if payload.get("rail", "lightning") not in ("lightning", "x402"):
            raise AppError("rail must be lightning or x402.")
        amount_sats = payload.get("amount_sats")
        if (
            isinstance(amount_sats, bool)
            or not isinstance(amount_sats, int)
            or amount_sats not in TOPUP_AMOUNTS
        ):
            allowed = ", ".join(str(amount) for amount in TOPUP_AMOUNTS)
            raise AppError(f"amount_sats must be one of {allowed}.")
    elif field == "screenshot":
        if not set(payload) <= {"url", "format", "full_page"} or "url" not in payload:
            raise AppError("The request needs url and may contain format and full_page.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
        if payload.get("format", "png") not in ("png", "pdf"):
            raise AppError("format must be png or pdf.")
        if "full_page" in payload and not isinstance(payload.get("full_page"), bool):
            raise AppError("full_page must be a boolean.")
    elif field == "webhook_box":
        if not set(payload) <= {"hmac_secret", "hmac_header"}:
            raise AppError("The webhook box request may contain only hmac_secret and hmac_header.")
        secret = payload.get("hmac_secret")
        header = payload.get("hmac_header")
        if secret is not None:
            if not isinstance(secret, str) or not 1 <= len(secret) <= 256:
                raise AppError("hmac_secret must be a string of 1-256 characters.")
            _require_clean_text(secret, "The hmac_secret")
        if header is not None:
            if not isinstance(header, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", header.strip()):
                raise AppError("hmac_header must contain only letters, digits and hyphens.")
            if secret is None:
                raise AppError("hmac_header requires hmac_secret.")
    elif field == "table_extract":
        if not set(payload) <= {"url", "render_js", "max_tables"} or "url" not in payload:
            raise AppError("The request needs url and may contain render_js and max_tables.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
        if "render_js" in payload and not isinstance(payload.get("render_js"), bool):
            raise AppError("render_js must be a boolean.")
        max_tables = payload.get("max_tables", 10)
        if isinstance(max_tables, bool) or not isinstance(max_tables, int) or not 1 <= max_tables <= 20:
            raise AppError("max_tables must be an integer from 1 to 20.")
    elif field == "workflow":
        if set(payload) != {"steps"}:
            raise AppError("The request must contain only the steps array.")
        steps = payload.get("steps")
        if not isinstance(steps, list) or not 2 <= len(steps) <= 4:
            raise AppError("steps must contain 2 to 4 workflow steps.")
        seen: set[str] = set()
        allowed = set(WORKFLOW_TOOL_ALLOWLIST)
        for step in steps:
            if not isinstance(step, dict) or set(step) != {"id", "tool", "input"}:
                raise AppError("Each workflow step needs exactly id, tool and input.")
            step_id = step.get("id")
            if not isinstance(step_id, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", step_id):
                raise AppError("Each workflow step id must match ^[A-Za-z][A-Za-z0-9_-]{0,31}$.")
            if step_id in seen:
                raise AppError("Workflow step ids must be unique.")
            seen.add(step_id)
            tool = step.get("tool")
            if not isinstance(tool, str) or tool not in allowed:
                raise AppError("Workflow step tool is not allowlisted.")
            if not isinstance(step.get("input"), dict):
                raise AppError("Each workflow step input must be a JSON object.")
            raw_url = step["input"].get("url")
            if tool in ("clean_markdown", "extract_metadata", "structured_extract", "table_extract", "fact_verify") and isinstance(raw_url, str) and "$" not in raw_url:
                validate_url_target(raw_url.strip())
    elif field == "fix_lookup":
        if not set(payload) <= {"error_text", "ecosystem", "voucher"} or "error_text" not in payload:
            raise AppError("The request needs error_text and may contain ecosystem and voucher.")
        error_text = payload.get("error_text")
        if not isinstance(error_text, str) or not 3 <= len(error_text.strip()) <= 4000:
            raise AppError("error_text must be a string of 3-4000 characters.")
        for key, limit in (("ecosystem", 40), ("voucher", 128)):
            value = payload.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > limit):
                raise AppError(f"{key} must be a string of at most {limit} characters.")
    elif field == "fix_contribute":
        if not set(payload) <= {"error_pattern", "ecosystem", "title", "solution", "tags"}:
            raise AppError("The request contains an unknown field.")
        for key, low, high in (
            ("error_pattern", 3, 500),
            ("ecosystem", 2, 40),
            ("title", 3, 160),
            ("solution", 10, FIX_SOLUTION_MAX_CHARS),
        ):
            value = payload.get(key)
            if not isinstance(value, str) or not low <= len(value.strip()) <= high:
                raise AppError(f"{key} must be a string of {low}-{high} characters.")
    elif field == "reputation":
        if "pubkey" not in payload or not isinstance(payload.get("pubkey"), str):
            raise AppError("pubkey is required.")
        if len(payload["pubkey"]) != 64 or any(c not in "0123456789abcdef" for c in payload["pubkey"]):
            raise AppError("pubkey must be 64 lowercase hex characters.")
    elif field == "vault_put":
        for key in ("pubkey", "signature", "ciphertext"):
            if not isinstance(payload.get(key), str) or not payload[key]:
                raise AppError(f"{key} is required.")
        if payload.get("alg", "AES-256-GCM") not in ("AES-256-GCM", "ChaCha20-Poly1305"):
            raise AppError("alg must be AES-256-GCM or ChaCha20-Poly1305.")
    elif field == "vault_access":
        for key in ("pubkey", "note_id", "signature"):
            if not isinstance(payload.get(key), str) or not payload[key]:
                raise AppError(f"{key} is required.")
    elif field == "report_share":
        extra_keys = set(payload) - {"url"}
        if "url" not in payload or extra_keys:
            raise AppError("The request must contain only the url field.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
    elif field == "pipeline":
        mode = payload.get("mode")
        if mode not in ("domain_deep_dive", "research_brief"):
            raise AppError("mode must be domain_deep_dive or research_brief.")
        allowed = {"mode"} | ({"domain", "url"} if mode == "domain_deep_dive" else {"query"})
        if not set(payload) <= allowed:
            raise AppError("The request contains an unknown field.")
        if mode == "domain_deep_dive":
            if ("domain" in payload) == ("url" in payload):
                raise AppError("domain_deep_dive needs exactly one of domain or url.")
            if "domain" in payload:
                value = payload.get("domain")
                if not isinstance(value, str):
                    raise AppError("domain must be a string.")
                _require_clean_text(value, "The domain")
                validate_domain_target(value.strip())
            else:
                value = payload.get("url")
                if not isinstance(value, str):
                    raise AppError("url must be a string.")
                _require_clean_text(value, "The URL")
                validate_url_target(value.strip())
        else:
            value = payload.get("query")
            if not isinstance(value, str) or not 1 <= len(value.strip()) <= 200:
                raise AppError("query must be a string of 1-200 characters.")
            _require_clean_text(value.strip(), "The query")
    elif field == "watch":
        if not set(payload) <= {"url", "duration", "notify", "webhook_url", "nostr_npub"} or "url" not in payload:
            raise AppError("The request needs url and may contain duration, notify, webhook_url and nostr_npub.")
        url = payload.get("url")
        if not isinstance(url, str):
            raise AppError("url must be a string.")
        _require_clean_text(url, "The URL")
        validate_url_target(url.strip())
        if not url.strip().lower().startswith("https://"):
            raise AppError("Watch URLs must use https://.")
        if payload.get("duration", "7d") not in ("7d", "30d"):
            raise AppError("duration must be 7d or 30d.")
        notify = payload.get("notify", "none")
        if notify not in ("none", "webhook", "nostr_dm"):
            raise AppError("notify must be none, webhook or nostr_dm.")
        if notify == "webhook":
            hook = payload.get("webhook_url")
            if not isinstance(hook, str):
                raise AppError("notify=webhook requires webhook_url.")
            validate_url_target(hook.strip())
            if not hook.strip().lower().startswith("https://"):
                raise AppError("webhook_url must use https://.")
        if notify == "nostr_dm":
            npub = payload.get("nostr_npub")
            if not isinstance(npub, str) or not (len(npub.strip()) == 63 and npub.strip().startswith("npub1")):
                raise AppError("notify=nostr_dm requires a valid nostr_npub.")
    elif field == "batch":
        if set(payload) != {"urls"} or not isinstance(payload.get("urls"), list):
            raise AppError("The request needs urls as a list of up to 5 URLs.")
        urls = payload["urls"]
        if not 1 <= len(urls) <= 5:
            raise AppError("urls must contain 1-5 public URLs.")
        for item in urls:
            if not isinstance(item, str):
                raise AppError("Each URL must be a string.")
            _require_clean_text(item, "Each URL")
            validate_url_target(item.strip())


# --- Bounded JSON parser shared with every trust boundary ---
from typing import Any, Callable

import json
from typing import Any, Callable

MAX_JSON_DEPTH = 32
MAX_JSON_BYTES = 1_048_576


class BoundedJSONError(ValueError):
    """Raised when JSON input is too large, too deep, duplicate-keyed or malformed."""

    def __init__(self, message: str, *, reason: str = "invalid_json") -> None:
        super().__init__(message)
        self.reason = reason


def _reject_constant(token: str) -> Any:
    raise BoundedJSONError(f"Invalid JSON constant: {token}", reason="invalid_constant")


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BoundedJSONError("Duplicate JSON keys are not allowed.", reason="duplicate_key")
        result[key] = value
    return result


def _scan_depth(text: str, max_depth: int) -> None:
    """Check bracket nesting without recursion, ignoring brackets inside strings."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > max_depth:
                raise BoundedJSONError(
                    f"JSON nesting exceeds the maximum depth of {max_depth}.",
                    reason="too_deep",
                )
        elif char in "}]":
            depth -= 1
            if depth < 0:
                raise BoundedJSONError("Invalid JSON nesting.", reason="invalid_json")


def loads_bounded(
    value: bytes | bytearray | memoryview | str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    reject_duplicate_keys: bool = False,
    reject_constants: bool = True,
    object_pairs_hook: Callable[[list[tuple[str, Any]]], Any] | None = None,
) -> Any:
    """Parse JSON after enforcing byte-size and nesting-depth limits.

    ``max_depth`` counts container nesting with the root container at depth 1. A
    UTF-8 byte limit is applied before decoding or scanning. Raises
    ``BoundedJSONError`` for every limit, duplicate-key, constant or syntax failure.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) > max_bytes:
            raise BoundedJSONError(
                f"JSON payload exceeds the maximum size of {max_bytes} bytes.",
                reason="too_large",
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BoundedJSONError("The JSON payload is not valid UTF-8.", reason="invalid_json") from exc
    elif isinstance(value, str):
        try:
            byte_length = len(value.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise BoundedJSONError("The JSON payload contains invalid Unicode.", reason="invalid_json") from exc
        if byte_length > max_bytes:
            raise BoundedJSONError(
                f"JSON payload exceeds the maximum size of {max_bytes} bytes.",
                reason="too_large",
            )
        text = value
    else:
        raise BoundedJSONError("JSON input must be text or bytes.", reason="invalid_json")

    if max_depth < 1:
        raise BoundedJSONError("JSON depth limit must be at least 1.", reason="invalid_json")
    if not text.strip():
        raise BoundedJSONError("The JSON payload is empty.", reason="invalid_json")
    _scan_depth(text, max_depth)
    hook = object_pairs_hook or (_reject_duplicate_pairs if reject_duplicate_keys else None)
    try:
        return json.loads(
            text,
            parse_constant=_reject_constant if reject_constants else None,
            object_pairs_hook=hook,
        )
    except BoundedJSONError:
        raise
    except RecursionError as exc:
        raise BoundedJSONError(
            f"JSON nesting exceeds the maximum depth of {max_depth}.", reason="too_deep"
        ) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise BoundedJSONError("The payload is not valid JSON.", reason="invalid_json") from exc


def loads_object_bounded(
    value: bytes | bytearray | memoryview | str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    reject_duplicate_keys: bool = False,
) -> dict[str, Any]:
    """Parse JSON and require a top-level object."""
    parsed = loads_bounded(
        value,
        max_bytes=max_bytes,
        max_depth=max_depth,
        reject_duplicate_keys=reject_duplicate_keys,
    )
    if not isinstance(parsed, dict):
        raise BoundedJSONError("JSON value must be an object.", reason="not_object")
    return parsed
