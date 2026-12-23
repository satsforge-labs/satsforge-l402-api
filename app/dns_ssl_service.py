"""Direct DNS lookups and TLS/SSL certificate auditing."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import re
import ssl
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import certifi
import dns.asyncresolver
import dns.exception
import dns.resolver
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from .errors import HostResolutionError, InvalidDomainError, InvalidURLError, SSRFBlockedError, UpstreamTimeoutError
from .html_utils import normalize_whitespace
from .security import (
    BLOCKED_HOSTNAMES,
    BLOCKED_SUFFIXES,
    SafeResolver,
    _to_ascii_hostname,
    is_ip_blocked,
)

logger = logging.getLogger(__name__)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_VALID_DMARC_POLICIES = frozenset({"none", "quarantine", "reject"})


# ---------------------------------------------------------------------------
# Domain validation and DNS
# ---------------------------------------------------------------------------


def validate_domain(raw: str) -> tuple[str, str]:
    """Validate a bare domain name. Returns (display_name, ascii_idna_name)."""
    if not isinstance(raw, str):
        raise InvalidDomainError("The domain must be a string.")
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

    try:
        ascii_preview = display.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise InvalidDomainError("The domain name is not valid.") from exc
    preview_labels = ascii_preview.split(".")
    if all(label.isdigit() for label in preview_labels) or preview_labels[-1].isdigit():
        raise InvalidDomainError("IP addresses and numeric-only hostnames are not accepted; provide a domain name.")
    try:
        # Always apply the same hostname policy as validate_target(), including for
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
    if any(not _DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise InvalidDomainError("The domain name contains an invalid label.")
    if all(label.isdigit() for label in labels) or labels[-1].isdigit():
        raise InvalidDomainError("IP addresses and numeric-only hostnames are not accepted; provide a domain name.")
    return display, ascii_domain


@dataclass
class DnsQueryResult:
    records: list[str]
    status: str = "no_records"  # ok | no_records | nxdomain | error
    error: str | None = None


def _filter_public_address_records(result: DnsQueryResult) -> DnsQueryResult:
    """Drop A/AAAA records that point at private, loopback or split-horizon ranges."""
    kept: list[str] = []
    for record in result.records:
        if is_ip_blocked(str(record)):
            continue
        kept.append(str(record))
    if len(kept) == len(result.records):
        return result
    if not kept and result.status == "ok":
        return DnsQueryResult([], "no_records", result.error)
    return DnsQueryResult(kept, result.status, result.error)


class SystemDnsClient:
    """Thin async wrapper around dnspython using the system resolvers."""

    def __init__(self, timeout_seconds: float = 5.0) -> None:
        self._timeout = float(timeout_seconds)

    async def query(self, name: str, rdtype: str) -> DnsQueryResult:
        resolver = dns.asyncresolver.Resolver(configure=True)
        resolver.timeout = self._timeout
        resolver.lifetime = max(self._timeout * 2.0, self._timeout + 0.5)
        try:
            answer = await resolver.resolve(name, rdtype, raise_on_no_answer=False, search=False)
        except dns.resolver.NXDOMAIN:
            return DnsQueryResult([], "nxdomain", None)
        except dns.resolver.NoAnswer:
            return DnsQueryResult([], "no_records", None)
        except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
            return DnsQueryResult([], "error", f"DNS query failed ({type(exc).__name__}).")
        except dns.exception.DNSException as exc:
            return DnsQueryResult([], "error", f"DNS query failed ({type(exc).__name__}).")
        except Exception as exc:  # resolver configuration / OS errors
            logger.warning("Unexpected DNS error for %s %s: %s", name, rdtype, type(exc).__name__)
            return DnsQueryResult([], "error", f"DNS query failed ({type(exc).__name__}).")

        if answer.rrset is None:
            return DnsQueryResult([], "no_records", None)
        try:
            rdatas = list(answer)
        except Exception:
            rdatas = []
        if not rdatas:
            return DnsQueryResult([], "no_records", None)

        records: list[str] = []
        if rdtype in ("A", "AAAA"):
            records = [str(getattr(rdata, "address", rdata)) for rdata in rdatas]
        elif rdtype == "MX":
            parsed: list[tuple[int, str]] = []
            for rdata in rdatas:
                try:
                    preference = int(rdata.preference)
                    exchange = rdata.exchange
                    exchange_text = (
                        exchange.to_text(omit_final_dot=True)
                        if hasattr(exchange, "to_text")
                        else str(exchange).rstrip(".")
                    )
                    parsed.append((preference, str(exchange_text)))
                except Exception:
                    continue
            parsed.sort(key=lambda item: (item[0], item[1]))
            records = [f"{preference} {exchange}" for preference, exchange in parsed]
        elif rdtype == "TXT":
            for rdata in rdatas:
                if hasattr(rdata, "strings"):
                    try:
                        records.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
                        continue
                    except Exception:
                        pass
                text = rdata.to_text() if hasattr(rdata, "to_text") else str(rdata)
                records.append(str(text).strip('"'))
        else:
            records = [rdata.to_text() if hasattr(rdata, "to_text") else str(rdata) for rdata in rdatas]

        if not records:
            return DnsQueryResult([], "no_records", None)
        return DnsQueryResult(records, "ok", None)


# ---------------------------------------------------------------------------
# SPF, DMARC and MX parsing
# ---------------------------------------------------------------------------


def parse_mx_records(records: list[str]) -> list[dict[str, Any]]:
    parsed: list[dict[str, Any]] = []
    for record in records:
        parts = str(record).strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        exchange = parts[1].strip().rstrip(".").lower()
        if not exchange:
            continue
        parsed.append({"priority": int(parts[0]), "exchange": exchange})
    parsed.sort(key=lambda item: (item["priority"], item["exchange"]))
    return parsed


def analyze_spf(txt_records: list[str]) -> dict[str, Any]:
    spf_records: list[str] = []
    for record in txt_records:
        stripped = str(record).strip()
        tokens = stripped.split(None, 1)
        if tokens and tokens[0].lower() == "v=spf1":
            spf_records.append(stripped)

    if not spf_records:
        return {
            "found": False,
            "record": None,
            "valid": False,
            "all": None,
            "dns_lookups_estimated": 0,
            "issues": ["missing_spf_record"],
        }

    issues: list[str] = []
    if len(spf_records) > 1:
        issues.append("multiple_spf_records")

    record = spf_records[0]
    terms = record.split()[1:]
    all_qualifier: str | None = None
    lookup_count = 0
    lookup_mechanisms = {"include", "a", "mx", "ptr", "exists", "redirect"}
    for term in terms:
        lowered = term.lower()
        if lowered in ("-all", "~all", "+all", "?all", "all"):
            all_qualifier = "+all" if lowered == "all" else lowered
            continue
        mechanism = lowered[1:] if lowered[:1] in "+-~?" else lowered
        name = mechanism.split("=", 1)[0].split(":", 1)[0].split("/", 1)[0]
        if name in lookup_mechanisms:
            lookup_count += 1

    if all_qualifier is None:
        issues.append("missing_all_mechanism")
    elif all_qualifier == "+all":
        issues.append("permissive_all_mechanism")
    elif all_qualifier == "?all":
        issues.append("neutral_all_mechanism")
    if lookup_count > 10:
        issues.append("too_many_dns_lookups")

    severe = {"multiple_spf_records", "permissive_all_mechanism", "too_many_dns_lookups"}
    valid = len(spf_records) == 1 and not any(issue in severe for issue in issues)
    return {
        "found": True,
        "record": record,
        "valid": valid,
        "all": all_qualifier,
        "dns_lookups_estimated": lookup_count,
        "issues": issues,
    }


def analyze_dmarc(txt_records: list[str]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "found": False,
        "record": None,
        "valid": False,
        "policy": None,
        "subdomain_policy": None,
        "percentage": None,
        "rua": [],
        "ruf": [],
        "alignment": {"dkim": None, "spf": None},
        "issues": [],
    }

    dmarc_records: list[str] = []
    for raw in txt_records:
        stripped = str(raw).strip()
        head = stripped.split(";", 1)[0].strip().lower()
        if head == "v=dmarc1" or head.startswith("v=dmarc1 ") or head.startswith("v=dmarc1\t"):
            dmarc_records.append(stripped)

    if not dmarc_records:
        result["issues"] = ["missing_dmarc_record"]
        return result

    issues: list[str] = []
    if len(dmarc_records) > 1:
        issues.append("multiple_dmarc_records")
    record = dmarc_records[0]
    tags: dict[str, str] = {}
    for part in record.split(";")[1:]:
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            issues.append("malformed_tag")
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if not key:
            issues.append("malformed_tag")
            continue
        if key in tags:
            issues.append("duplicate_tag")
            continue
        tags[key] = value

    policy_raw = tags.get("p")
    policy = policy_raw.strip().lower() if policy_raw else None
    if policy not in _VALID_DMARC_POLICIES:
        issues.append("missing_or_invalid_policy")
        policy = policy if policy else None

    subdomain_raw = tags.get("sp")
    subdomain_policy = subdomain_raw.strip().lower() if subdomain_raw else None
    if subdomain_policy is not None and subdomain_policy not in _VALID_DMARC_POLICIES:
        issues.append("invalid_subdomain_policy")

    percentage: int | None = 100
    if "pct" in tags:
        try:
            percentage = int(tags["pct"])
            if not 0 <= percentage <= 100:
                raise ValueError
        except ValueError:
            percentage = None
            issues.append("invalid_pct")

    alignment: dict[str, str | None] = {}
    for tag_name, output_name in (("adkim", "dkim"), ("aspf", "spf")):
        value = tags.get(tag_name, "r").strip().lower()
        if value not in ("r", "s"):
            issues.append("invalid_alignment")
            alignment[output_name] = None
        else:
            alignment[output_name] = value

    rua = [item.strip() for item in tags.get("rua", "").split(",") if item.strip()]
    ruf = [item.strip() for item in tags.get("ruf", "").split(",") if item.strip()]

    blocking_issues = {
        "multiple_dmarc_records",
        "malformed_tag",
        "duplicate_tag",
        "missing_or_invalid_policy",
        "invalid_subdomain_policy",
        "invalid_pct",
        "invalid_alignment",
    }
    valid = len(dmarc_records) == 1 and policy in _VALID_DMARC_POLICIES and not any(
        issue in blocking_issues for issue in issues
    )

    result.update(
        {
            "found": True,
            "record": record,
            "valid": valid,
            "policy": policy,
            "subdomain_policy": subdomain_policy,
            "percentage": percentage,
            "rua": rua,
            "ruf": ruf,
            "alignment": alignment,
            "issues": issues,
        }
    )
    return result


# ---------------------------------------------------------------------------
# Certificate parsing and TLS inspection
# ---------------------------------------------------------------------------


def _utc_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _name_to_dict(name: x509.Name) -> dict[str, str]:
    mapping = (
        (NameOID.COMMON_NAME, "common_name"),
        (NameOID.ORGANIZATION_NAME, "organization"),
        (NameOID.ORGANIZATIONAL_UNIT_NAME, "organizational_unit"),
        (NameOID.COUNTRY_NAME, "country"),
        (NameOID.STATE_OR_PROVINCE_NAME, "state_or_province"),
        (NameOID.LOCALITY_NAME, "locality"),
    )
    output: dict[str, str] = {}
    for oid, key in mapping:
        try:
            attributes = name.get_attributes_for_oid(oid)
        except Exception:
            attributes = []
        if attributes:
            output[key] = str(attributes[0].value)
    return output


def hostname_matches(pattern: str, hostname: str) -> bool:
    """RFC 6125-style DNS name matching with a single left-most wildcard label."""
    candidate = str(pattern).strip().lower().rstrip(".")
    host = str(hostname).strip().lower().rstrip(".")
    if not candidate or not host:
        return False
    try:
        if not candidate.isascii():
            candidate = candidate.encode("idna").decode("ascii").lower()
        if not host.isascii():
            host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    if candidate == host:
        return True
    if candidate.startswith("*."):
        suffix = candidate[2:]
        if not suffix or "*" in suffix:
            return False
        if host.endswith("." + suffix):
            prefix = host[: -(len(suffix) + 1)]
            return bool(prefix) and "." not in prefix
    return False


def analyze_certificate(der: bytes, hostname: str, now: datetime | None = None) -> dict[str, Any]:
    """Parse a DER certificate and evaluate expiry and hostname matching."""
    try:
        certificate = x509.load_der_x509_certificate(der)
    except Exception as exc:
        raise ValueError("Could not parse the TLS certificate.") from exc
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)

    issuer_dn = _name_to_dict(certificate.issuer)
    subject_dn = _name_to_dict(certificate.subject)

    try:
        san_extension = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        dns_names = [str(name) for name in san_extension.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        dns_names = []

    not_before = getattr(certificate, "not_valid_before_utc", None)
    if not_before is None:  # pragma: no cover - older cryptography
        not_before = certificate.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(certificate, "not_valid_after_utc", None)
    if not_after is None:  # pragma: no cover - older cryptography
        not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)

    if dns_names:
        matches_hostname = any(hostname_matches(name, hostname) for name in dns_names)
    else:
        common_name = subject_dn.get("common_name")
        matches_hostname = hostname_matches(common_name, hostname) if common_name else False

    days_remaining = math.floor((not_after - moment).total_seconds() / 86400.0)
    expired = moment >= not_after
    not_yet_valid = moment < not_before
    validity_days = int(round((not_after - not_before).total_seconds() / 86400.0))
    issuer = issuer_dn.get("organization") or issuer_dn.get("common_name") or "Unknown"

    return {
        "issuer": issuer,
        "issuer_dn": issuer_dn,
        "subject": subject_dn,
        "subject_alt_names": dns_names,
        "valid_from": _utc_iso(not_before),
        "valid_to": _utc_iso(not_after),
        "days_remaining": days_remaining,
        "validity_days": validity_days,
        "expired": expired,
        "not_yet_valid": not_yet_valid,
        "hostname_matches": matches_hostname,
        "certificate_valid": (not expired) and (not not_yet_valid) and matches_hostname,
    }


def _tls_failure(
    hostname: str,
    error: str,
    *,
    ip: str | None = None,
    port: int = 443,
) -> dict[str, Any]:
    return {
        "checked": False,
        "hostname": hostname,
        "ip": ip,
        "port": port,
        "valid": False,
        "trusted_chain": None,
        "hostname_matches": None,
        "issuer": None,
        "issuer_dn": {},
        "subject": {},
        "subject_alt_names": [],
        "valid_from": None,
        "valid_to": None,
        "days_remaining": None,
        "validity_days": None,
        "expired": None,
        "not_yet_valid": None,
        "tls_version": None,
        "cipher": None,
        "error": error,
    }


def _tls_error_message(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"TLS certificate verification failed: {getattr(exc, 'verify_message', None) or type(exc).__name__}."
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "TLS handshake timed out."
    if isinstance(exc, ssl.SSLError):
        reason = getattr(exc, "reason", None) or type(exc).__name__
        return f"TLS handshake failed: {reason}."
    if isinstance(exc, OSError):
        return f"Could not connect: {type(exc).__name__}."
    return f"TLS inspection failed: {type(exc).__name__}."


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
    except Exception:
        pass


async def _open_unverified(
    ip: str,
    port: int,
    server_hostname: str,
    timeout: float,
) -> tuple[str | None, str | None, bytes | None]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            host=ip,
            port=port,
            ssl=context,
            server_hostname=server_hostname,
            ssl_handshake_timeout=timeout,
        ),
        timeout=timeout + 0.5,
    )
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            return None, None, None
        der = ssl_object.getpeercert(binary_form=True)
        cipher_info = ssl_object.cipher()
        cipher_name = cipher_info[0] if isinstance(cipher_info, tuple) and cipher_info else None
        return ssl_object.version(), cipher_name, der
    finally:
        await _close_writer(writer)


async def _check_chain_trusted(ip: str, port: int, server_hostname: str, timeout: float) -> tuple[bool, str | None]:
    context = ssl.create_default_context(cafile=certifi.where())
    context.check_hostname = False  # hostname matching is checked separately from the leaf certificate
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=ip,
                port=port,
                ssl=context,
                server_hostname=server_hostname,
                ssl_handshake_timeout=timeout,
            ),
            timeout=timeout + 0.5,
        )
    except ssl.SSLCertVerificationError as exc:
        return False, getattr(exc, "verify_message", None) or str(exc)
    except Exception as exc:
        return False, _tls_error_message(exc)
    await _close_writer(writer)
    return True, None


async def _inspect_tls_endpoint(
    ip: str,
    hostname: str,
    *,
    server_hostname: str | None = None,
    port: int = 443,
    timeout: float = 8.0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Inspect one already-validated IP endpoint (internal helper; callers enforce SSRF policy)."""
    result = _tls_failure(hostname, "TLS handshake failed.", ip=ip, port=port)
    sni = server_hostname or hostname
    try:
        tls_version, cipher_name, der = await _open_unverified(ip, port, sni, timeout)
    except Exception as exc:
        result["error"] = _tls_error_message(exc)
        return result

    if not der:
        result["error"] = "The server did not present a TLS certificate."
        return result

    try:
        cert_info = analyze_certificate(der, hostname, now=now)
    except ValueError:
        result["error"] = "The server presented an unparsable TLS certificate."
        return result

    result.update(cert_info)
    result["checked"] = True
    result["tls_version"] = tls_version
    result["cipher"] = cipher_name

    chain_ok, chain_error = await _check_chain_trusted(ip, port, sni, timeout)
    result["trusted_chain"] = chain_ok

    reasons: list[str] = []
    if not chain_ok:
        reasons.append(f"certificate chain is not trusted ({chain_error})" if chain_error else "certificate chain is not trusted")
    if not cert_info["hostname_matches"]:
        reasons.append(f"certificate does not match hostname {hostname}")
    if cert_info["expired"]:
        reasons.append("certificate has expired")
    if cert_info["not_yet_valid"]:
        reasons.append("certificate is not yet valid")
    result["valid"] = bool(chain_ok and cert_info["certificate_valid"])
    result["error"] = "; ".join(reasons) + "." if reasons else None
    result.pop("certificate_valid", None)
    return result


async def probe_tls(
    domain: str,
    *,
    resolver: SafeResolver | None = None,
    timeout: float = 8.0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Resolve a domain to validated public IPs and inspect its TLS certificate on port 443."""
    display_domain, ascii_domain = validate_domain(domain)
    resolver = resolver or SafeResolver(timeout=min(5.0, timeout))
    try:
        ips = await resolver.resolve_public_ips(ascii_domain, 443)
    except HostResolutionError:
        return _tls_failure(display_domain, "Could not resolve the domain to a public IP address.", port=443)
    # SSRFBlockedError from the resolver propagates so private targets are rejected hard.

    last_error = "No public IP address is available for TLS inspection."
    for ip in ips[:3]:
        result = await _inspect_tls_endpoint(
            ip,
            display_domain,
            server_hostname=ascii_domain,
            port=443,
            timeout=timeout,
            now=now,
        )
        if result.get("checked"):
            return result
        last_error = result.get("error") or "TLS handshake failed."
    return _tls_failure(display_domain, last_error, port=443)


# ---------------------------------------------------------------------------
# Combined audit
# ---------------------------------------------------------------------------


class DnsSslAuditor:
    """Combine direct DNS records, SPF/DMARC analysis, TLS inspection and findings."""

    def __init__(
        self,
        *,
        dns_client: Any | None = None,
        resolver: SafeResolver | None = None,
        tls_probe: Callable[[str], Awaitable[dict[str, Any]]] | None = None,
        tls_timeout_seconds: float = 8.0,
        audit_timeout_seconds: float = 12.0,
    ) -> None:
        self._dns = dns_client or SystemDnsClient()
        self._resolver = resolver or SafeResolver(timeout=5.0)
        self._tls_probe = tls_probe
        self._tls_timeout = float(tls_timeout_seconds)
        self._audit_timeout = float(audit_timeout_seconds)

    def close(self) -> None:
        """Close the shared resolver pool used for TLS probes."""
        close_resolver = getattr(self._resolver, "close", None)
        if callable(close_resolver):
            close_resolver()

    async def _safe_query(self, name: str, rdtype: str) -> DnsQueryResult:
        try:
            result = await self._dns.query(name, rdtype)
        except Exception as exc:
            logger.warning("DNS client raised for %s %s: %s", name, rdtype, type(exc).__name__)
            return DnsQueryResult([], "error", f"DNS query failed ({type(exc).__name__}).")
        if not isinstance(result, DnsQueryResult):
            return DnsQueryResult([], "error", "DNS client returned an invalid result.")
        return result

    async def audit(self, domain_input: str) -> dict[str, Any]:
        """Run the complete DNS/TLS audit inside one hard total deadline."""
        try:
            async with asyncio.timeout(self._audit_timeout):
                return await self._audit(domain_input)
        except TimeoutError as exc:
            raise UpstreamTimeoutError(
                "The DNS and TLS audit did not finish within its total deadline."
            ) from exc

    async def _audit(self, domain_input: str) -> dict[str, Any]:
        display_domain, ascii_domain = validate_domain(domain_input)
        now = datetime.now(timezone.utc)

        dmarc_name = f"_dmarc.{ascii_domain}"
        if len(dmarc_name) > 253:
            dmarc_query = asyncio.sleep(0, result=DnsQueryResult([], "error", "The DMARC query name exceeds 253 characters."))
        else:
            dmarc_query = self._safe_query(dmarc_name, "TXT")

        a_res, aaaa_res, mx_res, txt_res, dmarc_res = await asyncio.gather(
            self._safe_query(ascii_domain, "A"),
            self._safe_query(ascii_domain, "AAAA"),
            self._safe_query(ascii_domain, "MX"),
            self._safe_query(ascii_domain, "TXT"),
            dmarc_query,
        )
        # Split-horizon or internal DNS answers (RFC 1918, loopback, CGNAT/Tailscale) must
        # never be exposed through a paid audit report.
        a_res = _filter_public_address_records(a_res)
        aaaa_res = _filter_public_address_records(aaaa_res)

        spf = analyze_spf(txt_res.records if txt_res.status == "ok" else [])
        dmarc = analyze_dmarc(dmarc_res.records if dmarc_res.status == "ok" else [])
        dmarc["query_name"] = dmarc_name
        dmarc["query_status"] = dmarc_res.status

        # TLS inspection: the probe uses SafeResolver and connects only to validated public IPs.
        if self._tls_probe is not None:
            try:
                probe_result = await self._tls_probe(display_domain)
            except SSRFBlockedError:
                raise
            except Exception as exc:
                probe_result = _tls_failure(display_domain, f"TLS probe failed: {type(exc).__name__}.")
            tls = _tls_failure(display_domain, "TLS check failed.")
            if isinstance(probe_result, dict):
                tls.update(probe_result)
        else:
            tls = await probe_tls(
                display_domain,
                resolver=self._resolver,
                timeout=self._tls_timeout,
                now=now,
            )

        findings: list[dict[str, str]] = []

        def add(severity: str, code: str, message: str) -> None:
            findings.append({"severity": severity, "code": code, "message": message})

        query_sections = {"A": a_res, "AAAA": aaaa_res, "MX": mx_res, "TXT": txt_res}
        for record_type, section in query_sections.items():
            if section.status == "error":
                suffix = f" ({section.error})" if section.error else ""
                add("medium", f"dns_{record_type.lower()}_lookup_failed", f"The {record_type} DNS lookup failed{suffix}.")

        if not a_res.records and not aaaa_res.records:
            if a_res.status != "error" and aaaa_res.status != "error":
                add("high", "no_dns_addresses", "The domain has no A or AAAA records.")

        # SPF findings
        if not spf["found"]:
            if txt_res.status != "error":
                add("medium", "spf_missing", "No SPF record was found in the domain's TXT records.")
        else:
            if "multiple_spf_records" in spf["issues"]:
                add("high", "spf_multiple_records", "Multiple SPF records were found; this invalidates SPF.")
            if "permissive_all_mechanism" in spf["issues"]:
                add("high", "spf_permissive_all", "The SPF record ends with +all, which authorizes every sender.")
            if "neutral_all_mechanism" in spf["issues"]:
                add("low", "spf_neutral_all", "The SPF record ends with ?all (neutral); no sender is explicitly rejected.")
            if "missing_all_mechanism" in spf["issues"]:
                add("low", "spf_missing_all", "The SPF record has no all mechanism.")
            if "too_many_dns_lookups" in spf["issues"]:
                add("medium", "spf_too_many_lookups", "The SPF record exceeds the limit of 10 DNS lookups.")

        # DMARC findings
        if dmarc_res.status == "error":
            suffix = f" ({dmarc_res.error})" if dmarc_res.error else ""
            add("medium", "dns_dmarc_lookup_failed", f"The DMARC TXT lookup failed{suffix}.")
        elif not dmarc["found"]:
            add("medium", "dmarc_missing", "No DMARC record was found at _dmarc." + ascii_domain + ".")
        else:
            if "multiple_dmarc_records" in dmarc["issues"]:
                add("high", "dmarc_multiple_records", "Multiple DMARC records were found; receivers will ignore DMARC.")
            if "missing_or_invalid_policy" in dmarc["issues"]:
                add("high", "dmarc_invalid_policy", "The DMARC record is missing a valid p= policy.")
            if "invalid_subdomain_policy" in dmarc["issues"]:
                add("medium", "dmarc_invalid_subdomain_policy", "The DMARC sp= tag is not none, quarantine or reject.")
            if "invalid_pct" in dmarc["issues"]:
                add("medium", "dmarc_invalid_pct", "The DMARC pct= tag is not a number between 0 and 100.")
            if "malformed_tag" in dmarc["issues"] or "duplicate_tag" in dmarc["issues"] or "invalid_alignment" in dmarc["issues"]:
                add("medium", "dmarc_malformed_record", "The DMARC record contains malformed, duplicate or invalid tags.")
            if dmarc["policy"] == "none":
                add("low", "dmarc_policy_none", "DMARC policy is p=none (monitoring only, no enforcement).")
            elif dmarc["policy"] == "quarantine":
                add("info", "dmarc_policy_quarantine", "DMARC policy is p=quarantine.")
            if isinstance(dmarc["percentage"], int) and dmarc["percentage"] < 100:
                add("low", "dmarc_partial_enforcement", f"DMARC applies to only {dmarc['percentage']}% of messages (pct).")

        # TLS findings
        if not tls.get("checked"):
            add("high", "tls_check_failed", f"TLS certificate could not be checked: {tls.get('error') or 'connection failed'}.")
        else:
            if tls.get("expired"):
                add("critical", "tls_certificate_expired", f"The TLS certificate expired on {tls.get('valid_to')}.")
            elif tls.get("not_yet_valid"):
                add("high", "tls_certificate_not_yet_valid", f"The TLS certificate is not valid before {tls.get('valid_from')}.")
            if tls.get("hostname_matches") is False:
                add("critical", "tls_hostname_mismatch", f"The TLS certificate does not match {display_domain}.")
            if tls.get("trusted_chain") is False:
                add("high", "tls_untrusted_chain", f"The TLS certificate chain is not trusted ({tls.get('error') or 'unknown reason'}).")
            days_remaining = tls.get("days_remaining")
            if isinstance(days_remaining, int) and not tls.get("expired"):
                if days_remaining <= 14:
                    add("high", "tls_certificate_expiring_soon", f"The TLS certificate expires in {days_remaining} days.")
                elif days_remaining <= 30:
                    add("medium", "tls_certificate_expiring_soon", f"The TLS certificate expires in {days_remaining} days.")
            if tls.get("tls_version") and tls.get("tls_version") not in ("TLSv1.2", "TLSv1.3"):
                add("high", "tls_outdated_protocol", f"The server negotiated an outdated TLS version ({tls.get('tls_version')}).")
            if not tls.get("valid") and not any(finding["code"].startswith("tls_") for finding in findings):
                add("high", "tls_invalid_certificate", f"The TLS certificate is not valid: {tls.get('error') or 'unknown reason'}.")

        severity_order = ("critical", "high", "medium", "low", "info")
        summary = {severity: 0 for severity in severity_order}
        for finding in findings:
            summary[finding["severity"]] += 1
        weights = {"critical": 40, "high": 20, "medium": 10, "low": 5, "info": 0}
        score = max(0, 100 - sum(weights[finding["severity"]] for finding in findings))

        dns_section = {
            "A": {"records": list(a_res.records), "status": a_res.status, "error": a_res.error},
            "AAAA": {"records": list(aaaa_res.records), "status": aaaa_res.status, "error": aaaa_res.error},
            "MX": {
                "records": parse_mx_records(mx_res.records) if mx_res.status == "ok" else [],
                "status": mx_res.status,
                "error": mx_res.error,
            },
            "TXT": {"records": list(txt_res.records), "status": txt_res.status, "error": txt_res.error},
            "SPF": spf,
            "DMARC": dmarc,
        }

        return {
            "domain": display_domain,
            "ascii_domain": ascii_domain,
            "audited_at": _utc_iso(now),
            "dns": dns_section,
            "tls": tls,
            "findings": findings,
            "findings_summary": summary,
            "score": score,
        }
