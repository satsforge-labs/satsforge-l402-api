"""Deterministic structured price and stock extraction for price-watch."""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .bounded_json import loads_bounded
from .extractor import sanitize_extracted_text
from .html_utils import extract_title, normalize_whitespace
from .markdown_service import MAX_PARSE_HTML_BYTES

MAX_JSONLD_SCRIPTS = 40
MAX_JSONLD_CHARS = 200_000
MAX_OFFERS = 10

_CURRENCY_SIGNS = {
    "$": "USD",
    "€": "EUR",
    "£": "GBP",
    "¥": "JPY",
    "₹": "INR",
}
_CURRENCY_CODES = (
    "USD", "EUR", "GBP", "JPY", "INR", "CAD", "AUD", "CHF", "CNY",
    "USDC", "SATS", "SAT", "BTC", "ETH",
)
_CURRENCY_PRICE_RE = re.compile(
    r"(?<![A-Za-z0-9])([$€£¥₹])\s?(\d{1,9}(?:[.,]\d{1,4})?)"
)
_CODE_PRICE_RE = re.compile(
    r"(?<![A-Za-z0-9])(\d{1,9}(?:[.,]\d{1,4})?)\s?("
    + "|".join(_CURRENCY_CODES)
    + r")\b",
    re.IGNORECASE,
)
_NUMBER_ONLY_PRICE_RE = re.compile(
    r"(?i)\b(?:price|cost|amount|from|only|per\s+month|/mo|/month)\b[^\n]{0,24}?"
    r"(\d{1,9}(?:[.,]\d{1,2})?)"
)
_PLAN_WORDS_RE = re.compile(
    r"\b(starter|basic|pro|professional|plus|team|business|enterprise|premium|growth|scale|free)\b",
    re.IGNORECASE,
)
_PLAN_LABEL_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9+.-]{1,24}(?:\s+[A-Z][A-Za-z0-9+.-]{1,24}){0,2})\s+(?:plan|tier)\b"
)
_SKU_RE = re.compile(r"(?i)\b(?:sku|item\s*#|product\s*id|model)\s*[:#]?\s*([A-Za-z0-9._-]{2,64})")
_STOCK_WORDS = (
    ("out_of_stock", ("out of stock", "sold out", "unavailable", "currently unavailable", "not available")),
    ("preorder", ("pre-order", "preorder", "pre order")),
    ("backorder", ("back-order", "backorder", "back order")),
    ("in_stock", ("in stock", "available now", "add to cart", "ships within", "ready to ship", "instock")),
)


def _clean(value: Any, limit: int = 300) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        value = str(value)
    if not isinstance(value, str):
        return None
    cleaned = sanitize_extracted_text(value)
    if not cleaned:
        return None
    cleaned = normalize_whitespace(cleaned)
    return cleaned[:limit].strip() or None


def _parse_number(raw: Any) -> float | None:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, (int, float)):
        try:
            number = float(raw)
        except (TypeError, ValueError, OverflowError):
            return None
        return number if math.isfinite(number) and 0 <= number <= 1e12 else None
    if not isinstance(raw, str):
        return None
    text = raw.strip().replace("\u00a0", " ").replace(" ", "")
    for symbol in ("$", "€", "£", "¥", "₹"):
        text = text.replace(symbol, "")
    for code in _CURRENCY_CODES:
        if text.lower().endswith(code.lower()):
            text = text[: -len(code)]
        if text.lower().startswith(code.lower()):
            text = text[len(code):]
    text = text.strip()
    if not text or not any(ch.isdigit() for ch in text):
        return None
    if "," in text and "." in text:
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    elif "," in text:
        pieces = text.split(",")
        if len(pieces) == 2 and 1 <= len(pieces[1]) <= 2:
            text = pieces[0] + "." + pieces[1]
        elif len(pieces) > 1 and all(len(piece) == 3 for piece in pieces[1:]):
            text = "".join(pieces)
        else:
            text = pieces[0] + "." + "".join(pieces[1:])
    try:
        number = float(text)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number) or number < 0 or number > 1e12:
        return None
    return number


def _currency_code(raw: Any, fallback: str | None = None) -> str | None:
    text = _clean(raw, 24)
    if text:
        upper = text.upper().replace(" ", "")
        if upper in _CURRENCY_CODES:
            return upper
        for symbol, code in _CURRENCY_SIGNS.items():
            if symbol in text:
                return code
        for code in _CURRENCY_CODES:
            if upper == code or upper.endswith(code):
                return code
    return fallback


def normalize_availability(value: Any) -> str:
    """Map schema.org URLs, booleans and free text to a stable availability label."""
    if isinstance(value, bool):
        return "in_stock" if value else "out_of_stock"
    if value is None:
        return "unknown"
    text = str(value).strip().lower()
    if not text:
        return "unknown"
    if any(token in text for token in ("outofstock", "out of stock", "soldout", "sold out", "unavailable")):
        return "out_of_stock"
    if "preorder" in text or "pre-order" in text or "pre order" in text:
        return "preorder"
    if "backorder" in text or "back-order" in text or "back order" in text:
        return "backorder"
    if "limitedavailability" in text or "limited availability" in text:
        return "limited_availability"
    if "instock" in text or "in stock" in text or "available" in text or text in ("true", "yes"):
        return "in_stock"
    return "unknown"


def in_stock_from_availability(availability: str) -> bool | None:
    if availability in ("in_stock", "limited_availability"):
        return True
    if availability in ("out_of_stock", "preorder", "backorder"):
        return False
    return None


def _detect_availability_from_text(text: str) -> str:
    lowered = text.lower()
    for label, words in _STOCK_WORDS:
        if any(word in lowered for word in words):
            return label
    return "unknown"


def _extract_plan_from_text(text: str) -> str | None:
    label_match = _PLAN_LABEL_RE.search(text)
    if label_match:
        return _clean(label_match.group(1), 80)
    word_match = _PLAN_WORDS_RE.search(text)
    if word_match:
        return word_match.group(1).capitalize()
    return None


def _json_ld_nodes(soup: Any) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    count = 0
    for script in soup.find_all("script", limit=MAX_JSONLD_SCRIPTS * 2):
        if count >= MAX_JSONLD_SCRIPTS or len(nodes) >= 200:
            break
        script_type = str(script.get("type") or "").split(";", 1)[0].strip().lower()
        if script_type != "application/ld+json":
            continue
        raw = script.string if script.string is not None else script.get_text()
        if not raw or len(raw) > MAX_JSONLD_CHARS:
            continue
        count += 1
        try:
            parsed = loads_bounded(raw, max_bytes=MAX_JSONLD_CHARS, max_depth=32)
        except Exception:
            continue

        def walk(node: Any, depth: int = 0) -> None:
            if depth > 20 or len(nodes) >= 200:
                return
            if isinstance(node, dict):
                nodes.append(node)
                for value in node.values():
                    if isinstance(value, (dict, list)):
                        walk(value, depth + 1)
            elif isinstance(node, list):
                for item in node[:100]:
                    if isinstance(item, (dict, list)):
                        walk(item, depth + 1)

        walk(parsed)
    return nodes


def _node_types(node: dict[str, Any]) -> set[str]:
    raw = node.get("@type")
    values: list[str] = []
    if isinstance(raw, str):
        values = [raw]
    elif isinstance(raw, list):
        values = [item for item in raw if isinstance(item, str)]
    return {item.strip().lower() for item in values}


def _offer_from_dict(
    offer: dict[str, Any],
    *,
    product: dict[str, Any] | None,
    page_title: str | None,
    page_availability: str,
) -> dict[str, Any] | None:
    product = product or {}
    price_spec = offer.get("priceSpecification")
    if not isinstance(price_spec, dict):
        price_spec = {}
    price_value = None
    for candidate in (
        offer.get("price"),
        offer.get("lowPrice"),
        price_spec.get("price"),
        price_spec.get("lowPrice"),
        product.get("price"),
        product.get("lowPrice"),
    ):
        price_value = _parse_number(candidate)
        if price_value is not None:
            break
    currency = _currency_code(
        offer.get("priceCurrency")
        or price_spec.get("priceCurrency")
        or product.get("priceCurrency")
    )
    product_name = _clean(product.get("name") or product.get("headline"), 160)
    offer_name = _clean(offer.get("name"), 120)
    title = _clean(page_title, 160) or product_name or offer_name
    sku = _clean(
        offer.get("sku")
        or product.get("sku")
        or product.get("mpn")
        or product.get("gtin13")
        or product.get("gtin")
        or product.get("productID")
        or product.get("identifier"),
        80,
    )
    availability = normalize_availability(
        offer.get("availability") or product.get("availability") or page_availability
    )
    if availability == "unknown" and page_availability != "unknown":
        availability = page_availability
    plan = _clean(
        offer.get("plan")
        or offer.get("name")
        or product.get("plan")
        or product.get("category")
        or product.get("model")
        or product_name,
        120,
    )
    if price_value is None and currency is None and sku is None and title is None:
        return None
    return {
        "title": title,
        "price": price_value,
        "currency": currency,
        "plan": plan,
        "in_stock": in_stock_from_availability(availability),
        "availability": availability,
        "sku": sku,
    }


def _extract_offers_from_json_ld(
    nodes: list[dict[str, Any]], *, page_title: str | None, page_availability: str
) -> list[dict[str, Any]]:
    offers: list[dict[str, Any]] = []
    seen_products: set[int] = set()
    for node in nodes:
        types = _node_types(node)
        if not ({"product", "vehicle", "book", "course", "softwareapplication"} & types):
            continue
        if id(node) in seen_products:
            continue
        seen_products.add(id(node))
        raw_offers = node.get("offers")
        if raw_offers is None:
            raw_offers = node.get("offer")
        if isinstance(raw_offers, dict):
            offer_list = [raw_offers]
        elif isinstance(raw_offers, list):
            offer_list = [item for item in raw_offers[:MAX_OFFERS] if isinstance(item, dict)]
        else:
            offer_list = []
        if not offer_list:
            candidate = _offer_from_dict(
                node,
                product=node,
                page_title=page_title,
                page_availability=page_availability,
            )
            if candidate is not None:
                offers.append(candidate)
            continue
        for raw_offer in offer_list:
            candidate = _offer_from_dict(
                raw_offer,
                product=node,
                page_title=page_title,
                page_availability=page_availability,
            )
            if candidate is not None:
                offers.append(candidate)
        if len(offers) >= MAX_OFFERS:
            break
    if not offers:
        for node in nodes:
            types = _node_types(node)
            if "offer" not in types and "aggregateoffer" not in types:
                continue
            candidate = _offer_from_dict(
                node,
                product=node.get("itemOffered") if isinstance(node.get("itemOffered"), dict) else None,
                page_title=page_title,
                page_availability=page_availability,
            )
            if candidate is not None:
                offers.append(candidate)
            if len(offers) >= MAX_OFFERS:
                break
    return offers


def _extract_meta_map(soup: Any) -> dict[str, str]:
    values: dict[str, str] = {}
    for meta in soup.find_all("meta", limit=200):
        content = _clean(meta.get("content"), 500)
        if not content:
            continue
        for attr in ("property", "name", "itemprop"):
            key = meta.get(attr)
            if isinstance(key, str) and key.strip():
                lowered = key.strip().lower()
                if lowered not in values:
                    values[lowered] = content
                if ":" in lowered:
                    tail = lowered.rsplit(":", 1)[-1]
                    if tail not in values:
                        values[tail] = content
    return values


def _extract_microdata_offer(
    soup: Any, *, page_title: str | None, page_availability: str
) -> dict[str, Any] | None:
    price_node = None
    try:
        price_node = soup.select_one("[itemprop='price'], [itemprop='lowPrice']")
    except Exception:
        price_node = None
    if price_node is None:
        return None
    raw_price = price_node.get("content") or price_node.get("data-price") or price_node.get_text(" ", strip=True)
    price_value = _parse_number(raw_price)
    if price_value is None:
        return None
    currency_node = None
    try:
        currency_node = soup.select_one("[itemprop='priceCurrency']")
    except Exception:
        currency_node = None
    currency = None
    if currency_node is not None:
        currency = _currency_code(
            currency_node.get("content") or currency_node.get_text(" ", strip=True)
        )
    name_node = None
    sku_node = None
    availability_node = None
    try:
        name_node = soup.select_one("[itemprop='name']")
        sku_node = soup.select_one("[itemprop='sku']")
        availability_node = soup.select_one("[itemprop='availability']")
    except Exception:
        pass
    availability = page_availability
    if availability_node is not None:
        availability = normalize_availability(
            availability_node.get("href")
            or availability_node.get("content")
            or availability_node.get_text(" ", strip=True)
        )
    return {
        "title": _clean(page_title, 160) or (_clean(name_node.get_text(" ", strip=True), 160) if name_node else None),
        "price": price_value,
        "currency": currency,
        "plan": _clean(name_node.get_text(" ", strip=True), 120) if name_node else None,
        "in_stock": in_stock_from_availability(availability),
        "availability": availability,
        "sku": _clean(
            (sku_node.get("content") or sku_node.get_text(" ", strip=True)) if sku_node else None,
            80,
        ),
    }


def _extract_text_offers(
    text: str,
    *,
    page_title: str | None,
    page_availability: str,
    limit: int = 5,
) -> list[dict[str, Any]]:
    offers: list[dict[str, Any]] = []
    if not isinstance(text, str) or not text:
        return offers
    text = text[:MAX_PARSE_HTML_BYTES]
    seen: set[tuple[Any, Any, Any]] = set()
    lines = text.splitlines()
    line_offsets: list[tuple[int, str, str]] = []
    current_heading = ""
    offset = 0
    for line in lines[:4_000]:
        stripped = line.strip()
        if stripped.startswith("#"):
            current_heading = stripped.lstrip("#").strip()
        line_offsets.append((offset, stripped, current_heading))
        offset += len(line) + 1
    for line_offset, line, heading in line_offsets:
        if len(offers) >= limit:
            break
        matches: list[tuple[int, str, float]] = []
        for match in _CURRENCY_PRICE_RE.finditer(line):
            symbol, raw_number = match.group(1), match.group(2)
            number = _parse_number(raw_number)
            if number is not None:
                matches.append((match.start(), _CURRENCY_SIGNS[symbol], number))
        for match in _CODE_PRICE_RE.finditer(line):
            number = _parse_number(match.group(1))
            if number is not None:
                matches.append((match.start(), match.group(2).upper(), number))
        if not matches:
            match = _NUMBER_ONLY_PRICE_RE.search(line)
            if match:
                number = _parse_number(match.group(1))
                if number is not None:
                    matches.append((match.start(), None, number))
        for position, currency, number in sorted(matches, key=lambda item: item[0]):
            key = (currency, number, line[:80])
            if key in seen:
                continue
            seen.add(key)
            context = line
            availability = _detect_availability_from_text(context)
            if availability == "unknown":
                availability = page_availability
            plan = _extract_plan_from_text(context) or (
                _clean(heading.lstrip("#").strip(), 120) if heading else None
            )
            offer = {
                "title": _clean(page_title, 160),
                "price": number,
                "currency": currency,
                "plan": plan,
                "in_stock": in_stock_from_availability(availability),
                "availability": availability,
                "sku": None,
            }
            offers.append(offer)
            if len(offers) >= limit:
                break
    return offers


def _merge_offer_fields(offers: list[dict[str, Any]], fallback: dict[str, Any]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    for offer in offers:
        item = dict(offer)
        for key in ("title", "price", "currency", "plan", "in_stock", "availability", "sku"):
            if item.get(key) in (None, "unknown") and fallback.get(key) not in (None, "unknown"):
                item[key] = fallback[key]
        if item.get("in_stock") is None:
            item["in_stock"] = in_stock_from_availability(str(item.get("availability") or "unknown"))
        merged.append(item)
    return merged


def extract_price_offers(
    html: str, url: str, markdown: str = ""
) -> dict[str, Any]:
    """Deterministically extract price, currency, plan, title, stock and SKU fields."""
    raw_html = html if isinstance(html, str) else ""
    if len(raw_html.encode("utf-8", errors="ignore")) > MAX_PARSE_HTML_BYTES:
        raw_html = raw_html.encode("utf-8", errors="ignore")[:MAX_PARSE_HTML_BYTES].decode(
            "utf-8", errors="ignore"
        )
    soup = None
    try:
        soup = BeautifulSoup(raw_html, "html.parser")
    except Exception:
        soup = None
    meta = _extract_meta_map(soup) if soup is not None else {}
    page_title_value = ""
    if soup is not None:
        try:
            page_title_value = extract_title(soup) or ""
        except Exception:
            page_title_value = ""
    page_title = _clean(page_title_value, 160) or _clean(
        meta.get("og:title") or meta.get("twitter:title") or meta.get("title"), 160
    )
    if not page_title:
        page_title = _clean((urlsplit(url).hostname or url), 160)
    visible_text = markdown if isinstance(markdown, str) and markdown.strip() else ""
    if not visible_text and soup is not None:
        try:
            visible_text = soup.get_text("\n", strip=True)[:200_000]
        except Exception:
            visible_text = ""
    page_availability = _detect_availability_from_text(visible_text)
    meta_availability = normalize_availability(
        meta.get("product:availability") or meta.get("og:availability") or meta.get("availability")
    )
    if meta_availability != "unknown":
        page_availability = meta_availability

    meta_price = None
    for key in ("product:price:amount", "og:price:amount", "priceamount", "price"):
        meta_price = _parse_number(meta.get(key))
        if meta_price is not None:
            break
    meta_currency = _currency_code(
        meta.get("product:price:currency") or meta.get("og:price:currency") or meta.get("pricecurrency")
    )
    meta_sku = _clean(
        meta.get("product:retailer_item_id") or meta.get("sku") or meta.get("product:sku"), 80
    )
    meta_plan = _clean(meta.get("product:plan") or meta.get("plan"), 120)
    meta_offer = {
        "title": page_title,
        "price": meta_price,
        "currency": meta_currency,
        "plan": meta_plan or _extract_plan_from_text(visible_text),
        "in_stock": in_stock_from_availability(page_availability),
        "availability": page_availability,
        "sku": meta_sku,
    }
    if meta_offer["plan"] is None:
        meta_offer["plan"] = page_title

    jsonld_nodes = _json_ld_nodes(soup) if soup is not None else []
    offers = _extract_offers_from_json_ld(
        jsonld_nodes, page_title=page_title, page_availability=page_availability
    )
    if not offers:
        micro = _extract_microdata_offer(
            soup, page_title=page_title, page_availability=page_availability
        ) if soup is not None else None
        if micro is not None:
            offers.append(micro)
    if not offers and meta_offer.get("price") is not None:
        offers.append(dict(meta_offer))
    if not offers:
        offers = _extract_text_offers(
            visible_text,
            page_title=page_title,
            page_availability=page_availability,
        )

    # Enrich sparse offers from metadata and text.
    offers = [
        offer
        for offer in _merge_offer_fields(offers[:MAX_OFFERS], meta_offer)
        if offer.get("price") is not None or offer.get("currency") is not None or offer.get("sku")
    ]
    # Fill missing SKU/plan/availability from deterministic text hints.
    text_sku = None
    sku_match = _SKU_RE.search(visible_text[:200_000]) if visible_text else None
    if sku_match:
        text_sku = _clean(sku_match.group(1), 80)
    for offer in offers:
        if offer.get("sku") is None and text_sku:
            offer["sku"] = text_sku
        if offer.get("plan") is None:
            offer["plan"] = _extract_plan_from_text(visible_text) or page_title
        if offer.get("availability") in (None, "unknown"):
            offer["availability"] = page_availability
        if offer.get("in_stock") is None:
            offer["in_stock"] = in_stock_from_availability(str(offer.get("availability") or "unknown"))
        if offer.get("currency") is None:
            offer["currency"] = _currency_code(offer.get("currency")) or meta_currency
        if offer.get("title") is None:
            offer["title"] = page_title

    primary = next((offer for offer in offers if offer.get("price") is not None), offers[0] if offers else None)
    fields = {
        "price": primary.get("price") if primary else None,
        "currency": primary.get("currency") if primary else meta_currency,
        "plan": primary.get("plan") if primary else (meta_plan or page_title),
        "title": page_title,
        "in_stock": primary.get("in_stock") if primary else in_stock_from_availability(page_availability),
        "sku": primary.get("sku") if primary else (meta_sku or text_sku),
    }
    availability = str(primary.get("availability") if primary else page_availability) or "unknown"
    prices = [offer.get("price") for offer in offers if isinstance(offer.get("price"), (int, float))]
    return {
        "title": page_title,
        "price": fields["price"],
        "currency": fields["currency"],
        "plan": fields["plan"],
        "in_stock": fields["in_stock"],
        "sku": fields["sku"],
        "availability": availability,
        "offers": offers,
        "prices": prices,
        "structured": fields,
        "fields": fields,
    }


def extract_markdown_price_fields(markdown: str | None) -> dict[str, Any]:
    """Extract only the primary price/currency/plan from baseline Markdown text."""
    if not isinstance(markdown, str) or not markdown.strip():
        return {"price": None, "currency": None, "plan": None, "availability": "unknown"}
    text = markdown[:200_000]
    availability = _detect_availability_from_text(text)
    price = None
    currency = None
    offset_text = ""
    for match in _CURRENCY_PRICE_RE.finditer(text):
        number = _parse_number(match.group(2))
        if number is not None:
            price = number
            currency = _CURRENCY_SIGNS[match.group(1)]
            offset_text = text[max(0, match.start() - 120): match.end() + 120]
            break
    if price is None:
        for match in _CODE_PRICE_RE.finditer(text):
            number = _parse_number(match.group(1))
            if number is not None:
                price = number
                currency = match.group(2).upper()
                offset_text = text[max(0, match.start() - 120): match.end() + 120]
                break
    if price is None:
        match = _NUMBER_ONLY_PRICE_RE.search(text)
        if match:
            price = _parse_number(match.group(1))
            offset_text = text[max(0, match.start() - 120): match.end() + 120]
    plan = _extract_plan_from_text(offset_text or text[:2_000])
    return {
        "price": price,
        "currency": currency,
        "plan": plan,
        "availability": availability,
    }


def build_price_changes(
    numeric_changes: list[dict[str, Any]],
    current: dict[str, Any],
    baseline_markdown: str | None,
) -> list[dict[str, Any]]:
    """Return semantic numeric changes plus a structured price delta when relevant."""
    changes = [dict(item) for item in numeric_changes if isinstance(item, dict)]
    if not baseline_markdown:
        return changes
    baseline = extract_markdown_price_fields(baseline_markdown)
    before_price = baseline.get("price")
    after_price = current.get("price")
    if (
        isinstance(before_price, (int, float))
        and isinstance(after_price, (int, float))
        and not math.isclose(float(before_price), float(after_price), rel_tol=1e-9, abs_tol=1e-9)
    ):
        already_present = any(
            isinstance(item.get("before_value"), (int, float))
            and isinstance(item.get("after_value"), (int, float))
            and math.isclose(float(item["before_value"]), float(before_price), rel_tol=1e-9, abs_tol=1e-9)
            and math.isclose(float(item["after_value"]), float(after_price), rel_tol=1e-9, abs_tol=1e-9)
            for item in changes
        )
        if not already_present:
            before_display = str(before_price)
            after_display = str(after_price)
            changes.insert(
                0,
                {
                    "type": "changed",
                    "section": "price",
                    "before": before_display,
                    "after": after_display,
                    "from": before_display,
                    "to": after_display,
                    "before_value": before_price,
                    "after_value": after_price,
                },
            )
    return changes
