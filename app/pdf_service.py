"""Pure-Python PDF to Markdown conversion with strict size, page and type limits."""

from __future__ import annotations

import asyncio
import re
from io import BytesIO
from typing import Any

from .errors import AppError, ContentExtractionError
from .provenance import provenance_fields, sha256_bytes

PDF_MAX_BYTES = 5_000_000
PDF_MAX_PAGES = 30
PDF_MAX_TEXT_CHARS = 1_000_000
PDF_EXTRACTION_TIMEOUT_SECONDS = 20.0


def _clean_page_text(text: str) -> str:
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in str(text).splitlines()]
    cleaned: list[str] = []
    blank = False
    for line in lines:
        if not line:
            if cleaned and not blank:
                cleaned.append("")
            blank = True
            continue
        cleaned.append(line)
        blank = False
    return "\n".join(cleaned).strip()


def _extract_pdf(body: bytes) -> dict[str, Any]:
    try:
        from pypdf import PdfReader
    except ImportError as exc:  # pragma: no cover - dependency is pinned in requirements.txt
        raise AppError("PDF support is not installed on this server.", details={"error": "pdf_unavailable"}) from exc
    try:
        reader = PdfReader(BytesIO(body), strict=False)
    except Exception as exc:
        raise ContentExtractionError("The upstream file is not a readable PDF.") from exc
    if reader.is_encrypted:
        raise ContentExtractionError("Encrypted PDF files are not supported.")
    try:
        pages = list(reader.pages)
    except Exception as exc:
        raise ContentExtractionError("The upstream PDF page tree could not be read.") from exc
    if not pages:
        raise ContentExtractionError("The PDF contains no pages.")
    if len(pages) > PDF_MAX_PAGES:
        raise AppError(
            f"The PDF has {len(pages)} pages; the maximum is {PDF_MAX_PAGES}.",
            details={"error": "pdf_too_many_pages", "page_count": len(pages), "max_pages": PDF_MAX_PAGES},
        )
    title = ""
    try:
        metadata = reader.metadata
        if metadata is not None:
            raw_title = getattr(metadata, "title", None)
            if isinstance(raw_title, str):
                title = raw_title.strip()[:200]
    except Exception:
        title = ""
    extracted_pages: list[str] = []
    total_chars = 0
    for page in pages:
        try:
            raw_text = page.extract_text() or ""
        except Exception:
            raw_text = ""
        page_text = _clean_page_text(raw_text if isinstance(raw_text, str) else "")
        remaining = PDF_MAX_TEXT_CHARS - total_chars
        if remaining <= 0:
            page_text = ""
        elif len(page_text) > remaining:
            page_text = page_text[:remaining]
        total_chars += len(page_text)
        extracted_pages.append(page_text)
    if not any(extracted_pages):
        raise ContentExtractionError("No extractable text was found in the PDF.")
    if not title:
        for page_text in extracted_pages:
            first_line = next((line for line in page_text.splitlines() if line.strip()), "")
            if first_line:
                title = first_line[:120]
                break
    return {"title": title or "Untitled PDF", "pages": extracted_pages, "page_count": len(extracted_pages)}


async def convert_pdf_to_markdown(fetcher: Any, url: str) -> dict[str, Any]:
    fetched = await fetcher.fetch_binary(
        url,
        max_bytes=PDF_MAX_BYTES,
        allowed_media_types=("application/pdf",),
        timeout_seconds=30.0,
    )
    if fetched.content_type != "application/pdf":
        raise ContentExtractionError("The upstream resource is not a PDF.")
    if not fetched.body.startswith(b"%PDF-"):
        raise ContentExtractionError("The upstream file does not have a valid %PDF- signature.")
    try:
        extracted = await asyncio.wait_for(
            asyncio.to_thread(_extract_pdf, fetched.body), timeout=PDF_EXTRACTION_TIMEOUT_SECONDS
        )
    except asyncio.TimeoutError as exc:
        raise ContentExtractionError("PDF text extraction took too long.") from exc
    digest = sha256_bytes(fetched.body)
    parts = [
        f"# {extracted['title']}",
        "",
        f"> Source: {fetched.final_url}",
        f"> SHA-256: {digest}",
        f"> Pages: {extracted['page_count']}",
    ]
    for index, page_text in enumerate(extracted["pages"], start=1):
        if not page_text:
            continue
        parts.extend(["", f"## Page {index}", "", page_text])
    markdown = "\n".join(parts).strip() + "\n"
    result = provenance_fields(source_url=url.strip(), final_url=fetched.final_url, digest=digest)
    result.update(
        {
            "title": extracted["title"],
            "page_count": int(extracted["page_count"]),
            "markdown": markdown,
            "word_count": len(markdown.split()),
            "markdown_characters": len(markdown),
        }
    )
    return result
