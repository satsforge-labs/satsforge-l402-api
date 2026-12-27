"""Pure-Python PDF to Markdown conversion with strict size, page and type limits."""

from __future__ import annotations

import asyncio
import atexit
import logging
import multiprocessing
import re
import sys
import threading
import weakref
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from io import BytesIO
from typing import Any

from .errors import AppError, ContentExtractionError
from .prompt_guard import detect_prompt_injection, sanitize_extracted_text
from .provenance import provenance_fields, sha256_bytes

logger = logging.getLogger("app.pdf")

PDF_MAX_BYTES = 5_000_000
PDF_MAX_PAGES = 30
PDF_MAX_TEXT_CHARS = 1_000_000
PDF_MAX_RAW_TEXT_CHARS_PER_PAGE = 2_000_000
PDF_EXTRACTION_TIMEOUT_SECONDS = 20.0
PDF_WORKER_RLIMIT_AS_BYTES = 512 * 1024 * 1024
PDF_WORKER_RLIMIT_CPU_SECONDS = 30
PDF_WORKER_RLIMIT_FSIZE_BYTES = 0

# Strict decompression and structural limits for untrusted PDFs (pypdf 7.x).
PDF_LIMITS: dict[str, int] = {
    "maximum_declared_stream_length": 20_000_000,
    "array_based_stream_maximum_output_length": 20_000_000,
    "jbig2_maximum_output_length": 20_000_000,
    "lzw_maximum_output_length": 20_000_000,
    "run_length_maximum_output_length": 20_000_000,
    "zlib_maximum_output_length": 20_000_000,
    "brotli_maximum_output_length": 20_000_000,
    "ascii85_maximum_output_length": 20_000_000,
    "image_maximum_buffer_size": 20_000_000,
    "stream_decoding_work_maximum_length": 40_000_000,
    "stream_parsing_work_maximum_count": 500_000,
    "xform_maximum_invocations_per_extraction": 500,
    "page_tree_maximum_entries": 100,
    "page_tree_maximum_depth": 32,
    "page_tree_maximum_page_entries": 1_000,
    "array_maximum_element_count": 20_000,
    "dictionary_maximum_element_count": 20_000,
}


def _clean_page_text(text: str) -> str:
    safe_text = sanitize_extracted_text(text)
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in safe_text.splitlines()]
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


def _extract_pdf_inner(body: bytes, pdf_reader_cls: Any, limit_error_cls: type[BaseException]) -> dict[str, Any]:
    try:
        reader = pdf_reader_cls(BytesIO(body), strict=False)
    except limit_error_cls:
        raise
    except Exception as exc:
        raise ContentExtractionError("The upstream file is not a readable PDF.") from exc
    if reader.is_encrypted:
        raise ContentExtractionError("Encrypted PDF files are not supported.")
    try:
        pages = list(reader.pages)
    except limit_error_cls:
        raise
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
                title = sanitize_extracted_text(raw_title.strip())[:200].strip()
    except Exception:
        title = ""
    extracted_pages: list[str] = []
    total_chars = 0
    for page in pages:
        try:
            raw_text = page.extract_text() or ""
        except limit_error_cls:
            raise
        except Exception:
            raw_text = ""
        if not isinstance(raw_text, str):
            raw_text = ""
        # Bound hostile decompression output before regex cleaning.
        if len(raw_text) > PDF_MAX_RAW_TEXT_CHARS_PER_PAGE:
            raw_text = raw_text[:PDF_MAX_RAW_TEXT_CHARS_PER_PAGE]
        page_text = _clean_page_text(raw_text)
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
    clean_title = title or "Untitled PDF"
    findings = detect_prompt_injection(clean_title + "\n" + "\n".join(extracted_pages))
    return {"title": clean_title, "pages": extracted_pages, "page_count": len(extracted_pages), "prompt_injection_findings": findings}


def _extract_pdf(body: bytes) -> dict[str, Any]:
    try:
        from pypdf import PdfReader, apply_configuration
        from pypdf.errors import LimitReachedError
    except ImportError as exc:  # pragma: no cover - dependency is pinned in requirements.txt
        raise AppError("PDF support is not installed on this server.", details={"error": "pdf_unavailable"}) from exc
    try:
        with apply_configuration(**PDF_LIMITS):
            return _extract_pdf_inner(body, PdfReader, LimitReachedError)
    except AppError:
        raise
    except LimitReachedError as exc:
        raise AppError(
            "The PDF exceeds strict page or decompression limits.",
            details={"error": "pdf_resource_limit"},
        ) from exc
    except MemoryError as exc:
        raise AppError(
            "The PDF exceeds the server memory limit.",
            details={"error": "pdf_resource_limit"},
        ) from exc


# Direct calls keep working for unit tests that monkeypatch _extract_pdf; the
# production path runs the original function in a dedicated bounded process.
_ORIGINAL_EXTRACT_PDF = _extract_pdf

_pdf_pool: ProcessPoolExecutor | None = None
# One PDF worker runs at a time. The lock is held across execution and timeout
# handling so a queued request cannot kill a worker that another request uses.
_pdf_lock = threading.Lock()
_pdf_loop_locks: "weakref.WeakKeyDictionary[Any, asyncio.Lock]" = weakref.WeakKeyDictionary()


def _pdf_worker_initializer() -> None:
    if not sys.platform.startswith("linux"):
        return
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (PDF_WORKER_RLIMIT_AS_BYTES, PDF_WORKER_RLIMIT_AS_BYTES))
        resource.setrlimit(resource.RLIMIT_CPU, (PDF_WORKER_RLIMIT_CPU_SECONDS, PDF_WORKER_RLIMIT_CPU_SECONDS))
        resource.setrlimit(resource.RLIMIT_FSIZE, (PDF_WORKER_RLIMIT_FSIZE_BYTES, PDF_WORKER_RLIMIT_FSIZE_BYTES))
    except Exception:
        logger.warning("Could not apply PDF worker resource limits.")


def _pdf_worker_job(body: bytes) -> dict[str, Any]:
    """Picklable worker entry: return structured results/errors, never raw exceptions."""
    try:
        return {"ok": True, "result": _extract_pdf(body)}
    except AppError as exc:
        return {
            "ok": False,
            "kind": "content" if isinstance(exc, ContentExtractionError) else "app",
            "message": str(exc),
            "details": dict(exc.details),
        }
    except BaseException:
        return {
            "ok": False,
            "kind": "content",
            "message": "The PDF could not be parsed safely.",
            "details": {},
        }


def _get_pdf_pool() -> ProcessPoolExecutor:
    global _pdf_pool
    if _pdf_pool is None:
        context = multiprocessing.get_context("spawn")
        _pdf_pool = ProcessPoolExecutor(
            max_workers=1,
            mp_context=context,
            initializer=_pdf_worker_initializer,
        )
    return _pdf_pool


def _terminate_pdf_pool_workers(pool: ProcessPoolExecutor) -> None:
    processes = getattr(pool, "_processes", None)
    if isinstance(processes, dict):
        for process in list(processes.values()):
            try:
                if process is not None and process.is_alive():
                    process.kill()
            except Exception:
                pass
    try:
        pool.shutdown(wait=False, cancel_futures=True)
    except Exception:
        pass


def _discard_pdf_pool(expected: ProcessPoolExecutor | None = None) -> None:
    global _pdf_pool
    current = _pdf_pool
    if expected is not None and current is not expected:
        return
    _pdf_pool = None
    if current is not None:
        _terminate_pdf_pool_workers(current)


def shutdown_pdf_pool() -> None:
    """Stop the isolated PDF worker at interpreter exit or in tests."""
    global _pdf_pool
    pool = _pdf_pool
    _pdf_pool = None
    if pool is not None:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


atexit.register(shutdown_pdf_pool)


async def _acquire_pdf_execution_lock() -> None:
    """Acquire the thread lock without blocking the event loop."""
    loop = asyncio.get_running_loop()
    waiter = loop.run_in_executor(None, _pdf_lock.acquire)
    try:
        await waiter
    except BaseException:
        def release_late(future: Any) -> None:
            try:
                if not future.cancelled() and future.exception() is None:
                    _pdf_lock.release()
            except Exception:
                pass
        waiter.add_done_callback(release_late)
        raise


def _pdf_loop_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _pdf_loop_locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _pdf_loop_locks[loop] = lock
    return lock


async def _run_pdf_isolated(body: bytes) -> dict[str, Any]:
    # Serialize inside one event loop before waiting on the cross-thread lock so
    # queued PDF requests never occupy the default executor thread pool.
    async with _pdf_loop_lock():
        return await _run_pdf_isolated_inner(body)


async def _run_pdf_isolated_inner(body: bytes) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    for attempt in range(2):
        await _acquire_pdf_execution_lock()
        try:
            pool = _get_pdf_pool()
            try:
                outcome = await asyncio.wait_for(
                    loop.run_in_executor(pool, _pdf_worker_job, body),
                    timeout=PDF_EXTRACTION_TIMEOUT_SECONDS,
                )
            except (asyncio.TimeoutError, TimeoutError) as exc:
                # A stuck worker cannot be cancelled inside Python; kill it immediately.
                _discard_pdf_pool(pool)
                raise ContentExtractionError("PDF text extraction took too long.") from exc
            except BrokenProcessPool as exc:
                _discard_pdf_pool(pool)
                if attempt == 0:
                    continue
                raise ContentExtractionError("PDF text extraction failed safely.") from exc
            except MemoryError as exc:
                _discard_pdf_pool(pool)
                raise ContentExtractionError("PDF text extraction exceeded the memory limit.") from exc
        finally:
            _pdf_lock.release()
        if isinstance(outcome, dict) and outcome.get("ok") is True and isinstance(outcome.get("result"), dict):
            return outcome["result"]
        if isinstance(outcome, dict) and outcome.get("ok") is False:
            message = str(outcome.get("message") or "The PDF could not be parsed safely.")
            if outcome.get("kind") == "content":
                raise ContentExtractionError(message)
            details = outcome.get("details")
            raise AppError(message, details=details if isinstance(details, dict) else {})
        raise ContentExtractionError("PDF text extraction returned an invalid result.")
    raise ContentExtractionError("PDF text extraction failed safely.")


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
    if _extract_pdf is _ORIGINAL_EXTRACT_PDF:
        extracted = await _run_pdf_isolated(fetched.body)
    else:
        try:
            extracted = await asyncio.wait_for(
                asyncio.to_thread(_extract_pdf, fetched.body), timeout=PDF_EXTRACTION_TIMEOUT_SECONDS
            )
        except asyncio.TimeoutError as exc:
            raise ContentExtractionError("PDF text extraction took too long.") from exc
    digest = sha256_bytes(fetched.body)
    raw_pages = [str(page_text) for page_text in extracted["pages"]]
    clean_title = sanitize_extracted_text(str(extracted["title"] or "Untitled PDF")).strip() or "Untitled PDF"
    findings = detect_prompt_injection(str(extracted["title"] or "") + "\n" + "\n".join(raw_pages))
    parts = [
        f"# {clean_title}",
        "",
        f"> Source: {fetched.final_url}",
        f"> SHA-256: {digest}",
        f"> Pages: {extracted['page_count']}",
    ]
    for index, page_text in enumerate(extracted["pages"], start=1):
        if not page_text:
            continue
        parts.extend(["", f"## Page {index}", "", page_text])
    markdown = sanitize_extracted_text("\n".join(parts).strip() + "\n")
    result = provenance_fields(source_url=url.strip(), final_url=fetched.final_url, digest=digest)
    result.update(
        {
            "title": clean_title,
            "page_count": int(extracted["page_count"]),
            "markdown": markdown,
            "word_count": len(markdown.split()),
            "markdown_characters": len(markdown),
            "prompt_injection_findings": findings,
        }
    )
    return result
