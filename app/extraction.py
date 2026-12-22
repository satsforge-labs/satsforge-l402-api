"""Bounded subprocess execution for HTML parsing and CSS selector extraction.

Parsing hostile or very large HTML is CPU-heavy. These helpers run it in a small
ProcessPoolExecutor (two workers) with a hard 4.0 second deadline per request so the
event loop stays free for /healthz, payments and other clients.
"""

from __future__ import annotations

import asyncio
import atexit
import logging
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from typing import Any

from .markdown_service import MAX_PARSE_HTML_BYTES

logger = logging.getLogger("app.extract")

EXTRACTION_TIMEOUT_SECONDS = 4.0
EXTRACTION_WORKERS = 2

_pool: ProcessPoolExecutor | None = None
_pool_lock = None


class ExtractionTimeoutError(Exception):
    """The bounded extraction worker did not finish within the deadline."""


def _check_html_size(html: str) -> None:
    if len(html.encode("utf-8", errors="ignore")) > MAX_PARSE_HTML_BYTES:
        raise ValueError(f"HTML input exceeds the {MAX_PARSE_HTML_BYTES} byte parsing limit.")


def _clean_markdown_job(html: str, url: str) -> dict[str, Any]:
    from .markdown_service import extract_clean_markdown

    _check_html_size(html)
    return extract_clean_markdown(html, url)


def _metadata_job(html: str, url: str) -> dict[str, Any]:
    from .metadata_service import extract_metadata

    _check_html_size(html)
    try:
        return extract_metadata(html, url)
    except RecursionError:
        # Extremely deep documents must never turn into a 500. Return no JSON-LD instead.
        return {
            "title": None,
            "language": None,
            "canonical_url": None,
            "open_graph": {},
            "json_ld": None,
            "external_links": [],
        }


def _structured_job(html: str, selectors: dict[str, str | list[str]]) -> dict[str, Any]:
    from .renderer import extract_structured_data

    _check_html_size(html)
    return extract_structured_data(html, selectors)


def _get_pool() -> ProcessPoolExecutor:
    global _pool, _pool_lock
    if _pool_lock is None:
        _pool_lock = asyncio.Lock()
    if _pool is None:
        # Spawn works on Windows and Linux containers and avoids forking a threaded
        # process. The seccomp profile allows fork/vfork/execve/wait4 for workers.
        context = multiprocessing.get_context("spawn")
        _pool = ProcessPoolExecutor(max_workers=EXTRACTION_WORKERS, mp_context=context)
    return _pool


def shutdown_extraction_pool() -> None:
    """Stop worker processes (called from app shutdown and at interpreter exit)."""
    global _pool, _pool_lock
    pool = _pool
    _pool = None
    _pool_lock = None
    if pool is not None:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


atexit.register(shutdown_extraction_pool)


def _terminate_pool_workers(pool: ProcessPoolExecutor) -> None:
    """Best-effort termination of hung workers after a deadline.

    A timed-out parse cannot be cancelled inside Python, so the pool is discarded and
    its worker processes are terminated. The next request starts a fresh two-worker pool;
    a hostile page can therefore never occupy both workers indefinitely.
    """
    processes = getattr(pool, "_processes", None)
    if isinstance(processes, dict):
        for process in list(processes.values()):
            try:
                if process is not None and process.is_alive():
                    process.terminate()
            except Exception:
                pass
    try:
        pool.shutdown(wait=False, cancel_futures=True)
    except Exception:
        pass


async def _discard_pool(expected: ProcessPoolExecutor | None = None) -> None:
    """Drop a failed pool and terminate its workers.

    When another request already installed a fresh pool, leave that pool alone and
    only stop the stale one that failed.
    """
    global _pool, _pool_lock
    current = _pool
    if expected is not None and current is not expected:
        return
    _pool = None
    if current is not None:
        _terminate_pool_workers(current)
    if _pool_lock is None:
        _pool_lock = asyncio.Lock()


async def _run(job: Any, *args: Any) -> Any:
    global _pool_lock
    if _pool_lock is None:
        _pool_lock = asyncio.Lock()
    loop = asyncio.get_running_loop()
    for attempt in range(2):
        async with _pool_lock:
            pool = _get_pool()
        try:
            async with asyncio.timeout(EXTRACTION_TIMEOUT_SECONDS):
                return await loop.run_in_executor(pool, job, *args)
        except TimeoutError as exc:
            # A timed-out parse cannot be cancelled in Python, so the pool is replaced.
            # Other requests that shared the stale pool get one fresh retry instead of a 500.
            await _discard_pool(pool)
            raise ExtractionTimeoutError(
                f"HTML extraction exceeded the {EXTRACTION_TIMEOUT_SECONDS:.1f} second deadline."
            ) from exc
        except BrokenProcessPool as exc:
            await _discard_pool(pool)
            if attempt == 0:
                continue
            raise ExtractionTimeoutError("HTML extraction worker stopped unexpectedly.") from exc
        except ValueError as exc:
            if "parsing limit" in str(exc):
                from .errors import UpstreamTooLargeError

                raise UpstreamTooLargeError(str(exc)) from exc
            raise
    raise ExtractionTimeoutError("HTML extraction worker stopped unexpectedly.")


async def run_clean_markdown(html: str, url: str) -> dict[str, Any]:
    """Run extract_clean_markdown in the bounded process pool."""
    return await _run(_clean_markdown_job, html, url)


async def run_extract_metadata(html: str, url: str) -> dict[str, Any]:
    """Run extract_metadata in the bounded process pool."""
    return await _run(_metadata_job, html, url)


async def run_extract_structured(
    html: str, selectors: dict[str, str | list[str]]
) -> dict[str, Any]:
    """Run CSS selector extraction in the bounded process pool."""
    return await _run(_structured_job, html, selectors)
