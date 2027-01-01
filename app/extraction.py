"""Bounded subprocess execution for HTML parsing and CSS selector extraction.

Parsing hostile or very large HTML is CPU-heavy. These helpers run it in a small
ProcessPoolExecutor (two workers prewarmed at app startup) with a hard 2.0 second
deadline per request so the event loop stays free for /healthz, payments and other
clients. A process pool is intentional instead of a worker thread because Linux
workers can be killed and run under address-space, CPU and file-size limits.
"""

from __future__ import annotations

import asyncio
import atexit
import logging
import multiprocessing
import os
import signal
import sys
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from typing import Any

from .errors import ExtractionResourceError
from .markdown_service import MAX_PARSE_HTML_BYTES

logger = logging.getLogger("app.extract")

EXTRACTION_TIMEOUT_SECONDS = 2.0
EXTRACTION_WORKERS = 2
WORKER_RLIMIT_AS_BYTES = 256 * 1024 * 1024
WORKER_RLIMIT_CPU_SECONDS = 300
WORKER_TASK_CPU_SECONDS = 1.5
WORKER_RLIMIT_FSIZE_BYTES = 0

_pool: ProcessPoolExecutor | None = None
_warmed_pool: ProcessPoolExecutor | None = None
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


def _collect_links_job(html: str, base_url: str) -> dict[str, Any]:
    from .site_report import collect_links

    _check_html_size(html)
    return collect_links(html, base_url)


def _structured_job(html: str, selectors: dict[str, str | list[str]]) -> dict[str, Any]:
    from .renderer import extract_structured_data

    _check_html_size(html)
    return extract_structured_data(html, selectors)


def _schema_extract_job(
    html: str,
    url: str,
    schema: dict[str, str],
    selectors: dict[str, str],
    markdown: str,
) -> dict[str, Any]:
    from .new_weapons import extract_schema_fields

    _check_html_size(html)
    return extract_schema_fields(html, url, schema, selectors, markdown)


def _markdown_diff_job(current_markdown: str, previous_markdown: str | None) -> dict[str, Any]:
    from .new_weapons import compute_markdown_diff

    return compute_markdown_diff(current_markdown, previous_markdown)


def _semantic_diff_job(
    current_markdown: str,
    baseline_markdown: str | None,
    ignore_noise: bool,
    baseline_sha256: str | None,
) -> dict[str, Any]:
    from .semantic_diff import compute_semantic_diff

    return compute_semantic_diff(
        current_markdown,
        baseline_markdown,
        ignore_noise=ignore_noise,
        baseline_sha256=baseline_sha256,
    )


def _fact_verify_job(
    markdown: str, claims: list[str], timeout_seconds: float
) -> list[dict[str, Any]]:
    from .new_weapons import verify_claims

    return verify_claims(markdown, claims, timeout_seconds=timeout_seconds)


def _table_extract_job(html: str, max_tables: int) -> dict[str, Any]:
    from .table_extract_service import extract_tables

    _check_html_size(html)
    return extract_tables(html, max_tables=max_tables)


def _llms_audit_job(
    html: str,
    status_code: int,
    final_url: str,
    page_headers: dict[str, str],
    markdown: str,
    word_count: int,
    title: str | None,
    resources: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    from .new_weapons import build_llms_audit_result

    _check_html_size(html)
    return build_llms_audit_result(
        page_url=final_url,
        final_url=final_url,
        status_code=status_code,
        page_headers=page_headers,
        html=html,
        markdown=markdown,
        word_count=word_count,
        title=title,
        resources=resources,
    )


def _worker_initializer() -> None:
    """Apply hard per-worker resource limits on Linux before any HTML is parsed."""
    if not sys.platform.startswith("linux"):
        return
    import resource

    resource.setrlimit(resource.RLIMIT_AS, (WORKER_RLIMIT_AS_BYTES, WORKER_RLIMIT_AS_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (WORKER_RLIMIT_CPU_SECONDS, WORKER_RLIMIT_CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (WORKER_RLIMIT_FSIZE_BYTES, WORKER_RLIMIT_FSIZE_BYTES))


def _task_timer_supported() -> bool:
    return bool(
        hasattr(signal, "setitimer")
        and hasattr(signal, "ITIMER_PROF")
        and hasattr(signal, "SIGPROF")
    )


def _run_timed_job(job: Any, args: tuple[Any, ...]) -> Any:
    """Run one parse job with a per-task CPU timer below the hard wall deadline."""
    if not _task_timer_supported():
        return job(*args)

    def _on_cpu_limit(_signum: int, _frame: Any) -> None:
        raise ExtractionTimeoutError(
            f"HTML parsing exceeded its {WORKER_TASK_CPU_SECONDS:.1f} second CPU budget."
        )

    previous_handler = signal.signal(signal.SIGPROF, _on_cpu_limit)
    signal.setitimer(signal.ITIMER_PROF, WORKER_TASK_CPU_SECONDS)
    try:
        return job(*args)
    finally:
        signal.setitimer(signal.ITIMER_PROF, 0)
        signal.signal(signal.SIGPROF, previous_handler)


def _warm_job(_: None) -> int:
    """Trivial picklable task that forces a freshly spawned worker to start."""
    return os.getpid()


def _get_pool() -> ProcessPoolExecutor:
    global _pool, _pool_lock, _warmed_pool
    if _pool_lock is None:
        _pool_lock = asyncio.Lock()
    if _pool is None:
        # Spawn works on Windows and Linux containers and avoids forking a threaded
        # process. The seccomp profile allows fork/vfork/execve/wait4 for workers.
        context = multiprocessing.get_context("spawn")
        _pool = ProcessPoolExecutor(
            max_workers=EXTRACTION_WORKERS,
            mp_context=context,
            initializer=_worker_initializer,
        )
        _warmed_pool = None
    return _pool


async def _ensure_warm(
    loop: asyncio.AbstractEventLoop,
    pool: ProcessPoolExecutor,
    *,
    timeout_seconds: float | None = None,
) -> None:
    """Start both workers before the parsing deadline begins.

    Worker interpreter startup is not HTML parsing. Requests allow up to five times the
    parse deadline (clamped to 1-10 s); app startup prewarming gets 30 s for slow
    container hosts. The actual parse still has exactly EXTRACTION_TIMEOUT_SECONDS.
    """
    global _warmed_pool
    if _warmed_pool is pool:
        return
    if timeout_seconds is None:
        grace = max(1.0, min(10.0, float(EXTRACTION_TIMEOUT_SECONDS) * 5.0))
    else:
        grace = max(1.0, float(timeout_seconds))
    try:
        async with asyncio.timeout(grace):
            await asyncio.gather(
                *[
                    loop.run_in_executor(pool, _warm_job, None)
                    for _ in range(EXTRACTION_WORKERS)
                ]
            )
    except (TimeoutError, BrokenProcessPool) as exc:
        await _discard_pool(pool)
        raise ExtractionTimeoutError("HTML extraction workers did not start in time.") from exc
    except MemoryError as exc:
        await _discard_pool(pool)
        raise ExtractionResourceError("HTML extraction exceeded its 256 MB worker memory limit.") from exc
    _warmed_pool = pool


def shutdown_extraction_pool() -> None:
    """Stop worker processes at interpreter exit or from tests."""
    global _pool, _pool_lock, _warmed_pool
    pool = _pool
    _pool = None
    _warmed_pool = None
    _pool_lock = None
    if pool is not None:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


atexit.register(shutdown_extraction_pool)


def _terminate_pool_workers(pool: ProcessPoolExecutor) -> None:
    """Kill hung workers immediately after a deadline.

    A timed-out parse cannot be cancelled inside Python, and a worker stuck in a C
    extension (lxml or regex backtracking) may ignore SIGTERM. Every live worker is
    therefore killed immediately. The next request starts a fresh two-worker pool; a
    hostile page can never occupy both workers indefinitely.
    """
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


async def _discard_pool(expected: ProcessPoolExecutor | None = None) -> None:
    """Drop a failed pool and terminate its workers.

    When another request already installed a fresh pool, leave that pool alone and
    only stop the stale one that failed.
    """
    global _pool, _pool_lock, _warmed_pool
    current = _pool
    if expected is not None and current is not expected:
        return
    _pool = None
    _warmed_pool = None
    if current is not None:
        _terminate_pool_workers(current)
    if _pool_lock is None:
        _pool_lock = asyncio.Lock()


async def _run(job: Any, *args: Any, timeout_seconds: float | None = None) -> Any:
    global _pool_lock
    if _pool_lock is None:
        _pool_lock = asyncio.Lock()
    effective_timeout = (
        float(timeout_seconds)
        if timeout_seconds is not None
        else float(EXTRACTION_TIMEOUT_SECONDS)
    )
    loop = asyncio.get_running_loop()
    for attempt in range(2):
        async with _pool_lock:
            pool = _get_pool()
        await _ensure_warm(loop, pool)
        try:
            return await asyncio.wait_for(
                loop.run_in_executor(pool, _run_timed_job, job, args),
                timeout=effective_timeout,
            )
        except TimeoutError as exc:
            # A timed-out parse cannot be cancelled in Python, so the pool is replaced.
            # Other requests that shared the stale pool get one fresh retry instead of a 500.
            await _discard_pool(pool)
            raise ExtractionTimeoutError(
                f"HTML extraction exceeded the {effective_timeout:.1f} second deadline."
            ) from exc
        except MemoryError as exc:
            await _discard_pool(pool)
            raise ExtractionResourceError("HTML extraction exceeded its 256 MB worker memory limit.") from exc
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


async def run_collect_links(html: str, base_url: str) -> dict[str, Any]:
    """Collect internal/external links in the bounded process pool."""
    return await _run(_collect_links_job, html, base_url)


async def run_extract_structured(
    html: str, selectors: dict[str, str | list[str]]
) -> dict[str, Any]:
    """Run CSS selector extraction in the bounded process pool."""
    return await _run(_structured_job, html, selectors)


async def run_schema_extract(
    html: str,
    url: str,
    schema: dict[str, str],
    selectors: dict[str, str],
    markdown: str,
) -> dict[str, Any]:
    """Run schema-driven deterministic extraction in the bounded process pool."""
    return await _run(_schema_extract_job, html, url, schema, selectors, markdown)


async def run_markdown_diff(current_markdown: str, previous_markdown: str | None) -> dict[str, Any]:
    """Run the bounded line diff in the extraction worker."""
    return await _run(_markdown_diff_job, current_markdown, previous_markdown)


async def run_semantic_diff(
    current_markdown: str,
    baseline_markdown: str | None,
    *,
    ignore_noise: bool = False,
    baseline_sha256: str | None = None,
) -> dict[str, Any]:
    """Run the shared stateless semantic diff engine in the bounded worker pool."""
    return await _run(
        _semantic_diff_job,
        current_markdown,
        baseline_markdown,
        bool(ignore_noise),
        baseline_sha256,
    )


async def run_table_extract(html: str, max_tables: int = 10) -> dict[str, Any]:
    """Run bounded deterministic HTML table extraction in the worker pool."""
    return await _run(_table_extract_job, html, int(max_tables))


async def run_fact_verify(
    markdown: str,
    claims: list[str],
    *,
    timeout_seconds: float = 0.25,
) -> list[dict[str, Any]]:
    """Run deterministic claim verification in the bounded worker pool."""
    budget = max(0.05, min(float(timeout_seconds), float(EXTRACTION_TIMEOUT_SECONDS)))
    try:
        return await _run(
            _fact_verify_job,
            markdown,
            claims,
            budget,
            timeout_seconds=budget,
        )
    except ExtractionTimeoutError:
        return [
            {
                "claim": str(claim),
                "verdict": "not_found",
                "confidence": 0.0,
                "quote": None,
                "section_heading": None,
            }
            for claim in list(claims)[:10]
        ]


async def run_llms_audit(
    html: str,
    status_code: int,
    final_url: str,
    page_headers: dict[str, str],
    markdown: str,
    word_count: int,
    title: str | None,
    resources: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Run deterministic AI-readiness scoring in the bounded process pool."""
    return await _run(
        _llms_audit_job,
        html,
        status_code,
        final_url,
        page_headers,
        markdown,
        word_count,
        title,
        resources,
    )


async def prewarm_extraction_pool() -> None:
    """Start both parser workers at app startup so the first request parses immediately."""
    global _pool_lock
    if _pool_lock is None:
        _pool_lock = asyncio.Lock()
    loop = asyncio.get_running_loop()
    try:
        async with _pool_lock:
            pool = _get_pool()
        await _ensure_warm(loop, pool, timeout_seconds=30.0)
    except (ExtractionTimeoutError, ExtractionResourceError) as exc:
        logger.warning("Extraction worker prewarm failed: %s", exc)
