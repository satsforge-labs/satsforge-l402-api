"""Bounded thread pools with explicit shutdown for CPU-bound parsing work."""
from __future__ import annotations

import asyncio
import atexit
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from typing import Any, Callable, TypeVar

T = TypeVar("T")
_executors: list[ThreadPoolExecutor] = []


def make_executor(max_workers: int, thread_name_prefix: str) -> ThreadPoolExecutor:
    executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix=thread_name_prefix)
    _executors.append(executor)
    return executor


async def run_bounded(
    executor: ThreadPoolExecutor,
    timeout: float,
    fn: Callable[..., T],
    *args: Any,
    **kwargs: Any,
) -> T:
    loop = asyncio.get_running_loop()
    return await asyncio.wait_for(
        loop.run_in_executor(executor, partial(fn, *args, **kwargs)),
        timeout=timeout,
    )


def shutdown_offload_executors() -> None:
    for executor in _executors:
        executor.shutdown(wait=False, cancel_futures=True)


atexit.register(shutdown_offload_executors)
