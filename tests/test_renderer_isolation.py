"""Renderer isolation suite: fresh BrowserContext, blocked SharedWorker/OOB, max 2 renders + 503 queue timeout."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.errors import RenderBusyError
from app.renderer import (
    PlaywrightRenderer,
    _BROWSER_LOCKDOWN_SCRIPT,
    should_block_request,
)

from test_suite import (
    FakePlaywrightHarness,
    FakePlaywrightRoute,
    JS_RENDERED_HTML,
    make_resolver,
    make_settings,
)


def test_should_block_heavy_resources_and_oob_schemes() -> None:
    assert should_block_request("https://example.com/a.jpg", "image")
    assert should_block_request("https://example.com/a.mp4", "media")
    assert should_block_request("https://example.com/font.woff2", "font")
    assert should_block_request("blob:https://example.com/123", "fetch")
    assert should_block_request("filesystem:https://example.com/temporary/x", "fetch")
    assert should_block_request("javascript:alert(1)", "fetch")
    assert should_block_request("mailto:a@example.com", "fetch")
    assert should_block_request("tel:+123", "fetch")
    assert not should_block_request("https://example.com/app.js", "script")
    assert not should_block_request("https://example.com/index.html", "document")


def test_browser_lockdown_script_blocks_sharedworker_sendbeacon_websocket_prefetch() -> None:
    script = _BROWSER_LOCKDOWN_SCRIPT
    for needle in ("SharedWorker", "WebSocket", "RTCPeerConnection", "sendBeacon", "prefetch", "dns-prefetch"):
        assert needle in script, needle


def test_each_render_gets_isolated_context_and_recycle_after_25(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML})
    settings = make_settings(tmp_path, render_max_html_bytes=65_536, render_max_uses=2)
    renderer = PlaywrightRenderer(
        settings,
        make_resolver({}, mutable=table),
        playwright_factory=harness.factory,
    )

    async def run() -> None:
        first = await renderer.render("https://public.test/a")
        second = await renderer.render("https://public.test/b")
        assert first.html and second.html
        assert len(harness.contexts) == 2
        assert harness.contexts[0] is not harness.contexts[1]
        # Every context is closed in finally and has its own cookie/storage jars.
        assert all(context.closed for context in harness.contexts)
        assert harness.contexts[0].cookies == {} and harness.contexts[1].cookies == {}
        assert harness.contexts[0].storage == {} and harness.contexts[1].storage == {}
        assert harness.context_kwargs["service_workers"] == "block"
        assert harness.context_kwargs["accept_downloads"] is False
        assert len(harness.launches) == 1
        # render_max_uses=2: the third render recycles the browser process.
        await renderer.render("https://public.test/c")
        assert len(harness.launches) == 2
        route_handler = harness.routes["**/*"]
        for url, kind in (
            ("https://public.test/a.png", "image"),
            ("https://public.test/a.mp4", "media"),
            ("https://public.test/a.woff2", "font"),
            ("blob:https://public.test/x", "fetch"),
            ("mailto:test@example.com", "fetch"),
        ):
            route = FakePlaywrightRoute(url, resource_type=kind)
            await route_handler(route)
            assert route.aborted == "blockedbyclient", (url, kind)
        await renderer.close()

    asyncio.run(run())


def test_concurrency_cap_two_and_queue_timeout_returns_503_busy(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    release = asyncio.Event()
    started = asyncio.Event()
    harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML, "goto_wait_event": release})
    settings = make_settings(
        tmp_path,
        render_max_html_bytes=65_536,
        render_queue_timeout_seconds=0.1,
        render_timeout_seconds=6.0,
    )
    renderer = PlaywrightRenderer(
        settings,
        make_resolver({}, mutable=table),
        playwright_factory=harness.factory,
    )

    async def run() -> None:
        async def wait_for_two() -> None:
            for _ in range(200):
                if len(harness.goto_calls) >= 2:
                    started.set()
                    return
                await asyncio.sleep(0.005)

        task_a = asyncio.create_task(renderer.render("https://public.test/a"))
        task_b = asyncio.create_task(renderer.render("https://public.test/b"))
        await asyncio.wait_for(wait_for_two(), timeout=2.0)
        assert harness.max_active_gotos <= 2
        # Third render cannot get a slot within 2.0s queue timeout and fails fast with busy.
        with pytest.raises(RenderBusyError) as busy:
            await renderer.render("https://public.test/c")
        assert busy.value.status_code == 503
        assert busy.value.headers.get("Retry-After") == "5"
        release.set()
        results = await asyncio.gather(task_a, task_b)
        assert len(results) == 2
        assert harness.max_active_gotos <= 2
        await renderer.close()

    asyncio.run(run())


def test_render_busy_error_maps_to_503_with_retry_after_in_api(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from app.errors import RenderBusyError
    from test_suite import (
        TEST_PREIMAGE,
        FakeAuditor,
        FakeFetcher,
        FakeLightningBackend,
        auth_headers,
        make_app,
        request_challenge,
    )

    class BusyRenderer:
        async def render(self, url, selectors=None):
            raise RenderBusyError()

        async def close(self):
            return None

    settings = make_settings(tmp_path, free_calls_per_window=0)
    app = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=BusyRenderer(),
    )
    payload = {"url": "https://example.com/app"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/render-extract", payload)
        response = client.post("/v1/render-extract", json=payload, headers=auth_headers(challenge, TEST_PREIMAGE))
        assert response.status_code == 503
        assert response.headers["retry-after"] == "5"
        assert response.json()["error"] == "render_busy"
        # Fair billing: a busy 503 leaves the single-use token unused.
        assert app.state.store.payment_count == 0
