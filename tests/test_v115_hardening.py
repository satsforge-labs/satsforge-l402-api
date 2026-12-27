"""Additional v1.1.5 security and concurrency hardening tests."""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from app.browser_proxy import BrowserRequestGuard, SafeBrowserProxy
from app.config import Settings
from app.security import SafeResolver, is_ip_blocked
from app.state_store import StateStore
from test_suite import (

    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    SlowFetcher,
    auth_headers,
    make_app,
    make_resolver,
    make_settings,
)

UNAUTHORIZED_BODY = {"error": "unauthorized", "message": "Invalid or expired L402 credentials."}


class RecordingWriter:
    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, chunk: bytes) -> None:
        self.data.extend(chunk)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


def test_nat64_ipv6_prefixes_are_blocked() -> None:
    assert is_ip_blocked("64:ff9b::127.0.0.1") is True
    assert is_ip_blocked("64:ff9b::7f00:1") is True
    assert is_ip_blocked("64:ff9b:1::1") is True
    assert is_ip_blocked("64:ff9b:1:ffff::1") is True
    assert is_ip_blocked("93.184.216.34") is False
    assert is_ip_blocked("2606:2800:220:1:248:1893:25c8:1946") is False

    table = {
        "nat64.test": ["64:ff9b::127.0.0.1"],
        "nat64-local.test": ["64:ff9b:1::1"],
        "public.test": ["93.184.216.34"],
    }
    guard = BrowserRequestGuard(make_resolver({}, mutable=table))
    assert asyncio.run(guard.check_http_url("https://nat64.test/")) == (False, "ssrf_blocked")
    assert asyncio.run(guard.check_http_url("https://nat64-local.test/")) == (False, "ssrf_blocked")
    assert asyncio.run(guard.check_http_url("http://[64:ff9b::127.0.0.1]/")) == (False, "ssrf_blocked")
    assert asyncio.run(guard.check_http_url("http://[64:ff9b:1::1]/")) == (False, "ssrf_blocked")
    assert asyncio.run(guard.check_http_url("https://public.test/")) == (True, "ok")


async def test_browser_guard_pins_ip_for_proxy_without_second_dns_lookup() -> None:
    table: dict[str, list[str]] = {"pinned.test": ["93.184.216.34"]}
    lookups: list[tuple[str, int]] = []

    def resolve(host: str, port: int) -> list[str]:
        lookups.append((host, port))
        return list(table.get(host.lower(), []))

    resolver = SafeResolver(resolve_fn=resolve, timeout=1.0)
    cache: dict[tuple[str, int], str] = {}
    guard = BrowserRequestGuard(resolver, cache)
    assert await guard.check_http_url("https://pinned.test/app") == (True, "ok")
    assert cache[("pinned.test", 443)] == "93.184.216.34"
    assert lookups == [("pinned.test", 443)]

    # DNS rebinds to loopback after the guard check. The proxy must reuse the pinned IP.
    table["pinned.test"] = ["127.0.0.1"]
    proxy = SafeBrowserProxy(resolver, connect_timeout=1.0, validated_ips=cache)
    port = await proxy.start()
    opened: list[tuple[str, int]] = []

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        opened.append((ip, upstream_port))
        reader = asyncio.StreamReader()
        reader.feed_data(b"pinned-ok")
        reader.feed_eof()
        return reader, RecordingWriter()

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"CONNECT pinned.test:443 HTTP/1.1\r\nHost: pinned.test:443\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert data == b"HTTP/1.1 200 Connection Established\r\n\r\npinned-ok"
        assert opened == [("93.184.216.34", 443)]
        assert lookups == [("pinned.test", 443)]
    finally:
        await proxy.close()

    # Uncached targets fall back to the validating resolver, which still blocks private IPs.
    fallback_opened: list[tuple[str, int]] = []

    async def fake_fallback(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        fallback_opened.append((ip, upstream_port))
        reader = asyncio.StreamReader()
        reader.feed_eof()
        return reader, RecordingWriter()

    table["fresh.test"] = ["93.184.216.35"]
    table["private.test"] = ["10.0.0.5"]
    fallback = SafeBrowserProxy(resolver, connect_timeout=1.0)
    fallback._open_upstream = fake_fallback  # type: ignore[method-assign]
    fallback_port = await fallback.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", fallback_port)
        try:
            writer.write(b"CONNECT private.test:443 HTTP/1.1\r\nHost: private.test:443\r\n\r\n")
            await writer.drain()
            denied = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert denied.startswith(b"HTTP/1.1 403 Forbidden")
        reader, writer = await asyncio.open_connection("127.0.0.1", fallback_port)
        try:
            writer.write(b"CONNECT fresh.test:443 HTTP/1.1\r\nHost: fresh.test:443\r\n\r\n")
            await writer.drain()
            allowed = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert allowed.startswith(b"HTTP/1.1 200 Connection Established")
        assert fallback_opened == [("93.184.216.35", 443)]
    finally:
        await fallback.close()


async def test_plain_http_proxy_strips_alt_svc_header() -> None:
    table = {"public.test": ["93.184.216.34"]}
    proxy = SafeBrowserProxy(make_resolver({}, mutable=table), connect_timeout=1.0)
    port = await proxy.start()
    upstream_writer = RecordingWriter()
    raw_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 2\r\n"
        b"Alt-Svc: h3=\":443\"; ma=86400\r\n"
        b"Connection: keep-alive\r\n"
        b"X-Keep: yes\r\n\r\n"
        b"ok"
    )

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data(raw_response)
        return reader, upstream_writer

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"GET http://public.test/ HTTP/1.1\r\nHost: public.test\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        lowered = data.lower()
        assert b"alt-svc" not in lowered
        assert b"X-Keep: yes" in data
        assert b"Connection: close\r\n" in data
        assert data.endswith(b"\r\n\r\nok")
    finally:
        await proxy.close()


async def test_proxy_outbound_cap_blocks_plain_http_and_connect_exfiltration() -> None:
    table = {"public.test": ["93.184.216.34"]}
    resolver = make_resolver({}, mutable=table)

    assert Settings.model_fields["render_max_outbound_bytes"].default == 262_144
    assert SafeBrowserProxy(resolver).max_outbound_bytes == 262_144
    try:
        SafeBrowserProxy(resolver, max_outbound_bytes=0)
        raise AssertionError("zero outbound cap must fail")
    except ValueError:
        pass

    # Plain HTTP with Content-Length: request head and body count toward the outbound cap.
    plain = SafeBrowserProxy(resolver, connect_timeout=1.0, max_outbound_bytes=256)
    port = await plain.start()
    plain_writer = RecordingWriter()

    async def fake_plain(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        return asyncio.StreamReader(), plain_writer

    plain._open_upstream = fake_plain  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            payload = b"POST http://public.test/submit HTTP/1.1\r\nHost: public.test\r\nContent-Length: 512\r\n\r\n"
            writer.write(payload + b"A" * 512)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert plain.exceeded is True
        assert plain.outbound_bytes_relayed > plain.max_outbound_bytes
        assert len(plain_writer.data) < 512
        assert plain_writer.closed is True
        assert data == b""
    finally:
        await plain.close()

    # Plain HTTP chunked body also enforces the outbound cap.
    chunked = SafeBrowserProxy(resolver, connect_timeout=1.0, max_outbound_bytes=256)
    chunked_port = await chunked.start()
    chunked_writer = RecordingWriter()

    async def fake_chunked(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        return asyncio.StreamReader(), chunked_writer

    chunked._open_upstream = fake_chunked  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", chunked_port)
        try:
            writer.write(
                b"POST http://public.test/submit HTTP/1.1\r\nHost: public.test\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
            )
            writer.write(b"100\r\n" + b"B" * 256 + b"\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert chunked.exceeded is True
        assert chunked.outbound_bytes_relayed > chunked.max_outbound_bytes
        assert chunked_writer.closed is True
        assert data == b""
    finally:
        await chunked.close()

    # CONNECT tunnel: client-to-upstream bytes are capped separately from download bytes.
    tunnel = SafeBrowserProxy(
        resolver, connect_timeout=1.0, max_session_bytes=15_000_000, max_outbound_bytes=64
    )
    tunnel_port = await tunnel.start()
    tunnel_writer = RecordingWriter()
    upstream_reader = asyncio.StreamReader()

    async def fake_tunnel(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        return upstream_reader, tunnel_writer

    tunnel._open_upstream = fake_tunnel  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", tunnel_port)
        try:
            writer.write(b"CONNECT public.test:443 HTTP/1.1\r\nHost: public.test:443\r\n\r\n")
            await writer.drain()
            handshake = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            assert handshake == b"HTTP/1.1 200 Connection Established\r\n\r\n"
            try:
                writer.write(b"C" * 200)
                await writer.drain()
            except (ConnectionError, OSError):
                pass
            tail = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert tunnel.exceeded is True
        assert tunnel.outbound_bytes_relayed > 64
        assert tunnel_writer.closed is True
        assert tail == b""
    finally:
        await tunnel.close()


async def test_renderer_registers_popup_guard_before_goto_and_closes_popup(tmp_path: Path) -> None:
    from app.renderer import PlaywrightRenderer
    from test_suite import FakePlaywrightHarness

    table = {"public.test": ["93.184.216.34"]}
    popups: list[Any] = []
    seen_before_goto: list[bool] = []

    class FakePopup:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    def on_goto(page: Any, harness_obj: Any) -> None:
        handlers = harness_obj.contexts[-1].handlers.get("page", [])
        seen_before_goto.append(bool(handlers))
        popup = FakePopup()
        popups.append(popup)
        handlers[0](popup)

    harness = FakePlaywrightHarness({"on_goto": on_goto})
    renderer = PlaywrightRenderer(
        make_settings(tmp_path),
        make_resolver({}, mutable=table),
        playwright_factory=harness.factory,
    )
    try:
        await renderer.render("https://public.test/app")
        await asyncio.sleep(0)
    finally:
        await renderer.close()
    assert seen_before_goto == [True]
    assert popups and popups[0].closed is True


def test_atomic_reserve_invoice_slot_across_workers_and_subnet_grouping(tmp_path: Path) -> None:
    db_path = tmp_path / "multi.db"
    stores = [
        StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0, clock=lambda: 1_700_000_000.0)
        for _ in range(2)
    ]
    for store in stores:
        store.initialize()
    barrier = threading.Barrier(8)

    def reserve(index: int) -> Any:
        store = stores[index % 2]
        barrier.wait(timeout=5.0)
        return store.reserve_invoice_slot(
            "203.0.113.5",
            "/v1/clean-markdown",
            10,
            "single",
            max_open=3,
            max_per_ip_hour=6,
            max_global_hour=30,
            idempotency_key="parallel-key",
        )

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(reserve, range(8)))
        # Concurrent requests sharing an explicit Idempotency-Key coalesce onto one pending slot and wait.
        pending_results = [result for result in results if result.pending_id]
        waiting_results = [result for result in results if result.wait_pending]
        assert len(pending_results) == 1
        assert len(waiting_results) == 7
        assert all(result.allowed for result in results)
        conn = sqlite3.connect(str(db_path))
        try:
            pending = conn.execute(
                "SELECT COUNT(*) FROM challenges WHERE status = 'pending' AND client_ip = ?",
                ("203.0.113.5",),
            ).fetchone()[0]
        finally:
            conn.close()
        assert pending == 1
    finally:
        for store in stores:
            store.close()

    # IPv4: reuse is per exact /32 address; invoice quota stays shared across the /24.
    net_db = tmp_path / "grouping.db"
    store = StateStore(net_db, 15.0, fallback_btc_eur_rate=75_000.0, clock=lambda: 1_700_000_000.0)
    store.initialize()
    try:
        slot = store.reserve_invoice_slot(
            "198.51.100.10", "/v1/clean-markdown", 10, "single", max_open=3
        )
        assert slot.allowed and slot.pending_id
        store.save_challenge(
            {
                "payment_id": "pay-group",
                "client_ip": "198.51.100.10",
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": "m",
                "invoice": "lnbc1",
                "payment_hash": "hash-group",
                "expires_at": 1_700_000_300,
                "invoice_expires_at": 1_700_000_300,
            },
            pending_id=slot.pending_id,
            idempotency_key="reuse-key",
        )
        reused = store.reusable_challenge(
            client_ip="198.51.100.10",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="reuse-key",
        )
        assert reused is not None and reused["payment_id"] == "pay-group"
        other_ip = store.reusable_challenge(
            client_ip="198.51.100.77",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="reuse-key",
        )
        assert other_ip is None
        assert store.invoice_quota("198.51.100.200", max_open=3, max_per_ip_hour=6)[0] is True

        # Two more open challenges from other addresses in the same /24 hit the shared open cap.
        for index, address in enumerate(("198.51.100.20", "198.51.100.30")):
            store.save_challenge(
                {
                    "payment_id": f"pay-extra-{index}",
                    "client_ip": address,
                    "endpoint": "/v1/clean-markdown",
                    "amount_sats": 10,
                    "kind": "single",
                    "macaroon": "m",
                    "invoice": "lnbc1",
                    "payment_hash": f"hash-extra-{index}",
                    "expires_at": 1_700_000_300,
                    "invoice_expires_at": 1_700_000_300,
                }
            )
        blocked, retry = store.invoice_quota("198.51.100.99", max_open=3, max_per_ip_hour=6)
        assert blocked is False and retry >= 1
        blocked_slot = store.reserve_invoice_slot(
            "198.51.100.99", "/v1/extract-metadata", 5, "single", max_open=3
        )
        assert blocked_slot.allowed is False and blocked_slot.retry_after >= 1
    finally:
        store.close()

    # IPv6: reuse is per exact /64; invoice quota stays shared across the /48.
    v6_db = tmp_path / "v6.db"
    v6_store = StateStore(v6_db, 15.0, fallback_btc_eur_rate=75_000.0, clock=lambda: 1_700_000_000.0)
    v6_store.initialize()
    try:
        first = v6_store.reserve_invoice_slot(
            "2001:db8:1:2::1", "/v1/clean-markdown", 10, "single", max_open=3
        )
        assert first.allowed and first.pending_id
        v6_store.save_challenge(
            {
                "payment_id": "pay-v6",
                "client_ip": "2001:db8:1:2::1",
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": "m",
                "invoice": "lnbc1",
                "payment_hash": "hash-v6",
                "expires_at": 1_700_000_300,
                "invoice_expires_at": 1_700_000_300,
            },
            pending_id=first.pending_id,
            idempotency_key="reuse-key-v6",
        )
        reused_v6 = v6_store.reusable_challenge(
            client_ip="2001:db8:1:2::1",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="reuse-key-v6",
        )
        assert reused_v6 is not None and reused_v6["payment_id"] == "pay-v6"
        other_v6 = v6_store.reusable_challenge(
            client_ip="2001:db8:1:3::99",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="reuse-key-v6",
        )
        assert other_v6 is None
        for index, address in enumerate(("2001:db8:1:2::2", "2001:db8:1:2::3")):
            v6_store.save_challenge(
                {
                    "payment_id": f"pay-v6-extra-{index}",
                    "client_ip": address,
                    "endpoint": "/v1/clean-markdown",
                    "amount_sats": 10,
                    "kind": "single",
                    "macaroon": "m",
                    "invoice": "lnbc1",
                    "payment_hash": f"hash-v6-extra-{index}",
                    "expires_at": 1_700_000_300,
                    "invoice_expires_at": 1_700_000_300,
                }
            )
        denied_v6 = v6_store.reserve_invoice_slot(
            "2001:db8:1:2::ffff", "/v1/extract-metadata", 5, "single", max_open=3
        )
        assert denied_v6.allowed is False and denied_v6.retry_after >= 1
    finally:
        v6_store.close()


async def test_fifty_request_prepaid_burst_is_bounded(tmp_path: Path) -> None:
    class ConcurrencyFetcher(FakeFetcher):
        def __init__(self) -> None:
            super().__init__()
            self.active = 0
            self.max_active = 0

        async def fetch(self, url: str, *, require_html: bool = True) -> Any:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            try:
                await asyncio.sleep(0.01)
                return await super().fetch(url, require_html=require_html)
            finally:
                self.active -= 1

    settings = make_settings(tmp_path, rate_limit_requests=10_000)
    fetcher = ConcurrencyFetcher()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE) as client:
        challenge_response = await client.post("/v1/topup", json={"amount_sats": 5000})
        assert challenge_response.status_code == 402
        challenge = challenge_response.json()
        headers = auth_headers(challenge)
        activated = await client.post("/v1/topup", json={"amount_sats": 5000}, headers=headers)
        assert activated.status_code == 200
        responses = await asyncio.gather(
            *[
                client.post(
                    "/v1/extract-metadata",
                    json={"url": f"https://example.com/page-{index}"},
                    headers=headers,
                )
                for index in range(50)
            ]
        )
    assert all(response.status_code == 200 for response in responses)
    assert fetcher.max_active <= 2
    conn = sqlite3.connect(str(tmp_path / "api_state.db"))
    try:
        charges = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(amount_sats), 0) FROM prepaid_charges"
        ).fetchone()
        holds = conn.execute("SELECT COUNT(*) FROM prepaid_holds").fetchone()[0]
    finally:
        conn.close()
    assert charges == (50, 250)
    assert holds == 0
    assert app.state.store.total_sats == 5000


async def test_fifty_request_single_use_burst_has_one_winner(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=10_000)
    fetcher = SlowFetcher(delay=0.01)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    payload = {"url": "https://example.com/article"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE) as client:
        challenge_response = await client.post("/v1/clean-markdown", json=payload)
        assert challenge_response.status_code == 402
        headers = auth_headers(challenge_response.json())
        responses = await asyncio.gather(
            *[client.post("/v1/clean-markdown", json=payload, headers=headers) for _ in range(50)]
        )
    statuses = [response.status_code for response in responses]
    assert statuses.count(200) == 1
    assert statuses.count(401) == 49
    for response in responses:
        if response.status_code == 401:
            assert _strip_agent_fields(response.json()) == UNAUTHORIZED_BODY
    assert app.state.store.total_sats == 10
    assert app.state.store.payment_count == 1


async def test_proxy_rejects_poisoned_pinned_ip_cache_entry() -> None:
    table = {"evil.test": ["127.0.0.1"]}
    cache: dict[tuple[str, int], str] = {("evil.test", 443): "127.0.0.1", ("bad.test", 443): "not-an-ip"}
    table["bad.test"] = ["127.0.0.2"]
    proxy = SafeBrowserProxy(make_resolver({}, mutable=table), connect_timeout=1.0, validated_ips=cache)
    port = await proxy.start()
    opened: list[tuple[str, int]] = []

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        opened.append((ip, upstream_port))
        return asyncio.StreamReader(), RecordingWriter()

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        for host in ("evil.test", "bad.test"):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                request = b"CONNECT " + host.encode() + b":443 HTTP/1.1\r\nHost: " + host.encode() + b":443\r\n\r\n"
                writer.write(request)
                await writer.drain()
                data = await asyncio.wait_for(reader.read(), timeout=2.0)
            finally:
                writer.close()
            assert data.startswith(b"HTTP/1.1 403 Forbidden"), (host, data)
            assert (host, 443) not in cache
        assert opened == []
    finally:
        await proxy.close()


async def test_renderer_default_proxy_uses_configured_outbound_cap(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import app.renderer as renderer_module
    from app.renderer import PlaywrightRenderer
    from test_suite import FakePlaywrightHarness

    captured: list[dict[str, Any]] = []
    real_proxy = renderer_module.SafeBrowserProxy

    class CapturingProxy(real_proxy):  # type: ignore[misc, valid-type]
        def __init__(self, resolver: SafeResolver, **kwargs: Any) -> None:
            captured.append(dict(kwargs))
            super().__init__(resolver, **kwargs)

    monkeypatch.setattr(renderer_module, "SafeBrowserProxy", CapturingProxy)
    settings = make_settings(tmp_path, render_max_outbound_bytes=4096)
    harness = FakePlaywrightHarness()
    renderer = PlaywrightRenderer(
        settings,
        make_resolver({"public.test": ["93.184.216.34"]}),
        playwright_factory=harness.factory,
    )
    try:
        await renderer.render("https://public.test/app")
    finally:
        await renderer.close()
    assert captured and captured[-1]["max_outbound_bytes"] == 4096
    assert captured[-1]["max_session_bytes"] == settings.render_max_session_bytes


def test_migration_normalizes_legacy_challenge_network_buckets(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    db_path = tmp_path / "legacy-buckets.db"
    first = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0, clock=lambda: clock[0])
    first.initialize()
    first.close()
    now = int(clock[0])
    conn = sqlite3.connect(str(db_path))
    try:
        for payment_id, client_ip in (
            ("legacy-v4", "203.0.113.9"),
            ("legacy-v6", "2001:db8:1:2::9"),
        ):
            conn.execute(
                "INSERT INTO challenges(payment_id, client_ip, endpoint, amount_sats, kind, macaroon, "
                "invoice, payment_hash, expires_at, invoice_expires_at, created_at, status, idempotency_key) "
                "VALUES(?, ?, '/v1/clean-markdown', 10, 'single', 'm', 'lnbc1', ?, ?, ?, ?, 'open', ?)",
                (
                    payment_id,
                    client_ip,
                    f"hash-{payment_id}",
                    now + 300,
                    now + 300,
                    float(now),
                    f"legacy-key-{payment_id}",
                ),
            )
        conn.commit()
    finally:
        conn.close()

    worker = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0, clock=lambda: clock[0])
    worker.initialize()
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            buckets = dict(conn.execute("SELECT payment_id, client_ip FROM challenges").fetchall())
            quota_keys = dict(
                conn.execute(
                    "SELECT payment_id, network || '|' || network_prefix FROM challenges"
                ).fetchall()
            )
        finally:
            conn.close()
        assert buckets == {"legacy-v4": "203.0.113.9", "legacy-v6": "2001:db8:1:2::/64"}
        assert quota_keys == {
            "legacy-v4": "203.0.113.0/24|203.0.0.0/16",
            "legacy-v6": "2001:db8:1::/48|2001:db8::/32",
        }
        assert (
            worker.reusable_challenge(
                client_ip="203.0.113.9",
                endpoint="/v1/clean-markdown",
                amount_sats=10,
                kind="single",
            )
            is None
        )
        reused_v4 = worker.reusable_challenge(
            client_ip="203.0.113.9",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="legacy-key-legacy-v4",
        )
        assert reused_v4 is not None and reused_v4["payment_id"] == "legacy-v4"
        other_v4 = worker.reusable_challenge(
            client_ip="203.0.113.77",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="legacy-key-legacy-v4",
        )
        assert other_v4 is None
        reused_v6 = worker.reusable_challenge(
            client_ip="2001:db8:1:2::9",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="legacy-key-legacy-v6",
        )
        assert reused_v6 is not None and reused_v6["payment_id"] == "legacy-v6"
        assert worker.invoice_quota("203.0.113.99", max_open=3, max_per_ip_hour=6)[0] is True
    finally:
        worker.close()


def test_late_save_challenge_does_not_exceed_open_invoice_quota(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    store = StateStore(
        tmp_path / "late-save.db",
        15.0,
        fallback_btc_eur_rate=75_000.0,
        clock=lambda: clock[0],
    )
    store.initialize()
    try:
        old = store.reserve_invoice_slot(
            "203.0.113.5", "/v1/clean-markdown", 10, "single", max_open=1
        )
        assert old.allowed and old.pending_id
        clock[0] += 31.0
        other = store.reserve_invoice_slot(
            "203.0.113.9", "/v1/clean-markdown", 10, "single", max_open=1
        )
        assert other.allowed and other.pending_id
        now = int(clock[0])
        saved = store.save_challenge(
            {
                "payment_id": "pay-late",
                "client_ip": "203.0.113.5",
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": "m",
                "invoice": "lnbc1",
                "payment_hash": "hash-late",
                "expires_at": now + 300,
                "invoice_expires_at": now + 300,
            },
            pending_id=old.pending_id,
            max_open=1,
        )
        assert saved is False
        conn = sqlite3.connect(str(tmp_path / "late-save.db"))
        try:
            late_rows = conn.execute(
                "SELECT COUNT(*) FROM challenges WHERE payment_id = 'pay-late'"
            ).fetchone()[0]
            open_rows = conn.execute(
                "SELECT COUNT(*) FROM challenges WHERE status = 'open'"
            ).fetchone()[0]
            pending_rows = conn.execute(
                "SELECT COUNT(*) FROM challenges WHERE status = 'pending'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert late_rows == 0
        assert open_rows == 0
        assert pending_rows == 1
    finally:
        store.close()


_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _strip_agent_fields(body):
    if not isinstance(body, dict):
        return body
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}
