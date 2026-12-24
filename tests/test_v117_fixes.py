"""Regression tests for the v1.1.7 DNS pinning, proxy policy, store TTL,
NWC shutdown guard and prepaid wait jitter changes."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

import app.middleware_paid as middleware_paid
from app import state_store_base, state_store_payments
from app.browser_proxy import SafeBrowserProxy
from app.catalog import ENDPOINTS_BY_PATH
from app.errors import LightningTimeoutError, SSRFBlockedError
from app.lightning import AlbyNwcBackend
from app.middleware_paid import PaidMixin
from app.security import PinnedNetworkBackend, SafeFetcher, SafeResolver, validate_target
from app.state_store import PrepaidReservation


class _RecordingInnerBackend:
    def __init__(self, failing_hosts: set[str] | None = None) -> None:
        self.calls: list[tuple[str, int]] = []
        self._failing_hosts = failing_hosts or set()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> str:
        self.calls.append((host, port))
        if host in self._failing_hosts:
            raise OSError("first address unreachable")
        return f"stream:{host}"

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> str:
        raise AssertionError("unix sockets must not be used")

    async def sleep(self, seconds: float) -> None:
        return None


def test_pinned_backend_falls_back_to_next_validated_ip() -> None:
    resolver = SafeResolver(resolve_fn=lambda host, port: ["93.184.216.34", "93.184.216.35"])
    inner = _RecordingInnerBackend({"93.184.216.34"})
    backend = PinnedNetworkBackend(resolver, inner=inner)  # type: ignore[arg-type]

    async def scenario() -> str:
        return await backend.connect_tcp("multi.test", 443, 1.0)

    try:
        assert asyncio.run(scenario()) == "stream:93.184.216.35"
        assert inner.calls == [("93.184.216.34", 443), ("93.184.216.35", 443)]
    finally:
        resolver.close()


def test_safe_fetcher_shares_one_dns_lookup_with_pinned_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver_calls: list[tuple[str, int]] = []

    def resolve(host: str, port: int) -> list[str]:
        resolver_calls.append((host.upper(), port))
        return ["93.184.216.34", "93.184.216.35"]

    resolver = SafeResolver(resolve_fn=resolve)
    inner = _RecordingInnerBackend({"93.184.216.34"})
    backend = PinnedNetworkBackend(resolver, inner=inner)  # type: ignore[arg-type]
    fetcher = SafeFetcher(resolver=resolver)

    class FakeResponse:
        status = 200

        def __init__(self, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
            self.headers = headers
            self._body = body

        async def aiter_stream(self) -> Any:
            yield self._body

    class FakePoolContext:
        def __init__(self, host: str, port: int, json_response: bool) -> None:
            self._host = host
            self._port = port
            self._json = json_response

        async def __aenter__(self) -> FakeResponse:
            await backend.connect_tcp(self._host, self._port, 1.0)
            if self._json:
                return FakeResponse([(b"content-type", b"application/json")], b'{"ok":true}')
            return FakeResponse([(b"content-type", b"text/html")], b"<html><body>ok</body></html>")

        async def __aexit__(self, *args: Any) -> bool:
            return False

    class FakePool:
        def stream(self, method: str, url: str, **kwargs: Any) -> FakePoolContext:
            assert kwargs["headers"]["Connection"] == "close"
            parsed = urlsplit(url)
            return FakePoolContext(parsed.hostname or "", parsed.port or 443, method == "GET" and "/api" in url)

        async def aclose(self) -> None:
            return None

    async def scenario() -> None:
        await fetcher._pool.aclose()
        monkeypatch.setattr(fetcher, "_pool", FakePool())
        page = await fetcher.fetch("https://multi.test/page")
        assert page.status_code == 200
        assert resolver_calls == [("MULTI.TEST", 443)]
        assert inner.calls == [("93.184.216.34", 443), ("93.184.216.35", 443)]

        inner.calls.clear()
        raw = await fetcher.request_json("GET", "https://multi.test/api")
        assert raw.status == 200
        assert resolver_calls == [("MULTI.TEST", 443), ("MULTI.TEST", 443)]
        assert inner.calls == [("93.184.216.34", 443), ("93.184.216.35", 443)]
        await fetcher.close()

    try:
        asyncio.run(scenario())
    finally:
        resolver.close()


def test_browser_proxy_connect_rejects_blocked_hostnames_before_dns() -> None:
    lookups: list[tuple[str, int]] = []

    def resolve(host: str, port: int) -> list[str]:
        lookups.append((host, port))
        return ["93.184.216.34"]

    resolver = SafeResolver(resolve_fn=resolve)
    opened: list[tuple[str, int]] = []

    async def fake_upstream(ip: str, port: int) -> tuple[asyncio.StreamReader, Any]:
        opened.append((ip, port))
        reader = asyncio.StreamReader()
        reader.feed_eof()
        return reader, SimpleNamespace()

    async def scenario() -> None:
        proxy = SafeBrowserProxy(resolver, connect_timeout=1.0)
        proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
        port = await proxy.start()
        try:
            for target in (
                "printer.local:443",
                "db.internal:443",
                "hidden.onion:443",
                "metadata.google.internal:443",
            ):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("latin-1"))
                    await writer.drain()
                    data = await asyncio.wait_for(reader.read(), timeout=2.0)
                finally:
                    writer.close()
                assert data.startswith(b"HTTP/1.1 403 Forbidden"), (target, data[:80])
            assert lookups == []
            assert opened == []
        finally:
            await proxy.close()

    try:
        asyncio.run(scenario())
        with pytest.raises(SSRFBlockedError):
            validate_target("https://hidden.onion/")
    finally:
        resolver.close()


def test_in_flight_ttl_is_at_least_150_seconds() -> None:
    assert state_store_base.IN_FLIGHT_TTL_SECONDS >= 150.0
    assert state_store_payments.IN_FLIGHT_TTL_SECONDS >= 150.0
    assert state_store_payments.IN_FLIGHT_TTL_SECONDS == max(
        150.0, float(state_store_base.IN_FLIGHT_TTL_SECONDS)
    )


def _nwc_sdk(wallet: Any) -> Any:
    class MakeInvoiceRequest:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    class LookupInvoiceRequest:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    class NostrWalletConnectUri:
        @classmethod
        def parse(cls, url: str) -> str:
            return url

    class NostrWalletConnectBuilder:
        def __init__(self, uri: str) -> None:
            self.uri = uri

        def build(self) -> Any:
            return wallet

    class Sdk:
        pass

    Sdk.MakeInvoiceRequest = MakeInvoiceRequest  # type: ignore[attr-defined]
    Sdk.LookupInvoiceRequest = LookupInvoiceRequest  # type: ignore[attr-defined]
    Sdk.NostrWalletConnectUri = NostrWalletConnectUri  # type: ignore[attr-defined]
    Sdk.NostrWalletConnectBuilder = NostrWalletConnectBuilder  # type: ignore[attr-defined]
    return Sdk


class _TimeoutWallet:
    def __init__(self) -> None:
        self.calls = 0
        self.shutdown_calls = 0
        self.first_started = asyncio.Event()
        self.second_started = asyncio.Event()
        self.release_second = asyncio.Event()
        self.lookup_started = asyncio.Event()
        self.release_lookup = asyncio.Event()

    async def make_invoice(self, request: Any) -> Any:
        self.calls += 1
        call = self.calls
        if call == 1:
            self.first_started.set()
            await asyncio.sleep(10)
        elif call == 2:
            self.second_started.set()
            await self.release_second.wait()
        else:
            await asyncio.sleep(10)
        return SimpleNamespace(payment_hash="ab" * 32, invoice="lnbc10ok", expires_at=None)

    async def lookup_invoice(self, request: Any) -> Any:
        self.lookup_started.set()
        await self.release_lookup.wait()
        return SimpleNamespace(state="settled", preimage=None)

    def client(self) -> Any:
        return self

    async def shutdown(self) -> None:
        self.shutdown_calls += 1


def test_nwc_timeout_keeps_shared_client_open_for_parallel_invoice() -> None:
    async def scenario() -> None:
        wallet = _TimeoutWallet()
        backend = AlbyNwcBackend(
            "nostr+walletconnect://test",
            sdk=_nwc_sdk(wallet),
            timeout_seconds=0.35,
            max_concurrent_invoices=2,
        )
        first = asyncio.create_task(
            backend.create_invoice(amount_sats=10, memo="first", expiry_seconds=300)
        )
        await asyncio.wait_for(wallet.first_started.wait(), timeout=1.0)
        # Start the second call later so only the first one reaches its deadline.
        await asyncio.sleep(0.1)
        second = asyncio.create_task(
            backend.create_invoice(amount_sats=10, memo="second", expiry_seconds=300)
        )
        await asyncio.wait_for(wallet.second_started.wait(), timeout=1.0)

        with pytest.raises(LightningTimeoutError):
            await first
        assert wallet.shutdown_calls == 0
        assert second.done() is False

        wallet.release_second.set()
        invoice = await asyncio.wait_for(second, timeout=1.0)
        assert invoice.invoice == "lnbc10ok"
        assert wallet.shutdown_calls == 0

        # With no other call active, a timeout still closes the idle client.
        with pytest.raises(LightningTimeoutError):
            await backend.create_invoice(amount_sats=10, memo="third", expiry_seconds=300)
        assert wallet.shutdown_calls == 1
        assert backend._active_operations == 0

    asyncio.run(scenario())


def test_nwc_timeout_keeps_shared_client_open_for_inflight_lookup() -> None:
    async def scenario() -> None:
        wallet = _TimeoutWallet()
        backend = AlbyNwcBackend(
            "nostr+walletconnect://test",
            sdk=_nwc_sdk(wallet),
            timeout_seconds=0.35,
            max_concurrent_invoices=2,
        )
        invoice = asyncio.create_task(
            backend.create_invoice(amount_sats=10, memo="invoice", expiry_seconds=300)
        )
        await asyncio.wait_for(wallet.first_started.wait(), timeout=1.0)
        await asyncio.sleep(0.1)
        lookup = asyncio.create_task(backend.get_payment_status("ab" * 32))
        await asyncio.wait_for(wallet.lookup_started.wait(), timeout=1.0)
        with pytest.raises(LightningTimeoutError):
            await invoice
        assert wallet.shutdown_calls == 0
        wallet.release_lookup.set()
        status = await asyncio.wait_for(lookup, timeout=1.0)
        assert status.paid is True
        assert wallet.shutdown_calls == 0
        assert backend._active_operations == 0

    asyncio.run(scenario())


def test_prepaid_wait_loop_uses_jitter_sleep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class StopWait(Exception):
        pass

    uniform_calls: list[tuple[float, float]] = []
    sleep_calls: list[float] = []

    def fake_uniform(low: float, high: float) -> float:
        uniform_calls.append((low, high))
        return 0.137

    async def fake_sleep(seconds: float) -> None:
        sleep_calls.append(seconds)
        raise StopWait()

    class FakeStore:
        def prepaid_status(self, payment_id: str) -> str:
            return "active"

        def reserve_prepaid_hold(self, **kwargs: Any) -> PrepaidReservation:
            return PrepaidReservation(True, None, 0, 0, wait=True)

    monkeypatch.setattr(middleware_paid.random, "uniform", fake_uniform)
    monkeypatch.setattr(middleware_paid.asyncio, "sleep", fake_sleep)

    middleware = object.__new__(PaidMixin)
    middleware._store = FakeStore()  # type: ignore[attr-defined]
    spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]
    body = b'{"url":"https://example.com/page"}'
    delivered = False

    async def receive() -> dict[str, Any]:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        return None

    async def scenario() -> None:
        with pytest.raises(StopWait):
            await middleware._handle_prepaid_paid(
                {"type": "http", "method": "POST", "path": spec.path},
                receive,
                send,
                spec,
                SimpleNamespace(payment_id="prepaid-jitter"),
            )

    asyncio.run(scenario())
    assert uniform_calls == [(0.08, 0.22)]
    assert sleep_calls == [0.137]
