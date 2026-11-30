"""Synthetic HEAD responses must describe the cached GET, not their empty body."""

import asyncio
import importlib
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from passsage.policy import PolicyResolver, PrefixRule, Standard


@pytest.fixture
def proxy_module(monkeypatch):
    from mitmproxy import ctx

    # Register HTTP hooks as mitmdump does before loading addons.
    importlib.import_module("mitmproxy.proxy.layers.http")
    # Avoid starting the health server and executor when importing the addon.
    monkeypatch.setattr(ctx, "_executor", object(), raising=False)
    proxy = importlib.import_module("passsage.proxy")

    monkeypatch.setattr(
        proxy,
        "ctx",
        SimpleNamespace(
            _executor=object(),
            _lock=threading.Lock(),
            options=SimpleNamespace(
                xs3lerator_url="http://xs3lerator.invalid:8888",
                refresh_pattern="",
            ),
        ),
    )
    return proxy


@pytest.mark.parametrize(
    ("max_age", "expected_reason"),
    [
        (3600, "head_synthetic_from_cache"),
        (0, "head_forced_swr_synthetic"),
    ],
)
@pytest.mark.parametrize("content_length", ["86610983", "0", None])
def test_cached_head_preserves_content_length(
    monkeypatch, proxy_module, max_age, expected_reason, content_length,
):
    proxy = proxy_module
    url = "https://example.test/wheel.whl"
    meta = {
        "method": "GET",
        "status_code": 200,
        "stored_at": (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat(),
        "headers": {
            "content-type": "application/octet-stream",
            "cache-control": f"max-age={max_age}",
        },
    }
    if content_length is not None:
        meta["headers"]["content-length"] = content_length
    resolver = PolicyResolver(
        rules=[PrefixRule("https://example.test/", Standard, forced_swr_seconds=3600)],
    )
    monkeypatch.setattr(proxy, "get_default_resolver", lambda: resolver)
    monkeypatch.setattr(proxy, "_normalize_url", lambda flow: url)
    monkeypatch.setattr(proxy, "es_mget_docs", lambda index, ids: {ids[0]: None, ids[1]: meta})

    flow = SimpleNamespace(request=proxy.http.Request.make("HEAD", url))
    asyncio.run(proxy.Proxy().requestheaders(flow))

    assert flow._serve_reason == expected_reason
    assert flow.response.status_code == 200
    assert flow.response.raw_content == b""
    assert flow.response.headers.get("content-length") == content_length
    assert meta["headers"].get("content-length") == content_length
