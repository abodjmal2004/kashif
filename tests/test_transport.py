# SPDX-License-Identifier: AGPL-3.0-or-later
"""Headers, cookie and browser-mode plumbing."""

from __future__ import annotations

import httpx
import pytest

from kashif.assets.transport import make_client
from kashif.config import http_headers


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("KASHIF_HTTP_USER_AGENT", "KASHIF_HTTP_COOKIE", "KASHIF_HTTP_HEADERS", "KASHIF_HTTP_BROWSER"):
        monkeypatch.delenv(name, raising=False)


def test_headers_from_config_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = {"http": {"user_agent": "Kashif/0.3", "headers": {"X-Test": "1"}, "cookie": "a=b"}}
    headers = http_headers(cfg)
    assert headers["User-Agent"] == "Kashif/0.3"
    assert headers["X-Test"] == "1"
    assert headers["Cookie"] == "a=b"

    monkeypatch.setenv("KASHIF_HTTP_USER_AGENT", "Browser/1.0")
    monkeypatch.setenv("KASHIF_HTTP_HEADERS", "Accept-Language: ar\nX-Extra: yes")
    monkeypatch.setenv("KASHIF_HTTP_COOKIE", "cf_clearance=xyz")
    headers = http_headers(cfg)
    assert headers["User-Agent"] == "Browser/1.0"
    assert headers["Accept-Language"] == "ar"
    assert headers["X-Extra"] == "yes"
    assert headers["Cookie"] == "cf_clearance=xyz"


def test_headers_accept_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KASHIF_HTTP_HEADERS", '{"Referer": "https://example.test/"}')
    assert http_headers({"http": {}})["Referer"] == "https://example.test/"


def test_make_client_defaults_to_httpx() -> None:
    client = make_client({"http": {"user_agent": "Kashif/0.3"}})
    try:
        assert isinstance(client, httpx.Client)
        assert client.headers["user-agent"] == "Kashif/0.3"
    finally:
        client.close()


def test_browser_mode_needs_playwright(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("playwright")
    from kashif.assets.browser import BrowserUnavailable

    try:
        client = make_client({"http": {"user_agent": "Kashif/0.3"}}, browser=True)
    except BrowserUnavailable as exc:  # no browser binary on this machine
        pytest.skip(str(exc))
    try:
        assert type(client).__name__ == "BrowserSession"
        assert hasattr(client, "get")
    finally:
        client.close()
