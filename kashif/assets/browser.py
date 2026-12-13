# SPDX-License-Identifier: AGPL-3.0-or-later
"""Browser transport for sites that refuse plain HTTP clients.

Cloudflare (and friends) challenge requests that do not look like a browser:
the TLS fingerprint alone is enough to get a 403 even with a valid
``cf_clearance`` cookie. When ``--browser`` is used, every scan request is
made through a real Chromium instance, so the JavaScript challenge is solved
the way a visitor's browser would solve it.

Requires the optional extra: ``pip install 'kashif-cve[browser]'`` and
``playwright install chromium``.
"""

from __future__ import annotations

import atexit
import contextlib
import threading
from typing import Any

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


_CHALLENGE_MARKERS = (
    "just a moment",
    "cf-mitigated",
    "checking your browser",
    "attention required",
    "enable javascript and cookies",
)


def _is_challenge(response: BrowserResponse) -> bool:
    """True when the page is still a WAF interstitial, not the real content."""
    if response.status_code in (403, 503) and response.text:
        head = response.text[:20000].lower()
        return any(marker in head for marker in _CHALLENGE_MARKERS)
    if response.text:
        head = response.text[:20000].lower()
        return any(marker in head for marker in _CHALLENGE_MARKERS[:2])
    return True


class BrowserUnavailable(RuntimeError):
    """Raised when Playwright or its browser binary is missing."""


class BrowserResponse:
    """A small httpx-like response object (status, headers, text, url)."""

    def __init__(self, status_code: int | None, headers: dict[str, str], text: str, url: str) -> None:
        self.status_code = status_code
        self.headers = headers
        self.text = text
        self.url = url

    @property
    def ok(self) -> bool:
        return self.status_code is not None and self.status_code < 400


class BrowserSession:
    """Lazy, shared Chromium session used as an httpx.Client stand-in."""

    _lock = threading.Lock()
    _instance: BrowserSession | None = None

    def __init__(self, user_agent: str | None = None, settle_ms: int = 800, timeout: float = 30.0) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise BrowserUnavailable(
                "browser mode needs Playwright: pip install 'kashif-cve[browser]' && playwright install chromium"
            ) from exc
        self._playwright = sync_playwright().start()
        try:
            self._browser = self._playwright.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled"],
            )
        except Exception as exc:  # pragma: no cover - missing binary
            self._playwright.stop()
            raise BrowserUnavailable(f"could not start Chromium: {exc}. Run: playwright install chromium") from exc
        self._user_agent = user_agent or DEFAULT_UA
        self._settle_ms = settle_ms
        self._challenge_timeout_ms = 15000
        self._timeout_ms = int(timeout * 1000)
        atexit.register(self.close)

    @classmethod
    def shared(cls, user_agent: str | None = None, timeout: float = 30.0) -> BrowserSession:
        """One browser for the whole process (launching one per request is slow)."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls(user_agent=user_agent, timeout=timeout)
            return cls._instance

    def _new_context(self) -> Any:
        # A fresh context per request: Cloudflare binds clearance to the
        # client that solved the challenge, and reusing one context made every
        # request after the first come back as a 403 challenge page.
        return self._browser.new_context(
            user_agent=self._user_agent,
            locale="en-US",
            viewport={"width": 1366, "height": 768},
        )

    def get(self, url: str, **_kwargs: Any) -> BrowserResponse:
        last = BrowserResponse(None, {}, "", url)
        for _attempt in range(2):
            last = self._fetch_once(url)
            if not _is_challenge(last):
                return last
        return last

    def _fetch_once(self, url: str) -> BrowserResponse:
        context = self._new_context()
        page = context.new_page()
        try:
            try:
                response = page.goto(url, wait_until="commit", timeout=self._timeout_ms)
            except Exception:  # noqa: BLE001 - a slow redirect is "unreachable", not a crash
                response = None
            status = response.status if response else None
            # Let a JS challenge run and land on the real page.
            page.wait_for_timeout(self._settle_ms)
            waited = self._settle_ms
            while (
                _is_challenge(BrowserResponse(status, {}, page.content(), page.url))
                and waited < self._challenge_timeout_ms
            ):
                page.wait_for_timeout(1000)
                waited += 1000
                with contextlib.suppress(Exception):
                    status = response.status if response else status
            headers: dict[str, str] = {}
            if response is not None:
                try:
                    headers = {k.lower(): v for k, v in response.all_headers().items()}
                except Exception:  # noqa: BLE001 - header read can fail after a redirect
                    headers = {}
            body = ""
            with contextlib.suppress(Exception):
                body = page.content()
            return BrowserResponse(status, headers, body, page.url)
        finally:
            page.close()
            with contextlib.suppress(Exception):
                context.close()

    def close(self) -> None:
        with self._lock:
            if BrowserSession._instance is self:
                BrowserSession._instance = None
        for closer in (getattr(self, "_browser", None),):
            try:
                if closer is not None:
                    closer.close()
            except Exception:  # noqa: BLE001 - best effort shutdown
                pass
        with contextlib.suppress(Exception):
            self._playwright.stop()

    def __enter__(self) -> BrowserSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        # Deliberately no close(): one browser serves the whole scan, and it
        # is shut down at process exit (or by an explicit close()). Closing it
        # here made every request after the first one fail silently.
        return None


_thread_local = threading.local()


def thread_session(user_agent: str | None = None) -> BrowserSession:
    """One browser per thread: Playwright's sync API is not thread-safe, and
    a shared context stops passing challenges after the first request."""
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = BrowserSession(user_agent=user_agent)
        _thread_local.session = session
    return session
