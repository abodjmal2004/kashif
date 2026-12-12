# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pick the HTTP transport: plain httpx, or Chromium when a WAF demands it."""

from __future__ import annotations

from typing import Any

import httpx

from ..config import browser_enabled, http_headers


def make_client(cfg: dict[str, Any] | None = None, browser: bool | None = None) -> Any:
    """Return an httpx.Client-like object for scan requests.

    With browser mode the returned object is a :class:`BrowserSession`; it
    exposes ``get()``, ``close()`` and the context-manager protocol, which is
    all the scan and posture code needs.
    """
    cfg = cfg or {}
    if browser is None:
        browser = browser_enabled(cfg)
    if browser:
        from .browser import BrowserSession

        headers = http_headers(cfg) if cfg else {}
        return BrowserSession.shared(user_agent=headers.get("User-Agent"))
    http = cfg.get("http") or {}
    return httpx.Client(
        timeout=http.get("timeout", 10.0),
        follow_redirects=True,
        max_redirects=http.get("max_redirects", 5),
        verify=False,
        headers=http_headers(cfg) if cfg else None,
    )
