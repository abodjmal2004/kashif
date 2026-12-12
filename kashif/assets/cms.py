# SPDX-License-Identifier: AGPL-3.0-or-later
"""WordPress plugin and theme enumeration.

Core-version detection alone cannot match the CVEs that actually hurt
WordPress sites: most of the feed is *plugin* vulnerabilities. Slugs are
already public in the page markup (``/wp-content/plugins/<slug>/``), and most
plugins ship a ``readme.txt`` whose ``Stable tag`` is the released version.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

PLUGIN_RE = re.compile(r"/wp-content/plugins/([a-z0-9][a-z0-9._-]{1,60})/", re.I)
THEME_RE = re.compile(r"/wp-content/themes/([a-z0-9][a-z0-9._-]{1,60})/", re.I)
STABLE_TAG_RE = re.compile(r"(?im)^\s*stable\s+tag\s*:\s*v?([0-9][0-9A-Za-z.\-]*)")
STYLE_VERSION_RE = re.compile(r"(?im)^\s*version\s*:\s*v?([0-9][0-9A-Za-z.\-]*)")
# Anything up to /wp-content/ on the same URL, e.g. "/articles/wp-content/".
WP_CONTENT_PATH_RE = re.compile(r"([^\s\"'()]*)/wp-content/(?:plugins|themes)/", re.I)
GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)


def slugs_from_html(html: str) -> tuple[list[str], list[str]]:
    """Plugin and theme slugs referenced by a page, in first-seen order."""
    plugins: list[str] = []
    themes: list[str] = []
    for slug in PLUGIN_RE.findall(html):
        slug = slug.lower()
        if slug not in plugins:
            plugins.append(slug)
    for slug in THEME_RE.findall(html):
        slug = slug.lower()
        if slug not in themes:
            themes.append(slug)
    return plugins, themes


def wordpress_root(page_url: str, html: str = "") -> str | None:
    """Absolute URL of the WordPress install, e.g. https://host/articles/."""
    for match in WP_CONTENT_PATH_RE.finditer(html):
        prefix = match.group(1) or "/"
        if not prefix.endswith("/"):
            prefix += "/"
        return urljoin(page_url, prefix)
    if re.search(r"wp-content|wp-includes", html, re.I):
        parsed = urlparse(page_url)
        return f"{parsed.scheme}://{parsed.netloc}/"
    return None


def core_version(html: str) -> str | None:
    match = GENERATOR_RE.search(html)
    if match and "wordpress" in match.group(1).lower():
        version = re.search(r"(\d+(?:\.\d+)*)", match.group(1))
        return version.group(1) if version else None
    return None


def _stable_tag(body: str) -> str | None:
    match = STABLE_TAG_RE.search(body)
    if match:
        return match.group(1)
    match = STYLE_VERSION_RE.search(body)
    return match.group(1) if match else None


def enumerate_cms(
    client: Any,
    page_url: str,
    html: str,
    max_items: int = 25,
) -> list[dict[str, Any]]:
    """Return tech entries for every plugin/theme whose version can be read."""
    root = wordpress_root(page_url, html)
    if not root:
        return []
    plugins, themes = slugs_from_html(html)
    found: list[dict[str, Any]] = []

    for slug in plugins[:max_items]:
        version = None
        try:
            response = client.get(urljoin(root, f"wp-content/plugins/{slug}/readme.txt"))
            if response.status_code == 200 and len(response.text) < 200_000:
                version = _stable_tag(response.text)
        except Exception:  # noqa: BLE001 - a missing readme is normal
            pass
        found.append(
            {
                "name": slug,
                "version": version,
                "evidence": "wp plugin readme.txt stable tag" if version else "wp plugin asset reference",
                "path": urlparse(page_url).path,
            }
        )

    for slug in themes[:max_items]:
        version = None
        try:
            response = client.get(urljoin(root, f"wp-content/themes/{slug}/style.css"))
            if response.status_code == 200 and len(response.text) < 200_000:
                version = _stable_tag(response.text)
        except Exception:  # noqa: BLE001
            pass
        found.append(
            {
                "name": f"theme:{slug}",
                "version": version,
                "evidence": "wp theme style.css version" if version else "wp theme asset reference",
                "path": urlparse(page_url).path,
            }
        )
    return found
