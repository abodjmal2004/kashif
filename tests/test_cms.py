# SPDX-License-Identifier: AGPL-3.0-or-later
"""WordPress plugin/theme enumeration."""

from __future__ import annotations

import httpx

from kashif.assets.cms import core_version, enumerate_cms, slugs_from_html, wordpress_root

HTML = """
<html><head><meta name="generator" content="WordPress 7.2">
<link rel="stylesheet" href="/articles/wp-content/themes/kadence/style.css?ver=1.2.16">
<script src="/articles/wp-content/plugins/elementor/assets/js/frontend.min.js"></script>
<script src="https://cdn.example.com/x.js"></script>
</head></html>
"""


def test_slugs_and_root():
    plugins, themes = slugs_from_html(HTML)
    assert plugins == ["elementor"]
    assert themes == ["kadence"]
    assert wordpress_root("https://site.test/articles/", HTML) == "https://site.test/articles/"
    assert core_version(HTML) == "7.2"


def test_versions_from_readme_and_style():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/plugins/elementor/readme.txt"):
            return httpx.Response(200, text="=== Elementor ===\nStable tag: 3.21.4\n")
        if request.url.path.endswith("/themes/kadence/style.css"):
            return httpx.Response(200, text="/*\nTheme Name: Kadence\nVersion: 1.2.16\n*/")
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        items = enumerate_cms(client, "https://site.test/articles/", HTML)
    finally:
        client.close()
    by_name = {item["name"]: item for item in items}
    assert by_name["elementor"]["version"] == "3.21.4"
    assert by_name["theme:kadence"]["version"] == "1.2.16"


def test_no_wordpress_no_enumeration():
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="hi")))
    try:
        assert enumerate_cms(client, "https://site.test/", "<html>plain</html>") == []
    finally:
        client.close()
