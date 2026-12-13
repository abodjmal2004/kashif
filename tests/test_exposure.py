# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exploit-prerequisite checks: label findings by what the site actually exposes."""

from __future__ import annotations

from kashif.exposure import assess, find_post_url, gather, requirements


class FakeResponse:
    def __init__(self, status_code: int, text: str) -> None:
        self.status_code = status_code
        self.text = text


class FakeClient:
    def __init__(self, pages: dict[str, tuple[int, str]]) -> None:
        self.pages = pages
        self.seen: list[str] = []

    def get(self, url: str) -> FakeResponse:
        self.seen.append(url)
        status, body = self.pages.get(url, (404, "not found"))
        return FakeResponse(status, body)


HOME = """
<html><body>
<a href="/articles/category/news/">news</a>
<a href="/articles/how-to-cache-ttl/">How to cache</a>
</body></html>
"""


def test_find_post_url_skips_taxonomies():
    assert find_post_url("https://example.com/articles/", HOME) == "https://example.com/articles/how-to-cache-ttl/"


def test_gather_detects_open_comments_and_forums():
    client = FakeClient(
        {
            "https://example.com/": (200, HOME),
            "https://example.com/articles/how-to-cache-ttl/": (
                200,
                '<div id="commentform"></div><div class="kadence-slide-init splide__track"></div>',
            ),
            "https://example.com/wp-login.php?action=register": (200, '<form id="registerform"></form>'),
            "https://example.com/forums/": (200, '<div id="bbpress-forums" class="bbp-">'),
        }
    )
    context = gather(client, "https://example.com/")
    assert context["comments_open"] is True
    assert context["registration_open"] is True
    assert context["bbpress"] is True
    assert context["carousel"] is True
    assert context["post_url"].endswith("how-to-cache-ttl/")


def test_gather_marks_missing_features_false():
    client = FakeClient(
        {
            "https://example.com/": (200, HOME),
            "https://example.com/articles/how-to-cache-ttl/": (200, "<article>hello</article>"),
            "https://example.com/wp-login.php?action=register": (200, "Registration has been disabled"),
        }
    )
    context = gather(client, "https://example.com/")
    assert context["comments_open"] is False
    assert context["registration_open"] is False
    assert context["bbpress"] is False
    assert context["carousel"] is False


def test_gather_ignores_waf_pages_as_forums():
    client = FakeClient(
        {
            "https://example.com/": (200, HOME),
            "https://example.com/articles/how-to-cache-ttl/": (200, "<article>hi</article>"),
            "https://example.com/forums/": (403, "<title>Just a moment...</title>bbpress"),
        }
    )
    context = gather(client, "https://example.com/")
    assert context["bbpress"] is None


def test_requirements_from_advisory_text():
    assert requirements("WordPress Kadence theme < 1.6.0.2 - Cross Site Scripting (XSS)", "Stored XSS") == [
        "user_content"
    ]
    assert "bbpress" in requirements("Security: Hardened the bbPress topic templates")


def test_assess_unlikely_when_bbpress_missing():
    verdict = assess("Hardened the bbPress reply templates", "", {"bbpress": False})
    assert verdict["status"] == "unlikely"
    assert "bbPress" in verdict["reason"]


def test_assess_unlikely_when_no_comment_surface():
    verdict = assess("Cross Site Scripting (XSS)", "Stored XSS", {"comments_open": False, "registration_open": False})
    assert verdict["status"] == "unlikely"


def test_assess_likely_when_surface_present():
    verdict = assess("Cross Site Scripting (XSS)", "Stored XSS", {"comments_open": True})
    assert verdict["status"] == "likely"


def test_assess_unknown_without_observations():
    assert assess("Cross Site Scripting (XSS)", "", {})["status"] == "unknown"
