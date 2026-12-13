# SPDX-License-Identifier: AGPL-3.0-or-later
"""Does this site actually expose what a CVE needs to be exploited?

A version match answers "is the code old?". It does not answer "can it be
reached?". Most WordPress XSS reports are stored XSS that needs a place to
store markup (a comment form, a forum topic, a user profile) and a component
that renders it. When the plugin is not installed or comments are closed, the
advisory is real but the finding is not actionable on *this* site.

This module observes those prerequisites on the live site and labels every
finding:

* ``likely``   — every observed prerequisite is present.
* ``unlikely`` — at least one observed prerequisite is missing.
* ``unknown``  — the site blocked or hid the answer.

Nothing here exploits anything: it reads public pages and looks at markup.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

COMMENT_FORM_RE = re.compile(
    r"(id=[\"']commentform[\"']|class=[\"'][^\"']*comment-form|id=[\"']respond[\"']|"
    r"Leave a Comment|Leave a Reply)",
    re.I,
)
COMMENTS_CLOSED_RE = re.compile(r"Comments are closed|comment_status\s*[:=]\s*[\"']closed", re.I)
REGISTER_FORM_RE = re.compile(r"id=[\"']registerform[\"']|action=[\"'][^\"']*wp-login\.php[\"'][^>]*register", re.I)
REGISTER_CLOSED_RE = re.compile(r"Registration has been disabled|User registration is currently not allowed", re.I)
BBPRESS_RE = re.compile(r"(bbp-|bbpress|id=[\"']bbpress-forums[\"'])", re.I)
CAROUSEL_RE = re.compile(r"(kadence-slide-init|splide__track|entry-related-carousel|tns-slider)", re.I)
POST_LINK_RE = re.compile(r"href=[\"']([^\"'#?]+/)[\"']", re.I)

SKIP_SEGMENTS = ("/category/", "/tag/", "/author/", "/page/", "/feed/", "/wp-", "/comment", "/search/")


def _get(client: Any, url: str) -> tuple[int | None, str]:
    """Fetch a URL and return (status, body). Errors become (None, "")."""
    try:
        response = client.get(url)
    except Exception:  # noqa: BLE001 - any transport failure means "unknown"
        return None, ""
    status = getattr(response, "status_code", None)
    body = getattr(response, "text", "") or ""
    return status, body


def find_post_url(home_url: str, home_html: str) -> str | None:
    """First article-looking link on the home page, used to read a post template."""
    for href in POST_LINK_RE.findall(home_html):
        url = urljoin(home_url, href)
        path = urlparse(url).path
        if any(part in path.lower() for part in SKIP_SEGMENTS):
            continue
        if url.rstrip("/") == home_url.rstrip("/"):
            continue
        if path.count("/") < 2:
            continue
        return url
    return None


def gather(client: Any, base_url: str) -> dict[str, Any]:
    """Observe the user-content surfaces a stored vulnerability would need."""
    status, home = _get(client, base_url)
    context: dict[str, Any] = {
        "home_status": status,
        "post_url": None,
        "comments_open": None,
        "registration_open": None,
        "bbpress": None,
        "carousel": None,
        "evidence": [],
    }
    if status is None:
        return context
    context["evidence"].append({"url": base_url, "status": status, "used": "home"})

    post_url = find_post_url(base_url, home)
    page = home
    post_loaded = False
    if post_url:
        context["post_url"] = post_url
        post_status, post_body = _get(client, post_url)
        context["evidence"].append({"url": post_url, "status": post_status, "used": "post template"})
        if post_status is not None and post_status < 400:
            page = post_body
            post_loaded = True

    if COMMENTS_CLOSED_RE.search(page):
        context["comments_open"] = False
    elif COMMENT_FORM_RE.search(page):
        context["comments_open"] = True
    elif post_loaded:
        # A post page that renders without a comment form gives visitors no way in.
        context["comments_open"] = False

    if CAROUSEL_RE.search(page):
        context["carousel"] = True
    elif post_loaded:
        context["carousel"] = False

    root = base_url if base_url.endswith("/") else base_url + "/"
    reg_url = urljoin(root, "wp-login.php?action=register")
    reg_status, reg_body = _get(client, reg_url)
    context["evidence"].append({"url": reg_url, "status": reg_status, "used": "self-registration"})
    if reg_status is not None and REGISTER_CLOSED_RE.search(reg_body):
        context["registration_open"] = False
    elif reg_status is not None and reg_status < 400 and REGISTER_FORM_RE.search(reg_body):
        context["registration_open"] = True

    for path in ("forums/", "forums/forum/"):
        forum_url = urljoin(root, path)
        forum_status, forum_body = _get(client, forum_url)
        context["evidence"].append({"url": forum_url, "status": forum_status, "used": "bbPress forum"})
        if forum_status is not None and forum_status < 400 and _bbpress_page(forum_body):
            context["bbpress"] = True
            break
        if forum_status is not None and forum_status in {404, 410}:
            context["bbpress"] = False
            continue
        if _blocked(forum_status, forum_body):
            break
    return context


def _blocked(status: int | None, body: str) -> bool:
    """WAF or rate-limit answers tell us nothing about what the site runs."""
    if status in {401, 403, 429, 503}:
        return True
    lowered = body.lower()
    return "just a moment" in lowered or "attention required" in lowered


def _bbpress_page(body: str) -> bool:
    """bbPress is present only when the page is not a soft 404 or a WAF page."""
    lowered = body.lower()
    if "just a moment" in lowered or "attention required" in lowered:
        return False
    return bool(BBPRESS_RE.search(body))


def requirements(summary: str, details: str = "") -> list[str]:
    """Which surfaces an advisory needs, guessed from its own wording."""
    text = f"{summary} {details}".lower()
    needs: list[str] = []
    if "bbpress" in text:
        needs.append("bbpress")
    if "comment" in text:
        needs.append("comments")
    if "carousel" in text or "slider" in text:
        needs.append("carousel")
    if "stored xss" in text or "cross site scripting" in text or "cross-site scripting" in text:
        needs.append("user_content")
    return needs


def assess(summary: str, details: str = "", context: dict[str, Any] | None = None) -> dict[str, str]:
    """Label a finding as likely / unlikely / unknown for this site."""
    context = context or {}
    needs = requirements(summary, details)
    missing: list[str] = []
    present: list[str] = []

    if "bbpress" in needs:
        value = context.get("bbpress")
        if value is False:
            missing.append("bbPress is not installed (forum paths return 404)")
        elif value is True:
            present.append("bbPress forum pages respond")

    if "comments" in needs:
        value = context.get("comments_open")
        if value is False:
            missing.append("comments are closed — no anonymous place to store markup")
        elif value is True:
            where = context.get("post_url")
            present.append(f"a comment form is reachable ({where})" if where else "a comment form is reachable")

    if "carousel" in needs:
        value = context.get("carousel")
        if value is False:
            missing.append("no carousel/slider markup is rendered on the site")
        elif value is True:
            present.append("carousel markup is rendered on the same page")

    if "user_content" in needs and "comments" not in needs and "bbpress" not in needs:
        comments = context.get("comments_open")
        registration = context.get("registration_open")
        if comments is False and registration is False:
            missing.append("no comment form and self-registration is disabled")
        elif comments is True:
            where = context.get("post_url")
            present.append(f"a comment form is reachable ({where})" if where else "a comment form is reachable")
        elif registration is True:
            present.append("self-registration is open, so visitors can create content")

    if missing:
        return {"status": "unlikely", "reason": "; ".join(missing + present)}
    if present:
        return {"status": "likely", "reason": "; ".join(present)}
    seen = []
    if context.get("comments_open") is False:
        seen.append("no comment form on posts")
    if context.get("bbpress") is False:
        seen.append("no forum")
    if context.get("carousel") is False:
        seen.append("no carousel markup")
    if seen:
        return {
            "status": "unknown",
            "reason": "observed " + ", ".join(seen) + "; the remaining surface could not be read",
        }
    return {"status": "unknown", "reason": "prerequisites could not be observed (site blocked or feature hidden)"}
