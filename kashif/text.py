# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared text helpers and vocabulary used by the scanner and the matcher."""

from __future__ import annotations

# Words that appear in dozens of product names; on their own they never
# identify a product ("content", "widgets", "framework", ...).
GENERIC_TOKENS = {
    "admin",
    "auth",
    "builder",
    "cache",
    "client",
    "cloud",
    "content",
    "database",
    "desktop",
    "element",
    "engine",
    "form",
    "forms",
    "framework",
    "gateway",
    "golang",
    "http",
    "https",
    "java",
    "javascript",
    "json",
    "linux",
    "manager",
    "nodejs",
    "panel",
    "perl",
    "php",
    "platform",
    "plugin",
    "plugins",
    "portal",
    "python",
    "ruby",
    "selector",
    "server",
    "service",
    "session",
    "system",
    "token",
    "tool",
    "utils",
    "web",
    "widget",
    "widgets",
    "windows",
}

# Header *names* are never useful as signature needles: matching them against a
# header dictionary always succeeds and fabricates a detection for every site.
HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-ch",
        "accept-encoding",
        "accept-language",
        "accept-ranges",
        "age",
        "allow",
        "cache-control",
        "connection",
        "content-disposition",
        "content-encoding",
        "content-language",
        "content-length",
        "content-security-policy",
        "content-type",
        "cookie",
        "date",
        "etag",
        "expires",
        "host",
        "last-modified",
        "link",
        "location",
        "pragma",
        "referer",
        "referrer-policy",
        "server",
        "set-cookie",
        "strict-transport-security",
        "te",
        "transfer-encoding",
        "upgrade",
        "user-agent",
        "vary",
        "via",
        "x-aspnet-version",
        "x-cache",
        "x-content-type-options",
        "x-frame-options",
        "x-generator",
        "x-powered-by",
        "x-ua-compatible",
    }
)


def is_weak_needle(needle: str) -> bool:
    """True when a signature needle is too generic to identify anything."""
    value = (needle or "").strip().lower()
    if len(value) < 4:
        return True
    # Query fragments ("title=", "x>1", "{...}") are not product identifiers.
    if any(char in value for char in "=<>{}"):
        return True
    if not any(char.isalnum() for char in value):
        return True
    if value in GENERIC_TOKENS or value in HEADER_NAMES:
        return True
    # A needle made only of generic words ("web server", "admin panel").
    words = [word for word in value.replace("-", " ").replace("_", " ").split() if word]
    return bool(words) and all(word in GENERIC_TOKENS or word in HEADER_NAMES for word in words)
