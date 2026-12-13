# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for response classification, signature hygiene, path discovery,
version recovery and posture checks."""

from __future__ import annotations

import importlib

import httpx
import pytest

from kashif.assets import transport
from kashif.assets.probe import (
    VERDICT_AUTH,
    VERDICT_BLOCKED,
    VERDICT_ERROR,
    VERDICT_OK,
    classify,
    discover_paths,
    is_verified,
    parse_robots,
    parse_sitemap,
    posture_for,
    recover_version,
)
from kashif.text import is_weak_needle

fp = importlib.import_module("kashif.assets.fingerprint")

CHALLENGE_HTML = """<html><head><title>Just a moment...</title></head>
<body>Checking your browser before accessing. Enable JavaScript and cookies to continue.</body></html>"""


def client_for(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)


def patch_client(monkeypatch, handler):
    original = httpx.Client

    def factory(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original(*args, **kwargs)

    monkeypatch.setattr(transport.httpx, "Client", factory)


# ---------------------------------------------------------------------------
# classification
# ---------------------------------------------------------------------------


def test_challenge_page_is_blocked():
    headers = {"cf-mitigated": "challenge", "server": "cloudflare"}
    assert classify(403, headers, CHALLENGE_HTML)[0] == VERDICT_BLOCKED


def test_challenge_body_without_header_is_blocked():
    assert classify(503, {}, CHALLENGE_HTML)[0] == VERDICT_BLOCKED


def test_plain_403_is_not_reported_as_blocked():
    assert classify(403, {}, "<html>forbidden</html>")[0] == "forbidden"


def test_auth_and_error_verdicts():
    assert classify(401, {}, "login required")[0] == VERDICT_AUTH
    assert classify(502, {}, "bad gateway")[0] == VERDICT_ERROR
    assert classify(200, {}, "<html>ok</html>")[0] == VERDICT_OK
    assert classify(None, {}, "")[0] == "unreachable"


def test_is_verified_only_for_readable_assets():
    assert is_verified({"verdict": "ok"}) is True
    assert is_verified({"verdict": "blocked"}) is False
    assert is_verified({"verdict": "error"}) is False
    assert is_verified({"status": 200}) is True
    assert is_verified({"status": 403, "error": None}) is True  # legacy row, no verdict
    assert is_verified(None) is False


# ---------------------------------------------------------------------------
# signature hygiene
# ---------------------------------------------------------------------------


def test_header_name_needles_are_dropped():
    assert is_weak_needle("server")
    assert is_weak_needle("content-type")
    assert is_weak_needle("php")
    assert not is_weak_needle("wp-content/plugins/firebox")


def test_quoted_header_signature_uses_the_value():
    cve = {"cve_id": "CVE-2026-142748", "shodan_query": '"server: cloudflare"' + ' http.html:"zitadel"'}
    signatures = fp.signatures_from_cve(cve)
    header_sigs = [sig for sig in signatures if sig["kind"] == "header"]
    assert header_sigs == [{"cve_id": "CVE-2026-142748", "kind": "header", "needle": "cloudflare", "header": "server"}]
    assert all(sig["needle"] != "server" for sig in signatures)


def test_plain_site_gets_no_marker_technology(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"server": "nginx"}, text="<html><title>hello</title></html>")

    patch_client(monkeypatch, handler)
    cve = {"cve_id": "CVE-2026-142748", "shodan_query": '"server: cloudflare"'}
    result = fp.fingerprint("https://plain.test", signatures=fp.signatures_from_cve(cve), probe_metadata=False)
    assert result["verdict"] == VERDICT_OK
    assert [item["name"] for item in result["tech"]] == ["nginx"]


def test_header_signature_matches_on_value(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"server": "cloudflare"}, text="<html>hi</html>")

    patch_client(monkeypatch, handler)
    cve = {"cve_id": "CVE-2026-142748", "shodan_query": '"server: cloudflare"'}
    result = fp.fingerprint("https://cf.test", signatures=fp.signatures_from_cve(cve), probe_metadata=False)
    assert "marker:cloudflare" in [item["name"] for item in result["tech"]]


def test_blocked_page_produces_no_technology(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"cf-mitigated": "challenge", "server": "cloudflare"},
            text=CHALLENGE_HTML,
        )

    patch_client(monkeypatch, handler)
    cve = {"cve_id": "CVE-2026-142748", "shodan_query": 'http.html:"zitadel"'}
    result = fp.fingerprint("https://blocked.test", signatures=fp.signatures_from_cve(cve))
    assert result["verdict"] == VERDICT_BLOCKED
    assert result["tech"] == []
    assert "challenge" in result["verdict_reason"]


# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------


def test_parse_robots_keeps_directories_and_sitemaps():
    text = """User-agent: *
Disallow: /invite/admin.php
Disallow: /articles/wp-admin/
Allow: /blog
Disallow: /*.pdf$
Sitemap: https://lab.test/sitemap.xml
Sitemap: https://other.test/sitemap.xml
"""
    paths, sitemaps = parse_robots(text, "https://lab.test", "lab.test")
    assert paths == ["/invite/admin.php", "/articles/wp-admin/", "/blog/"]
    assert sitemaps == ["https://lab.test/sitemap.xml"]


def test_parse_sitemap_ignores_other_hosts():
    text = "<urlset><url><loc>https://lab.test/articles/</loc></url><url><loc>https://x.test/a</loc></url></urlset>"
    assert parse_sitemap(text, "lab.test") == ["/articles/"]


def test_discover_paths_follows_robots_and_sitemap():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(
                200, text="User-agent: *\nDisallow: /articles/wp-admin/\nSitemap: https://lab.test/sitemap.xml"
            )
        if request.url.path == "/sitemap.xml":
            return httpx.Response(200, text="<urlset><url><loc>https://lab.test/articles/</loc></url></urlset>")
        return httpx.Response(404)

    with client_for(handler) as client:
        found = discover_paths(client, "https://lab.test", max_paths=5)
    assert found["paths"] == ["/articles/wp-admin/", "/articles/"]


def test_discover_paths_respects_the_limit():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            body = "User-agent: *\n" + "\n".join(f"Disallow: /p{i}/" for i in range(30))
            return httpx.Response(200, text=body)
        return httpx.Response(404)

    with client_for(handler) as client:
        found = discover_paths(client, "https://lab.test", max_paths=4)
    assert len(found["paths"]) == 4


# ---------------------------------------------------------------------------
# version recovery
# ---------------------------------------------------------------------------


def test_recover_wordpress_version_from_opml():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("wp-links-opml.php"):
            return httpx.Response(200, text="<generator>https://wordpress.org/?v=6.9</generator>")
        return httpx.Response(404)

    with client_for(handler) as client:
        version, source = recover_version(client, "https://lab.test", "wordpress")
    assert version == "6.9"
    assert source == "wp-links-opml.php"


def test_recover_plugin_version_from_readme():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/readme.txt":
            return httpx.Response(200, text="=== FireBox ===\nStable tag: 3.1.10\n")
        return httpx.Response(404)

    with client_for(handler) as client:
        version, _ = recover_version(client, "https://lab.test", "firebox")
    assert version == "3.1.10"


def test_fingerprint_recovers_version_from_metadata(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/articles/":
            return httpx.Response(200, text='<html><link href="/wp-content/x.css"></html>')
        if request.url.path.endswith("wp-links-opml.php"):
            return httpx.Response(200, text="<generator>https://wordpress.org/?v=6.9</generator>")
        return httpx.Response(404)

    patch_client(monkeypatch, handler)
    result = fp.fingerprint("https://lab.test/articles/", signatures=[])
    wordpress = next(item for item in result["tech"] if item["name"] == "WordPress")
    assert wordpress["version"] == "6.9"


# ---------------------------------------------------------------------------
# posture
# ---------------------------------------------------------------------------


def test_posture_reports_missing_headers_and_exposed_files():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/config":
            return httpx.Response(200, text="[core]\n\trepositoryformatversion = 0")
        if request.url.path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:security@lab.test")
        return httpx.Response(
            200,
            headers={"strict-transport-security": "max-age=63072000"},
            text="<html>write to admin@lab.test</html>",
        )

    with client_for(handler) as client:
        report = posture_for(client, "https://lab.test", check_tls=False)
    assert "content-security-policy" in report["missing"]
    assert "strict-transport-security" not in report["missing"]
    assert report["exposures"] == [{"path": ".git/config", "description": "Git repository metadata is downloadable"}]
    assert report["emails"] == ["admin@lab.test"]
    assert report["security_txt"] is True


def test_posture_skips_checks_when_blocked():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, headers={"cf-mitigated": "challenge"}, text=CHALLENGE_HTML)

    with client_for(handler) as client:
        report = posture_for(client, "https://blocked.test", check_tls=False)
    assert report["verdict"] == VERDICT_BLOCKED
    assert report["missing"] == []
    assert report["exposures"] == []


@pytest.mark.parametrize("status", [200, 404])
def test_posture_never_flags_on_status_alone(status):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text="<html>nope</html>")

    with client_for(handler) as client:
        report = posture_for(client, "https://lab.test", check_tls=False)
    assert report["exposures"] == []


def test_parent_dirs_surface_the_install_root() -> None:
    from kashif.assets.probe import _parent_dirs

    assert _parent_dirs("/articles/wp-admin/admin-ajax.php") == ["/articles/wp-admin/", "/articles/"]
    assert _parent_dirs("/invite/admin.php") == ["/invite/"]
    assert _parent_dirs("/index.php") == []


def test_soft_404_homepage_is_not_an_exposed_file():
    """A server that answers every path with the homepage must not look exposed."""
    home = "<html><body>Welcome = home page dir</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, text=home)

    with client_for(handler) as client:
        report = posture_for(client, "https://soft.test", check_tls=False, max_probes=3)
    assert report["exposures"] == []


def test_real_env_file_is_reported():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(200, text="APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html><body>hi</body></html>")

    with client_for(handler) as client:
        report = posture_for(client, "https://leaky.test", check_tls=False, max_probes=2)
    assert [item["path"] for item in report["exposures"]] == [".env"]
