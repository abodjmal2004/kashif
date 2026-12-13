# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lightweight, non-intrusive HTTP fingerprinting.

Three signature sources:

1. **Static** - well-known markers for common products (WordPress, Drupal, ...).
2. **Feed-derived** - the ``Shodan query`` field of each CVE already encodes
   how to find exposed instances (``http.html:"wp-content/plugins/firebox"``),
   so we compile those into detection signatures automatically. That keeps
   detection aligned with the feed without hand-writing fingerprints.
3. **Metadata probes** - well-known files (``wp-links-opml.php``,
   ``CHANGELOG.txt``, plugin ``readme.txt``) used to recover the exact version
   when the landing page does not expose it.

Only read-only GET requests are issued. Nothing here exploits anything.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse, urlunparse

from ..config import load_config
from ..text import HEADER_NAMES, is_weak_needle
from .cms import enumerate_cms
from .probe import VERDICT_OK, VERDICT_UNREACHABLE, classify, recover_version
from .transport import make_client

STATIC_SIGNATURES: list[tuple[str, str, str]] = [
    (r"wp-content|wp-includes|/wp-json/", "wordpress", "WordPress"),
    (r"/sites/default/files|Drupal\.settings|X-Generator: Drupal", "drupal", "Drupal"),
    (r"com_content|Joomla!", "joomla", "Joomla"),
    (r"typo3temp|TYPO3", "typo3", "TYPO3"),
    (r"vBulletin", "vbulletin", "vBulletin"),
    (r"pgAdmin", "pgadmin", "pgAdmin"),
    (r"zitadel", "zitadel", "ZITADEL"),
    (r"MiniServ|Webmin", "webmin", "Webmin"),
    (r"ONLYOFFICE", "onlyoffice", "ONLYOFFICE"),
    (r"Langflow", "langflow", "Langflow"),
    (r"Flowise", "flowise", "Flowise"),
    (r"phpMyFAQ", "phpmyfaq", "phpMyFAQ"),
    (r"osTicket", "osticket", "osTicket"),
    (r"Movable Type", "movabletype", "Movable Type"),
    (r"Reposilite", "reposilite", "Reposilite"),
    (r"avideoLoader", "avideo", "AVideo"),
    (r"Dagu", "dagu", "Dagu"),
    (r"ray_version|Ray Dashboard", "ray", "Ray"),
    (r"wpcf7", "contactform7", "Contact Form 7"),
]

META_GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
VERSION_RE = re.compile(r"(\d+(?:\.\d+){1,3})")
SHODAN_FIELD_RE = re.compile(r'(?:http\.)?(html|body|title|component|server|headers\.server):"([^"]+)"', re.I)
SHODAN_QUOTED_RE = re.compile(r'"([^"]+:[^"]+)"')
WP_PLUGIN_RE = re.compile(r"wp-content/plugins/([\w.-]+)", re.I)


def _normalise_url(value: str) -> str:
    if "://" not in value:
        value = "https://" + value
    parsed = urlparse(value)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))


def signatures_from_cve(cve: dict[str, Any]) -> list[dict[str, Any]]:
    """Compile a CVE's Shodan query into detection signatures.

    Needles that are HTTP header names, single generic words or too short are
    dropped: they would fire on almost every site and fabricate detections.
    """
    query = cve.get("shodan_query") or ""
    if not query:
        return []
    out: list[dict[str, Any]] = []

    def add(kind: str, needle: str, **extra: Any) -> None:
        if is_weak_needle(needle):
            return
        out.append({"cve_id": cve["cve_id"], "kind": kind, "needle": needle, **extra})

    for match in SHODAN_FIELD_RE.finditer(query):
        field, needle = match.group(1).lower(), match.group(2)
        add("server" if field == "headers.server" else field, needle)
    for match in SHODAN_QUOTED_RE.finditer(query):
        value = match.group(1)
        if ":" not in value or value.startswith(("http", "port")):
            continue
        name, needle = (part.strip() for part in value.split(":", 1))
        if name.lower() in HEADER_NAMES:
            # "server: cloudflare" -> match the *value* of that header only.
            add("header", needle, header=name.lower())
        else:
            add("body", needle)
    plugin = WP_PLUGIN_RE.search(query)
    if plugin:
        add("wp_plugin", plugin.group(1).lower())
    return out


def _add(tech: list[dict[str, Any]], name: str, version: str | None, evidence: str) -> None:
    for item in tech:
        if item["name"].lower() == name.lower():
            if version and not item.get("version"):
                item["version"] = version
                item["evidence"] = evidence
            return
    tech.append({"name": name, "version": version, "evidence": evidence})


def _signature_hit(sig: dict[str, Any], title: str, headers: dict[str, str], haystack: str) -> bool:
    kind, needle = sig["kind"], sig["needle"].lower()
    if kind == "title":
        return needle in title.lower()
    if kind == "header":
        header = sig.get("header")
        if header:
            return needle in headers.get(header, "").lower()
        return any(needle in value.lower() for value in headers.values())
    if kind == "server":
        return needle in headers.get("server", "").lower()
    return needle in haystack


def fingerprint(
    target: str,
    signatures: list[dict[str, Any]] | None = None,
    probe_plugins: bool = True,
    probe_metadata: bool = True,
) -> dict[str, Any]:
    """Fingerprint a single HTTP target. Returns a dict with ``tech`` and ``verdict``."""
    cfg = load_config()
    url = _normalise_url(target)
    tech: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        "target": target,
        "url": url,
        "status": None,
        "verdict": None,
        "verdict_reason": "",
        "title": "",
        "server": "",
        "tech": tech,
        "metadata": [],
        "error": None,
    }

    try:
        with make_client(cfg) as client:
            response = client.get(url)
            body = response.text[:400_000]
            headers = {k.lower(): v for k, v in response.headers.items()}
            result["status"] = response.status_code
            result["final_url"] = str(response.url)

            verdict, reason = classify(response.status_code, headers, body)
            result["verdict"], result["verdict_reason"] = verdict, reason

            title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
            result["title"] = title[:200]
            result["server"] = headers.get("server", "")

            if verdict != VERDICT_OK:
                # A challenge or error page says nothing about the stack; any
                # marker found on it ("cloudflare", "Attention Required") would
                # be a fabricated detection.
                return result

            server = headers.get("server", "")
            if server:
                server_name = server.split("/")[0].split()[0].strip() or "Server"
                server_version = VERSION_RE.search(server)
                _add(
                    tech,
                    server_name,
                    server_version.group(1) if server_version else None,
                    f"Server: {server}",
                )
            for header in ("x-powered-by", "x-generator", "x-aspnet-version"):
                if headers.get(header):
                    value = headers[header]
                    version = VERSION_RE.search(value)
                    _add(tech, value.split(",")[0].strip(), version.group(1) if version else None, f"{header}: {value}")

            generator = META_GENERATOR_RE.search(body)
            if generator:
                value = generator.group(1).strip()
                version = VERSION_RE.search(value)
                _add(tech, value.split()[0], version.group(1) if version else None, "meta generator")

            haystack = body.lower() + " " + " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
            for pattern, _slug, display in STATIC_SIGNATURES:
                if re.search(pattern, haystack, re.I):
                    _add(tech, display, None, f"body/header marker {_slug}")

            for sig in signatures or []:
                if _signature_hit(sig, title, headers, haystack):
                    _add(tech, f"marker:{sig['needle']}", None, f"signature from {sig['cve_id']}")

            if probe_plugins and "wordpress" in haystack:
                for item in enumerate_cms(client, result["final_url"], body):
                    _add(tech, item["name"], item["version"], item["evidence"])

            if probe_plugins:
                plugin_slugs = {sig["needle"] for sig in (signatures or []) if sig["kind"] == "wp_plugin"}
                if "wordpress" in haystack:
                    for slug in sorted(plugin_slugs):
                        readme = client.get(f"{result['final_url'].rstrip('/')}/wp-content/plugins/{slug}/readme.txt")
                        text = readme.text if readme.status_code == 200 else ""
                        lowered = text.lower()
                        if "stable tag:" in lowered or "plugin name:" in lowered:
                            stable = re.search(r"stable tag:\s*([\w.-]+)", text, re.I)
                            _add(
                                tech,
                                slug,
                                stable.group(1) if stable else None,
                                f"wp-content/plugins/{slug}/readme.txt",
                            )

            if probe_metadata:
                for item in list(tech):
                    if item.get("version") or item["name"].lower().startswith("marker:"):
                        continue
                    version, source = recover_version(client, result["final_url"], item["name"])
                    if version:
                        item["version"] = version
                        item["evidence"] = f"{item['evidence']} + {source}"
                        result["metadata"].append(f"{item['name']}: {version} from {source}")
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["verdict"] = VERDICT_UNREACHABLE
        result["verdict_reason"] = result["error"]

    return result
