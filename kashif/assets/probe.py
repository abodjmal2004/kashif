# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only probing helpers: response classification, path discovery,
version recovery and posture checks.

Everything here issues plain GET/HEAD requests. No payloads, no exploitation.
"""

from __future__ import annotations

import re
import socket
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

# ---------------------------------------------------------------------------
# Response classification
# ---------------------------------------------------------------------------

VERDICT_OK = "ok"
VERDICT_BLOCKED = "blocked"
VERDICT_AUTH = "auth-required"
VERDICT_FORBIDDEN = "forbidden"
VERDICT_ERROR = "error"
VERDICT_UNREACHABLE = "unreachable"

# Pages a WAF/CDN serves instead of the real content.
CHALLENGE_MARKERS = (
    "just a moment",
    "attention required",
    "checking your browser",
    "verify you are human",
    "verifying you are human",
    "enable javascript and cookies",
    "cf-mitigated",
    "cf-chl",
    "captcha-delivery",
    "px-captcha",
    "access denied",
    "request unsuccessful",
    "ddos protection by",
)

# Verdicts where the scanner never saw the asset, so "no findings" is meaningless.
UNVERIFIED_VERDICTS = frozenset({VERDICT_BLOCKED, VERDICT_UNREACHABLE, VERDICT_ERROR})


def classify(status: int | None, headers: dict[str, str], body: str) -> tuple[str, str]:
    """Return ``(verdict, reason)`` for one HTTP response."""
    if status is None:
        return VERDICT_UNREACHABLE, "no response"
    lowered_body = (body or "")[:8000].lower()
    challenge_header = headers.get("cf-mitigated", "").lower() == "challenge"
    marker = next((m for m in CHALLENGE_MARKERS if m in lowered_body), "")
    if challenge_header or (marker and status in (403, 429, 503)):
        detail = "cf-mitigated: challenge" if challenge_header else f"challenge page ({marker})"
        return VERDICT_BLOCKED, f"HTTP {status}, {detail}"
    if status in (401, 407):
        return VERDICT_AUTH, f"HTTP {status}, authentication required"
    if status == 403:
        return VERDICT_FORBIDDEN, "HTTP 403, request refused (no challenge detected)"
    if status == 429:
        return VERDICT_BLOCKED, "HTTP 429, rate limited"
    if status >= 500:
        return VERDICT_ERROR, f"HTTP {status}"
    return VERDICT_OK, f"HTTP {status}"


def is_verified(meta: dict[str, Any] | None) -> bool:
    """False when the last scan did not actually see the asset."""
    if not meta:
        return False
    verdict = meta.get("verdict")
    if not verdict:
        return not meta.get("error")
    return verdict not in UNVERIFIED_VERDICTS


# ---------------------------------------------------------------------------
# Version recovery from well-known metadata files
# ---------------------------------------------------------------------------

WP_GENERATOR_RE = re.compile(r"wordpress\.org/\?v=([\d.]+)", re.I)
WP_VERSION_PHP_RE = re.compile(r"\$wp_version\s*=\s*['\"]([\d.]+)")
DRUPAL_CHANGELOG_RE = re.compile(r"^Drupal\s+([\d.]+),\s+\d{4}-\d{2}-\d{2}", re.I | re.M)
XML_VERSION_RE = re.compile(r"<version>\s*([\d.]+)\s*</version>", re.I)
README_STABLE_RE = re.compile(r"stable\s+tag:\s*([\w.\-]+)", re.I)
README_VERSION_RE = re.compile(r"^version:\s*([\w.\-]+)", re.I | re.M)
GENERIC_VERSION_RE = re.compile(r"(?:version|release)[\s:=\"']{1,4}([\d]+(?:\.[\d]+){1,3})", re.I)

# product -> list of (relative path, regex, label)
METADATA_PROBES: dict[str, list[tuple[str, re.Pattern[str], str]]] = {
    "wordpress": [
        ("wp-links-opml.php", WP_GENERATOR_RE, "wp-links-opml.php"),
        ("?feed=rss2", WP_GENERATOR_RE, "RSS feed generator"),
        ("wp-includes/version.php", WP_VERSION_PHP_RE, "wp-includes/version.php"),
    ],
    "drupal": [
        ("CHANGELOG.txt", DRUPAL_CHANGELOG_RE, "CHANGELOG.txt"),
        ("core/CHANGELOG.txt", DRUPAL_CHANGELOG_RE, "core/CHANGELOG.txt"),
    ],
    "joomla": [
        ("administrator/manifests/files/joomla.xml", XML_VERSION_RE, "joomla.xml manifest"),
        ("language/en-GB/en-GB.xml", XML_VERSION_RE, "language manifest"),
    ],
    "typo3": [
        ("typo3/sysext/core/Documentation/Changelog/Index.rst", GENERIC_VERSION_RE, "TYPO3 changelog"),
    ],
}

GENERIC_METADATA_PATHS = ("readme.txt", "README.md", "CHANGELOG.md")


def metadata_probes_for(product: str) -> list[tuple[str, re.Pattern[str], str]]:
    """Probe list for a detected product, plus generic readme paths."""
    probes = list(METADATA_PROBES.get(product.lower(), []))
    for path in GENERIC_METADATA_PATHS:
        probes.append((path, README_STABLE_RE, path))
        probes.append((path, README_VERSION_RE, path))
    return probes


def recover_version(client: httpx.Client, base_url: str, product: str) -> tuple[str | None, str]:
    """Try to read an exact version for ``product`` from metadata files."""
    root = base_url.rstrip("/")
    for path, pattern, label in metadata_probes_for(product):
        try:
            response = client.get(f"{root}/{path}" if not path.startswith("?") else f"{root}/{path}")
        except Exception:  # noqa: BLE001
            continue
        if response.status_code != 200 or not response.text:
            continue
        match = pattern.search(response.text[:200_000])
        if match:
            return match.group(1), label
    return None, ""


# ---------------------------------------------------------------------------
# Path discovery from robots.txt and sitemaps
# ---------------------------------------------------------------------------

LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
ROBOTS_LINE_RE = re.compile(r"^(disallow|allow|sitemap)\s*:\s*(\S+)\s*$", re.I)


def _same_host(url: str, host: str) -> bool:
    return _bare_host(urlparse(url).netloc) == _bare_host(host)


def _bare_host(value: str) -> str:
    value = value.lower().split(":")[0]
    return value[4:] if value.startswith("www.") else value


def parse_robots(text: str, base_url: str, host: str) -> tuple[list[str], list[str]]:
    """Return ``(paths, sitemap_urls)`` from a robots.txt body."""
    paths: list[str] = []
    sitemaps: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        match = ROBOTS_LINE_RE.match(line)
        if not match:
            continue
        kind, value = match.group(1).lower(), match.group(2)
        if kind == "sitemap":
            if _same_host(value, host):
                sitemaps.append(value)
            continue
        if "*" in value or "$" in value:
            continue
        path = urlparse(value).path if "://" in value else value
        if not path.startswith("/"):
            continue
        # Keep directories as directories so the scan lands on an index page.
        if not path.endswith("/") and "." not in path.rsplit("/", 1)[-1]:
            path += "/"
        paths.append(path)
    return paths, sitemaps


def parse_sitemap(text: str, host: str) -> list[str]:
    """Return same-host paths mentioned by a sitemap."""
    paths: list[str] = []
    for loc in LOC_RE.findall(text):
        if not _same_host(loc, host):
            continue
        path = urlparse(loc).path or "/"
        paths.append(path)
    return paths


def discover_paths(
    client: httpx.Client,
    base_url: str,
    max_paths: int = 20,
    fetch_sitemap: bool = True,
) -> dict[str, Any]:
    """Find interesting child paths for a web asset (robots.txt + sitemap)."""
    parsed = urlparse(base_url)
    host = parsed.netloc
    root = f"{parsed.scheme}://{host}"
    found: list[str] = []
    sitemaps: list[str] = []
    notes: list[str] = []

    try:
        robots = client.get(f"{root}/robots.txt")
        if robots.status_code == 200 and "user-agent" in robots.text.lower():
            paths, sitemaps = parse_robots(robots.text, root, host)
            found.extend(paths)
            notes.append(f"robots.txt: {len(paths)} paths, {len(sitemaps)} sitemaps")
    except Exception:  # noqa: BLE001
        pass

    if fetch_sitemap:
        for url in [*sitemaps, f"{root}/sitemap.xml"][:3]:
            try:
                response = client.get(url)
            except Exception:  # noqa: BLE001
                continue
            if response.status_code != 200 or "<" not in response.text:
                continue
            paths = parse_sitemap(response.text, host)
            if paths:
                notes.append(f"{urlparse(url).path or '/sitemap.xml'}: {len(paths)} urls")
                found.extend(paths)

    seen: set[str] = set()
    unique: list[str] = []
    for path in found:
        if path in seen or path == "/":
            continue
        seen.add(path)
        unique.append(path)
        # A disallowed deep path often points at the app root: robots lists
        # /articles/wp-admin/ but the WordPress install lives at /articles/,
        # and that directory is what actually gets fingerprinted.
        for parent in _parent_dirs(path):
            if parent not in seen:
                seen.add(parent)
                unique.append(parent)
        if len(unique) >= max_paths:
            break
    return {"paths": unique[:max_paths], "notes": notes}


def _parent_dirs(path: str, depth: int = 2) -> list[str]:
    """Directories that contain ``path``, closest first, e.g. /a/b/c.php -> /a/b/, /a/."""
    parts = [p for p in path.split("/") if p]
    parents: list[str] = []
    for cut in range(len(parts) - 1, 0, -1):
        parent = "/" + "/".join(parts[:cut]) + "/"
        if parent != "/" and parent not in parents:
            parents.append(parent)
        if len(parents) >= depth:
            break
    return parents


# ---------------------------------------------------------------------------
# Posture checks (headers, TLS, exposure, contact leaks)
# ---------------------------------------------------------------------------

SECURITY_HEADERS: dict[str, str] = {
    "strict-transport-security": "HSTS is missing, so a downgrade to http:// is possible",
    "content-security-policy": "No CSP, so injected script runs with full privileges",
    "x-content-type-options": "Missing nosniff, browsers may MIME-sniff responses",
    "x-frame-options": "No frame protection (add X-Frame-Options or frame-ancestors)",
    "referrer-policy": "No Referrer-Policy, full URLs leak to third parties",
    "permissions-policy": "No Permissions-Policy, powerful browser features stay reachable",
}

# path -> (regex that proves the file is really exposed, description)
# Signatures must be impossible for a normal HTML page to contain: a bare "="
# or "dir" matched every soft-404 page that echoed the homepage with HTTP 200.
EXPOSURE_PROBES: dict[str, tuple[str, str]] = {
    ".git/config": (r"^\[core\]", "Git repository metadata is downloadable"),
    ".env": (
        r"(?m)^\s*(APP_KEY|DB_PASSWORD|DB_HOST|SECRET_KEY|API_KEY|MAIL_PASSWORD)\s*=",
        "Environment file may leak secrets",
    ),
    ".svn/entries": (r"\Adir\s*\n|\A\d+\s*\n", "Subversion metadata is downloadable"),
    ".DS_Store": (r"\ABud1", "macOS directory listing is downloadable"),
    "phpinfo.php": (r"phpinfo\(\)", "phpinfo() page is publicly reachable"),
    "server-status": (r"Apache Server Status", "Apache server-status is public"),
    "wp-config.php.bak": (r"DB_PASSWORD", "WordPress config backup leaks credentials"),
}

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PLACEHOLDER_EMAIL_DOMAINS = ("example.com", "example.org", "sentry.io", "domain.com")


def tls_info(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    """Certificate subject, issuer, expiry and negotiated protocol."""
    info: dict[str, Any] = {"ok": False, "error": None}
    try:
        context = ssl.create_default_context()
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls,
        ):
            cert = tls.getpeercert()
            info["protocol"] = tls.version()
            issuer = {key: value for item in cert.get("issuer", []) for key, value in item}
            subject = {key: value for item in cert.get("subject", []) for key, value in item}
            info["issuer"] = issuer.get("organizationName") or issuer.get("commonName", "")
            info["subject"] = subject.get("commonName", "")
            info["sans"] = [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"]
            expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y GMT").replace(tzinfo=UTC)
            info["expires"] = expires.isoformat()
            info["days_left"] = (expires - datetime.now(UTC)).days
            info["ok"] = True
    except Exception as exc:  # noqa: BLE001
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def posture_for(
    client: httpx.Client,
    url: str,
    exposure_probes: bool = True,
    check_tls: bool = True,
    max_probes: int = 8,
) -> dict[str, Any]:
    """Collect security headers, TLS state, exposure hits and leaked emails."""
    parsed = urlparse(url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    report: dict[str, Any] = {
        "url": url,
        "verdict": None,
        "reason": "",
        "headers": {},
        "missing": [],
        "tls": {},
        "exposures": [],
        "emails": [],
        "probes": 0,
    }
    try:
        response = client.get(url)
    except Exception as exc:  # noqa: BLE001
        report["verdict"] = VERDICT_UNREACHABLE
        report["reason"] = f"{type(exc).__name__}: {exc}"
        return report

    headers = {key.lower(): value for key, value in response.headers.items()}
    verdict, reason = classify(response.status_code, headers, response.text)
    report["verdict"], report["reason"] = verdict, reason
    report["headers"] = {name: headers[name] for name in SECURITY_HEADERS if name in headers}
    if verdict == VERDICT_OK:
        report["missing"] = [name for name in SECURITY_HEADERS if name not in headers]
        emails = {
            email.lower()
            for email in EMAIL_RE.findall(response.text)
            if not email.lower().endswith(PLACEHOLDER_EMAIL_DOMAINS)
        }
        report["emails"] = sorted(emails)[:10]

    if check_tls and parsed.scheme == "https":
        port = parsed.port or 443
        report["tls"] = tls_info(parsed.hostname or "", port)

    if exposure_probes and verdict == VERDICT_OK:
        # Many sites answer every unknown path with the homepage and HTTP 200;
        # without this baseline each probe would look "exposed".
        baseline = _body_fingerprint(response.text)
        for index, (path, (signature, description)) in enumerate(EXPOSURE_PROBES.items()):
            if index >= max_probes:
                break
            try:
                probe = client.get(f"{root}/{path}")
            except Exception:  # noqa: BLE001
                continue
            report["probes"] += 1
            if probe.status_code != 200:
                continue
            if _body_fingerprint(probe.text) == baseline:
                continue  # soft 404: the server served the homepage again
            if not re.search(signature, probe.text):
                continue
            if "challenge page" in classify(probe.status_code, {}, probe.text)[1]:
                continue
            report["exposures"].append({"path": path, "description": description})

    try:
        security_txt = client.get(f"{root}/.well-known/security.txt")
        report["security_txt"] = security_txt.status_code == 200 and "contact:" in security_txt.text.lower()
    except Exception:  # noqa: BLE001
        report["security_txt"] = False
    return report


def _body_fingerprint(body: str) -> tuple[int, int]:
    """Cheap identity for a page: (length, checksum) of the trimmed body."""
    text = " ".join(body.split())
    return len(text), sum(ord(ch) for ch in text[:4000])


def absolute(base: str, path: str) -> str:
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))
