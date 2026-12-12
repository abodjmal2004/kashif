# SPDX-License-Identifier: AGPL-3.0-or-later
"""Configuration handling for Kashif.

Everything lives under ``$KASHIF_HOME`` (default ``~/.kashif``):

    config.yaml   runtime settings
    models.yaml   LLM providers, keys and role routing
    kashif.db       SQLite database (or any SQLAlchemy URL)
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "database": None,  # resolved to sqlite:///<home>/kashif.db
    "feed": {
        "sources": ["cvewatch"],
        "cvewatch_repo": "3a7/CVE-Watch",
        "months_back": 2,
        "min_cvss": 8.0,
    },
    "enrich": {
        "epss": True,
        "kev": True,
        "nvd": False,
        "timeout": 20.0,
    },
    "http": {
        "user_agent": "Mozilla/5.0 (compatible; Kashif/0.1; +https://github.com/abodjmal2004/kashif)",
        "timeout": 10.0,
        "max_redirects": 5,
        # Extra headers sent with every scan request. Useful for sites behind a
        # WAF, or for an allowlisted scanner that identifies itself.
        "headers": {},
        # Cookie header, e.g. a `cf_clearance` you obtained yourself.
        "cookie": None,
        # Send every scan request through a real Chromium (solves JS challenges).
        "browser": False,
    },
    "scan": {
        # Follow robots.txt / sitemap.xml to find child paths: a WordPress
        # install often lives under /blog/ or /articles/, not at the root.
        "discover_paths": True,
        "max_child_paths": 20,
        # Probe well-known metadata files to recover exact versions.
        "metadata_probes": True,
        "plugin_probes": True,
        # Child paths are fingerprinted in parallel (browser mode is ~7s/request).
        "parallel": 4,
    },
    "posture": {
        "enabled": True,
        "tls": True,
        "exposure_probes": True,
        "max_probes": 8,
    },
    "safety": {
        "require_authorization": True,
        "max_requests_per_second": 5.0,
        "destructive_payloads": False,
        "allow_private_targets": False,
    },
}

MODELS_TEMPLATE: dict[str, Any] = {
    "providers": {
        "anthropic": {
            "type": "anthropic",
            "base_url": "https://api.anthropic.com",
            "keys": ["env:ANTHROPIC_API_KEY"],
            "models": ["claude-opus-5-5"],
        },
        "openai": {
            "type": "openai",
            "base_url": "https://api.openai.com/v1",
            "keys": ["env:OPENAI_API_KEY"],
            "models": ["gpt-6.1-sol"],
        },
        "deepseek": {
            "type": "openai",
            "base_url": "https://api.deepseek.com/v1",
            "keys": ["env:DEEPSEEK_API_KEY"],
            "models": ["deepseek-v4-pro"],
        },
        "moonshot": {
            "type": "openai",
            "base_url": "https://api.moonshot.ai/v1",
            "keys": ["env:MOONSHOT_API_KEY"],
            "models": ["kimi-k3.1-pro"],
        },
        "ollama": {
            "type": "ollama",
            "base_url": "http://localhost:11434",
            "keys": [],
            "models": ["qwen3-coder"],
        },
    },
    "roles": {
        "triage": ["deepseek/deepseek-v4-pro", "moonshot/kimi-k3.1-pro"],
        "analyst": ["anthropic/claude-opus-5-5", "openai/gpt-6.1-sol"],
        "fallback": ["ollama/qwen3-coder"],
    },
}


def home() -> Path:
    """Return the Kashif home directory (override with ``KASHIF_HOME``)."""
    return Path(os.environ.get("KASHIF_HOME", str(Path.home() / ".kashif"))).expanduser()


def config_path() -> Path:
    return home() / "config.yaml"


def models_path() -> Path:
    return home() / "models.yaml"


def db_path() -> Path:
    return home() / "kashif.db"


def runs_path() -> Path:
    return home() / "runs"


def ensure_home() -> Path:
    root = home()
    root.mkdir(parents=True, exist_ok=True)
    runs_path().mkdir(parents=True, exist_ok=True)
    return root


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config() -> dict[str, Any]:
    """Load config.yaml merged over the defaults."""
    ensure_home()
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    path = config_path()
    if path.exists():
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if isinstance(data, dict):
            cfg = _deep_merge(cfg, data)
    return cfg


def save_config(cfg: dict[str, Any]) -> Path:
    ensure_home()
    path = config_path()
    path.write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return path


def http_headers(cfg: dict[str, Any] | None = None) -> dict[str, str]:
    """Headers for scan requests: config values, overridden by environment.

    ``KASHIF_HTTP_USER_AGENT``, ``KASHIF_HTTP_COOKIE`` and
    ``KASHIF_HTTP_HEADERS`` (a JSON object or ``Name: value`` lines) let the
    CLI pass a browser identity and session cookies without editing config.
    """
    cfg = cfg or load_config()
    http = cfg.get("http") or {}
    headers: dict[str, str] = {"User-Agent": http.get("user_agent") or DEFAULT_CONFIG["http"]["user_agent"]}
    headers.update({str(k): str(v) for k, v in (http.get("headers") or {}).items()})

    ua = os.environ.get("KASHIF_HTTP_USER_AGENT")
    if ua:
        headers["User-Agent"] = ua
    raw_headers = os.environ.get("KASHIF_HTTP_HEADERS")
    if raw_headers:
        headers.update(_parse_headers(raw_headers))
    cookie = os.environ.get("KASHIF_HTTP_COOKIE") or http.get("cookie")
    if cookie:
        headers["Cookie"] = cookie
    return headers


def browser_enabled(cfg: dict[str, Any] | None = None) -> bool:
    """True when requests must go through Chromium (``--browser`` or config)."""
    if os.environ.get("KASHIF_HTTP_BROWSER", "").lower() in {"1", "true", "yes"}:
        return True
    cfg = cfg or load_config()
    return bool((cfg.get("http") or {}).get("browser"))


def _parse_headers(raw: str) -> dict[str, str]:
    """Accept either a JSON object or ``Name: value`` lines."""
    text = raw.strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        return {str(k): str(v) for k, v in parsed.items()}
    out: dict[str, str] = {}
    for line in text.replace("\\n", "\n").splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip():
            out[name.strip()] = value.strip()
    return out


def write_models_template(overwrite: bool = False) -> Path:
    ensure_home()
    path = models_path()
    if overwrite or not path.exists():
        path.write_text(
            "# Kashif model routing. Any OpenAI-compatible endpoint works.\n"
            "# Keys may be literal strings or 'env:VAR_NAME' references.\n"
            + yaml.safe_dump(MODELS_TEMPLATE, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
    return path


def load_models() -> dict[str, Any]:
    ensure_home()
    path = models_path()
    if not path.exists():
        write_models_template()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("providers", {})
    data.setdefault("roles", {})
    return data


def db_url() -> str:
    cfg = load_config()
    url = cfg.get("database")
    if not url:
        url = f"sqlite:///{db_path()}"
    return str(url)


def init_config(force: bool = False) -> tuple[Path, Path]:
    """Create config + models files if missing."""
    ensure_home()
    path = config_path()
    if force or not path.exists():
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        cfg["database"] = f"sqlite:///{db_path()}"
        save_config(cfg)
    models = write_models_template(overwrite=False)
    return path, models
