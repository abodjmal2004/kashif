# SPDX-License-Identifier: AGPL-3.0-or-later
"""Provider-agnostic LLM client.

Supported adapter types (``type:`` in models.yaml):

* ``openai``    - any OpenAI-compatible endpoint (OpenAI, DeepSeek, Kimi,
                  Qwen, OpenRouter, Groq, Together, vLLM, LM Studio, ...)
* ``anthropic`` - Claude Messages API
* ``gemini``    - Google Generative Language API
* ``ollama``    - local Ollama server

Resolution order for a call: the role's model chain, then ``fallback``.
For each model, every configured key is tried in rotation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

import httpx
import yaml

from ..config import load_models, models_path

_rotation: dict[str, int] = {}


class LLMError(RuntimeError):
    pass


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str
    usage: dict[str, Any] = field(default_factory=dict)
    attempts: list[str] = field(default_factory=list)


def _resolve_key(raw: str) -> str | None:
    if not raw:
        return None
    if raw.startswith("env:"):
        return os.environ.get(raw[4:]) or None
    return raw


def _next_key(provider: str, keys: list[str]) -> str | None:
    usable = [k for k in keys if _resolve_key(k)]
    if not usable:
        return None
    index = _rotation.get(provider, 0) % len(usable)
    _rotation[provider] = index + 1
    return _resolve_key(usable[index])


def resolve_chain(role: str = "triage") -> list[tuple[str, str]]:
    """Return ``[(provider, model), ...]`` for a role, including fallbacks."""
    data = load_models()
    chain: list[tuple[str, str]] = []
    for key in (role, "fallback"):
        for item in data.get("roles", {}).get(key, []) or []:
            if "/" not in item:
                continue
            provider, model = item.split("/", 1)
            if provider in data.get("providers", {}) and (provider, model) not in chain:
                chain.append((provider, model))
    return chain


# ---------------------------------------------------------------------------
# adapters
# ---------------------------------------------------------------------------


def _call_openai(base: str, key: str | None, model: str, messages: list[dict], **kw) -> dict:
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "max_tokens": kw.get("max_tokens", 2048),
        "temperature": kw.get("temperature", 0.2),
    }
    if kw.get("json_mode"):
        payload["response_format"] = {"type": "json_object"}
    with httpx.Client(timeout=kw.get("timeout", 120.0)) as client:
        response = client.post(f"{base.rstrip('/')}/chat/completions", headers=headers, json=payload)
        response.raise_for_status()
        data = response.json()
    return {
        "text": data["choices"][0]["message"].get("content") or "",
        "usage": data.get("usage", {}),
    }


def _call_anthropic(base: str, key: str | None, model: str, messages: list[dict], **kw) -> dict:
    system = "\n".join(m["content"] for m in messages if m["role"] == "system")
    chat_messages = [m for m in messages if m["role"] != "system"]
    headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
    if key:
        headers["x-api-key"] = key
    payload: dict[str, Any] = {
        "model": model,
        "max_tokens": kw.get("max_tokens", 2048),
        "messages": chat_messages,
    }
    if system:
        payload["system"] = system
    with httpx.Client(timeout=kw.get("timeout", 120.0)) as client:
        response = client.post(f"{base.rstrip('/')}/v1/messages", headers=headers, json=payload)
        response.raise_for_status()
        data = response.json()
    text = "".join(block.get("text", "") for block in data.get("content", []) if isinstance(block, dict))
    return {"text": text, "usage": data.get("usage", {})}


def _call_gemini(base: str, key: str | None, model: str, messages: list[dict], **kw) -> dict:
    contents = []
    system = ""
    for message in messages:
        if message["role"] == "system":
            system = message["content"]
            continue
        contents.append(
            {"role": "user" if message["role"] == "user" else "model", "parts": [{"text": message["content"]}]}
        )
    payload: dict[str, Any] = {"contents": contents}
    if system:
        payload["systemInstruction"] = {"parts": [{"text": system}]}
    url = f"{base.rstrip('/')}/v1beta/models/{model}:generateContent"
    with httpx.Client(timeout=kw.get("timeout", 120.0)) as client:
        response = client.post(url, params={"key": key} if key else None, json=payload)
        response.raise_for_status()
        data = response.json()
    candidates = data.get("candidates") or [{}]
    parts = candidates[0].get("content", {}).get("parts", [])
    return {"text": "".join(part.get("text", "") for part in parts), "usage": data.get("usageMetadata", {})}


def _call_ollama(base: str, key: str | None, model: str, messages: list[dict], **kw) -> dict:
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": kw.get("temperature", 0.2)},
    }
    with httpx.Client(timeout=kw.get("timeout", 300.0)) as client:
        response = client.post(f"{base.rstrip('/')}/api/chat", json=payload)
        response.raise_for_status()
        data = response.json()
    return {"text": data.get("message", {}).get("content", ""), "usage": data.get("usage", {})}


ADAPTERS = {
    "openai": _call_openai,
    "anthropic": _call_anthropic,
    "gemini": _call_gemini,
    "ollama": _call_ollama,
}


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------


def call_model(provider: str, model: str, messages: list[dict], **kw) -> dict:
    data = load_models()
    config = data.get("providers", {}).get(provider)
    if not config:
        raise LLMError(f"unknown provider '{provider}' (add it with `kashif models add`)")
    adapter = ADAPTERS.get(config.get("type", "openai"))
    if adapter is None:
        raise LLMError(f"unsupported provider type '{config.get('type')}'")
    key = _next_key(provider, config.get("keys") or [])
    if key is None and config.get("type") != "ollama":
        raise LLMError(f"provider '{provider}' has no usable key (set the env var or add a key)")
    return adapter(config.get("base_url", ""), key, model, messages, **kw)


def chat(messages: list[dict], role: str = "triage", **kw) -> LLMResult:
    """Call the first working model in the role chain."""
    chain = resolve_chain(role)
    if not chain:
        raise LLMError(
            "no models configured. Edit ~/.kashif/models.yaml or run "
            "`kashif models add <name> --base-url ... --api-key ... --model ...`"
        )
    attempts: list[str] = []
    last_error: Exception | None = None
    for provider, model in chain:
        try:
            result = call_model(provider, model, messages, **kw)
            return LLMResult(
                text=result.get("text", ""),
                provider=provider,
                model=model,
                usage=result.get("usage", {}),
                attempts=attempts,
            )
        except Exception as exc:  # noqa: BLE001
            attempts.append(f"{provider}/{model}: {type(exc).__name__}: {exc}")
            last_error = exc
    raise LLMError("all models failed:\n  " + "\n  ".join(attempts)) from last_error


def list_providers() -> list[dict[str, Any]]:
    data = load_models()
    rows = []
    for name, config in data.get("providers", {}).items():
        keys = config.get("keys") or []
        usable = sum(1 for key in keys if _resolve_key(key))
        rows.append(
            {
                "name": name,
                "type": config.get("type", "openai"),
                "base_url": config.get("base_url", ""),
                "models": ", ".join(config.get("models") or []),
                "keys": f"{usable}/{len(keys)}",
            }
        )
    return rows


def test_provider(provider: str | None = None, role: str | None = None) -> dict[str, Any]:
    messages = [{"role": "user", "content": "Reply with exactly: pong"}]
    if provider:
        data = load_models()
        models = data.get("providers", {}).get(provider, {}).get("models") or []
        if not models:
            raise LLMError(f"provider '{provider}' has no models listed")
        result = call_model(provider, models[0], messages)
        return {"provider": provider, "model": models[0], "text": result.get("text", "")[:100]}
    result = chat(messages, role=role or "triage", max_tokens=20)
    return {"provider": result.provider, "model": result.model, "text": result.text[:100], "attempts": result.attempts}


def add_provider(
    name: str,
    base_url: str,
    api_key: str | None = None,
    models: list[str] | None = None,
    kind: str = "openai",
) -> dict[str, Any]:
    """Add or update a provider (works for unknown, custom APIs too)."""
    path = models_path()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
    data = data or {}
    data.setdefault("providers", {})
    data.setdefault("roles", {})
    data["providers"][name] = {
        "type": kind,
        "base_url": base_url,
        "keys": [api_key] if api_key else [],
        "models": models or [],
    }
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return data["providers"][name]
