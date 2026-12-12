# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parser for CVE-Watch monthly markdown reports.

The report format is one ``### CVE-...`` block per entry, with ``- **Field:**``
bullets, grouped under ``## Tier N`` headings. This module turns that text
into structured records, and derives the two things matching needs:

* **products** - normalised product tokens extracted from "Affected"
* **ranges**   - parsed version ranges (``<= 1.7.1``, ``3.0.0-3.6.6``, ``< 9.20``)
"""

from __future__ import annotations

import re
from typing import Any

SECTION_RE = re.compile(r"^##\s+(.+?)\s*$", re.M)
ENTRY_RE = re.compile(r"^###\s+(CVE-\d{4}-\d{4,})\s*[—–-]\s*(.+?)\s*$", re.M)
FIELD_RE = re.compile(r"^-\s+\*\*(?P<key>[^*]+?):\*\*\s*(?P<value>.*)$")
SUBITEM_RE = re.compile(r"^\s{2,}-\s+(?P<value>.+)$")
BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
BACKTICK_RE = re.compile(r"`([^`]+)`")

# ---------------------------------------------------------------------------
# version ranges
# ---------------------------------------------------------------------------

RANGE_PATTERNS = [
    # 3.0.0-3.6.6 / 4.30–9.19 / 2.4.17 to 2.4.71
    ("between", re.compile(r"(?P<lo>\d+(?:\.\d+)+)\s*(?:–|—|-|\.\.|\bto\b)\s*(?P<hi>\d+(?:\.\d+)+)")),
    # <= 1.7.1 / ≤ 3.1.17 / up to 12.8.0 / before 2.680
    ("lte", re.compile(r"(?:≤|<=|up\s+to|before)\s*(?P<hi>\d+(?:\.\d+)*)")),
    # < 9.20 / < 2.5.54
    ("lt", re.compile(r"(?<![\w<])<\s*(?P<hi>\d+(?:\.\d+)*)")),
]

STOPWORDS = {
    "a", "all", "an", "and", "api", "app", "application", "are", "as", "at",
    "base", "be", "box", "by", "closed", "cms", "confirmed", "core",
    "critical", "deployed", "extension", "fire", "for", "from", "high",
    "hosted", "in", "including", "is", "it", "its", "latest", "module", "of",
    "on", "open", "or", "org", "package", "party", "plugin", "plugins",
    "press", "prior", "product", "running", "self", "server", "software",
    "source", "the", "their", "third", "to", "unauthenticated", "up", "via",
    "version", "versions", "web", "with", "word", "wordpress",
}


def _split_tokens(text: str) -> list[str]:
    """Split on non-alphanumerics, keeping whole words and camelCase parts.

    ``FireBox`` yields ``["FireBox", "Fire", "Box"]`` so that both the joined
    form (used by fingerprints) and the sub-words are matchable.
    """
    out: list[str] = []
    for word in re.split(r"[^A-Za-z0-9]+", text):
        if not word:
            continue
        out.append(word)
        parts = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", word)
        if len(parts) > 1:
            out.extend(parts)
    return out


def tokens(text: str) -> set[str]:
    """Significant lowercase tokens of a product name."""
    return {
        t.lower()
        for t in _split_tokens(text)
        if len(t) >= 3 and t.lower() not in STOPWORDS and not t.isdigit()
    }


def extract_ranges(text: str) -> list[dict[str, Any]]:
    """Extract version ranges from a free-text 'Affected' field."""
    ranges: list[dict[str, Any]] = []
    taken: list[tuple[int, int]] = []
    for kind, pattern in RANGE_PATTERNS:
        for match in pattern.finditer(text):
            if any(start <= match.start() < end for start, end in taken):
                continue
            taken.append((match.start(), match.end()))
            if kind == "between":
                ranges.append({"lo": match.group("lo"), "hi": match.group("hi"), "hi_inclusive": True})
            elif kind == "lte":
                ranges.append({"lo": None, "hi": match.group("hi"), "hi_inclusive": True})
            else:
                ranges.append({"lo": None, "hi": match.group("hi"), "hi_inclusive": False})
    return ranges


def _strip_ranges(text: str) -> str:
    out = text
    for _kind, pattern in RANGE_PATTERNS:
        out = pattern.sub(" ", out)
    return out


WP_SLUG_RE = re.compile(r"(?:wp-content/plugins/|plugins/)([\w.-]+)", re.I)
PLUGIN_NAME_RE = re.compile(
    r"\bplugin\s+(?!(?:versions?|for|with|that|which|is|on|of|has|allows?)\b)([A-Za-z0-9][\w.-]*)",
    re.I,
)
EXTENSION_SLUG_RE = re.compile(r"\(([a-z0-9][\w-]{2,})\)\s*(?:extension|plugin|add-on|addon)", re.I)


def extract_products(affected: str, title: str = "") -> list[dict[str, Any]]:
    """Best-effort product extraction from an 'Affected' field.

    The digest titles follow a ``Product — description`` shape, so the title
    prefix is mined as well; it is usually cleaner than the free-text
    "Affected" field.

    Returns entries shaped like::

        {"name": "LocateAndFilter", "tokens": ["locateandfilter"],
         "slug": "locateandfilter", "ranges": [{"lo": null, "hi": "1.7.1",
         "hi_inclusive": true}]}
    """
    if not affected:
        return []

    ranges = extract_ranges(affected)
    cleaned = _strip_ranges(affected)
    cleaned = re.split(r"[;]", cleaned)[0]
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .:-")

    # Product phrase: keep it short, drop trailing platform chatter.
    phrase = re.split(
        r"\b(?:hosted|running|deployed|installed|when|which|that|available|prior)\b",
        cleaned,
        maxsplit=1,
        flags=re.I,
    )[0].strip(" .:-,")
    if not phrase:
        phrase = cleaned

    names: list[str] = []
    title_head = (title or "").split(":")[0].strip(" .\"'")
    if 2 <= len(title_head) <= 70:
        names.append(title_head)
    for source_text in (title or "", affected):
        for match in PLUGIN_NAME_RE.finditer(source_text):
            names.append(match.group(1))
        for match in EXTENSION_SLUG_RE.finditer(source_text):
            names.append(match.group(1))
    names.append(phrase)

    products: list[dict[str, Any]] = []
    seen: set[str] = set()
    for name in names:
        toks = sorted(tokens(name))
        slug_match = WP_SLUG_RE.search(affected)
        slug = (
            slug_match.group(1).lower()
            if slug_match
            else re.sub(r"[^a-z0-9]+", "", _strip_ranges(name).lower())
        ) or None
        if slug and len(slug) >= 3 and slug not in toks:
            toks.append(slug)
        key = "|".join(toks)
        if not toks or key in seen:
            continue
        seen.add(key)
        products.append(
            {
                "name": name.strip(),
                "tokens": toks,
                "slug": slug or "",
                "ranges": ranges,
            }
        )
    return products


# ---------------------------------------------------------------------------
# report parsing
# ---------------------------------------------------------------------------


def _first_float(text: str) -> float | None:
    match = re.search(r"\b(\d{1,2}(?:\.\d)?)\b", text or "")
    return float(match.group(1)) if match else None


def _first_url(text: str) -> str:
    match = re.search(r"https?://\S+", text or "")
    return match.group(0).rstrip(").,") if match else ""


def _first_date(text: str) -> str:
    match = re.search(r"(\d{4}-\d{2}-\d{2})", text or "")
    return match.group(1) if match else ""


def _parse_fields(body: str) -> tuple[dict[str, str], list[str]]:
    fields: dict[str, str] = {}
    artifacts: list[str] = []
    current: str | None = None
    for line in body.splitlines():
        sub = SUBITEM_RE.match(line)
        if sub and current == "Artifacts":
            artifacts.append(sub.group("value").strip())
            continue
        top = FIELD_RE.match(line)
        if top:
            current = top.group("key").strip()
            fields[current] = top.group("value").strip()
            continue
        if line.strip() and current and not line.lstrip().startswith("-"):
            # continuation line of the previous field
            fields[current] = (fields[current] + " " + line.strip()).strip()
        elif not line.strip():
            current = None
    return fields, artifacts


def _tier_from_heading(heading: str) -> tuple[int | None, str]:
    match = re.search(r"Tier\s+(\d)", heading, re.I)
    if match:
        return int(match.group(1)), heading.strip()
    return None, heading.strip()


def _status_from_heading(heading: str) -> str:
    lowered = heading.lower()
    if "watch" in lowered or "pending" in lowered or "excluded" in lowered:
        return "watch"
    return "listed"


def parse_entry(cve_id: str, title: str, body: str, heading: str, month: str, source: str) -> dict[str, Any]:
    fields, artifacts = _parse_fields(body)
    affected = fields.get("Affected", "")
    tier, tier_label = _tier_from_heading(heading)
    status = _status_from_heading(heading)
    if tier is None:
        status = "watch"

    combined = " ".join([title, fields.get("Tier + classification", ""), fields.get("Impact / patch", "")])
    kev = bool(re.search(r"\bKEV\b|CISA KEV|exploited in the wild", combined, re.I))

    impact = fields.get("Impact / patch", "")
    patch_match = re.search(r"\bPatched\b[^.]*?\.", impact)
    patched: bool | None = None
    if patch_match:
        patched = not bool(re.search(r"\bnot patched\b|\bno patch\b|no public patch", patch_match.group(0), re.I))

    dates = fields.get("Dates", "")
    return {
        "cve_id": cve_id,
        "title": title.strip(),
        "status": status,
        "tier": tier,
        "tier_label": tier_label,
        "cvss": _first_float(fields.get("CVSS", "")),
        "cvss_vector": (BACKTICK_RE.search(fields.get("CVSS", "")).group(1) if BACKTICK_RE.search(fields.get("CVSS", "")) else ""),
        "vuln_type": fields.get("Vuln type", ""),
        "authentication": fields.get("Authentication", ""),
        "affected": affected,
        "products": extract_products(affected, title)[:4],
        "artifacts": artifacts,
        "impact": impact,
        "patched": patched,
        "shodan_query": fields.get("Shodan query", ""),
        "cve_url": _first_url(fields.get("CVE info", "")) or f"https://www.cve.org/CVERecord?id={cve_id}",
        "source": source,
        "month": month,
        "added_on": _first_date(fields.get("Added to list", "")),
        "first_exploit": _first_date(dates),
        "raw": {k: v for k, v in fields.items()},
    }


def parse_report(text: str, month: str, source: str = "cvewatch") -> list[dict[str, Any]]:
    """Parse a full monthly CVE-Watch report into records."""
    entries = list(ENTRY_RE.finditer(text))
    records: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        body_start = entry.end()
        body_end = entries[index + 1].start() if index + 1 < len(entries) else len(text)
        body = text[body_start:body_end]
        prefix = text[: entry.start()]
        headings = SECTION_RE.findall(prefix)
        heading = headings[-1] if headings else ""
        records.append(
            parse_entry(entry.group(1), entry.group(2), body, heading, month, source)
        )
    return records
