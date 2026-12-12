# SPDX-License-Identifier: AGPL-3.0-or-later
from kashif.feed.parse import extract_products, extract_ranges, parse_report, tokens

SAMPLE = """
## Tier 2 — Framework-integrated

### CVE-2026-142640 — FireBox WordPress plugin ≤ 3.1.17: unauthenticated privilege escalation
- **Affected:** FireBox WordPress plugin versions up to 3.1.17 on any site where the plugin is active.
- **CVSS:** 9.8 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Vuln type:** Privilege escalation
- **Authentication:** Unauthenticated
- **Tier + classification:** Tier 2
- **Artifacts:**
  - Standalone PoC `[working]` | 2026-12-11 | https://github.com/Nxploited/CVE-2026-142640
- **Impact / patch:** Full admin takeover. Patched in 3.1.18 — yes.
- **CVE info:** https://www.cve.org/CVERecord?id=CVE-2026-142640
- **Dates:** CVE published 2026-12-09 | verified exploit 2026-12-11
- **Added to list:** 2026-12-11
- **Shodan query:** `http.html:"wp-content/plugins/firebox"`

### CVE-2026-149483 — Reposilite 3.0.0–3.6.6: unauthenticated auth bypass
- **Affected:** Reposilite 3.0.0–3.6.6
- **CVSS:** 9.8 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Shodan query:** `http.html:"Reposilite"`
- **Added to list:** 2026-12-11

## Watch — no public exploit yet

### CVE-2026-149920 — Craft CMS template injection
- **Affected:** Craft CMS 5.x before 5.4.2
- **CVSS:** 8.1
"""


def test_parse_report_basic():
    records = parse_report(SAMPLE, month="2026-12")
    assert [r["cve_id"] for r in records] == [
        "CVE-2026-142640",
        "CVE-2026-149483",
        "CVE-2026-149920",
    ]
    first = records[0]
    assert first["tier"] == 2
    assert first["cvss"] == 9.8
    assert first["status"] == "listed"
    assert first["added_on"] == "2026-12-11"
    assert "Nxploited" in first["artifacts"][0]
    assert first["cve_url"].startswith("https://www.cve.org")


def test_watch_entries_have_no_tier():
    records = parse_report(SAMPLE, month="2026-12")
    assert records[2]["status"] == "watch"
    assert records[2]["tier"] is None


def test_extract_ranges_variants():
    assert extract_ranges("up to 1.7.1")[0] == {"lo": None, "hi": "1.7.1", "hi_inclusive": True}
    between = extract_ranges("3.0.0–3.6.6")[0]
    assert between["lo"] == "3.0.0" and between["hi"] == "3.6.6"
    assert extract_ranges("before 2.5.54")[0]["hi"] == "2.5.54"
    assert extract_ranges("< 9.20")[0]["hi_inclusive"] is False


def test_extract_products_wordpress_plugin():
    products = extract_products(
        "FireBox WordPress plugin versions up to 3.1.17 on any site",
        title="FireBox WordPress plugin ≤ 3.1.17: unauthenticated privilege escalation",
    )
    assert products, "expected at least one product"
    assert any("firebox" in product["tokens"] for product in products)
    assert products[0]["ranges"][0]["hi"] == "3.1.17"


def test_tokens_drop_stopwords():
    assert "plugin" not in tokens("FireBox WordPress plugin")
    assert "firebox" in tokens("FireBox WordPress plugin")
