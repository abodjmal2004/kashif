# SPDX-License-Identifier: AGPL-3.0-or-later
from rasd.assets.fingerprint import signatures_from_cve
from rasd.match.matcher import _product_match, version_in_ranges

RANGES = [{"lo": None, "hi": "3.1.17", "hi_inclusive": True}]


def test_version_in_range():
    assert version_in_ranges("3.1.17", RANGES) is True
    assert version_in_ranges("3.1.0", RANGES) is True
    assert version_in_ranges("3.2.0", RANGES) is False
    assert version_in_ranges("unknown", RANGES) is None


def test_version_between():
    between = [{"lo": "3.0.0", "hi": "3.6.6", "hi_inclusive": True}]
    assert version_in_ranges("3.5.0", between) is True
    assert version_in_ranges("2.9.9", between) is False
    assert version_in_ranges("3.7.0", between) is False


def test_version_exclusive_upper():
    exclusive = [{"lo": None, "hi": "9.20", "hi_inclusive": False}]
    assert version_in_ranges("9.19", exclusive) is True
    assert version_in_ranges("9.20", exclusive) is False


def test_product_match():
    product = {"name": "FireBox", "tokens": ["firebox"], "ranges": RANGES}
    assert _product_match(product, {"name": "FireBox", "evidence": "wp-content/plugins/firebox"})
    assert not _product_match(product, {"name": "Drupal", "evidence": "body"})


def test_signatures_from_shodan_query():
    sigs = signatures_from_cve(
        {"cve_id": "CVE-2026-142640", "shodan_query": 'http.html:"wp-content/plugins/firebox"'}
    )
    kinds = {sig["kind"] for sig in sigs}
    assert "html" in kinds
    assert "wp_plugin" in kinds
    assert any(sig["needle"] == "firebox" for sig in sigs)


def test_signatures_from_header_query():
    sigs = signatures_from_cve(
        {
            "cve_id": "CVE-2026-142748",
            "shodan_query": '"X-Powered-By: ASP.NET" "Server: Microsoft-IIS"',
        }
    )
    assert any(sig["kind"] == "header" for sig in sigs)
