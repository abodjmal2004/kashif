# SPDX-License-Identifier: AGPL-3.0-or-later
"""Behavioural tests for the asset -> CVE matching pipeline."""

from kashif.db import CVE, Asset
from kashif.match.matcher import match_asset, token_document_frequency


def make_cve() -> CVE:
    cve = CVE(
        cve_id="CVE-2026-142640",
        cvss=9.8,
        products=[
            {
                "name": "FireBox WordPress plugin",
                "tokens": ["firebox"],
                "slug": "firebox",
                "ranges": [{"lo": None, "hi": "3.1.17", "hi_inclusive": True}],
            }
        ],
    )
    return cve


def make_asset(name: str, version: str | None) -> Asset:
    return Asset(id=1, value="https://lab.test", tech=[{"name": name, "version": version, "evidence": name}])


def test_vulnerable_version_matches_with_high_confidence():
    results = match_asset(make_asset("firebox", "3.1.10"), [make_cve()])
    assert len(results) == 1
    assert results[0]["confidence"] == 0.9


def test_patched_version_is_not_reported():
    assert match_asset(make_asset("firebox", "3.1.18"), [make_cve()]) == []


def test_marker_without_version_is_lower_confidence():
    results = match_asset(make_asset("marker:wp-content/plugins/firebox", None), [make_cve()])
    assert len(results) == 1
    assert results[0]["confidence"] == 0.5


def test_generic_token_does_not_match():
    cve = CVE(
        cve_id="CVE-2026-46725",
        products=[{"name": "TYPO3 Content Element Selector", "tokens": ["content", "element"], "ranges": []}],
    )
    df = token_document_frequency([cve])
    asset = Asset(id=1, tech=[{"name": "marker:wp-content/plugins/firebox", "evidence": "content"}])
    assert match_asset(asset, [cve], df) == []


def test_asset_without_fingerprint_is_skipped():
    asset = Asset(id=1, tech=[])
    assert match_asset(asset, [make_cve()]) == []
