# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org).

## [Unreleased]

## [0.2.1] - 2026-12-12

### Added

- `kashif report`: export matched findings as one document grouped by asset, with severity
  bands (critical/high/medium/low), CVSS, EPSS, KEV flag and a warning banner for
  unauthorized targets. Markdown (default) or `--format json`, `--output/-o FILE`,
  `--min-confidence` and `--asset ID` filters.
- Importable `kashif.report` module (`severity`, `collect`, `to_markdown`) so the report
  can be generated inside other pipelines.
- README section "Reports" with a sample output.

### Fixed

- Test suite isolation: the database engine is reset per test instead of reusing the
  previous session's cached engine.

## [0.2.0] - 2026-12-12

Everything below came out of scanning a real, Cloudflare-fronted production site.
The old build reported `0 matches` on an asset it had never actually seen.

### Added

- **Response classification.** Every scan is labelled `ok`, `blocked`,
  `auth-required`, `forbidden`, `error` or `unreachable`, and a challenge page
  (`cf-mitigated: challenge`, `Just a moment...`, captcha interstitials) is
  never fingerprinted. Blocked pages used to yield fake technologies.
- **Honest matching.** `kashif match run` skips assets whose last scan was not
  readable, prints why, and `kashif status` counts them as unverified.
- **Path discovery** from `robots.txt` and `sitemap.xml` (`scan.discover_paths`,
  `scan.max_child_paths`, `--discover/--no-discover`). A WordPress install under
  `/articles/` is now found from the root asset.
- **Version recovery** from well-known metadata files: WordPress
  `wp-links-opml.php` / RSS generator / `wp-includes/version.php`, Drupal
  `CHANGELOG.txt`, Joomla manifests, and plugin `readme.txt` stable tags.
- **`kashif assets posture`**: security headers, TLS certificate state,
  exposed `.git/config`, `.env`, `.svn`, `.DS_Store`, `phpinfo.php`,
  `server-status`, `wp-config.php.bak`, `security.txt` presence and published
  email addresses. Exposure is only reported when the file's content signature
  matches, never on a status code alone.
- `kashif assets ls` shows a per-asset status and discovered path count.

### Fixed

- **Header signatures matched header names.** A Shodan query containing
  `"server: cloudflare"` produced the needle `server`, which matched every site
  and fabricated a `marker:server` technology. Header signatures now match
  header values only.
- **Weak needles are dropped** from feed-derived signatures: HTTP header names,
  generic vocabulary (`php`, `server`, `content`, ...) and query fragments
  (`title=`, `x>1`). This removed 9 bogus signatures from a two-month feed.

### Tests

- 39 tests (was 16), covering classification, signature hygiene, robots/sitemap
  parsing, metadata version recovery, posture checks and the match-skip path.

## [0.1.1] - 2026-12-12

### Added

- First public release on PyPI as `kashif-cve` (the name `kashif` is already taken by an unrelated project).
- PyPI badge and package links in the README.

## [0.1.0] - 2026-12-09

### Added

- Exploit-aware CVE feed ingestion, asset fingerprint matching, LLM proof-of-concept triage and sandboxed validation.
- `kashif` CLI with `feed`, `match`, `triage` and `validate` commands, SQLite state, rich terminal output.
