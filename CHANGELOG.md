# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org).

## [Unreleased]

## [0.5.2] - 2026-12-13

Exposure verification is only useful if you can see what it looked at. On a site whose
theme renders a carousel on article pages, the first version read the homepage, found no
comment form and answered `unlikely` — a false negative on a page that had both. The
homepage is not the site; the page that renders the surface is.

### Changed

- `check` prints the CVE id in full (it was truncated at 80 columns) and moves the
  summary and the exposure reason to an indented line under the table.
- Exposure reasons name the URL they were observed on, e.g.
  `a comment form is reachable (https://example.com/blog/a-post/)`.
- The exposure context now records every URL it probed with its HTTP status
  (`home`, `post template`, `self-registration`, `bbPress forum`), so `--json` and the
  stored asset metadata show exactly what the verdict was based on.

### Fixed

- A blocked post page no longer counts as "no carousel": the absence is only concluded
  from a page that actually loaded.
- When the homepage loads but the post page is blocked, `check` retries the whole
  observation through Chromium instead of returning `unknown` while a browser is
  available.

## [0.5.1] - 2026-12-13

### Changed

- Dependabot refresh: `typer>=0.29.3`, `rich>=15.0.0`, `pyyaml>=6.0.4`,
  `packaging>=26.4`, plus `actions/checkout@v7`, `astral-sh/setup-uv@v7`,
  `actions/upload-artifact@v7`, `actions/download-artifact@v8` and
  `softprops/action-gh-release@v3`. All nine PRs were rebased on main, passed CI
  and were merged; the test suite and the CLI were re-checked against the new
  majors before tagging.

## [0.5.0] - 2026-12-12

A version match is not a finding. Two Kadence advisories on a real site turned out to
be real CVEs whose exploit path did not exist there: the theme ships a carousel that
only matters when visitor markup is rendered, and a bbPress template that only matters
when bbPress is installed. Reporting those as "vulnerable" is how a scanner loses
trust, so every version match now carries an exposure verdict.

### Added

- **Exposure verification in `check`** (`--verify`, on by default; `--no-verify` to
  skip). The live site is read once per asset — a post page, the registration page and
  the usual forum paths — and each finding is labelled `likely`, `unlikely` or
  `unknown` with the reason:
  - `unlikely` when an observed prerequisite is missing (bbPress returns 404, comments
    are closed, no carousel markup is rendered);
  - `likely` when the surface the advisory needs is reachable;
  - `unknown` when the site blocks the check (WAF pages are never read as "present").
- **Automatic Chromium fallback**: if the prerequisite pages answer 403/503, the check
  is retried through the browser transport.
- **Subdirectory-aware checks**: a WordPress install under `/articles/` is probed there,
  not at the domain root.
- The exposure column in `kashif report`, and `exposure_context` in the asset metadata
  so the observations can be audited later.
- `kashif check --browser`, and `--json` now prints plain JSON instead of a wrapped
  Rich render.

## [0.4.0] - 2026-12-12

Scanning one real WordPress site behind Cloudflare showed that detection was only
half a product: the tool could name a version but had nothing to say about it.

### Added

- **`kashif check`** — every detected technology *and version* is looked up on
  OSV.dev, including the full WordPress plugin/theme history that the two-month feed
  does not cover. Ranges are filtered locally (OSV's server-side matching does not
  work for the WordPress ecosystems) and CVSS v3 base scores are computed from the
  vectors. `--min-severity`, `--json`.
- **WordPress plugin and theme enumeration** — slugs from
  `/wp-content/plugins|themes/<slug>/`, versions from `readme.txt` (`Stable tag`) and
  `style.css`, attributed to the subdirectory install they belong to.
- **`kashif poc`** — surfaces the Nuclei templates and standalone PoCs the feed
  records for a CVE, with dates and a `working` flag; `--asset` and `--working`.
- **`kashif triage`** — the configured model judges whether a CVE is usable against
  one asset, given its detected versions and the public artifacts, and returns a
  read-only confirmation step. This is the "AI triage" the README promised since
  0.1.0 but never shipped.
- The report gained an "OSV findings" section and counter, so version-based findings
  appear even when the feed has no match.

### Fixed

- **Browser mode was ~8 minutes per scan; now under 2.** Challenge detection polls
  every 400 ms instead of sleeping 4 s, child paths are fingerprinted in parallel
  (one browser per thread), and the shared browser is no longer closed after the
  first request — which had silently disabled path discovery.
- Plugin/theme versions are also read from the `?ver=` query string when no
  `readme.txt` is reachable.

### Tests

- 62 tests: CVSS scoring, OSV range filtering, artifact parsing, report sections,
  plugin/theme enumeration.

## [0.3.0] - 2026-12-12

Everything here came out of scanning a live Cloudflare-protected WordPress site:
the tool reported a clean, empty result on a site it had never actually read.

### Added

- **`--browser` mode.** Scan requests go through a real Chromium, so a
  JavaScript challenge is solved the way a visitor's browser solves it. Each
  request gets a fresh context (Cloudflare binds clearance to the client that
  solved it) and the challenge is waited out before the page is judged.
  Install with `pip install 'kashif-cve[browser]' && playwright install chromium`.
- **`--user-agent`, `--cookie` and `-H/--header`** global flags, plus matching
  `http.user_agent` / `http.cookie` / `http.headers` config keys, for sites that
  allowlist a scanner or need a session cookie.
- Parent-directory discovery: robots.txt listing `/articles/wp-admin/` now makes
  the scanner fingerprint `/articles/`, where the app actually lives.

### Fixed

- **False exposure reports on soft-404 sites.** A server that answers every
  unknown path with the homepage and HTTP 200 made `.env` and `.svn/entries`
  look exposed, because the signatures were a bare `=` and `dir`. Exposure
  probes now compare against the homepage baseline and use signatures that a
  normal page cannot contain.
- `kashif --version` printed a hard-coded version that drifted from the package
  metadata.
- A page that never finishes loading (a slow wp-admin redirect) aborted the scan;
  it is now recorded as unreachable and the scan continues.

### Tests

- 50 tests: header/cookie plumbing, browser transport, parent-directory
  discovery, soft-404 vs real `.env`.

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
