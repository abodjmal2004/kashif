# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

## [0.1.0] - 2026-12-11

First public release: CVE-Watch feed mirror, EPSS/KEV enrichment, authorized
asset inventory, HTTP fingerprinting, version-range matching and the
multi-provider LLM layer.
