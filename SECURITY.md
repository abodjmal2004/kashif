# Security policy

## Reporting a vulnerability in Kashif

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability"), or email the maintainers listed in
`pyproject.toml`.

Include:

- the version (`kashif --version`) and platform
- a minimal reproduction, ideally a failing test
- the impact you believe it has

You will get an acknowledgement within 72 hours. We aim to ship a fix within 14 days for
high-severity issues, and we will credit you in the release notes unless you prefer otherwise.

## Scope

In scope:

- command execution outside the configured scope (targets not in the asset inventory)
- any way to make Kashif touch a target without `--authorized`
- sandbox escape (from phase 3 onwards)
- leaking API keys, credentials or scan data (logs, reports, database)
- dependency confusion or supply-chain issues in the published package

Out of scope:

- findings Kashif reports about *your* systems
- denial of service caused by running Kashif against a target you own at a high rate
- missing features

## Safe defaults we maintain

Kashif is a tool that sends traffic. These defaults are part of the security contract:

| Setting | Default | Why |
|---|---|---|
| `safety.require_authorization` | `true` | no asset without an explicit attestation |
| `safety.allow_private_targets` | `false` | no accidental internal scanning |
| `safety.destructive_payloads` | `false` | proof, not damage |
| `safety.max_requests_per_second` | `5` | do not knock over production |

Changing these is a deliberate, documented decision — not something a module may do silently.

## Disclosure of vulnerabilities *found* with Kashif

Kashif helps you find bugs; disclosing them is your responsibility. Follow the target's
security policy, and if there is none, give the maintainer reasonable time (typically 90 days)
before publishing.
