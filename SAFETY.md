# Safety and authorized use

Kashif is a testing tool. It sends real network requests to real systems and, from phase 3,
executes validation probes. Used without permission, that is a crime in most countries.

## Rules

1. **Written authorization first.** Only add assets you own or have explicit written
   permission to test. Keep the authorization document; `assets add --authorized` is your
   attestation that it exists.
2. **Stay in scope.** Do not add hosts, IPs or subdomains outside the agreed scope, even if
   they are reachable.
3. **No destructive payloads.** Kashif ships with `safety.destructive_payloads: false`.
   Probes are designed to *detect and prove*, not to modify, delete, encrypt or pivot.
4. **Rate limits.** Keep `safety.max_requests_per_second` low. Production systems may
   degrade under load.
5. **Private targets are blocked** by default. Labs need
   `safety.allow_private_targets: true`.
6. **Do not redistribute weaponized exploits.** Kashif links to public artifacts and
   generates *detection* templates; it does not package working exploit code.
7. **Disclose responsibly.** If you find something on someone else's system, follow that
   program's disclosure policy.

## What Kashif deliberately does not do

- no mass exploitation or self-propagation
- no credential brute forcing in the default configuration
- no data exfiltration beyond a minimal proof
- no persistence or lateral movement modules

## Legal note

This software is provided "as is", without warranty. The authors and maintainers are not
liable for misuse or for any damage caused by running it against systems you were not
authorized to test. You are responsible for compliance with your local law and with the
terms of any program under which you test.
