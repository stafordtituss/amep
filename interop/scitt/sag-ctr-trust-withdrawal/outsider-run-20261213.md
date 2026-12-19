# Outsider run: trust-withdrawal case, 2026-12-13

Run by Xinghua Zhao at the request of Staford Titus (mail of 2026-12-11, "if your checker can run
AMEP's conformance suite … and file the receipt"). Commands are the ones this case's README
publishes; nothing was modified.

**Caveat, as agreed with the case owner:** this is a *collaborator's outsider run*, not an
independent laboratory. The runner is drafting §5 of the relying-party guidance under discussion.

## Environment

| item | value |
|---|---|
| repository | https://github.com/stafordtituss/amep |
| clone | `git -c credential.helper= clone --depth 1 …` — anonymous, no token, https |
| commit | `19f5c6203433f83e4b96e5d8ec428f7caffdc098` (2026-12-12) |
| Node | v24.x (`packages/js/bin/amep-protocol.mjs`) |
| Python | CPython 3.13, `pip install --pre amep-protocol` → **0.3.9** |
| platform | Windows |

## Per-packet verdicts

Both reference verifiers were run on every packet in `packets/`. They agree on **11/11** packets,
verdict and exit code:

| packet | verdict | JS rc | Py rc |
|---|---|---|---|
| 1 preserved-before-assessment | preserved | 0 | 0 |
| 2 preserved-during-assessment | preserved | 0 | 0 |
| 3 violated-after-gatekeeper | violated I6 | 1 | 1 |
| 4 too-close-to-cache-update | preserved | 0 | 0 |
| 5 no-lookup | unresolved I7 | 2 | 2 |
| 6 lookup-before-deployment | unresolved I7 | 2 | 2 |
| 7 contrast-ledger-time | preserved | 0 | 0 |
| 8 within-stated-precision | unresolved I6 | 2 | 2 |
| 9 preserved-on-the-ledger | preserved | 0 | 0 |
| 10 violated-on-the-ledger | violated I6 | 1 | 1 |
| 11 no-later-checkpoint | unresolved I6 | 2 | 2 |

This matches the README's v0.3.20 table: 4 becomes preserved once the clock precision is stated,
8 stays unresolved.

## Controls (both directions fail closed)

| control | what was changed | JS | Py |
|---|---|---|---|
| A: signed claim | `mandates[0].claims.ceiling` `write_shared` → `write_own` | unresolved I7, rc 2 | unresolved I7, rc 2 |
| B: wrong key | `keys.json` `deploying-org.x` last hex digit flipped | unresolved I7, rc 2 | unresolved I7, rc 2 |

So a verifier that only ever said "preserved" would have passed the first table; these two make it
say something else.

## Files and hashes

`outsider-run-20261213.json` holds the machine-readable record (per-packet verdicts, controls,
environment). Its SHA-256 is in the PR body.

## Limits

Shallow clone; PyPI package version (0.3.9) and the repository's suite numbering (v0.3.20) are
different sources and are recorded separately; the in-browser verifier was not run; one platform.
