# Outsider run: trust-withdrawal case, 2026-12-13

Run by Chris Hopley at the request of Staford Titus Selvaraj (mail of 2026-12-13: "Would you be
up for running it? ... a check from your own stack would be the first by a separately written
verifier"). Commands are the ones this case's README publishes; the only file modified is
`gen.mjs`, by the two-line import fix in this PR.

## Environment

| item | value |
|---|---|
| repository | https://github.com/stafordtituss/amep |
| clone | `git clone https://github.com/stafordtituss/amep.git` |
| commit | `64ef645095f0942db625c5eda39fc2942216fcd6` |
| Node | v24.12.0 (Windows runs); v18.19.1 (Linux no-regression check, separate host) |
| Python | CPython 3.12.10; the Python reference verifier was imported from this repository's `packages/python/src` (no PyPI package used) |
| platform | Windows 11 |
| own stack | PyNaCl (libsodium) Ed25519, `jcs` RFC 8785 canonicalisation, own RFC 9162 inclusion proof implementation |

## Per-packet verdicts

Both reference verifiers were run on every packet in `packets/`. They agree on **13/13** packets
with the committed `results.json`: **5 preserved, 2 violated, 6 unresolved**. The machine-readable
record with per-packet SHA-256 hashes is `outsider-run-20261213-chopley.json`.

## Own-stack check (the layer under the reference verifiers)

The own stack is written on a different crypto stack from the reference implementation:
Ed25519 via PyNaCl/libsodium (which enforces canonical encodings), RFC 8785 canonicalisation via
the `jcs` package, and RFC 9162 Section 2.1.3.2 inclusion proofs implemented from the RFC.
Scope is the cryptographic layer only; the verdict engine is not reimplemented.

| check | result |
|---|---|
| signed objects verified | 77/77 |
| checkpoints meeting witness quorum | 13/13 |
| inclusion proofs verified (RFC 9162) | 6/6 |
| tampering mutations rejected | 6/6 |

Mutations, each rejected with `BadSignatureError`: signature byte flip; v2 proof downgraded to v1
(domain separation removed); inclusion proof path sibling replaced; one witness cosignature removed
(quorum); checkpoint ledger root altered; status `revoked_at` shifted one second.

## The gen.mjs fix in this PR

On Windows, `await import(join(src, "index.mjs"))` passes `C:\...` to the ESM loader, which parses
`c:` as a URL scheme: the pre-patch file fails with `ERR_UNSUPPORTED_ESM_URL_SCHEME` ("Received
protocol 'c:'"), reproduced on the committed file before patching. The fix converts the specifier
with `pathToFileURL(...).href`.

| run | result |
|---|---|
| pre-patch file, Windows | fails, `ERR_UNSUPPORTED_ESM_URL_SCHEME` |
| patched file, Windows (node v24.12.0) | runs; all 15 outputs (keys.json, results.json, 13 packets) byte-identical to the committed hashes |
| patched file, Linux (node v18.19.1, separate host) | runs; byte-identical outputs, no POSIX regression |

## Limits

Verdict runs on one desktop platform (Windows); the Linux check covers regeneration only. The
in-browser verifier was not run. Own-stack coverage is the cryptographic layer; verdicts are
reproduced by the two reference verifiers.