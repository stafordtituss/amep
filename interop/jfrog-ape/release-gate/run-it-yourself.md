# Run the APE release gate yourself

For anyone outside AMEP who wants to check the release gate's claims on their own machine. One command runs every case: it regenerates the fixtures, checks that they match the committed ones byte for byte, runs both AMEP reference verifiers (Python and JavaScript) on every packet, and runs the gate on all 21 cases.

## Prerequisites

- git
- Python 3.10 or later, with [`cryptography`](https://pypi.org/project/cryptography/)
- Node.js 20 or later (for the JavaScript reference verifier; it has no npm dependencies)

The gate itself also needs only Python and `cryptography`.

## Commands

```sh
git clone https://github.com/stafordtituss/amep.git
cd amep
git checkout 5a9b25528b10da53307590c3f5c14be385485d95
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install cryptography
python3 -I interop/jfrog-ape/release-gate/check.py
```

The checkout pins the commit these results were produced at. The venv is optional; any Python 3.10+ that has `cryptography` will do.

**This runs from the repository's sources, not from PyPI.** `amep-protocol` 0.3.9 as published on PyPI predates the session-log subject and `predicate.mandate` that these verdicts use, so `check.py` puts this checkout's `packages/python/src` on `PYTHONPATH` itself. Until the next release, don't `pip install amep-protocol` for this; it would be the older code. (The reference verifier still reports itself as 0.3.9, the version `expected.json` names.)

## What to expect

48 lines. It starts:

```
ok    reference verifier is amep-protocol 0.3.9 (found amep-protocol 0.3.9)
ok    generate.py: two runs are byte-identical
ok    generate.py --check: committed fixtures and statements reproduce byte for byte (62 of 62 files reproduce byte for byte)
ok    two-sessions/session-1: AMEP python verifier says preserved -
ok    two-sessions/session-1: AMEP js verifier says preserved -
ok    two-sessions/session-2: AMEP python verifier says violated I2 on toolu_04FORMAT
```

and ends:

```
ok    artifact-digest-match: gate exit 0, PASS   AMEP preserved: all 4 calls in 1 session(s) stayed within the delegated authority
ok    artifact-digest-mismatch: gate exit 3, REFUSE artifact: .../fixtures/artifact/tampered/orders-service-1.4.2.js has sha256 e69e2997e9a0e9129b64327d071f0ecb8b4ca0f0319db21751bb172360d93643, but the APE evidence binds sha256 9d125ff7e34a4bc45861507b37997fc594d9fb836ce26e46e0a302f8b4bf33ea: it is evidence about another file
ok    artifact-not-bound: gate exit 3, REFUSE artifact: this APE evidence binds no subject by sha256 (its subject is {"gitCommit": "4e1f0c7a9b2d3e5f60718293a4b5c6d7e8f90a1b"}), so it says nothing about the released artifact (sha256 9d125ff7e34a4bc45861507b37997fc594d9fb836ce26e46e0a302f8b4bf33ea)
ok    ape-evidence-absent: gate exit 3, REFUSE no APE process evidence for this release: nothing declares which sessions it needs, so no verdict on its own can stand for them
ok    tampered-packet: gate exit 3, REFUSE packet 1 is not the one verdict 1 names: it has sha256 7562bf3821d151f0d69f9035704650a443dbc563f2e02866bbf8fe1f7c948e10, the verdict commits to 965ed9b169fae8ad5ad81d704f5f030b7b42e0dcbe58243b006ffaecb1ddaf18

all checks passed
```

The exit code is 0 when every check passes, and 1 otherwise, with `FAIL` on each line that differs and `N check(s) failed` at the end. The paths in the output are your clone's. The expected decision and exit code for each case are in [`expected.json`](expected.json), and in the table in the [README](README.md#run):

| Exit | Decision | Cases |
|---|---|---|
| 0 | PASS | `preserved`, `two-clean-both-assessed`, `two-clean-required-sessions`, `violated-two-mandates-broad-accepted`, `artifact-digest-match` |
| 1 | REJECT | `violated`, `two-sessions-both-assessed`, `violated-other-mandate-only`, `violated-two-mandates-current-accepted` |
| 2 | HOLD | `unresolved` |
| 3 | REFUSE | `wrong-subject`, `two-sessions-one-assessed`, `two-sessions-same-session-twice`, `two-clean-required-session-missing`, `assessment-from-another-process`, `violated-two-mandates-both-accepted`, `mandate-digest-mismatch`, `artifact-digest-mismatch`, `artifact-not-bound`, `ape-evidence-absent`, `tampered-packet` |

To run the gate on one case by hand, see [`use-case.md`](use-case.md); each section has the exact command and its output.

## Report your result

Open an issue on [stafordtituss/amep](https://github.com/stafordtituss/amep/issues/new/choose) with the **Implementation or conformance report** template. Under "What you built or ran" pick the conformance run, and under Results give:

- the commit you checked out (above);
- your OS, `python3 --version`, `node --version` and the `cryptography` version;
- the last line of the output, and every `FAIL` line in full if there are any.

A failure or a disagreement is the most useful thing you can report, especially a case where you think the gate's decision is wrong rather than the code. The template asks you to put your results somewhere you control and link them, a gist is fine.

Everything here is fictional (example-org, example-coding-agent and so on), and all keys are AMEP's deterministic test keys.
