# APE release gate: reference code and fixtures

This folder is the code behind the AMEP integration in JFrog's Agentic Process Evidence repository, `integrations/amep/` in [jfrog/agentic-process-evidence](https://github.com/jfrog/agentic-process-evidence). The upstream folder holds the docs and small standalone examples (the verdict statement, and one example per gate policy). The reference gate, the generator, the generated fixtures and the full worked use case live here.

The verdict statement is an in-toto statement with predicate type `https://github.com/stafordtituss/amep/verdict/v0.3` whose subject is one **session log**, by the same `uri` and `digest.sha256` as its entry in the APE evidence's `sessionsLogs[]`. Its `predicate.mandate` names the owner's delegation scope it was judged against (`name`, `uri`, and the sha256 of the stored file). The scope isn't referenced from the APE evidence, so a session can be judged again when the scope changes. The gate reads the APE process evidence, the verdicts on its sessions and the scopes the receiver accepts. It refuses a verdict about a session the evidence doesn't declare, sets aside a verdict under a mandate the receiver doesn't accept, re-checks each remaining verdict with the AMEP reference verifier, and refuses unless **every session the APE evidence declares has exactly one verdict under an accepted mandate**. Then it applies the receiver's policy to the worst of the sessions' verdicts: `preserved` passes, `violated` is rejected, `unresolved` is held for the APE owner and reviewers.

Version used: `amep-protocol` 0.3.10, AMEP 0.3 packets. The committed statements name 0.3.10, the release that produced them, in `predicate.verifier`, and they stay that way between releases. On `main`, which carries a development version after 0.3.10, `check.py` checks that this build still reproduces them byte for byte; `generate.py` refuses to overwrite them from a build that isn't the release in `expected.json` (`--out DIR` writes statements that name the build's own version).

## Files

| File | What it is |
|---|---|
| [`gate.py`](gate.py) | The reference release gate: PASS (0), REJECT (1), HOLD (2), REFUSE (3) |
| [`generate.py`](generate.py) | Builds every fixture and statement with this repository's Python verifier and deterministic test keys; `--check` compares with the committed files |
| [`check.py`](check.py) | Runs all checks against [`expected.json`](expected.json); runs in CI |
| [`expected.json`](expected.json) | The verifier version, and the expected verdict and gate decision per case |
| [`fixtures/`](fixtures/) | Key set, verifier key, the owner's delegation scope (`delegation-scope.json`) and a broader one (`delegation-scope-broad.json`); per case the APE session log and process evidence, observer receipts, AMEP packet and signed verdict. `two-sessions/` and `two-clean/` are processes with two sessions (one packet and verdict per `session-N/`), and `two-clean/required-sessions*.json` are orchestrator lists for the coverage check. `violated/broad-scope/` is the violated session judged against the broader scope, and `violated/mandate-mismatch/` a verdict that names one scope while its packet holds the other |
| [`statements/`](statements/) | The decoded verdict statements, one per case or session |
| [`use-case.md`](use-case.md) | The full `npm run format` story, from the delegation through to each gate decision |
| [`conversion.md`](conversion.md) | How an APE session log becomes an AMEP packet |

## Run

From the repository root, with Python 3.10+ (`cryptography`) and Node.js:

```sh
python3 -I interop/jfrog-ape/release-gate/check.py
```

It checks that the generator is deterministic and reproduces every committed file byte for byte, that the Python and JavaScript reference verifiers both give the expected verdicts, and that the gate gives the expected decision in every case: PASS, REJECT and HOLD, REFUSE for a verdict about another commit's session, and the mandate and multi-session cases below.

To run the gate on one case:

```sh
cd interop/jfrog-ape/release-gate/fixtures
PYTHONPATH=../../../../packages/python/src python3 ../gate.py \
  --ape-evidence violated/ape-process-evidence.json --amep-verdict violated/amep-verdict.dsse.json \
  --verifier-keys verifier-key.json --packet violated/amep-packet.json --keys keys.json \
  --accepted-mandate delegation-scope.json
```

`amep-protocol` 0.3.10 is the first release with the session-log subject and `predicate.mandate`; 0.3.9 predates both. With an earlier release installed, use this repository's sources with `PYTHONPATH` as above.

A process with several sessions needs one `--amep-verdict` and `--packet` pair per session, in the same order:

```sh
PYTHONPATH=../../../../packages/python/src python3 ../gate.py \
  --ape-evidence two-sessions/ape-process-evidence.json --verifier-keys verifier-key.json --keys keys.json \
  --accepted-mandate delegation-scope.json \
  --amep-verdict two-sessions/session-1/amep-verdict.dsse.json --packet two-sessions/session-1/amep-packet.json \
  --amep-verdict two-sessions/session-2/amep-verdict.dsse.json --packet two-sessions/session-2/amep-packet.json
```

## Mandates

`--accepted-mandate` is a delegation scope this receiver judges against now, as stored; give it more than once to accept several. A verdict whose `predicate.mandate.digest.sha256` isn't one of them is set aside, not refused, so verdicts under an older or another scope can sit next to the current ones. A verdict that is kept must have a packet that holds exactly that scope, or the gate refuses (`mandate-digest-mismatch`). If no session has a verdict under an accepted mandate, this gate rejects: a verdict is required (`violated-other-mandate-only`). The `violated-two-mandates-*` cases give the same two verdicts on one session to receivers that accept one scope, the other, or both (REFUSE: two verdicts for one session).

## Session coverage

A clean verdict on one session says nothing about another session of the same process. So the gate refuses unless every session log in the APE evidence's `sessionsLogs[]` has exactly one verdict under an accepted mandate. Leave out session 2 of `two-sessions` (whose formatter rewrote `config/prod/limits.yaml`) and the gate refuses instead of passing. The same session given twice is refused too.

That still trusts the APE evidence's own list of sessions. A session the evidence leaves out entirely isn't seen. For that, pass `--required-sessions` with the orchestrator's list of the sessions this release needs (JSON `{"commit": ..., "sessions": [sessionId, ...]}`). The gate's operator must take this list from the orchestration system they trust, not from the agent's side. Every listed session must be declared and assessed, or the gate refuses (`two-clean-required-session-missing`).

## What this gate doesn't do

- **Undo anything.** A gate decides whether an artifact is promoted. It can't reverse a write, a deletion or a data leak that already happened during the session.
- **Run an approval workflow.** HOLD names the owner and reviewers to route to; recording an exception or approval is the release system's job.
- **Measure anything real.** The observer receipts here are signed fixtures, not records from a deployed file-system observer.
- **Find sessions on its own.** Without `--required-sessions`, coverage is only as complete as the APE evidence's `sessionsLogs[]`.

All names (example-org, example-ide, example-coding-agent, example-llm) are placeholders, and all keys are AMEP's deterministic **test** keys. These are worked examples, not conformance vectors.
