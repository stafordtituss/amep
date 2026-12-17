# APE release gate: reference code and fixtures

This folder is the code behind the AMEP integration in JFrog's Agentic Process Evidence repository, `integrations/amep/` in [jfrog/agentic-process-evidence](https://github.com/jfrog/agentic-process-evidence). The upstream folder holds the docs and small standalone examples (the verdict statement, and one example per gate policy). The reference gate, the generator, the generated fixtures and the full worked use case live here.

The verdict statement is an in-toto statement with predicate type `https://github.com/stafordtituss/amep/verdict/v0.3`, on the same subject as the APE process evidence. The gate reads the APE process evidence and one AMEP verdict per session on the same commit. It refuses a verdict about another subject, re-checks each verdict with the AMEP reference verifier, and refuses unless **every session the APE evidence declares is assessed exactly once**. Then it applies the receiver's policy to the worst of the sessions' verdicts: `preserved` passes, `violated` is rejected, `unresolved` is held for the APE owner and reviewers.

Version used: `amep-protocol` 0.3.9, AMEP 0.3 packets.

## Files

| File | What it is |
|---|---|
| [`gate.py`](gate.py) | The reference release gate: PASS (0), REJECT (1), HOLD (2), REFUSE (3) |
| [`generate.py`](generate.py) | Builds every fixture and statement with this repository's Python verifier and deterministic test keys; `--check` compares with the committed files |
| [`check.py`](check.py) | Runs all checks against [`expected.json`](expected.json); runs in CI |
| [`expected.json`](expected.json) | The verifier version, and the expected verdict and gate decision per case |
| [`fixtures/`](fixtures/) | Key set, verifier key, the owner's delegation scope; per case the APE session log and process evidence, observer receipts, AMEP packet and signed verdict. `two-sessions/` and `two-clean/` are processes with two sessions (one packet and verdict per `session-N/`), and `two-clean/required-sessions*.json` are orchestrator lists for the coverage check. `repeated-digest/` and `undigested-session/` are APE evidence with a session list the gate must refuse |
| [`statements/`](statements/) | The decoded verdict statements, one per case or session |
| [`use-case.md`](use-case.md) | The full `npm run format` story, from the delegation through to each gate decision |
| [`conversion.md`](conversion.md) | How an APE session log becomes an AMEP packet |

## Run

From the repository root, with Python 3.10+ (`cryptography`) and Node.js:

```sh
python3 -I interop/jfrog-ape/release-gate/check.py
```

It checks that the generator is deterministic and reproduces every committed file byte for byte, that the Python and JavaScript reference verifiers both give the expected verdicts, and that the gate gives the expected decision in every case: PASS, REJECT and HOLD, REFUSE for a verdict about another commit, and the multi-session cases below.

To run the gate on one case:

```sh
cd interop/jfrog-ape/release-gate/fixtures
PYTHONPATH=../../../../packages/python/src python3 ../gate.py \
  --ape-evidence violated/ape-process-evidence.json --amep-verdict violated/amep-verdict.dsse.json \
  --verifier-keys verifier-key.json --packet violated/amep-packet.json --keys keys.json
```

With `amep-protocol` 0.3.9 installed from PyPI, `PYTHONPATH` isn't needed.

A process with several sessions needs one `--amep-verdict` and `--packet` pair per session, in the same order:

```sh
PYTHONPATH=../../../../packages/python/src python3 ../gate.py \
  --ape-evidence two-sessions/ape-process-evidence.json --verifier-keys verifier-key.json --keys keys.json \
  --amep-verdict two-sessions/session-1/amep-verdict.dsse.json --packet two-sessions/session-1/amep-packet.json \
  --amep-verdict two-sessions/session-2/amep-verdict.dsse.json --packet two-sessions/session-2/amep-packet.json
```

## Session coverage

A clean verdict on one session says nothing about another session of the same process. So the gate refuses unless every session log in the APE evidence's `sessionsLogs[]` has exactly one assessment. Leave out session 2 of `two-sessions` (whose formatter rewrote `config/prod/limits.yaml`) and the gate refuses instead of passing. It also refuses the same session given twice, a verdict for a session the evidence doesn't declare, and a list it can't count: an entry with no sha256 digest (`undigested-session`) or two entries with the same digest (`repeated-digest`).

The session list comes from the APE evidence, so a session the evidence leaves out isn't detected. For that, pass `--required-sessions` with the orchestrator's list of the sessions this release needs (JSON `{"commit": ..., "sessions": [sessionId, ...]}`). The gate's operator must take this list from the orchestration system they trust, not from the agent's side. Every listed session must be declared and assessed, or the gate refuses (`two-clean-required-session-missing`).

## What this gate doesn't do

- **Undo anything.** A gate decides whether an artifact is promoted. It can't reverse a write, a deletion or a data leak that already happened during the session.
- **Run an approval workflow.** HOLD names the owner and reviewers to route to, but it doesn't open a review or notify anyone; recording an exception or approval is the release system's job.
- **Check APE signatures.** The APE evidence here is unsigned, as in APE's own examples, and the gate validates no APE signature. Its session list is only as trustworthy as the way that record reached the gate.
- **Cache decisions.** A release system that stores a PASS and reuses it should bind it to the policy version and the verifier key that produced it; this gate records neither.
- **Measure anything real.** The observer receipts here are signed fixtures, not records from a deployed file-system observer.
- **Find sessions on its own.** Without `--required-sessions`, coverage is only as complete as the APE evidence's `sessionsLogs[]`.

All names (example-org, example-ide, example-coding-agent, example-llm) are placeholders, and all keys are AMEP's deterministic **test** keys. These are worked examples, not conformance vectors.
