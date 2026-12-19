# APE release gate: reference code and fixtures

This folder is the code behind the AMEP integration in JFrog's Agentic Process Evidence repository, `integrations/amep/` in [jfrog/agentic-process-evidence](https://github.com/jfrog/agentic-process-evidence). The upstream folder holds the docs and small standalone examples (the verdict statement, and one example per gate policy). The reference gate, the generator, the generated fixtures and the full worked use case live here.

The verdict statement is an in-toto statement with predicate type `https://github.com/stafordtituss/amep/verdict/v0.3` whose subject is one **session log**, by the same `uri` and `digest.sha256` as its entry in the APE evidence's `sessionsLogs[]`. Its `predicate.mandate` names the owner's delegation scope it was judged against (`name`, `uri`, and the sha256 of the stored file). The scope isn't referenced from the APE evidence, so a session can be judged again when the scope changes. The gate reads the APE process evidence, the verdicts on its sessions and the scopes the receiver accepts. It refuses a verdict about a session the evidence doesn't declare, sets aside a verdict under a mandate the receiver doesn't accept, re-checks each remaining verdict with the AMEP reference verifier, and refuses unless **every session the APE evidence declares has exactly one verdict under an accepted mandate**. Then it applies the receiver's policy to the worst of the sessions' verdicts: `preserved` passes, `violated` is rejected, `unresolved` is held for the APE owner and reviewers.

Version used: `amep-protocol` 0.3.9, AMEP 0.3 packets.

## Files

| File | What it is |
|---|---|
| [`gate.py`](gate.py) | The reference release gate: PASS (0), REJECT (1), HOLD (2), REFUSE (3) |
| [`generate.py`](generate.py) | Builds every fixture and statement with this repository's Python verifier and deterministic test keys; `--check` compares with the committed files |
| [`check.py`](check.py) | Runs all checks against [`expected.json`](expected.json); runs in CI |
| [`expected.json`](expected.json) | The verifier version, and the expected verdict and gate decision per case |
| [`fixtures/`](fixtures/) | Key set, verifier key, the owner's delegation scope (`delegation-scope.json`) and a broader one (`delegation-scope-broad.json`); per case the APE session log and process evidence, observer receipts, AMEP packet and signed verdict. `two-sessions/` and `two-clean/` are processes with two sessions (one packet and verdict per `session-N/`), and `two-clean/required-sessions*.json` are orchestrator lists for the coverage check. `violated/broad-scope/` is the violated session judged against the broader scope, and `violated/mandate-mismatch/` a verdict that names one scope while its packet holds the other. `artifact/` is a clean session whose APE evidence also binds the release artifact by sha256, with the artifact in `artifact/release/` and a copy changed after the session in `artifact/tampered/`. `tampered-packet/` is the violated packet with one receipt taken out, next to the genuine violated verdict |
| [`statements/`](statements/) | The decoded verdict statements, one per case or session |
| [`use-case.md`](use-case.md) | The full `npm run format` story, from the delegation through to each gate decision |
| [`conversion.md`](conversion.md) | How an APE session log becomes an AMEP packet |
| [`run-it-yourself.md`](run-it-yourself.md) | For someone outside AMEP: clone at a pinned commit, run every case with one command, and report the result |

## Run

From the repository root, with Python 3.10+ (`cryptography`) and Node.js:

```sh
python3 -I interop/jfrog-ape/release-gate/check.py
```

It checks that the generator is deterministic and reproduces every committed file byte for byte, that the Python and JavaScript reference verifiers both give the expected verdicts, and that the gate gives the expected decision in every case: PASS, REJECT and HOLD, REFUSE for a verdict about another commit's session, and the mandate, multi-session and artifact cases below. [`run-it-yourself.md`](run-it-yourself.md) has the same run for someone outside AMEP, from a clean clone.

| Case | Gate | Exit |
|---|---|---|
| `preserved` | PASS | 0 |
| `violated` | REJECT (I2, `config/prod/limits.yaml`) | 1 |
| `unresolved` | HOLD (I7, no receipt for `npm run format`) | 2 |
| `wrong-subject` | REFUSE: the verdict is about another commit's session | 3 |
| `two-sessions-one-assessed` | REFUSE: session 2 has no verdict | 3 |
| `two-sessions-both-assessed` | REJECT (session 2) | 1 |
| `two-sessions-same-session-twice` | REFUSE | 3 |
| `two-clean-both-assessed` | PASS | 0 |
| `two-clean-required-sessions` | PASS | 0 |
| `two-clean-required-session-missing` | REFUSE: the orchestrator needs a session the APE evidence leaves out | 3 |
| `assessment-from-another-process` | REFUSE | 3 |
| `violated-other-mandate-only` | REJECT: no verdict under an accepted mandate | 1 |
| `violated-two-mandates-current-accepted` | REJECT | 1 |
| `violated-two-mandates-broad-accepted` | PASS | 0 |
| `violated-two-mandates-both-accepted` | REFUSE: two verdicts for one session | 3 |
| `mandate-digest-mismatch` | REFUSE | 3 |
| `artifact-digest-match` | PASS: the released file's sha256 is the APE subject | 0 |
| `artifact-digest-mismatch` | REFUSE: the file was changed after the session | 3 |
| `artifact-not-bound` | REFUSE: the APE evidence names only a commit | 3 |
| `ape-evidence-absent` | REFUSE: no APE process evidence at all | 3 |
| `tampered-packet` | REFUSE: the packet isn't the one the verdict commits to | 3 |

To run the gate on one case:

```sh
cd interop/jfrog-ape/release-gate/fixtures
PYTHONPATH=../../../../packages/python/src python3 ../gate.py \
  --ape-evidence violated/ape-process-evidence.json --amep-verdict violated/amep-verdict.dsse.json \
  --verifier-keys verifier-key.json --packet violated/amep-packet.json --keys keys.json \
  --accepted-mandate delegation-scope.json
```

`amep-protocol` 0.3.9 as published on PyPI predates the session-log subject and `predicate.mandate` (both are in this repository's `packages/python`, unreleased), so use this repository's sources with `PYTHONPATH` as above until the next release.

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

## The release artifact

APE's evidence subject is an in-toto DigestSet, and APE's spec says that for an artifact the subject is the artifact digest. So the field this gate binds is `subject[].digest.sha256` of the APE process evidence. Nothing new is added to either format. Pass the file being released with `--artifact` (or its digest with `--artifact-digest sha256:<hex>`), and the gate hashes it and requires that sha256 to be one of the APE subjects. In `artifact/`, the APE evidence has two subjects, the commit and `orders-service-1.4.2.js`, and the packet's `x-ape.processEvidence` digest ties the verdict to that evidence, so the chain runs from the file through the APE evidence to the signed verdict.

A mismatch is REFUSE (exit 3), naming both digests, and so is evidence that binds no sha256 at all (`artifact-not-bound`: the fixtures' other cases name only a commit). It is REFUSE, not REJECT, because it is the same question as `wrong-subject`. The evidence and verdict may be perfectly genuine, but they are about another file, so they say nothing about this release, good or bad. REJECT in this gate means the evidence is about this release and shows a departure, and a changed file isn't that. Without `--artifact` the gate doesn't look at the artifact's bytes, as before.

This only checks that the released file is the one the APE evidence names. Whether that file was really built from the commit is the build provenance's job (SLSA, for example), not this gate's.

## Missing or altered evidence

No `--ape-evidence` at all is REFUSE (`ape-evidence-absent`), the same as a session with no verdict: nothing declares which sessions the release needs, so a verdict on its own can't stand for them. Before, argparse exited 2 on the missing option, which reads as HOLD; now every usage error exits 3. A packet that doesn't hash to the digest the verdict commits to is refused before the verifier is re-run, naming both digests (`tampered-packet`: the receipt for `config/prod/limits.yaml` was taken out, and the AMEP verifier alone would now say `preserved`).

## What this gate doesn't do

- **Undo anything.** A gate decides whether an artifact is promoted. It can't reverse a write, a deletion or a data leak that already happened during the session.
- **Run an approval workflow.** HOLD names the owner and reviewers to route to; recording an exception or approval is the release system's job.
- **Measure anything real.** The observer receipts here are signed fixtures, not records from a deployed file-system observer.
- **Find sessions on its own.** Without `--required-sessions`, coverage is only as complete as the APE evidence's `sessionsLogs[]`.

All names (example-org, example-ide, example-coding-agent, example-llm) are placeholders, and all keys are AMEP's deterministic **test** keys. These are worked examples, not conformance vectors.
