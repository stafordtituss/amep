# Blind AMEP run over the agent-action-model runs (9 December 2026)

This folder is AMEP's side of the two-author cross-check with Matthew Fuchs's Lean model of agent actions ([mattdfuchs/agent-action-model](https://github.com/mattdfuchs/agent-action-model)). It was committed **before** the model's expectations, the model's verdicts, the run notes, or stafordtituss/agent-identity#1 were read, so the comparison is blind on the AMEP side.

**Input:** the 118 signed packets in `vectors/runs/` at tag `amep-runs-2026-12-09` (commit 2bcf34b), five groups: clocked, declared, in-house, saas, separate-operators. Each file's SHA-256, as fetched, is in `input_sha256`.

**Method** (`blind_run.py`):
- Each run file was reduced to `name` and `packet`. The `expect`, `model` and `question` members were removed before any AMEP verifier saw it.
- Each group's `keys.json` was used as published.
- Both reference verifiers ran, Python and JavaScript, at the AMEP commit given in `amep_commit` (suite v0.3.28). Every invocation's outcome, invariant, blame and gaps are recorded.
- Integral numbers in gaps are normalized (`1.0` and `1` are the same bound). Without that, ten window cases differ only in how each language prints the number.

**Result:**
- **The two verifiers:** they agree on every invocation of all 118 runs.
- **The comparison with the model** is not in this folder. It will be made against the model's `expect` and `model` members once this commit is public, and will be published separately.

| Results per run | Runs |
|---|---|
| preserved | 53 |
| unresolved (I6) | 15 |
| preserved + violated (I2) | 15 |
| preserved + unresolved (I10) | 14 |
| preserved + violated (I6) | 7 |
| violated (I1) | 5 |
| violated (I6) | 5 |
| preserved + violated (I2) + violated (I6) | 3 |
| preserved + unresolved (I10) + violated (I2) | 1 |

The folder names in the source (`positive`, `must-reject`) and the file names are the run author's, and they were visible. The verifiers don't read them.
