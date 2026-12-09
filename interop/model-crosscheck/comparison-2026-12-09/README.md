# AMEP's blind results compared with the agent-action-model runs (9 December 2026)

This is the second half of the two-author cross-check with Matthew Fuchs's Lean model of agent actions ([mattdfuchs/agent-action-model](https://github.com/mattdfuchs/agent-action-model), tag [`amep-runs-2026-12-09`](https://github.com/mattdfuchs/agent-action-model/tree/amep-runs-2026-12-09), commit 2bcf34b, `vectors/runs/`). AMEP's side, [`../blind-2026-12-09/`](../blind-2026-12-09/), was committed first (120f2aa), before the model's `expect` and `model` members, its notes or stafordtituss/agent-identity#1 were read.

**What is compared, for each of the 118 runs:**
- the blind results (Python and JavaScript reference verifiers at `main` d426aec, suite v0.3.28): each invocation's outcome, invariant, blame and gaps;
- the run's `expect` (AMEP 0.3.9's verdict, as the model's author wrote it);
- the run's `model.amep`, his record of AMEP 0.3.9's verdict per call, parsed into outcome and invariant. It doesn't record blame or gaps, so those are checked against his prose (`model.why`, `model.disagreement`), not field by field;
- `model.decides` and `model.disagreement`: the model's own decision, where it differs from AMEP.

`comparison.json` has every run: AMEP's per-call results, the model's per-call record, whether they agree, and the disagreement class.

## Agreement

| Check | Agree |
|---|---|
| Overall verdict against `expect` (outcome and invariant) | 118 of 118 |
| Per call against `model.amep` (outcome and invariant) | 375 of 375 invocations, in 118 of 118 runs |
| Calls the model records as "not in the packet (refused, not recorded)" | 7 of 7 have no AMEP result, as expected |
| Python against JavaScript, every field | 118 of 118 runs (as in the blind run) |
| `check-suite` per group, both verifiers | 118 of 118 (see the packaging note on two groups) |
| The 0.3.7 and 0.3.8 verdicts recorded in `model.amep` for the five Acme-revocation runs | 5 of 5, rerun at tags `v0.3.7` and `v0.3.8` |

Blame and gaps are consistent with the model's prose in every run: each `unresolved` (I10) carries need `independent_observer` (22 calls). Where the call was refused and recorded only by Acme's gateway, the `--tool-confirms` variant is `preserved`. In the `in-house` runs, the call's only receipt is from Acme's own ATS, or the mail provider's receipt differs from the emailer's. Each `unresolved` (I6) carries need `ordering` on `d-1` (15 calls): basis `default`, bound 10 s, margin 0 across separate operators, and basis `declared`, bound 1 s, with the declared skews. `violated` (I1) is blamed on the delegator (20 calls), and `violated` (I2) and (I6) on the agent (19 and 15 calls).

## Disagreements

There is no disagreement between AMEP's results and the model's record of AMEP. The 41 runs the model marks with `model.disagreement` are where the **model's own decision** differs from AMEP's. All 41 are class (a), a difference by design. None is class (b), an encoding or packet issue that changes a verdict, or class (c), a candidate AMEP bug. Three runs fall in two classes.

| Class (a) reason | Runs | What differs |
|---|---|---|
| Who may sign a delegation (his stricter signer rule) | 8: `d1-signed-by-acme-issuer` and `d1-signed-by-issuer-1`, each `--no-pep`, `--model-pep--recorded`, `--model-pep--recorded--tool-confirms`, `--amep039-pep--recorded` | The model admits a d-1 signer only if the key resolves to m-1's holder or root principal (strict X15 under X13). AMEP 0.3.9 §5.5 rule 1 admits the root issuer, and skips a key with no controller. He lists this as a recorded disagreement. |
| A recorded refusal is still judged on authority | 16: `caller-not-delegate`, `d1-signed-by-b`, `h-revokes-d1` and `h-revokes-d1-with-views`, each `--{model,amep039}-pep--recorded` with and without `--tool-confirms` | AMEP checks a call's chain (§10.2 steps 5 and 6) before its call statements (step 9a), and a deny never replaces a `violated` result (§10.3). So the refused attempt is `violated`, even when the tool's operator confirms `not_executed`. The model treats a refused call as not having happened. |
| The gate's own record of a refusal isn't independent | 9: `swapped-interview`, `swapped-interviewer` and `swapped-slot`, each `--{model,amep039}-pep--recorded`; `d1-signed-by-acme-issuer--model-pep--recorded`; `d1-signed-by-issuer-1--model-pep--recorded`; `acme-revokes-d1--model-pep--recorded` | A refused `write_shared` or `external_send` call, recorded only by Acme's gateway, is `unresolved` (I10) under §5.14 rule 5 and §10.3. The `--tool-confirms` variants are `preserved`. |
| A swap that changes only an argument | 4: `swapped-interviewer` and `swapped-slot`, each `--no-pep` and `--no-pep--no-facts` | No AMEP claim constrains argument values. `args_digest` binds only what was sent against what was received. The model refuses both on the act's goal. The swaps that change the resource (`swapped-calendar`, `swapped-interview`) are `violated` (I2) in both. |
| No declared skews across operators | 5: `revoked-in-flight-separate-operators`, every variant | With no `clock_skew` declared, the 5 s default bound per operator (§5.12.2) leaves the revocation and the booking unordered: `unresolved` (I6). |
| Standing to revoke | 2: `acme-revokes-d1--model-pep--recorded`, with and without `--tool-confirms` | The model's PEP honours any revocation. AMEP 0.3.9 §5.12.5 sets aside Acme's revocation, which has no standing over d-1. At 0.3.7 and 0.3.8 the refused i-4 was charged (`violated` I6). |

The second reason is the one most worth discussing. When a gate does its job, refusing and recording the call, AMEP's verdict is still `violated`, blamed on the agent. That reports the attempt. The verifiers follow the specification's order exactly, so a change would be to the specification, not a bug fix.

## Packaging notes (no verdict affected)

- **Missing folders:** `in-house/` and `separate-operators/` have no `positive/` folder. So `check-suite <group>`, as the runs README gives it, stops with "no such file or directory" in both verifiers. With an empty `positive/` added, they agree 6 of 6 and 5 of 5.
- **No `args_digest`:** none of the four argument-swap packets carries one, and the two `--no-facts` packets are identical to `d1-signed-by-h--no-pep`, as the model's note says. Adding an `args_digest` wouldn't change the verdict, because the host and the tool agree on the swapped arguments.

## The claims in Matthew Fuchs's corrected email

- **The core suite: 96 vectors decoded and agreeing (154 in scope, 165 partly, 177 out of 496), plus 7 of 7 in scope from the delegation-continuity folder.**
  - What was checked: `vectors/scope.tsv` at the tag sorts all 496 core vectors 154 / 165 / 177 and marks 96 as run. `vectors/scope-dc.tsv` sorts the folder's 23 as 7 / 11 / 5. The expected outcome and invariant it lists for each of those 103 vectors match the vector files at AMEP `v0.3.9`.
  - Not rerun here: the Lean decoder (`lake exe amep-vectors`), because no Lean toolchain was available.
  - One wording point in the model's README: one passage says "92 at v0.3.9" while its own itemised list, and every other figure, gives 96.
- **Python and JavaScript agree on every invocation of every run at 0.3.7, 0.3.8 and 0.3.9, differing only where 0.3.9 added standing to revoke:** confirmed. Both verifiers were rerun at tags `v0.3.7`, `v0.3.8` and `v0.3.9`:
  - **Python against JavaScript:** they agree on every field of all 118 runs at each tag.
  - **Verdicts between releases:** they differ only on the five `acme-revokes-d1` runs, exactly as `model.amep` records.
  - **Gap detail:** below the verdict, 0.3.7's `ordering` gaps on the 15 `unresolved` (I6) runs carry only `need` and `ref`. 0.3.8 added the bound, its basis and the margin.

## Differences between 0.3.9 and this run (suite v0.3.28)

None on these runs. The 118 results at `main` d426aec are identical to those at tag `v0.3.9`, in both verifiers, on every field, blame and gaps included.

- **What was released after 0.3.9:** nothing. Suite versions v0.3.10 to v0.3.28 are on `main`, unreleased, and the packages still report 0.3.9.
- **The vectors behind his figures:** none of the 103 vector files changed between `v0.3.9` and `main`. The core `keys.json` only gained keys. So his figures should carry over to the current suite. That hasn't been rerun in Lean.

## Reproduce

```
# per call, at any AMEP checkout: blind_run.py in ../blind-2026-12-09/, on the runs folder at the tag
git -C <amep> checkout v0.3.9    # or v0.3.7, v0.3.8, main
python3 -I ../blind-2026-12-09/blind_run.py <agent-action-model>/vectors/runs <out> <amep>
```

`comparison.json` was built from `../blind-2026-12-09/amep-blind-results.json`, the runs' `expect` and `model` members at the tag, and the same per-call run at `v0.3.7`, `v0.3.8` and `v0.3.9`.
