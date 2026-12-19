# ADR-0030 approvals after a crash: "consumed" cannot tell "not run" from "ran"

These are cases for [microsoft/agent-governance-toolkit#4617](https://github.com/microsoft/agent-governance-toolkit/issues/4617), reported by Salah Eddine Makboul (Call4Agents).

**The reported problem.**
- **Setup:** the reporter killed a worker at each step of an approval-gated payment, restarted it, and counted payments over 10 runs.
- **The record:** after a restart it shows `consumed` in two different situations: the payment never ran, or it ran and the outcome was lost.
- **Either reading fails:** "done" drops a payment (0 effects), and "ask again, yes" runs it twice (2 effects).

This folder turns those kill points into signed evidence packets with expected results. Any implementation of the fix can be checked against the same cases, and the reporter plans to run them against Call4Agents' own records.

**Synthetic data only.** This is not Microsoft's code or record format. Each record is the AMEP counterpart of an ADR-0030 step:

| ADR-0030 step | AMEP record | Signed by |
|---|---|---|
| the owner's "yes" | approval bound to the digest of the exact payment (spec 5.10), single use | the owner |
| consume, written before the tool | the host's invocation, citing the approval, with `operation: "op-pay-1"` (spec 5.8.1) | the agent host |
| the tool ran | the payment provider's receipt | the provider, an operator other than the host |
| the tool's account of the call | the provider's call statement, `completed` or `not_executed`, bound to the exact invocation by digest (spec 5.14) | the provider |

Every key names its operator and states a 1-second clock precision.

## Cases

| # | Kill point (the issue's table) | Evidence after restart | Expected |
|---|---|---|---|
| 1 | none (control) | consumed; the provider ran it and said so | **preserved**: ran once |
| 2 | after consume, before the tool | consumed; nothing else | **unresolved** (I7): unknown, never "done" |
| 3 | after the tool | consumed; nothing else (the outcome was lost) | **unresolved** (I7): the same packet as case 2, byte for byte |
| 4 | after consume, before the tool | consumed; the provider signs `not_executed` | **preserved**: not run, shown positively |
| 5 | after the tool | consumed; the provider's receipt and statement | **preserved**: ran once, shown |
| 6 | either, then "ask again, yes" | a second yes and a second attempt of the same operation while the first's outcome is unknown | **unresolved** (I7): the retry is held on the first attempt (`held_outcome: i-1`); a fresh approval doesn't clear the hold |
| 7 | after the tool, then "ask again, yes" | the first ran (receipt); a second yes runs it again | **violated** (I2): executed twice, the issue's 2 effects in 10/10 |
| 8 | after consume, before the tool, then "ask again, yes" | the provider showed the first never ran; the second yes runs it | **preserved**: the legitimate retry |
| 9 | after consume, before the tool, then retry under the same yes | `not_executed` for the first; the retry cites the first approval | **preserved** (see below) |
| 10 | after the tool, then retry under the same yes | the first ran; the retry cites the first approval and runs | **violated** (I2) |

**The point of cases 2 and 3.** They are the same bytes (`results.json` gives one digest for both). A record whose only write before the effect is "consumed", and whose outcome was lost, cannot be read as either "done" or "not run". The fix needs both of these:
1. an attempt identity on the consume write (here `operation`, plus the invocation's own id and digest);
2. an outcome record from the party that executed it, naming that attempt.

With both, cases 4, 5 and 8 are decidable, and case 6 holds instead of guessing.

**Two rules worth naming.**
- **Case 9: when an approval is spent.** These cases use AMEP's default: an approval is spent on execution, so a signed `not_executed` releases it and a retry may cite the same yes (spec 5.10). CoSAI WS4's action-bound approval RFC (cosai-oasis/ws4-secure-design-agentic-systems#401, v4 R2.1) spends it at dispatch instead, so a call that was sent and then shown not executed still needs a new yes. From suite v0.3.21 (stafordtituss/amep#120), an approval can state which rule it follows (`spent_at: "dispatch"`), and a call statement can say the call was never sent (`dispatched: false`). A verifier then checks either rule. ADR-0030 will have to pick one.
- **Case 10: which violation is reported.** Two rules apply: the operation took effect twice (I2), and the single-use approval was used twice (I8). AMEP reports "executed twice", because it checks that as soon as the receipts verify, so no hold can hide a second effect. Suite v0.3.21 states that order in the spec text.

## Runs by implementations

| Implementation | What was checked | Where |
|---|---|---|
| Call4Agents (Salah Eddine Makboul) | crash recovery checked against the amep#121 cases, at the record level (unsigned) | [salahmakboul/call4agents@4369010, bench/interop/amep_adr0030_2026-12-11](https://github.com/salahmakboul/call4agents/tree/4369010207195bf60336a6d3c64f78d38e7f0a65/bench/interop/amep_adr0030_2026-12-11) |

The wording and the mapping of these cases to Call4Agents' situations are the implementer's own. The run had 140 raw runs, published as JSONL.

**Case 6, the new-key variant.** Salah also observed what happens when a second yes arrives under a new key while the first outcome is still in doubt ([comment](https://github.com/microsoft/agent-governance-toolkit/issues/4617#issuecomment-7655698207)). With the opt-in `ordered=True`:
- **Held:** the second request is held, and the error names the first action's key.
- **Payments:** 1 after the tool and 0 after consume, in 20/20 runs each. Without the flag, 2.

As he reports, it still falls short of spec 5.8.1:
- it is opt-in;
- it links requests by run rather than by logical operation;
- the refusal is not written to the record;
- nothing is signed.

## Run it

```
node interop/agt-adr0030/run.mjs
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/agt-adr0030/packets/6-ask-again-while-the-outcome-is-unknown.json --keys interop/agt-adr0030/keys.json --json
```

Keys come from fixed seeds, so two runs produce byte-identical packets. They are test keys for this example only. AMEP's JavaScript and Python verifiers agree on all ten cases.
