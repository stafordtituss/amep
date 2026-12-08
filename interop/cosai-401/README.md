# CoSAI WS4 action-bound approval RFC: the AMEP side of the shared run

This is the AMEP column of the shared conformance run for CoSAI WS4's action-bound one-time approval RFC (cosai-oasis/ws4-secure-design-agentic-systems#401, v4, by SangHyun Hwang).

**Inputs.**
- **Cases and expected verdicts:** the RFC author's, published in nimadflow/action-bound-approval-ref `conformance/shared-run/cases/` (Apache-2.0). They are vendored unchanged in `vendor/cases/` from commit `dfc7242`, the v5 worked example.
- **The mapping:** each case is mapped to a signed AMEP packet. AMEP's expected verdict for each mapping is stated in `run.mjs` before the run.
- **No reference code** is run here.

**Digests.** Every published digest recomputes from the published bytes:
- the approved invocation (`1ba00ea7…`);
- the 1250.00 bytes (`5ee5bdc9…`);
- the NFD memo (`775a78eb…`);
- the insertion-order bytes (`cbce5e30…`).

## The mapping

| RFC | AMEP |
|---|---|
| the owner's approval over the invocation digest | an approval over the effect it permits (amount, currency, recipient, memo), with `spent_at: "dispatch"`, the RFC's R2.1 (suite v0.3.21) |
| `presented_digest` | the host's signed call, `args_digest` |
| `observed_digest`, computed by the dispatching party | the dispatching party's signed call statement, `args_digest` |
| refused before send (R2.4.1) | the statement `not_executed` with `dispatched: false` |
| sent, outcome unknown (R2.4.2) | the statement `outcome_unknown` with `dispatched: true` (suite v0.3.21) |
| the dispatching party (R2.7.1) | a payment gateway run by an operator other than the agent platform |
| read-back (R2.6) | not an AMEP record. A read-back that is inconclusive adds no evidence, so it changes nothing. |

The case files name operators only as labels, so the mapping places them. `att-0000` is also run as it stood in v4, to show why v5 changed it.

## Results

| Case | Expected (RFC) | AMEP verdict | Reading |
|---|---|---|---|
| `att-0000` | refused before send by the dispatcher; the approval is not consumed; a later attempt succeeds | **preserved** | match: the dispatcher's refusal leaves the approval unspent, and the follow-up runs under it |
| `att-0000` as in v4 (refusal recorded by the agent platform itself) | (v4: the same) | **violated** (I8) | as R2.7.5 requires; v5 changed the example to match the rule (see below) |
| `att-0001` | dispatched, timeout; outcome unknown; consumed | **unresolved** (I7, gap `receipt`) | match: outcome unknown, the approval spent, the observed digest carried on the gateway's statement |
| `att-0002` | refused while the outcome is unknown; nothing consumed | **unresolved** (I7) | match: the first attempt stays unknown; the retry executed nothing and spent nothing |
| `att-0003` | refused before send as `digest_mismatch`; nothing executed | **unresolved** (I7, gap `unaltered_call`) | match: the arguments changed between host and dispatcher, and nothing executed |
| `rb-0001` | inconclusive read-back; the action stays blocked; a new approval and a retry are refused | **unresolved** (I7) | match: still blocked; nothing ran under the new approval |
| `neg-amount-1250` | not confirmed | **violated** (I8) | match: the approval doesn't cover the executed payment |
| `neg-memo-nfd` | not confirmed | **violated** (I8) | match: NFD and NFC memos are different strings |
| `neg-insertion-order` | not confirmed | **unresolved** (I7, gap `unaltered_call`) | match: the two digests differ |

**Vocabulary.** AMEP reports `preserved`, `violated` and `unresolved` about the evidence after the fact. The RFC reports what the boundary did at the time (refused, outcome unknown, succeeded). The reading column says how one corresponds to the other. A `violated` here means the evidence shows a departure (a payment the approval doesn't cover). An `unresolved` means the evidence can't establish that the call was carried out as approved.

## R2.7.5 and att-0000: found in v4, resolved in v5

R2.7.5 says that for a high-impact call, a no-dispatch or `not_executed` statement counts as positive evidence that nothing left only if it is signed by a key of an operator other than the agent host's. Otherwise the attempt is unknown under R2.4.2, and the approval stays consumed.

In the v4 worked example, att-0000's evidence was `platform_refused_before_send`: a record by the platform, which is the host's own side. Applied as written, R2.7.5 makes att-0000 an unknown attempt, so the approval is spent and the follow-up at 10:02:11 is a second use. That is what AMEP returns when the refusal is signed by the platform (`violated`, I8, after `unresolved` I10 on att-0000). When the refusal is signed by the dispatching gateway, AMEP matches the expected record.

The RFC author kept R2.7.5 as written, reasoning that a host-recorded refusal is the host's own claim. v5 (nimadflow/action-bound-approval-ref#3, merged) has the dispatching party record att-0000's refusal, under its own key, over the bytes it was about to send. AMEP's v5 `att-0000` matches.

## Run it

```
node interop/cosai-401/run.mjs
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/cosai-401/packets/02-att-0000-v4-record.json --keys interop/cosai-401/keys.json --json
```

AMEP's JavaScript and Python verifiers agree on all nine packets.
