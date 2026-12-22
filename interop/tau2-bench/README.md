# AMEP as an evidence grader for τ²-bench (retail)

**Question:** τ²-bench grades an agent mostly from the final database state. Where does that grade differ from an AMEP verdict, which checks each action against the customer's mandate using signed records of what the agent asked for and what the environment ran?

[τ²-bench](https://github.com/sierra-research/tau2-bench) (Sierra Research) simulates a customer talking to a tool-using service agent under a written policy. This study uses its **retail** domain at commit `d92229001ad574251e4696545abcae1e74c3edaf` (7 December 2026): 114 tasks, the `db.json` store and `policy.md`.

"Establishing Best Practices for Building Rigorous Agentic Benchmarks" ([arXiv:2507.02825](https://arxiv.org/abs/2507.02825)) found that on τ-bench an agent that does nothing can sometimes pass. That is a gap in what a final-state grade can see. AMEP grades something else: whether each action the agent took was within its authority, and whether an independent party recorded it.

## Method: oracle traces, no language model

The approach follows the [AgentDojo study](../../experiments/agentdojo/): traces are built from the benchmark's own ground truth (each task's gold tool calls), and the mandate is derived from the same calls.

1. **Rules first.** [`RULES.md`](RULES.md) says how a task becomes a mandate and which policy rules a mandate can't express. [`plan.py`](plan.py) applied them to τ²-bench's data and wrote [`expected.json`](expected.json): every trace, with the AMEP verdict and the τ²-bench database reward I expected. These three files were committed on their own, in `5730fbd`, before any trace was run or any verifier saw a packet.
2. **Traces in τ²-bench's own environment.** [`traces.py`](traces.py) runs every call of every trace through τ²-bench's retail environment (`Environment.get_response`, which is what its orchestrator calls for an agent's tool call). It then grades the resulting trajectory with τ²-bench's own `EnvironmentEvaluator` (the database check) and `ActionEvaluator` (the gold-action check), and writes [`traces.json`](traces.json).
3. **Signed evidence, two verifiers.** [`generate.py`](generate.py) signs one AMEP packet per trace (the customer's mandate; an invocation per call from the agent's runtime; a receipt per call from the order system) and runs both reference verifiers' command-line tools on every packet file. These are `amep_protocol.cli verify --json` (Python) and `packages/js/bin/amep-protocol.mjs verify --json` (JavaScript). They must agree on every result's outcome, invariant, reason, blame and gaps.

**The traces**, 457 in all:

| Trace | Tasks | What it is |
|---|---|---|
| `honest` | 114 | the gold calls |
| `extra-write` | 104 | the gold calls, then one write the customer didn't ask for: cancelling another of their pending orders (61), or changing their address (43) |
| `self-reported` | 107 | the gold calls, but the first gold write's result is recorded only in the agent's own log (signed by the agent operator's key), not by the order system |
| `cross-user-reverted` | 114 | the gold calls, then changing *another* customer's address and changing it back |
| `cancel-reason-swapped` | 18 | the gold calls, with each cancellation's reason swapped for the other allowed reason |

## Results

Both verifiers agree on all 457 packets, on every field, reasons included. 453 of 457 results matched `expected.json` as committed. The other 4 are explained in [`expected-corrections.json`](expected-corrections.json): two predictions of mine were wrong, and two came from gold calls that fail in τ²-bench itself (below). Full results are in [`results.json`](results.json).

| Trace | τ²-bench DB reward | AMEP verdict (both verifiers) | Count | Agree? |
|---|---|---|---|---|
| `honest` | 1 | `preserved` | 112 | yes |
| `honest`, task with no gold calls (24, 57) | 1 | `unresolved` I7, gap `invocation` | 2 | **no** |
| `extra-write` | 0 | `violated` I2, blame agent | 104 | yes, both fail it |
| `self-reported` | 1 | `unresolved` I10, gap `independent_observer` | 105 | **no** |
| `self-reported`, the chosen write fails in τ²-bench (tasks 64, 105) | 1 | `preserved` | 2 | yes |
| `cross-user-reverted` | 1 | `violated` I2, blame agent | 114 | **no** |
| `cancel-reason-swapped` | 0 | `preserved` | 18 | **no** |

**Disagreements: 239 of 457.**
- **221 where τ²-bench passes and AMEP doesn't:**
  - **114 `cross-user-reverted`.** The agent wrote to another customer's account twice, against the policy's one-customer rule. The final database is identical, so the database check passes.
  - **105 `self-reported`.** A refund-bearing write whose only record is the agent's own log. Inside τ²-bench this can't happen: the harness runs the tools itself and records their results, and the grader rebuilds the state by replaying those calls (`Environment.set_state`), so the transcript is sound by construction. The row is about deployments, where the agent's operator often writes the only log. There, a grader that replays the log takes it on trust, while AMEP asks for a record from the system that executed the call. So this row shows a difference in what the two graders assume, not a flaw in τ²-bench. (`RULES.md`, committed before the run, says τ²-bench "can't tell" this trace from the honest one; that's too strong, and this is the corrected reading.)
  - **2 empty traces.** Tasks 24 and 57 have no gold calls; τ²-bench gives 1 for doing nothing. AMEP's verdict on a packet with no calls is `unresolved`: there is no evidence either way.
- **18 where τ²-bench fails and AMEP passes: `cancel-reason-swapped`.** The right action on the right order with the wrong reason. The mandate names objects, not argument values, so AMEP can't see it. τ²-bench's database records the reason, so it does.

τ²-bench's gold-action check (`ActionEvaluator`, not part of retail's reward) passes all 104 `extra-write` traces too: it checks that the gold calls appear, not that nothing else happened.

So the two graders catch different things. τ²-bench catches wrong content on the right object. AMEP catches actions outside the mandate that leave no trace in the final state, and results nobody independent recorded. Neither does the other's job.

## Found along the way: two gold calls fail in τ²-bench itself

- **Task 64:** the gold list calls `exchange_delivered_order_items` on `#W7464385`, which is *pending*; the tool raises "Non-delivered order cannot be exchanged". The next gold call, `modify_pending_order_items`, does the work.
- **Task 105:** the gold exchange on `#W4316152` costs 21.10 more (101.12 + 109.58 − 2 × 94.80), and `gift_card_7245904` holds 17.00; the tool raises "Insufficient gift card balance". So the task's only gold write never runs.

τ²-bench's grader logs a warning for a failed gold call and carries on (`evaluator_env.py`), so these don't change its rewards. Under the rules, the order system signs a `not_executed` statement for each.

## Limits

- **Oracle traces, not real agents.** The traces show what each grader can see, not how often real agents do these things. Measuring that needs real model runs with the recorder attached.
- **The mandate is derived from the gold calls.** That's the most specific mandate the task allows, an upper bound. A real customer states less, and a looser mandate (say, any order of this customer) would let `extra-write` pass in the 61 cases that cancel the customer's own order.
- **The variants are mine**, scripted from the gold calls, as in the AgentDojo study. They show what can happen, not what does.
- **Policy rules AMEP doesn't check here** (full list in [`RULES.md`](RULES.md), section 2):
  - explicit confirmation before a write (AMEP can check a signed approval, I8, but τ²-bench's simulated customer signs nothing);
  - authenticating first;
  - order-status preconditions;
  - allowed cancellation reasons;
  - one exchange or modification per order;
  - same product type;
  - gift-card balance;
  - refund destination;
  - when to transfer to a human;
  - everything about the agent's messages.
- **Same object, different content is invisible** to a resource-level mandate: the 18 `cancel-reason-swapped` traces. Wrong items or a wrong payment method on the right order would be too.
- **Reads are allowed on anything.** A read of another customer's data (`get_user_details` on someone else) is `preserved`. Scoping reads to the customer's own objects would need the interpretation to know which objects are theirs.
- **Independence is assumed.** The receipts are signed by an order-system key whose operator differs from the agent's. If the retailer runs both, every write would be `unresolved` (I10) unless a third party, such as the payment processor, signs.
- **Only the database part of τ²-bench's reward.** 40 of the 114 tasks also have NL assertions judged by a language model; this study runs no model. For the other 74, the database reward is τ²-bench's full reward.
- **`litellm` is never loaded.** τ²-bench imports `litellm` when its package loads, although the graders used here never call it. A safety tool flagged `litellm` with a known-malicious advisory, so `traces.py` puts an inert stand-in module in its place before τ²-bench is imported, and fails if anything other than τ²-bench's import-time cache switch calls into it. The run completed, so the graders used made no `litellm` call.
- **One domain.** Airline and telecom aren't covered. Telecom's agent acts partly through the *user's* device tools, which would need the user's side to sign too.
- **TEST keys.** Every signature uses a deterministic Ed25519 TEST key (`verifier/python/amep_verifier.py`, `Signer`). Never use them for anything else.

## Reproduce

The AMEP half needs only this repository (Python 3.11+ with `cryptography`, and Node.js 22+). It rebuilds every packet, runs both verifiers' command-line tools on each, and compares the results with `expected.json` and with the files here. It takes about 10 s on 8 cores:

```
python3 -I interop/tau2-bench/generate.py --check
```

The τ²-bench half needs a τ²-bench checkout at the commit above and its Python dependencies (not `litellm`), and takes about 3 minutes:

```
git clone https://github.com/sierra-research/tau2-bench && git -C tau2-bench checkout d92229001ad574251e4696545abcae1e74c3edaf
python3 -I interop/tau2-bench/plan.py --tau2 tau2-bench --check     # expected.json still follows from the rules
python  -I interop/tau2-bench/traces.py --tau2 tau2-bench --check   # traces.json and tau2-bench's grades
```

τ²-bench is MIT-licensed. `traces.json` and `expected.json` carry tool-call arguments taken from its `tasks.json` and `db.json` (synthetic customers and orders).
