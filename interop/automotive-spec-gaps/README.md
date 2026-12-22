# Two spec-text gaps found by the automotive cases: expected results first

Running the in-car cases of `interop/automotive` (stafordtituss/amep#233) against both reference verifiers gave two results the specification text doesn't say. In both, the two verifiers already agree, and their answer is the safer one. So nothing here changes a verifier. The spec gets the text, and the suite gets vectors that pin it. This folder fixes the expected results before any spec text or vector is written. The cases are in `expected.json`, each with the verifiers' result today and what the spec text says today.

## A. A delegation that raises `per_effect` (automotive c3)

**The gap.** Section 7.1 rule 10 says a child never raises a parent's `per_call` or `per_period` for the same `unit` and `actions`. It doesn't mention `per_effect`. Read literally, a delegation may raise a per-effect cap, and only the parent's cap catches the payment later, at execution (I2, blamed on the agent).

**What both verifiers do.** They compare `per_effect` too, for the same `unit` and the same `actions`: `violated` (I1), blamed on the delegator, reason "per-effect limit raised for <unit>". That is the reading the rule means, since a child shouldn't be able to raise any cap.

**Proposed text.** Rule 10 lists `per_effect` beside `per_call`.

## B. A packet with no invocations (automotive e6, step 1)

**The gap.** Section 10.5 defines the packet verdict only from the results. A packet with no invocations has none, so the text reads as `preserved`. A car that syncs a withdrawal from the owner's phone, and makes no call, produces exactly that packet.

**What both verifiers do.** `unresolved` (I7), gap `{need: "invocation", ref: "-"}`, reason "empty packet". Its records still update carried state (Section 10.7): the withdrawal is carried in `approvals_withdrawn`, and a later call citing the approval is `violated` (I8).

**Proposed text.** Section 10.5 says so: a packet that records no call establishes nothing about any action, and missing evidence is never permission (P4). Its records still update carried state.
