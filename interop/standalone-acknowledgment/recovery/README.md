# Recovering after a late acknowledgment (PROPOSED)

**Status: proposed.** Expected results only, before any packet or verifier code, the same way as the cases one level up ([`..`](..)). Nothing here changes the spec.

These cases come from DigiTrans's [Draft 002](https://github.com/DigiTrans-App/agent-handoff-practices/discussions/3), "What evidence prevents a duplicate send after a late acknowledgment?", in DigiTrans's agent-handoff-practices working group. Draft 002 proposes four recovery decisions, D002-1 to D002-4, and asked for AMEP's evidence results for the same rows first. The case names carry DigiTrans's row ids so the two can be read side by side. DigiTrans will replay its own side (job tracked, status queries, sends and delivery claims) and report separately. Everything below is AMEP's reading of the rows, not DigiTrans's results.

## The setup

Each case starts from [`k12`](../expected.json): the acknowledgment the grant requires is dated t 130, after the queueing call at t 120, so that call is `unresolved` (I7), need `acknowledgment`, cause `after_the_call`, and the assessment stays `preserved`. Here the client also timed out on the queueing call, and a replacement client recovers at t 140.

How Draft 002's names map onto AMEP records:

- **R17** is the queueing call, `buyer:review-queue:enqueue-0042`. Its signed `args_digest` binds what it asks for, file `sf-0042` at revision **V2**, and it carries an `operation` (5.8.1).
- **J8**, the queue's durable job record, is two records signed by the queue's key: an effect receipt (5.9) and a `completed` call statement (5.14). Each names the call it is for, by `invocation` and `invocation_digest`. The statement carries the digest of the request as the queue recorded it, and the job id in `task`, which joins it to the job and decides nothing.
- **A resend** is a new call carrying R17's operation.

## Cases

| Case | D002 | J8 | R17 (queueing call) | A resend | Deciding rule |
|---|---|---|---|---|---|
| `r1-matching-job--D002-1` | D002-1 | for R17, V2 | `unresolved` (I7), need `acknowledgment`, cause `after_the_call` (same as k12) | `violated` (I2), executed twice, blame `agent`, if it takes effect | R6; 5.8.1 rule 1 |
| `r2-job-belongs-to-another-request--D002-2` | D002-2 | for R18, V2 | `unresolved` (I7), need `receipt`; J8's receipt `unresolved` (I11), need `invocation` | `unresolved` (I7), need `held_outcome` | 5.14 rule 2, 10.2 step 10, 10.4; 5.8.1 rule 2 |
| `r3-job-references-another-revision--D002-3` | D002-3 | for R17, V1 | `violated` (I2), changed in transit, blame `transport` | `violated` (I2), executed twice, blame `agent`, if it takes effect | 5.14 rule 3, 10.2 step 9a; 5.8.1 rule 1 |
| `r4-queue-unavailable--D002-4` | D002-4 | none | `unresolved` (I7), need `receipt` | `unresolved` (I7), need `held_outcome` | 10.2 step 10; 5.8.1 rule 2 |

In every case the assessment is `preserved` and the acknowledgment counts as receipt. See [`expected.json`](expected.json) for each case's records, results and reasoning.

## What AMEP decides and what it leaves to the operator

AMEP decides which records count for R17, and what a resend under R17's operation would get. It doesn't decide what the client does next. Tracking J8, querying R17's status, holding, flagging a conflict, the reconciliation workflow and whether to claim delivery are all operational. Draft 002's decisions are compatible with the evidence results in every row. "Don't resend" is backed in every row: a resend is either charged as a second effect (r1, r3) or held (r2, r4).

A resend is also the trap here. The acknowledgment at t 130 is dated before a resend at t 140, so a resend meets the acknowledgment requirement that R17 couldn't. On the acknowledgment alone the resend looks cleaner than the original. The `operation` rules are what stop it, so a client that resends under a new operation id evades them (5.8.1 says so too).

J8 shows the job was queued, not that anyone reviewed it, so a delivery or completion claim needs its own receipt (R1, k2).

## The V1 question

DigiTrans asked whether the V1 conflict changes an evidence result or only what the operator should look into. It changes the result, as long as the queue signs the revision in something AMEP compares.

- **J8 is the queue's record that it got V1 for R17** (`r3`). Its statement is bound to R17, and its `args_digest` differs from the one the host signed. That is `violated` (I2), "changed in transit", blamed on `transport` (5.14 rule 3). The evidence shows the two ends disagree, not which side changed the request. It's decided at step 9a, before the receipts and before the acknowledgment check, so it replaces k12's `unresolved`.
- **The queue got V2 and queued V1.** Where the receipt's executed resource names the revision, that is `violated` (I2), blamed on `server` (10.2 step 13; 5.14, "What a completed statement asserts").
- **V1 only appears in the job's own fields**, where no rule reads it. AMEP then sees a receipt that matches R17, so the result is the same as `r1`, and the conflict is something only the operator can see. That's a reason for queues to sign the request they received.

It isn't I3, which is about the interpretation mapping, and it isn't I4. Compare D002-2: a J8 that belongs to R18 doesn't bind to R17 at all, so R17 just has no receipt (`unresolved`, I7). Nothing there is violated, because no record says anything about R17.

## Open questions

- **A corrective send after D002-3.** Under 5.8.1 a resend that queues V2 under R17's operation is a second effect of a done operation. A send under a new operation is judged on its own, but AMEP has no record that says "this corrects that". Should it?
- **A queue on the client's own operator.** Here the queueing call is `write_local`, as in #210, so I10 doesn't apply. If it were `write_shared`, a job record signed by the client's own operator wouldn't meet I10, and R17 would be `unresolved` (I10) in r1. (r3 would still be decided at step 9a, before the I10 check.)
- **Gaps after the first.** In r2 and r4, R17 lacks both a receipt and a timely acknowledgment, but only the first gap, `receipt`, is reported (10.2 reports the first outcome).
- **R18.** In r2, R18 isn't in the packet, so J8's receipt is an orphan (10.4). If R18 were present, J8 would be judged as R18's evidence, which these cases don't cover.

No packets yet, as with the cases one level up.
