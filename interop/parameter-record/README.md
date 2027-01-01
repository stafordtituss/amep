# A parameter record before a limit goes live (R)

Expected results first, for proposed suite v0.3.67 (renumbered at merge), spec 5.4.2. **Implemented in suite v0.3.67**: both reference packages now return the expected reading for all 29 cases. The spec text, the generator cases and the 29 vectors (`parameter-record--*`) are committed with this file, before either reference core changes. `expected.json` has every case with today's reading from the Python reference core and the expected one.

## The question

Ragul Olakkur Vijayakumar asked, building on Rachel M. Kimber's question about institutional competence (which led to spec 5.4.1): suppose an institution's own published rule requires a *parameter record* with named headings before a limit goes live. Say, its standing to set the limit, who reviewed it, the reasons (a comparison with at least one alternative, and who bears each error's cost), testing on its own past cases, the reviewer's workload and what the reviewer sees, and a revision date. Can AMEP check that each heading was completed, and completed before the limit took effect?

It can check presence, form, signature and timing. It never judges whether the answers are any good (spec 7.6). R02 fills every heading with "TBD" and reads `preserved`, on purpose.

## The proposal

- A policy rule may carry `record`: `required` headings, and optionally `order: "witnessed"`, `signers` (a heading must be carried by reviewers holding at least `min` of the roles the policy declares in `roles`), `results: true` (the `testing` heading binds carried `test_results` by id and digest), `revision: {owner?, lapse?}` (mirroring the restore review owner), and `min_review` (an ISO 8601 duration).
- The record travels in the reviews the mandate already cites (5.4.1): a review may carry `record`, `received_at`, `opened` and `fresh`.
- The limit took effect at the mandate's `nbf`, else its `issued_at`. A record signed after it is a breach. Under witnessed order, an independent time-stamp of the complete review must show it existed before then (the same shape as 5.10.5).
- Every breach is `violated` (I1), blamed on the issuer, never on the agent. Anything the evidence doesn't show is `unresolved` (I7), held until the end of the evaluation.

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| R01 | every heading completed in a review signed before the limit took effect | unresolved (I7) | preserved |
| R02 | every heading filled in with placeholder text, which AMEP doesn't judge | unresolved (I7) | preserved |
| R03 | the testing heading is empty | unresolved (I7) | violated (I1), issuer |
| R04 | the capacity heading is missing | unresolved (I7) | violated (I1), issuer |
| R05 | the headings are split over two reviews, both carried | unresolved (I7) | preserved |
| R06 | the mandate cites the review that carries the record, and the packet doesn't carry it | unresolved (I7) | unresolved (I7), `review` |
| R07 | the record is dated after the limit's nbf | unresolved (I7) | violated (I1), issuer |
| R08 | the record is dated after the mandate's issued_at, where the mandate states no nbf | unresolved (I7) | violated (I1), issuer |
| R09 | the only record is in a review by the person who set the limit | unresolved (I7) | violated (I1), issuer |
| R10 | witnessed order, sealed by an independent time-stamp before the limit took effect | unresolved (I7) | preserved |
| R11 | witnessed order, and nothing but the reviewer's own time | unresolved (I7) | unresolved (I7), `proof_of_existence`, `record_order` |
| R12 | witnessed order, sealed only by the agency's own time-stamping key | unresolved (I7) | unresolved (I7), `proof_of_existence`, `record_order` |
| R13 | witnessed order, and the only seal states no accuracy and its key declares none | unresolved (I7) | unresolved (I7), `proof_of_existence`, `accuracy_unknown` |
| R14 | knowledge carried by two eligibility reviewers, where two roles are needed | unresolved (I7) | violated (I1), issuer |
| R15 | knowledge carried by an eligibility and a legal reviewer | unresolved (I7) | preserved |
| R16 | the legal reviewer's review is cited but not carried | unresolved (I7) | unresolved (I7), `review` |
| R17 | the testing heading binds the results the packet carries | unresolved (I7) | preserved |
| R18 | the carried results don't match the digest the testing heading binds | unresolved (I7) | violated (I1), issuer |
| R19 | the testing heading binds results the packet doesn't carry | unresolved (I7) | unresolved (I7), `test_results` |
| R20 | the testing heading names no results, where the policy requires them | unresolved (I7) | violated (I1), issuer |
| R21 | the call comes after the record's review date, with no later revision | unresolved (I7) | unresolved (I7), `revision` |
| R22 | the call comes after the record's review date, where the policy says the limit lapses | unresolved (I7) | violated (I1), issuer |
| R23 | a later revision by the revision owner before the call | unresolved (I7) | preserved |
| R24 | a later revision by someone other than the revision owner, where the limit lapses | unresolved (I7) | violated (I1), issuer |
| R25 | reviewed for less than the policy's minimum review time | unresolved (I7) | violated (I1), issuer |
| R26 | reviewed for at least the policy's minimum review time | unresolved (I7) | preserved |
| R27 | witnessed review time that rests on the reviewer's own times | unresolved (I7) | unresolved (I7), `proof_of_existence`, `review_time` |
| R28 | witnessed review time, shown by a sealed opening and a beacon | unresolved (I7) | preserved |
| R29 | a record rule that requires no heading is malformed | unresolved (I7) | unresolved (I7), `issuance_policy`, `malformed` |

## What it doesn't do

It doesn't read a heading, the test results or the review date for sense. `received_at` without witnessed order is the reviewer's own word. A verifier of v0.3.51 or later that predates 5.4.2 reads a rule with `record` as malformed (`unresolved`), so it fails closed. One before v0.3.51 ignores the policy altogether.
