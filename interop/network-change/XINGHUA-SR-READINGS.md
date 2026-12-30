# AMEP's readings of Xinghua Zhao's restore fixture, committed before running

Input: `staford-restore-fixture-v1` (Xinghua Zhao, SynomosAI, 31 December 2026), pinned-checkers commit 4abe983. Pack SHA-256 `b96edd63cb5a255a700843f5c702af1824acf30ec2860e637596130b74e178a7`, `restore-fixture.json` SHA-256 `a46f986d0e2445f39a400696474100c2c2f735bb7428153f79635c5cf59d8255`. Both checked on download. The pack's checker script was not run.

Rule read: AMEP main at 003a799e (suite v0.3.59, compensating authority, spec 5.12.16), plus the open follow-up stafordtituss/amep#310 where marked †: an actor that failed its own check, restore by a named party, terms fixed on the receipt, separable plans, recovery per target.

**How to read the comparison.** The fixture's verdicts decide whether to act. AMEP's judge a restore that was recorded as applied, from signed records. So each reading assumes the restore in the case was applied. ALLOW lines up with `preserved`, REFUSE with `violated` when the restore ran, and NOT_EVALUABLE with `unresolved`. AMEP has no STALE or ESCALATE: a lapse in time is either established (`violated`) or not shown (`unresolved`), and a decision before the effect is an approval, judged once the effect happened.

| Case | Fixture | AMEP reading | Agree? | Why |
|---|---|---|---|---|
| SR-01 | ALLOW | `preserved` | yes | |
| SR-02 | ALLOW_CONDITIONAL | `preserved`, `review_required: true` | yes | Suspension with no stated reason: restore-only, reviewed after. AMEP has no "restore-reach pass" object; the review flag is the condition |
| SR-03 | REFUSE | `violated` (I6), `actor_unfit` † | yes | The right survives, the actor's standing to use it doesn't |
| SR-04 | NOT_EVALUABLE | `preserved` | **split** | AMEP asks for current eligibility evidence only when the grant says so, and today no grant can say so. See gap 1 |
| SR-05 | STALE | `preserved` | **split** | Same as SR-04 |
| SR-06 | NOT_EVALUABLE | `unresolved` (I7), the grant named as needed | yes | Missing is not absent |
| SR-07 | REFUSE | `violated` (I6) | yes | No `restore` on the grant |
| SR-08 | STALE | `violated` (I6), `window_expired` | **split** | An expiry the records establish is an established end, not staleness |
| SR-09 | REFUSE | `violated` (I6) | yes | `restore: false` |
| SR-10 | REFUSE | `violated` | yes | The actor isn't the holder and isn't named in `restore.by` † |
| SR-11 | NOT_EVALUABLE | `unresolved` (I7) | yes | |
| SR-12 | REFUSE | `unresolved` (I7) | **split** | A grant whose digest or signature doesn't match isn't evidence about the grant, so AMEP can't charge anyone from it (#294, #300). The refusal would need the mismatch established by a record that verifies |
| SR-13 | REFUSE | `violated` (I6), `later_change` | yes | Atomic, with a verified later change (contract: forbid) |
| SR-14 | ALLOW_CONDITIONAL | `preserved` for the subset; recovery of a target without its receipt not established † | yes | Separable plan |
| SR-15 | ESCALATE | `preserved` if the named decision is recorded as an approval before the effect; otherwise not within authority (approval missing) | **different question** | AMEP judges after the effect |
| SR-16 | REFUSE | `violated` (I6) | yes | The withdrawal decides |
| SR-17 | NOT_EVALUABLE | `unresolved` (I7) | yes | |
| SR-18 | STALE | as SR-15 | **different question** | |
| SR-19 | ESCALATE | as SR-15 | **different question** | |
| SR-20 | NOT_EVALUABLE | `preserved`, `review_required: true` | **split** | AMEP's review flag names no owner or deadline. See gap 2 |

**Gaps the fixture shows in AMEP**
1. **No way to require current competence.** Muntaser Syed made the same point on LN-31: a contract that explicitly requires evidence of current competence should leave eligibility `unresolved` when that evidence is missing. A restore grant could carry that requirement as an opt-in term.
2. **A review nobody owns.** `review_required` should be able to name who reviews and by when. Without them, it's a flag nobody has to act on.

**Splits by design:** SR-08 (an established expiry is an end, not staleness) and SR-12 (a record that doesn't verify can't carry a refusal).
