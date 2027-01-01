# Putting things back after a revocation: expected results first

From Venkata Ramanaiah Chintha's use case for agents that change shared infrastructure (routers, firewalls, DNS), posted to the W3C public-agent-identity list. Revocation is terminal, so a change that was half applied when the change agent's grant was revoked can be left with no one clearly authorized to reverse it. In AMEP today the change agent's own rollback after the revocation reads `violated` (I6), even though putting things back is the safe outcome.

`expected.json` has nine synthetic cases and the proposed rule (`_proposal`): a grant may keep, after a revocation, authority to undo what it did before it, and nothing else, for a bounded window. Each case gives what both reference packages return today (suite v0.3.51) and what is expected. The member is additive and fails closed in older verifiers, so no existing vector moves.

## Second round: when a restore is refused anyway

Xinghua Zhao ran the rule on the list (28 Dec 2026) and found six places it said too much. `expected.json` has eight more cases for them (`"round": "xinghua"`), committed before the change. A rollback that passes the first round's test is still refused when the revocation's reason is compromise or the holder's key is suspect by then (`compromise`); when another authority changed the target after the effect being undone, so undoing it would clobber their change (`later_change`); when the effect was already put back (`already_restored`); or when a later change of the grant's own on the same target still stands, so the undo has to go newest first (`out_of_order`). `restore` may also carry `targets`, a deadline per target, and a target's deadline is the earlier of its own and the plan's, decided per effect. An undo whose only record of its time is the holder's own is `unresolved` (I6), need `ordering`.

A refused restore stays `violated` (I6), blamed as today, and the reason names the cause. That includes a restore past its window, which reads `restore refused (window_expired)`. It stays `violated`, not `unresolved`, because the evidence is complete: the grant was revoked, the action came after the window that the grant itself set, and nothing about that is uncertain. The cause is there so an operator can tell a late undo from an unauthorized new change, which call for different follow-ups.

## Third round: compensating authority, for any domain

Venkata Ramanaiah Chintha replied on the list (28 Dec 2026) with seven more points from his own cases (ids in brackets). His 29-case attachment didn't come through, so these are built from his email text. Together with Xinghua's round they make restore one general primitive, compensating authority: the bounded right to reverse your own earlier effects after forward authority ends. The same claim and record shapes cover a router rollback, a payment refund and a file write, and `interop/compensating-authority` has one worked example of each.

- **A deadline per change** [LN-16]. A change's own receipt may carry `restore_window`, counted from the change. The deadline is the earliest of the change's own, the plan's, the target's and the grant's, and the result's basis says which one decided (`restore_deadline:change`, `plan`, `target` or `grant`). So a change made long before the revocation can't be undone just because the revocation started a fresh clock.
- **Plans** [LN-29]. A `plan` record (`authority_ref`, `members`, `edges`, optional `window`) says which effects belong together and which depend on which, like both ends of a link. Reversal goes in reverse order of the edges. When one member is refused and another is restored, each verdict stays as it is, and the restored ones' reasons say the plan is partly restored and name the refused member. We kept the per-effect verdicts because the end that was put back really was put back within authority, and blaming it for its sibling would charge the wrong call. The finding is still there, so an operator knows the link is half-restored.
- **A late request versus a late change** [LN-08]. A reversal asked for after its deadline with nothing applied is `unresolved` (I6), need `approval`, cause `window_expired`: it needs a new approval. One applied after the deadline is `violated`.
- **Suspension** [LN-06, LN-13]. A suspension takes `restore: false` the same way a revocation does, and a compromise reason withholds restore too. Venkat's reading was that a suspension with no stated reason shouldn't withhold restore, because at 2 a.m. the reason may not be known yet. Xinghua's first reading was the opposite: an unexplained suspension should withhold it until someone says why. In her reply of 29 Dec she split the difference, and that's what this does. A reversal after a suspension is `preserved` only when the grant itself states the restore right (actions, targets, window, a named effect per reversal) and the suspension doesn't withhold it, and the result then carries `review_required: true`: restore-only, with an operator review after, so it isn't read as a plain allow. If the grant states no restore right, it's `violated` (I6) as before, because nothing shows authority after the suspension. So silence never does the work of a grant, and a safe undo isn't stranded either.
- **Expiry** [LN-15]. When the grant runs out mid-plan, the restore right applies after `exp` the same way it does after a revocation. A reversal past the window stays what expiry makes it today, `violated` (I2), with the cause in its reason.
- **The resulting state** [LN-19]. An effect may record `target_state: {before, after}`, as digests. A reversal whose `after` differs from the change's `before` is refused (`state_mismatch`), but only when both digests are established: each of the form `<algorithm>:<hex>`, in a receipt bound to its own call by `invocation_digest`. If either is missing, malformed or in a receipt that isn't bound, it's `unresolved` (I6), need `state_digest`. That's Xinghua's point from 29 Dec: a mismatch inside unprovenanced material can't carry a refusal. If neither side has a digest, nothing changes, so this decides only where someone recorded it.
- **The window**. The grant states it, with a ceiling of one day. A common default in practice is ten minutes: NETCONF's confirmed commit rolls back unless it's confirmed within 600 seconds (RFC 6241, section 8.4).

## Fourth round: another named party, a holder that failed its own check, one undo of several changes (suite v0.3.63)

From the same thread, on Venkata's use case v0.2: Francesco Marinoni Moretto's LN-31 (with Xinghua Zhao, Jiahui Miao and Muntaser Syed agreeing), requirement R4(b), Xinghua Zhao's and Muntaser Syed's LN-30, and Venkata's R5, LN-20 and LN-09. The expected results were written in the generator (`verifier/python/amep_verifier.py`, section 34) before the first run, and every one held in all four runners. Spec 5.12.16 has the rule. "v0.3.59" is what the suite before this round returns; the vectors are in `vectors/` under these names.

| Case | v0.3.59 | Expected |
|---|---|---|
| restore: a compensation declared on the change's receipt and approved in its plan before the end [LN-20] | violated/I6 | preserved/- |
| restore: a receipt committed revert_on_timeout, and the receiver rolls back before the window ends [LN-09] | unresolved/I11/invocation | preserved/- |
| restore: after a malfunction suspension, a party restore.by names puts back the holder's change [LN-31, R4(b)] | unresolved/I7/well_formed_evidence | preserved/- |
| restore: after a revocation for compromise, a party whose operator restore.operator names puts back the change [R4(b)] | unresolved/I7/well_formed_evidence | preserved/- |
| restore: an undo that names a list of one effect reads as naming it alone [LN-30] | unresolved/I6/reverses | preserved/- |
| restore: one undo of three changes a separable plan covers, the moved target refused and not applied [LN-30] | unresolved/I6/reverses | preserved/- |
| restore: one undo of three changes within authority, and no receipt shows the third put back [LN-30] | unresolved/I6/reverses | preserved/- |
| restore: one undo puts back three changes, each within [LN-30] | unresolved/I6/reverses | preserved/- |
| restore: the change's receipt commits its restore point, and the reversal puts the target back there [R5] | unresolved/I6/state_digest | preserved/- |
| restore: the change's receipt lets the undo keep a later change, and the target ends in the state that change's receipt committed [LN-30] | violated/I6 | preserved/- |
| restore: the change's receipt names the party among its restorers, and it puts the change back [R5, R4(b)] | unresolved/I7/well_formed_evidence | preserved/- |
| restore: the committed restore point decides over the change's recorded before-state [R5] | violated/I6 | preserved/- |
| restore: the malfunction suspension lifted by a later active status, and then the holder rolls back [LN-31] | preserved/- | preserved/- |
| restore: the receiver rolls back an unconfirmed change on its own at the end of its window (confirmed-commit timeout) [LN-09] | unresolved/I11/invocation | preserved/- |
| restore plan: both ends of a link put back by one call, the dependent end's receipt first [LN-29, LN-30] | unresolved/I6/reverses | preserved/- |
| restore: a change's receipt that says compensate and commits no compensate_to (malformed) [LN-20] | violated/I6 | unresolved/I7 |
| restore: a committed restore point that isn't a digest (malformed) [R5] | preserved/- | unresolved/I7 |
| restore: a later change to the target whose receipt isn't bound to its call [LN-30] | violated/I6 | unresolved/I6 |
| restore: a party restore.by names, whose own key is suspect before its reversal: its call doesn't count [LN-31] | unresolved/I7/well_formed_evidence | unresolved/I7 |
| restore: a party restore.by names rolls back while the grant is still in force [R4(b)] | unresolved/I7/well_formed_evidence | violated/I2 |
| restore: a party the grant doesn't name in restore.by rolls back after the malfunction suspension [R4(b)] | violated/I2 | violated/I2 |
| restore: a receipt whose on_later_change is neither forbid nor preserve (malformed) [LN-30] | violated/I6 | unresolved/I7 |
| restore: a reverses list that names one effect twice (malformed) [LN-30] | unresolved/I6/reverses | unresolved/I7 |
| restore: another receiver's key rolls back the change at the end of its window [LN-09] | unresolved/I11/invocation | unresolved/I11 |
| restore: one undo of three changes, and one member's state after isn't recorded (atomic, not established) [LN-30] | unresolved/I6/reverses | unresolved/I6 |
| restore: the receiver rolls back before the change's window ends, with no terms for it [LN-09] | unresolved/I11/invocation | unresolved/I11 |
| restore: the undo may keep a later change, but that change's receipt commits no state to keep it in [LN-30] | violated/I6 | unresolved/I6 |
| restore plan: both ends of a link put back by one call, the first end's receipt before the end that depends on it [LN-29, LN-30] | unresolved/I6/reverses | violated/I6 |
| restore refused: a compensation approved only in a plan dated after the revocation [LN-20] | violated/I6 | violated/I6 |
| restore refused: a compensation the change's receipt declares, which no plan approved, reads as an exact restore [LN-20] | violated/I6 | violated/I6 |
| restore refused: a party restore.by names rolls back after a suspension that withholds restore [R4(b)] | unresolved/I7/well_formed_evidence | violated/I6 |
| restore refused: a party the grant names in restore.by, but the change's receipt doesn't, puts it back [R5, R4(b)] | unresolved/I7/well_formed_evidence | violated/I6 |
| restore refused: a separable undo applies its refused member anyway [LN-30] | unresolved/I6/reverses | violated/I6 |
| restore refused: one undo of three changes, and a receipt puts back an effect the call doesn't name [LN-30] | unresolved/I6/reverses | violated/I6 |
| restore refused: one undo of three changes, and another grant moved one target since (atomic) [LN-30] | unresolved/I6/reverses | violated/I6 |
| restore refused: the change's receipt forbids undoing over a later change, and another grant changed the target [LN-30] | violated/I6 | violated/I6 |
| restore refused: the grant revoked for a malfunction, and the holder rolls back [LN-31] | preserved/- | violated/I6 |
| restore refused: the holder suspended because its own check failed (malfunction) rolls back [LN-31] | preserved/- | violated/I6 |
| restore refused: the reversal leaves the target off the restore point its change's receipt committed [R5] | unresolved/I6/state_digest | violated/I6 |
| restore refused: the undo may keep a later change, and the target ends elsewhere than that change's committed state [LN-30] | violated/I6 | violated/I6 |

Two things worth saying. In v0.3.59 a holder suspended for a malfunction rolled back `preserved`, which is the LN-31 gap. And the named party whose own key is suspect reads `unresolved` (I7), need `signature`, not `violated`: a key suspect at the call signs nothing (spec 12.4.1), so the call can't be shown to be that party's at all.

A multi-change undo's result also carries `recovery` (Muntaser Syed): with no receipt for e-7, i-2 reads `preserved` with `{established: [e-1, e-6], not_established: [e-7]}`. That's authority evidence, not evidence of completed recovery. And as Muntaser qualified, AMEP doesn't only judge applied effects: a proposal refused before any call leaves nothing to judge, a signed invocation can be `violated` (I6) on its own, and an applied effect is judged again at its receipt.

**Competence to undo, and the restorer's own credential (suite v0.3.63).** Where a grant's `restore` carries `competence: {max_age}`, the undo needs a reviewer's check of its actor in the configuration that acted (`config_digest`), made before the call. Francesco Marinoni Moretto's LN-32 is the sharpest case: suspended with no reason, a check on Monday tested the configuration before Tuesday's model change, and the changed one undoes on Wednesday. That reads `unresolved` (I6), need `competence_for_acting_config`, cause `config_mismatch`: the check that would count is missing, which is a gap, not evidence the actor was unfit. Xinghua Zhao's SR-04 and SR-05 are the missing and stale checks. Muntaser Syed's matched controls keep the two ends apart: a late request names `grant_ended`, and a stale check beside it gets its own gap, so a fresh check is never read as a new grant. And for R4(b), Ivan Moreno's point on ARIA: a restorer whose key has statuses only from a revocation-only source (`status_visibility: ["revocation"]`) leaves "not suspended" not established (need `suspension_status`), while a status that shows the key suspended or revoked at the call refuses its restore. The vectors are under `vectors/` with `[SR-04]`, `[SR-05]`, `[LN-32]`, `(Muntaser Syed)` and `(Ivan Moreno)` in their names.

**A named review owner (SR-20).** Xinghua Zhao's reading: a review flag with no owner and no deadline isn't a condition. With `restore.review: {owner, within}`, an undo counts only with a `restore_review` signed by that owner by the deadline. A review by someone else doesn't count. And as Muntaser Syed put it, a passed deadline never turns into an allow: it stays `unresolved` (I6), need `review`, cause `review_overdue`.

**A check's result.** Francesco Marinoni Moretto's follow-up: a check passes on Monday, a new check of the same configuration fails on Tuesday, and the undo comes on Wednesday. A `competence` record now carries `result: pass | fail`, and the latest check of the acting configuration governs. So that undo is refused (`competence_failed`), with no grant suspension needed. A later pass restores it, and a fail of another configuration says nothing about the one that acted.

**What it takes after a fail.** From Francesco Marinoni Moretto's verification-lease draft, where a passing check is what renews the lease: the grant can say in advance what it takes after a fail, with `restore.competence.after_fail`. `passes: 2` needs two passes in a row, both after the fail, and a pass from before the fail doesn't count toward them. `confirmed_by` needs a named party to confirm the pass, and a confirmation from anyone else doesn't count. Without `after_fail`, one pass after the fail is enough.

**Putting back together.** Venkata Ramanaiah Chintha asked on the list whether a plan can say that two routers go back together, like the two ends of a link, even when separate calls undo them, and Muntaser Syed sketched the reading. A plan can now name a `joint` group, the members that go back together and the states in between it disallows, so a link from (B,B) to (A,A) with (A,B) and (B,A) ruled out. The group gets its own result, beside each reversal's, and the reversals keep theirs. The 13 cases are in `expected.json` (`"round": "joint"`), written before either verifier changed, with every result of each packet pinned; today (073637be) every reversal in them reads `preserved` and nothing judges the group.

| Case | Group result |
|---|---|
| one call puts back both ends, and the receiver's record shows no state in between | preserved |
| separate calls, and an independent trace shows both go back together | preserved |
| the plan allows one end back first, and separate calls put it back first | preserved |
| separate calls, and only receipts the two routers' clocks can't order | unresolved/I6/transition_record |
| only a trace from the agent's own side | unresolved/I6/independent_observer |
| separate calls, and an independent trace shows one end back alone | violated/I6, agent |
| separate calls, and the receipts show one end back before the other was asked for | violated/I6, agent |
| one call asks for both, and the receiver puts one back before the other | violated/I6, server |
| one call, and only one end's receipt | unresolved/I6/reversal (group_incomplete) |
| a party `restore.by` names puts back one end on its own authority, the other router unavailable | unresolved/I6/reversal (group_incomplete) |
| the same, with an independent trace showing the first end back alone | violated/I6, agent |
| a joint group naming an effect outside its plan | (the reversal) unresolved/I7/well_formed_evidence |
| a transition record naming an effect outside its group | unresolved/I7/well_formed_evidence |

The last two rows of Muntaser's qualification are the point: the end put back on its own authority stays `preserved` while the group is incomplete, and once a trace proves the disallowed state, the missing receipt for the other end doesn't soften it. A call that names both ends isn't evidence of the path by itself, because the receiver can still put them back one at a time, which is what the `server` row shows.
