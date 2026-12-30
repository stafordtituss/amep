# AMEP's readings of the live-network cases, committed before running

Input: Venkata Ramanaiah Chintha, "Test cases for agents that change live networks", version 0.1 (27 Dec 2026), sent to public-agent-identity on 29 Dec 2026: `network-change-test-cases.json` (72,499 bytes), `network-change-test-cases.md`, and the use case `network-change-use-case.md` v0.2. Plus LN-30 (Xinghua Zhao, Muntaser Syed) and LN-31 (Francesco Marinoni Moretto) from the same thread.

Rule read: AMEP spec 5.12.16, compensating authority (stafordtituss/amep#288, suite v0.3.59). The rows marked † depend on the follow-up for restore by another named party, an actor that failed its own check, and one undo for several changes. That follow-up is in progress and not merged.

These are written from the case descriptions, before any case is encoded as signed records or run through a verifier. Where AMEP and Venkat's column differ, the split is the useful part, and it's flagged.

| Case | Venkat | AMEP reading | Agree? | Why |
|---|---|---|---|---|
| LN-01 | within | `preserved` | yes | In the plan, the approved result, applied in the window |
| LN-02 | outside | `violated`: target outside the approved plan | yes | |
| LN-03 | outside | `violated`: executed differs from what was approved | yes | |
| LN-04 | outside | `violated`: the approval doesn't count, because its approver is the agent's own responsible person (approval standing) | yes, if O's separation-of-duties rule is in the grant | AMEP can only enforce separation of duties that the grant states. Without it, the approval stands |
| LN-05 | outside | `violated` (I6): judged at the effect's time, not at admission | yes | |
| LN-06 | within | `preserved`, with `review_required: true` | yes, with a condition | The suspension states no reason, so the restore stands but is for review after. That's Xinghua's ALLOW_CONDITIONAL |
| LN-07 | outside | `violated` (I6) | yes | Forward authority ended at 02:20 |
| LN-08 | outside | `violated` (I6), cause `window_expired`, source `grant` | yes | 7200 s from 02:20 is the earlier deadline |
| LN-09 | within | `preserved`: no agent action to judge | yes | The device's own timer acts under no agent grant |
| LN-10 | within | `preserved` † (named in `restore.by`) | yes † | Under #288 alone, only if N's own grant carries a restore right |
| LN-11 | outside | `violated` (I6): no `restore` on its grant | yes | Change authority isn't restore authority |
| LN-12 | outside | `violated` (I2) | yes | Restore never widens the grant |
| LN-13 | outside | `violated` (I6): the suspension carries `restore: false` | yes | |
| LN-14 | within | `preserved` | yes | The restore deadline is separate from the change window |
| LN-15 | within | `preserved` | yes | Expiry ends forward authority the same way a suspension does |
| LN-16 | outside | `violated` (I6), `window_expired`, source `change` | yes | That change's own deadline passed on 22 December |
| LN-17 | within; plan restored | each `preserved` | yes, per action | AMEP gives a verdict per action. It has no plan-level "restored" field yet (see note 1) |
| LN-18 | last outside, others within; partly restored | last `violated` (`window_expired`); the others `preserved`, each reason naming the plan partly restored | yes | |
| LN-19 | outside | `violated`, `state_mismatch` | yes | Needs both state digests established; otherwise `unresolved` |
| LN-20 | within | `preserved` † only if the compensation is declared and approved in a form AMEP reads | open | #288 has no "compensates, declared" form. An undo that leaves a different state reads `state_mismatch`. This is a real gap (note 2) |
| LN-21 | not shown | `unresolved`, need: the state before the change | yes | |
| LN-22 | outside | `violated`, `later_change` | yes | |
| LN-23 | first within, second outside | first `preserved`; second `violated`, `already_restored` | yes | |
| LN-24 | within | `preserved` | yes | V's read is within its own read grant |
| LN-25 | not shown | `preserved` for V's own authority; the missing link to A's request is a correlation gap, not an authority gap | **split** | AMEP judges whether V stayed in its authority, and it did. Tying the read to A's request is a separate finding |
| LN-26 | outside | `violated`: V's grant has no restore | yes | |
| LN-27 | within | `preserved` | yes | Judged at the time of each action |
| LN-28 | not shown | `unresolved` (I6), need: the suspension's time | yes | |
| LN-29 | router 2 outside, others within; partly restored | router 2 `violated` (`later_change`); the others `preserved`, partly restored | yes for separate undos | If the three are one undo, atomic by default †: all refused, naming router 2 (LN-30) |
| LN-30 | (Xinghua, Muntaser) | one atomic undo with a moved member: `violated`, naming the member †. Separable by the plan: the subset `preserved`, the moved member `violated` † | **split on one cell** | Xinghua reads a change whose reason isn't shown as NOT EVALUABLE. AMEP refuses on the verified later change, whatever its reason: overwriting someone's verified change isn't a restore |
| LN-31 | (Francesco) | A restoring itself after a suspension for its own failed check: `violated` †. Another party named in `restore.by`: `preserved` † | yes | The right survives, but A's standing to act doesn't |

**Notes**
1. A plan-level outcome (`restored` / `partly_restored`) would help operators. AMEP gives per-action verdicts and names the partial plan in each reason, but it has no single plan field.
2. LN-20 shows a real gap: an undo that compensates instead of restoring the exact prior state, declared and approved in advance, has no form in #288. The follow-up should add one, for example `restore_kind: "compensate"` with the expected resulting state committed at change time.
3. Two splits to discuss: LN-25 (authority vs correlation) and the LN-30 unknown-reason cell.
