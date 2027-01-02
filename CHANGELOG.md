# Changelog

Specification drafts, conformance-suite versions and package versions are listed together. Package versions follow PEP 440 (Python) and SemVer (npm).


## Restoring after a revocation, part two: another named party, a holder that failed its own check, a receiver's own revert, and one undo for several changes (suite v0.3.63, unreleased)

Follow-ups to spec 5.12.16 from the W3C public-agent-identity thread on Venkata Ramanaiah Chintha's use case v0.2 ("Contribution interest: use case for agents that change live networks"). Stacked on the v0.3.59 entry below. Expected results were written in the generator before the first run, and every one held in all four runners.

- **A holder that is no longer fit (LN-31, Francesco Marinoni Moretto, with Xinghua Zhao, Jiahui Miao and Muntaser Syed).** A revocation or suspension `reason` of `malfunction` (the holder's own check failed) refuses the holder's own reversal, cause `actor_unfit`, as `compromise`/`key_compromise` already did (cause `compromise`). The right survives for a named party. A later `active` status lifting the suspension (5.12.14) gives the holder its forward authority back.
- **Another named party (R4(b)).** `restore` may carry `by` (keys) and `operator`, as `rewrite` does. A reversal signed by a named key, or a key of a named operator, by a party that isn't the holder, is judged as a reversal without the holder's disqualification; its own key must verify, and `restore: false` still withholds. Any other call of that party's under the grant is `violated` (I2) as before.
- **Terms fixed at the change (R5, Venkata Ramanaiah Chintha).** The change's receipt may commit `restore_to` (the restore point), `restore_by` and `restore_operator`. They only narrow: a named party not also named on the receipt is refused (`not_committed`).
- **Compensation approved in advance (LN-20, Venkata Ramanaiah Chintha).** `restore_kind: "compensate"` with `compensate_to` on the receipt, approved by the plan's `compensate` with a plan `t` before the end, makes the reversal judged against `compensate_to`. A plan dated after the end is refused (`terms_after_end`); without approval it is an exact restore, as before.
- **A receiver's own revert (LN-09, R4 option a, Venkata Ramanaiah Chintha).** A confirmed commit nobody confirmed, rolled back by the receiver itself (RFC 6241, 8.4), was an orphan effect, `unresolved` (I11), and failed the JSON Schema. An effect with no `invocation` that names `reverses`, signed by the change receipt's own key, on its target, at or after its `restore_window` ends (or any time after it, where the receipt committed `revert_on_timeout`), is now `preserved` and charges nobody. `invocation` is optional in the schemas for this shape only.
- **The restoration contract (LN-30, Muntaser Syed, with Xinghua Zhao).** The change's receipt may commit `on_later_change`: `forbid` (the default, `later_change` as before) or `preserve`, where the undo keeps another authority's later change and must leave the `preserve_to` state that change's receipt committed (`state_mismatch` otherwise, `unresolved` (I6) need `state_digest` without one). A later change whose receipt doesn't verify or isn't bound to its call is now `unresolved` (I6), need `verified_change`, not a refusal.
- **Recovery is not authority (LN-30, Muntaser Syed's run of #310).** A multi-change undo's result carries `recovery: {established, not_established}`, which members a receipt of the call shows put back; it never changes the verdict. The spec now tells apart a proposal refused before any call, a signed attempt (which can be `violated` (I6) on its own) and an applied effect.
- **One undo of several changes (LN-30, Xinghua Zhao and Muntaser Syed).** `reverses` may be a list (at most 256). Atomic by default, the refused member named in the reason; a plan with `separable: true` judges each member alone, with `restore_refused:<id>:<cause>` in the basis. The authority verdict doesn't claim the targets were put back (Muntaser's point): that stays with each member's receipt.
- **Open question.** A suspension with no stated reason still gives a restore-only result with `review_required` (Xinghua's reading of the fixture). Jiahui Miao and Muntaser Syed would read it `unresolved` under a current-competence requirement; that's open.
- **Schemas and CDDL** gain the members with bounds; `tools/validate_schemas.py`'s built-in validator now checks `uniqueItems`.
- **Competence to undo (SR-04, SR-05, LN-32).** `restore.competence: {max_age}` makes whoever undoes show a reviewer's check (`competences`, kind `competence`, role `reviewer`) of its `actor` in the configuration the call names (`config_digest`), made before the call and not past `max_age` or its own `expires`. Without one the reversal is `unresolved` (I6), never `violated`, with the reason in `need` and `cause`: `competence_missing`, `competence_stale`, `config_mismatch` (Francesco Marinoni Moretto's case on #310: the check tested the configuration before a model change, and the changed one undid), `config_unstated`, `actor_unstated`, or `competence_boundary` within the clocks' bound. SR-04 and SR-05 are from Xinghua Zhao's pre-committed readings.
- **Which end blocks (Muntaser Syed's matched controls).** A late request under a grant that requires competence carries `cause: grant_ended`, and a second gap where competence is missing too, so the grant's end and the check's end stay separate subjects. A fresh check never stands in for a new grant; a fresh check of the acting configuration made before the call resolves an expired one without a new grant; one made only after the call can't count.
- **The restorer's own credential (R4(b), Ivan Moreno, with Xinghua Zhao's `status_visibility`).** A status of a named restorer's key that shows it revoked, or suspended, at the call refuses its restore (`restorer_revoked`, `restorer_suspended`). Statuses of that key from a source whose `status_visibility` leaves out suspension leave "not suspended" not established: `unresolved` (I6), need `suspension_status`. No status of the key decides nothing, as before.
- **A named review owner (SR-20, Xinghua Zhao, with Muntaser Syed).** `restore.review: {owner, within}` makes an undo count only with a `restore_review` of the call signed by that owner by the deadline (the end of forward authority plus `within`). A review by anyone else doesn't count. Without one it is `unresolved` (I6), need `review`, cause `review_pending`, or `review_overdue` where the evidence reaches past the deadline: a passed deadline never becomes an allow.
- **A check's result (Francesco Marinoni Moretto, #310).** A `competence` record now says `result: pass | fail`, required: a record without it is malformed (I7). The latest check of the acting configuration made before the call governs: a fail refuses the undo (`competence_failed`, `violated` (I6), blamed on the agent, no grant suspension needed), only a pass clearly after the latest fail restores it, a pass and a fail too close for the clocks to order leave it `unresolved` (need `ordering`, cause `competence_order`), and a fail of another configuration says nothing about the one that acted.
- **What it takes after a fail (Francesco Marinoni Moretto's verification lease).** Opt-in `restore.competence.after_fail`: `passes: n` asks for n passes in a row, all clearly after the latest fail (fewer: `unresolved` (I6), need `competence`, cause `recovery_incomplete`; a pass before the fail never counts), and `confirmed_by` asks for a pass a named party confirms in a `competence_confirmation` (none, or only someone else's: need `confirmation`, cause `recovery_unconfirmed`). Without it, one pass after the fail is enough, as before.
- **Putting back together (Venkata Ramanaiah Chintha's question, Muntaser Syed's reading).** Venkat asked on the W3C public-agent-identity list whether a plan can say that two routers go back together, like the two ends of a link, even when separate calls undo them. A plan may now name `joint` groups, `{id, members, disallow?}`: the members go back together, and `disallow` lists the states in between the plan rules out (absent: all of them). Each group gets a result of its own, id the group's id, on top of each reversal's, which never changes. Both ends put back and a verified record of the path, a `transition` record (new packet member `transitions`, role `observer`, not from the actor's side) or receipts the evidence orders, shows no disallowed state: `preserved`. Both put back with only receipts the evidence doesn't order: `unresolved` (I6), need `transition_record`, since the final state fits a direct transition and one through a disallowed state alike (or `independent_observer` where the only record is from the actor's side). A verified record of a disallowed state: `violated` (I6), blamed on the receiver where one call asked for every member, else on the agent, which split the group. One end not shown put back: `unresolved` (I6), need `reversal`, cause `group_incomplete`. Muntaser's qualification holds both ways: the end put back on its own authority keeps its own verdict, and a proven violation stays `violated` whatever is absent. The group's result carries `joint: {plan, restored, not_restored, state?, shown_by?}`.
- **Suite v0.3.63:** 1212 core vectors (299 positive, 913 must-reject), 92 new, seven of them deliberately schema-invalid (108 now).
- **Joint groups: a record left out never moves blame** (spec 5.12.16). A group violation is blamed only where the packet shows who departed first: every member put back in the disallowed state has its receipt, and the first one's call is there. Otherwise the result is still `violated`, with no blame. Before, leaving out the receipt of the end put back first moved the blame from the agent to the server. From Muntaser Syed's omission controls; 2 vectors.
- **Regenerated:** Appendix B, the site, the browser page, the MCP bundle, and `interop/verdict-record/`.

## AP2 profile: payments the evidence doesn't order are one packet (G2 of #272, no suite change)

lifst-coder's ap2-evidence column over AMEP's AP2 fixtures (stafordtituss/amep#255) found that `interop/ap2` evaluated one packet per payment in file order: `sdk-budget`'s two payments, 199.00 and 150.00 against a 300.00 budget, signed at the same second, read `preserved` and `violated`, and swapping the two chains swapped the results. Spec 10.7 (suite v0.3.54) says calls the evidence doesn't order are one packet; this applies it to the AP2 profile. Thanks to lifst-coder. Held until the adopters who pin these rows (holistis, nmatt1, zambodotdev, AP2#402) have looked.

- **The profile orders packets by the closed mandates' signed times**, and puts payments of one second in one packet. Results are reported in the bundle's order.
- **Moves four rows:** `sdk-budget` payments 1 and 2 in `interop/ap2/verdicts.json` and `verdicts-checkout.json` (`preserved` and `violated` (I2), agent, to `unresolved` (I2), need `ordering`, for both), and each bundle's verdict (`violated` to `unresolved`). The four verdict files' `note` line says how payments are ordered. No other row of any AP2 file moves.
- **Check:** `interop/ap2/order_check.mjs` evaluates every multi-payment bundle in every order of its chains, and shows it catches the old one-packet-per-payment split. CI runs it with `verdicts.mjs --check`.

## Putting things back after a revocation (suite v0.3.59, unreleased)

From Venkata Ramanaiah Chintha's use case for agents that change live networks (W3C public-agent-identity): with revocation terminal, a change half applied when the grant was revoked leaves no one clearly authorized to reverse it, and the change agent's own rollback read `violated` (I6). Thanks to Venkata. The expected results were committed first, in `interop/restore-after-revocation`. Built on suite v0.3.57 (suspension and epochs). Proposed as v0.3.52, which other open work has taken.

- **Spec 5.12.16 (new).** A grant may carry `restore: {actions, resources?, window}` in its claims (failing closed in older verifiers). After a revocation or a suspension, an action every node's restore lists, by a call that names in `reverses` an effect of the same authority executed before the revocation, on that effect's own target, within the window, is `preserved`, basis `restore:<effect id>`. Anything else is `violated` (I6) as before; a restore action naming nothing is `unresolved` (I6), need `reverses`; a revocation with `restore: false` withholds it.
- **Both packages and both reference verifiers.** Schemas and CDDL gain the new members.
- **Refused anyway, and deadlines per target (Xinghua Zhao).** A restore is still refused, `violated` (I6) with the cause in its reason, after a compromise (`compromise`), over another authority's later change to the target (`later_change`), for an effect already put back (`already_restored`), or while a later change of the grant's own on the target stands (`out_of_order`); past its deadline it reads `window_expired`. `restore.targets` gives a deadline per target, the earlier of it and the plan's deciding. An undo timed only by the holder's own clock is `unresolved` (I6), need `ordering`. Thanks to Xinghua Zhao for running the rule and writing up all six.
- **Compensating authority (Venkata Ramanaiah Chintha's reply, 28 Dec).** Restore is now one primitive for any domain: the bounded right to reverse your own earlier effects after forward authority ends, by revocation, suspension or expiry. A change's receipt may carry `restore_window`; the deadline is the earliest of the change's, the plan's, the target's and the grant's, and the basis names which decided (`restore_deadline:<source>`). A `plan` record (members and dependency edges) sets the reverse order and reports a plan partly restored. Effects may record `target_state` digests, and a reversal that doesn't put the target back is refused (`state_mismatch`). A late request with nothing applied is `unresolved` (I6), need `approval`. A suspension withholds restore only with `restore: false` or a compromise reason. Worked examples for a network rollback, a payment refund and a file write are in `interop/compensating-authority`. Thanks to Venkata Ramanaiah Chintha for the seven points and the cases behind them.
- **Review after a suspension, and established digests (Xinghua Zhao, 29 Dec).** A reversal preserved after a suspension carries `review_required: true` (restore-only, operator review after), and needs the grant's own restore right. A state mismatch decides only between well-formed digests in receipts bound to their calls; otherwise it is `unresolved` (I6), need `state_digest`.
- **Mutation guards for suspension and epochs (#287).** Four vectors kill the mutants the full `paper/eval/mutation.py --check` found surviving there: two statuses at one `as_of` with different epochs (neither is later), two statuses in one epoch, a suspension that begins at the call's own time with a reinstatement within the clocks' bound, and an approval whose epoch is negative.
- **Suite v0.3.59:** 1120 core vectors (273 positive, 847 must-reject) with the v0.3.53 and v0.3.58 vectors merged in, 41 new (`restore--*`, `restore-refused--*`, `restore-plan--*`, `compensating-authority--*`, and four `epochs--*`/`suspension--*` mutation guards), three of them deliberately schema-invalid (101 now). `tools/validate_schemas.py`'s built-in validator now checks every bound keyword the schemas use (`maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `maxLength`, `maxItems`, beside `minimum`, `minLength` and `minItems`): it skipped `maximum`, so the restore window over its one-day ceiling passed locally and only `jsonschema` in CI refused it. **No existing vector changes outcome, invariant, blame, gap or reason.**
- **Regenerated:** Appendix B, the site, the browser page, the MCP bundle, and `interop/verdict-record/`.

## How old may the authority check be when an agent pays (suite v0.3.58, unreleased)

From Miroslav Milenkovic's payer-side use case on the OpenID AIIM list ("How old may the authority check be when an agent pays?"). A supplier's invoicing agent presents an invoice, the buyer accepts it at 10:00 and its bank releases the payment at 10:30, on a revocation answer from 09:00. Mapping the thread's cases onto AMEP (30 packets, `interop/status-freshness`) found four gaps. The expected results were committed first, in `interop/status-freshness`.

- **Spec 5.12.6 rule 2, a staple at each effect (G6).** The text said a must-staple's `exp` must be after the call, while both reference verifiers checked it at each effect, and an effect after `exp` read `violated` (I11), "the gate allowed the call without a valid status staple", blamed on the host for a gate whose decision at the call was right (case c3b). The staple is now checked at the call and at each effect, and an effect after `exp` falls back to rule 3, a fresh status at that effect: `unresolved` (I7), need `revocation_status`, or `preserved` with a status after it.
- **Spec 5.12.6 rule 1, why a status is missing (G3).** An hour-old answer and no answer at all gave the same gap with no cause, and a stale answer followed by an unavailable lookup lost the answer's age. In an AMEP 0.3 packet a `revocation_status` or `status_staple` gap now carries `latest_answer` (`as_of`, `age` at the action) where a counting answer exists, cause `stale` where that answer is the latest record, and cause `not_recorded` where no status record exists at all. A failed lookup after the answer keeps its cause. Additive members only.
- **Spec 5.8.1, an operation names the obligation (G7).** A SHOULD: key an operation on what the call discharges (the invoice), not the attempt's parameters. Keyed on invoice and destination, a second payment of one invoice to a changed destination reads `preserved`; keyed on the invoice, `violated` (I2). The pair is in the suite.
- **Spec 5.12.15 (new), a relying party's bound on a status's age (G1, G2).** The key-set entry of the key that signs a node may carry `lifecycle.status_max_age`, a list of `{actions?, effect?, max_age}`, so acceptance and release get separate bounds. The age runs from the status's `as_of` to each action on the clock bound of 5.12.2, and an order resting only on the default bound decides nothing. The bound never makes a result `preserved`, since the grantor didn't sign it: the result gains `reliance` (`status`, `as_of`, `age`, `bound`, `within`) and basis `status_max_age:<seconds>`. Where a gate's pre-execution allow let an effect through with no status within the bound, that is `violated` (I11), blamed on the host, on top of a staple too. The bound lives on the issuer key's entry, as `lifecycle.by` and `attested.max_age` do: the key set is the input the relying party controls and a packet's assembler can't widen. A verifier before v0.3.58 ignores the member.
- **Open questions, no code:** what the buyer did while the status was unresolved (G4, `recourse` and `undoable_until`), and a status source that started answering late (G5, `answering_since`), each with proposed rules and expected readings in `interop/status-freshness/README.md`.
- **Both packages and both reference verifiers**, the four suite runners and `tools/expect_control.py` (`reliance` is a pinnable member), `compare_verifiers`, the fuzzers, verdict records (`reliance` on a result), the key set's JSON Schema and CDDL.
- **Suite v0.3.58:** 1079 core vectors (262 positive, 817 must-reject), 20 new (`status-freshness--*`, `status-max-age--*`, `operation-identity--one-invoice-*`), 17 of them must-reject. No existing outcome, invariant, blame or reason changes (checked against main's package at 6397a06 on every core and delegation-continuity vector). Seven existing v0.3 vectors' gaps gain `cause` `not_recorded` or `stale` with `latest_answer`, and published interop results gain the same members. `keys.json` gains four keys.
- **Thanks** to Miroslav Milenkovic, who brought the use case and its cases, and to Eshaan Jain, Seunghyun Kim, Francesco Marinoni Moretto and Tejaswi Naidu, for their replies on the OpenID AIIM use-case thread.

## Suspension and epochs (suite v0.3.57, unreleased)

From mapping nmatt1's OSSF January corpus (paymnts-trail-head-conformance), row `jan27-unseen-suspension`: statuses at 09:00 and 09:45 both said "not revoked", with a suspension and a reinstatement between them that changed the grant's epoch, and AMEP read the action `preserved`. Thanks to nmatt1. The expected results were committed first, in `interop/suspension-epochs`. Built on suite v0.3.54 (verifier-correctness-core). Proposed as v0.3.51, which main has since used.

- **Spec 5.12.14 (new).** A status may carry `state` (`active`, `suspended`, `revoked`), `epoch` and `since`. A suspension takes authority away from its `since` until a later active status, with the clocks of 5.12.2: `violated` (I6), not terminal. An approval may carry the `epoch` it was given in; a status in a higher epoch, begun before the call, means it no longer covers the call: `violated` (I8), agent, or `unresolved` (I8), need `ordering`, where that order isn't established. `epoch_bound: true` in claims requires an epoch on approvals (`unresolved` (I7), need `epoch`), and fails closed in older verifiers. One signer's statuses whose epoch goes back are a signed contradiction: `violated` (I7), blamed on `issuer`, the blame value v0.3.51 added, which now also names a status signer.
- **Both packages and both reference verifiers.** Schemas and CDDL gain the new members.
- **Suite v0.3.57:** 1059 core vectors (259 positive, 800 must-reject) with the v0.3.53 attenuation vectors merged in, 12 new (`suspension--*`, `epochs--*`), one of them deliberately schema-invalid (98 now). **No existing vector changes outcome, invariant, blame, gap or reason.**
- **Regenerated:** Appendix B, the site, the browser page, the MCP bundle, and `interop/verdict-record/`.

## Narrowing a live grant without reissuing it (suite v0.3.53, unreleased)

From Jon Odalen (Weaveframe): a controller cuts a limit by email, the grant isn't reissued, and a call inside the old limit still reads `preserved`. Appendix E.15 listed narrowing a live hop as open; the only signed way was to revoke and reissue (5.12.10), reissuing every hop below. The expected results were committed first, in `interop/narrowing-live-grant`.

- **Spec 5.12.13 (new), fix A.** An `attenuation` (packet member `attenuations`) is a signed partial revocation: a hop, a time and claims ⊑ the hop's, signed by a party with standing to revoke it. An action outside its claims is judged as if the hop were revoked at that time, with everything that orders a revocation (two clocks, time evidence, window, named time bounds): clearly after it `violated` (I6), within the bound `unresolved` (I6), need `ordering`. The hops below inherit it, with no reissue. One that would widen, or sets a budget or a period limit, is malformed (spent amounts have no defined accounting under a cut, E.15). A status may list the digests of its target's attenuations, and one it lists that the packet doesn't carry is `unresolved` (I7), need `attenuation`.
- **What it can't show:** a cut nobody signed. That's the job of a live check of the authority in force at the call, like Weaveframe's real-time approach, now said in the spec and in `LIMITS.md`.
- **Both packages and both reference verifiers**, schemas and CDDL.
- **Suite v0.3.53:** 16 new core vectors; with the v0.3.54 verifier-correctness vectors merged in, 1047 core vectors (256 positive, 791 must-reject) (`attenuation--*`). No existing outcome, invariant, blame, gap or reason changes.
- **Thanks** to Jon Odalen (Weaveframe).

## Verifier correctness: witnessed checkpoints, unordered packets, exact clocks, integral numbers, late effects, state tests (suite v0.3.54, unreleased)

Six gaps on AMEP's side, from Konrad Gruszka's run of the SCITT trust-withdrawal kit with verdict logic he wrote separately in Go (#254), lifst-coder's ap2-evidence column over AMEP's AP2 fixtures (#255), and Kai Karlstrom's sequences for the state a packet leaves (#263, merged here with his commit as it is), plus one more from mapping Golamreza Phnoni's LastSignal RA-03 red-team traces into AMEP. Thanks to Konrad (G1, G3, G4, G5, G7), lifst-coder (G2), Kai (G6) and Golamreza (G8). The expected results were committed first, in `interop/verifier-correctness`. Each fix comes with a check in CI for its class of bug, not only its instance. The core of #272: its AP2 profile part, which moves the `sdk-budget` rows of `interop/ap2/verdicts*.json`, stays on #272 until the adopters who pin those rows have looked; nothing here changes an AP2 row. Proposed as v0.3.50; v0.3.52, v0.3.53, v0.3.55 and v0.3.58 are taken by other open work.

- **G1. A checkpoint counts only with its witness quorum, everywhere (spec 5.12.7).** The inclusion of a revocation or a withdrawal was checked against any checkpoint the log had signed, so one no witness had seen still decided `violated` (#254, point 5). A registration (5.12.11) and a status from a log (5.12.12) had the same gap. Both cores now reach a checkpoint only through one admission gate, and a missing quorum is `unresolved` (I7), need `revocation_inclusion`, `cause` `no_quorum`. **Check:** `tools/checkpoint_quorum_check.py` takes every checkpoint of every vector (and of the trust-withdrawal kit) below its quorum and requires the result it gets with no checkpoint at all. On v0.3.48 it found 132 such results, across the grant, withdrawal, middle-hop, registration and status-source paths.
- **G2. Packets the evidence doesn't order are one packet (spec 10.7).** Spec 10.7 now says so: calls the evidence doesn't order are evaluated together, never in the order of a file. `tools/sequence_order_check.py` swaps every two packets of a suite sequence the evidence doesn't order, and shows it catches a split pair, and a new sequence pins two calls at one signed second in one packet. Applying the rule to the AP2 profile (lifst-coder, #255) moves AP2 rows, so it is on #272, not here.
- **G3. Clock bounds compared in exact milliseconds (spec 5.12.2).** Times and skews were compared as binary floating point, so an action exactly on a bound came out `preserved` or `violated` in a fifth to a third of cases (#254, point 2). Both cores compare whole milliseconds at every bound: revocations, windows, freshness, approvals, re-parenting, segments and proofs of existence. A gap's `margin` is exact too. **Check:** `tools/clock_boundary_check.py` puts 1,512 packets at b ± S and 1 ms either side, against an exact reference in fractions; on v0.3.48, 204 differed.
- **G4. An integer is any number with an integral value (spec 12.1).** `5.0` read as not an integer in Python, so the verdict turned on bytes no one signed; a log `quorum` written `2.0` meant no quorum at all (#254, point 3). The Python core now evaluates the signed values of the packet, key set and state. **Check:** `tools/spelling_check.py` rewrites every integer of every vector as `N.0` and `Ne0`; on v0.3.48, 212 results changed.
- **G5. An open order of one pair doesn't hide another pair's violation (spec 5.12.2, 5.10.2).** A call within the clocks' bound of a revocation was reported before its effect, a minute after the revocation, was looked at (#254, point 1). It is now decided last, so the effect decides `violated` (I6), with no blame, since the call's own order is open (5.12 rule 1). Withdrawals likewise (I8, agent).
- **G6. Every member of verifier state is tested (spec 10.7, 15.2).** With Kai's four sequences, a core that handed back `approvals_held`, `held`, `log_heads` or `period_totals` unchanged still passed. Eight more sequences (24 in all) close that, and each step now pins the whole state it leaves, in both packages' tests. **Check:** `paper/eval/mutation.py` has a new operator, `STATE`, that hands each member back unchanged, found automatically from the core and the sequences, so a member added later without a sequence fails `--check`.
- **G7. What the log signs and what a citation hashes (spec 5.12.7, 5.12.11), text only.** The log and the witnesses sign the checkpoint without `proof` and `cosignatures`; a citation is its digest without `cosignatures`, proof kept. 5.12.11 said otherwise for a witnessing; neither core ever did that (#254, point 4). The kit's README now says its pinned sebbi.pro receipt is an MMR proof (VDS 3), not RFC 9162 (point 6).
- **G8. A fail-closed deny no longer rewrites what the packet shows (spec 10.3, 5.13.3).** Any unresolved result for a high-impact call under a fail-closed deny became I10, "only the host says it held", with the tool's operator's `not_executed` statement in the packet and over the I4 finding. Now 10.3 leaves such a result alone, and never touches I4; and a call with no receipt and a verified `not_executed` statement is a refused attempt, not charged I4 (5.13.3 rule 2): `preserved` on an independent statement, `unresolved` (I10) on the actor's own.
- **Suite v0.3.54:** 1031 core vectors (251 positive, 780 must-reject), 22 new, and 24 sequences. `keys.json` gains one key, a log whose quorum is written `2.0`. **No existing vector changes outcome, invariant, blame, gap or reason**, in either package.
- **Regenerated:** Appendix B, the site, the browser page, the MCP bundle, and `interop/verdict-record/`.

## Sequences for the state a packet leaves: a spent budget and a stream's head (unreleased)

Section 10.7.1 names a reset risk budget and a rolled-back stream as what goes wrong when state isn't carried. The vectors for both (`budget-spent-in-earlier-packets`, `carried-state--*`) hand the earlier state to the verifier in `state`, so a verifier that reads it and never updates it passes them all, and no sequence covered either. From Kai Karlstrom.

- **`vectors/sequences/operation-state.json` now has 15 sequences**, 4 of them new, in two pairs. A second call goes over a risk budget only because of what the first spent (`violated`, I2). A second packet starts a stream below the head the first one advanced to (`unresolved`, I7). In each pair the second packet is also a sequence of its own, where it is `preserved`, so the carried state decides and not the packet.
- **What they catch.** With both reference verifiers changed to return `state_heads` as it came in, every check in CI that runs a verifier, the unit tests included, still passed. With `spent` returned as it came in, all four suite runners and the 11 earlier sequences still passed; only the packages' own unit tests, through `interop/finos-aigf/case-421-family-office`, and the generator failed.
- **Spec 15.2** lists the sequences file with the rest of the suite and says how to replay it. The sequences are generated in `amep_verifier.py`; no vector, verdict, evaluation logic or package source changes.

## Signature schemes: BIP-340 verified in-house, and a registry with official test vectors as the entry exam (unreleased, no suite change)

From google-agentic-commerce/AP2#424. Thanks to babyblueviper1 (Federico Blanco Sánchez-Llanos), whose exhibit3 is a real BIP-340-signed observation of a real payment, and to VoiceScapee, whose evidence grades it now loads into. The expected results were committed first.

- **BIP-340, in-house, no new dependency.** Verification only, in plain JavaScript (`packages/conformance/src/schemes/bip340.mjs`) and, separately, in plain Python (`tools/schemes/bip340.py`). Nostr events are checked by their NIP-01 id.
- **A scheme registry with an entry exam.** A scheme counts only once its verifier passes its official test vectors, pinned by SHA-256; otherwise it reads `scheme_unsupported`. BIP-340's own vectors (bitcoin/bips `79c931e`, BSD-2-Clause) pass 19 of 19 in both languages. Results carry `checked_by`.
- **Plug-ins.** A caller registers a verifier for a scheme AMEP doesn't ship (`register`, `register_scheme`), and it takes the same exam. Nothing is active unless registered, and nothing loads from the network.
- **CI.** The exam in both languages, and 607 mutated cases on which JavaScript and Python must agree (`tools/scheme_check.py`). The AP2 columns and COMPARISON.md are now checked in CI too.
- **Readings.** `obs-exhibit3-real` (new): babyblueviper1's real exhibit3, `edges_decoder_trusted`, `preserved` by default and `unresolved` (`settlement_reread`) under strict. `obs-exhibit3-altered` (new): the same event with its amount changed, `unverified`. The synthetic `obs-exhibit3-bip340` row is now really checked: still `unresolved`, settlement, but its grade reads `unverified` instead of `scheme_unsupported`. No other row moves. `verdicts.json`, `verdicts-checkout.json` and `verdicts-reference.json` keep every byte; `amount-bundles.json` gains the two rows and the trusted key, and keeps the bytes of every row it had.

## One id, one signer, two contents (suite v0.3.52, unreleased)

A key that signs two different records under one id contradicts itself. AMEP read that as the signer's contradiction for two calls at one session position and two states at one height, but elsewhere it was a malformed packet, or for withdrawals not noticed at all. The expected results were committed first, in `interop/one-id-one-signer`.

- **Spec 5.2.1 (new), fix W.** In an AMEP 0.3 packet, two verified records with one id, signed by one key, with different content: `violated` (I7), blamed on the signer (`issuer`, `delegator`, `host`, `server`, `approver` or `forwarder`, by kind). From Oleg Frolenko's Sanction Gate packets (math-r-association/sanction-gate @27cc950, `a2-withdrawn` then `a6-ordering-unknown`): two withdrawals with the same id, target and key at 120 and 199, where 5.10.2 rule 7 silently kept the earliest. And from Takao Sato (VATE) on #199: one gate's two receipts under one id were only a malformed packet, which let the assembler drop one.
- **Across packets:** verifier state now keeps each carried withdrawal's `digest`, so the same contradiction split over two packets is caught. A state written before v0.3.52 has no digest, and rule 7 applies as before.
- **Unchanged:** distinct ids keep rule 7, one id under two keys keeps rule 7, the same record twice and other duplicates stay as they were, and unversioned packets are unchanged.
- **Blame value `approver`:** new. As for `issuer` (v0.3.51), every consumer in this repository passes blame through as a string.
- **Both packages and both reference verifiers**, and the CDDL for the state entry.
- **Suite v0.3.52:** 1009 core vectors (248 positive, 761 must-reject), 15 new (`one-id--one-signer--*`), all must-reject. No existing outcome, invariant, blame, gap or reason changes.
- **Thanks** to Oleg Frolenko (Sanction Gate) and Takao Sato (VATE).

## 0.3.10 (prepared, not yet published)

`amep-protocol` 0.3.10 on PyPI and `@stafordtituss/amep` 0.3.10 on npm, with suite v0.3.51: 994 core vectors (248 positive, 746 must-reject), 16 approval-path vectors and 27 delegation-continuity vectors (2 of them in `from-the-model/`), 1037 in all, plus eleven cross-packet sequences (28 steps). Both packages agree with every expected result, and so do both reference verifiers. 0.3.9 shipped suite v0.3.24, so this release carries suites v0.3.25 to v0.3.51 (v0.3.50 is a separate change, not in this release); each has its own entry below.

Prepared so that outside readers can reproduce the W3C delegation-continuity folder (w3c-cg/agent-identity#8, 34 vectors) against a released verifier. The outside-party run by Muntaser Syed and Marius Silaghi (Florida Tech), and Kai Karlstrom's comparison of AMEP revisions, found three things against 0.3.9:
- **`check-suite` skipped `from-the-model/`**, so 0.3.9 counted 32 of the folder's 34. Fixed here: every subfolder is read and named in the count (stafordtituss/amep#273, entry below).
- **0.3.9 returned `unresolved` (I6) for `revoked-after-commit-log-order`**, whose expected result is `preserved`. The expected result is right. Since suite v0.3.33 (spec 5.12.7, "What a citation shows"), an effect receipt from outside the call's side, shown included in a verified, witnessed checkpoint below the revocation's index, places the effect first. 0.3.9 predates that and ordered a revocation only against the checkpoints the call and its effect cite. No change was needed on `main`: both packages return `preserved` there, and with that checkpoint below its witness quorum, `unresolved` (I6), need `ordering`.
- **Two of the folder's blame pins were stale** after stafordtituss/amep#187 (suite v0.3.35, below). They're updated on the folder's branch.

With 0.3.10, `check-suite` on that folder reports 34/34 `(positive 8, must-reject 24, from-the-model 2)` in both packages, and the two give the same outcome, invariant, blame, need and basis for all 34.

**Readings that change from 0.3.9.** Most of what's new is new rules for evidence 0.3.9 ignored, but some results change:
- **Blame (suite v0.3.35, #187):** where the call came before a revocation and only the effect after it, blame moves from `agent` to `server`. No outcome or deciding invariant changes.
- **What a citation shows (suite v0.3.33):** a revocation, or an approval's withdrawal, logged at or above the checkpoint an effect receipt cited moves from `preserved` to `unresolved` (I6, or I8), unless the effect's own receipt is logged before it or the grant sets `trust_post_view`.
- **Approval arguments (suite v0.3.48):** an approval with `args_digest` now binds the call's arguments, so an edited body under it is `violated` (I8), where 0.3.9 ignored the member and read `preserved`.
- **An organisation's own issuance policy (suite v0.3.51, spec 5.4.1):** a key that signs root mandates may bind an `issuance_policy`; a mandate that crosses one of its thresholds without the reviews it requires, or exceeds a hard maximum, is `violated` (I1), blamed on the new value `issuer`. A consumer outside this repository that lists blame values needs `issuer`. Only packets whose key set binds a policy are affected.
- **Approval order (suite v0.3.49, #264):** an approval's `issued_at` and `nbf` are now compared with each effect, not only the call, so an independent receipt of an effect before the approval is `violated` (I8) or, within the clock bound, `unresolved`; and a grant can ask for an approval's order to be shown by someone other than the approver (spec 5.10.5).
- **Chain links (suite v0.3.46):** a root mandate signed by a key whose controller isn't its principal is `violated` (I1), and a wrong `parent_digest` is `unresolved` (I7).
- **Malformed input (suites v0.3.38 to v0.3.41):** claim members of the wrong form, depths that aren't unsigned integers and empty audiences lists are malformed (`unresolved`, I7); each entry says what 0.3.9 did with them.
- **Results gain members:** `basis` and `with_notice` (v0.3.25), `blame_ref` (v0.3.32), and gap `cause` values.

`--check` and `check-suite` also compare `need` where a vector pins it (entry below).

## AP2 profile, settlement-amount version 2: grades that say what they rest on (unreleased, no suite change)

From google-agentic-commerce/AP2#424. Thanks to VoiceScapee, who pinned that the grade carries its basis and mode, that the profile version prints beside the field names, and that logs and decoded edges are two evidence grades with a re-read to upgrade one. Thanks to babyblueviper1, who asked whether an observation must carry the logs and pointed at exhibit3, a signed observation of the same transaction. Thanks to ofraMesseJ, for the scale question and for one settlement claimed twice. The expected results were committed first.

- **Basis, mode and profile in every amount result.** `mode` (default or strict) and `profile` (`amep-ap2-settlement/2`) print beside `amount_basis`, in the strict result too. `verdicts-amount.json` names the profile, the field names and the ISO table. `amount_grade_of` covers the pinned files.
- **Observation grades:**
  - `logs_carried`;
  - `edges_decoder_trusted`, which counts only by default;
  - `edges_reread`, naming who re-read and when;
  - `edges_contradicted`, `processor_signed`, `scheme_unknown` and `scheme_unsupported`, all `unresolved`.
  The signature scheme prints beside each observation. BIP-340 (`nostr-bip340/1`) is known but not checked: no vetted implementation is among this repository's dependencies, and adding one is left to the maintainer.
- **Scale.** ISO 4217 exponents come from a table pinned to the profile version. Every CAIP-19 amount carries `decimals`; one missing, or disagreeing between mandate and receipt, is unreadable.
- **Settlement reuse.** Claims on one transaction are served in the order of the processor's receipt times. A claim it no longer covers is `violated` (I2), server. Claims it can't order are `unresolved`. A batch that covers every claim is `preserved`.
- **Readings:** none of the 31 existing amount rows moves, and 14 rows are new.
  - **`amount-bundles.json`'s bytes changed:** version 2 requires `decimals` on CAIP-19 amounts, so the fixture was regenerated with `decimals: 6` on its USDC mandates and receipts. ECDSA signatures are randomized, so every signature is new too; the row names and readings are the same.
  - **Unchanged:** `verdicts.json`, `verdicts-checkout.json`, `verdicts-reference.json`, and the `bundles.json`, `sdk-bundles.json`, `sdk-bundles-v2.json` and `reference-bundles.json` fixtures others pin keep every byte.

## `check-suite` counts every subfolder (unreleased, packages only)

From the outside-party run of the W3C delegation-continuity folder by Muntaser Syed and Marius Silaghi (Florida Tech), and Kai Karlstrom's follow-up, on w3c-cg/agent-identity#8. The packages' `check-suite` read only `positive/` and `must-reject/`, so the two vectors in that folder's `from-the-model/` were never run and never counted: 0.3.9 reported 31/32 where the folder has 34. The reference verifiers (`verifier/python --check`, `verifier/typescript`) already read `from-the-model/`; the packages didn't.

- **`amep-protocol check-suite DIR`** (both packages) now reads every subfolder of DIR, `positive/` and `must-reject/` first, and prints the count per folder beside the total: `34/34 vectors (positive 8, must-reject 24, from-the-model 2)`. A JSON file that isn't a single-packet vector (`vectors/sequences/`, for one) is listed as not read, not skipped in silence. A vector with no `expect` fails.
- **Tests:** two per package, committed first and failing before the change: a suite with a `from-the-model/` folder is counted 3/3 with its folders named, and a failing vector there fails the suite.
- **No vector, outcome or core source changes.** On main, the core suite stays 949/949 in both packages, with `sequences/operation-state.json` now listed as not read.


## AP2 profile: the receipt says which reference form it uses (unreleased, no suite change)

From google-agentic-commerce/AP2#405. Thanks to VoiceScapee, who pinned that a receipt should name its reference form rather than leave a verifier to try both, and set out the six rows, with the tag's place inside the signed payload and the untagged-matching-neither case. Thanks also to taheri-h, for the downgrade surface a third form would open and for the label `legacy_untagged`. The expected results were committed first.

- **`reference_form`** inside the signed receipt payload: `closed_jwt` (current, AP2 #406) or `closed_presentation` (the earlier form). Each payment is labelled `current`, `legacy_tagged` or `legacy_untagged`, three distinct labels for a pass. An unknown tag (`unknown_form`, naming it) and a tag outside the signed payload (`unsigned_tag`) are `unresolved`, and so is an untagged receipt matching neither form. An untagged receipt matching neither form is `unresolved` too.
- **What a receipt binds.** A receipt that names this closed mandate's `transaction_id`, but whose digest binds another closed mandate, is `anchored_elsewhere`: `unresolved`, as spec 5.14 rule 2 and `p4-06` read an id that names a call its digest doesn't. A `transaction_id` is shared by every closed mandate for one checkout. A receipt whose digest binds this payment while another member it signed contradicts it fails an AP2 receipt check and reads `unresolved` (I7) today. That is a declared form the value doesn't match (`mismatch`), or another `transaction_id` (`id_mismatch`). A core rule that would make it `violated` (I7), blamed on the server, is proposed in `interop/ap2/README.md` and not added.
- **Readings:** none of the pinned rows moves. `verdicts.json` and `verdicts-checkout.json` keep every byte; all their receipts are untagged, labelled `legacy_untagged` in the new `interop/ap2/verdicts-reference.json`, with 10 bundles in `reference-bundles.json`.

## AP2 profile: the settled amount, and an amount that wasn't checked (unreleased, no suite change)

From google-agentic-commerce/AP2#424. Thanks to holistis, who found that AP2's receipts carry no amount and that a verifier which ignores one a receipt does carry passes a wrong amount; to zambodotdev, who split that into two cases, a disclosed amount that differs and one never stated, which must not look the same; to VoiceScapee, for the field shape (minor units as an integer string, currency or asset and network, the source as processor-asserted or chain-observed) and the gross/fee/net row; and to babyblueviper1 (Federico Blanco Sánchez-Llanos), for the settlement case and the five vectors with a real 1.00 USDC payment on Base. Before this, the AP2 profile took every executed amount from the closed mandate: a receipt stating 99999.00 against a 199.00 mandate read `preserved`, and nothing in `verdicts.json` showed that no amount had been checked. The expected results were committed first, in `packages/conformance/test/conformance.test.mjs`.

- **The profile reads what a receipt says it settled** (`settled_amount`) and the settlement it cites (`settlement_ref`), and a settlement observation signed by a party other than the processor, whose amount it decodes from the transaction's `Transfer` logs. Neither claim is in AP2's schema. Where there's something to compare, the closed mandate's amount is declared as the call's value (spec 5.8.5): an executed figure that departs from it is `violated` (I2), blamed on the server. An amount the profile can't read is `unresolved` (I7), not ignored. Gross, fee and net stated consistently are not a short payment.
- **`amount_basis`** on every payment: `settlement`, `receipt`, `closed_mandate` (not checked), `none` or `null`. An opt-in `strictAmount` reading makes an amount only the closed mandate states `unresolved` (I7), need `value`.
- **Readings:** `verdicts.json` and `verdicts-checkout.json` keep every byte, and the downstream AP2 packets too, so none of the 33 payments others joined against moves. Their amount bases (all `closed_mandate` where something executed) are in the new `interop/ap2/verdicts-amount.json`, with 31 new bundles (`amount-bundles.json`): babyblueviper1's five, eight on-chain split and allocation rows, three split rows in USD, four other USD rows, ten amount-form rows, and `s12-over-range-declined`, which pins spec 5.13.3 rule 2 for a declined out-of-scope payment (the BotVow divergence on AP2 #402).
- **LIMITS.md** no longer says AP2 adding an amount would close the gap: it closes only for receipts that state one, and only a settlement someone else can re-read checks it independently.
- **VoiceScapee's two pins** (AP2 #424, comment 8040481349), folded in before merge, with expected results committed first:
  - **The comparisons never collapse.** Every payment prints receipt vs mandate, receipt vs settlement and settlement vs mandate. Beside them it prints the comparisons the evidence calls for, and a combined `amount_grade`: the worst over those, with violated < not_established < established. The 27-row table is in `interop/ap2/README.md` and tested exhaustively.
  - **Cited evidence is required evidence.** A settlement the signed receipt cites must be read: if it can't be, or the receipt binds no payer, the payment is `unresolved` (I7), never `preserved` (spec P4). `settlement_not_readable` moves from `preserved` to `unresolved`. No pinned row moves, because none of those receipts cites a settlement.
  - **Splits are an allocation at the payer's outflow.** Each transfer counts for its own recipient, never summed over every log: the payee's net, the fees to recipients the receipt declares, and any undeclared edge, which is a payment to another party, `violated` (I2). A seller forwarding its fee later, in its own transaction, isn't part of the payment, so VoiceScapee's atomic 98/2 shape and their pay-then-forward shape both read `preserved`. The rows are 8 new `chain-*` bundles, synthetic in shape. VoiceScapee's Hedera transactions are the real source.
  - **One form for an amount** (VoiceScapee, 8040944318). The rule is a canonical integer string in minor or atomic units, nothing else. A decimal string, a JSON number, an exponent, a leading zero or `+`, whitespace or a negative is unreadable and holds: `unresolved` (I7), `amount_gap` `interpretable_amount`. An ISO amount is now converted as a string, so a value above 2^53 is compared exactly. These are 10 `form-*` rows, with expected results committed first.
  - **Not done:** expressing "processor-asserted isn't enough" as a minimum assurance on the mandate. AMEP's claims have no such member, so `strictAmount` stays the profile's fallback. A core `min_assurance` claim is left as an open question.

## A prior-authorization worked example for CHAI's Verified Authority Rate (unreleased)

`interop/chai-prior-auth`: the four prior-authorization cases from coalition-for-health-ai/responsible-ai-content#28, as signed packets, with the expected readings committed first. Thanks to Moe (moshewho, Clearly Applied AI), who proposed the scenario and its four outcomes, and asked for them to be kept as a worked example apart from the metric's text. A reviewer approves version 1 of a packet, and a corrected note makes version 2: held for fresh review, version 2 approved and sent (`preserved`), version 2 sent under version 1's approval (`violated`, I8, agent), and records that can't show which version was approved or sent (`unresolved`, I7, need `args_digest`). Seven packets in all, built from the suite's own test keys; both reference verifiers agree with `expected.json` on every one. Two readings differ from the metric's labels and are documented: a hold reads `preserved` ("nothing executed"), and an approval without `args_digest` reads `preserved` for a version it never saw (as S07). No spec, package or vector changes; `keys.json` is unchanged.

## An organisation's own rule for setting a grant's limits (suite v0.3.51, unreleased)

From Rachel Kimber (Full Circle Impact): individual competence and procedural compliance do not establish organizational governance competence, and accountability lands on the individual. AMEP checked the principal's standing and who controls the root key, but not whether the organisation followed its own declared process for a parameter. The expected results were committed first, in `interop/issuance-policy`. (v0.3.50 is a separate change.)

- **Spec 5.4.1 (new), fix P.** The key-set entry of a key that signs root mandates may bind an `issuance_policy` by digest (new record kind, role `policy`): rules that require reviews by distinct named reviewers, or a rationale, when a grant's budget, a limit, or its actions or resources cross a threshold, and hard maxima no review lifts. A `review` (new kind, role `reviewer`) signs the mandate's body and the policy; the mandate cites the reviews its issuer relied on, by digest, in `reviewed_by`. In an AMEP 0.3 packet, a breach is `violated` (I1), blamed on the new value `issuer`, never the agent. A bound policy that is missing, malformed or not the organisation's is `unresolved` (I7), need `issuance_policy`; a cited review the packet doesn't show, where the rest fall short, is `unresolved` (I7), need `review`. AMEP doesn't judge whether a number is wise, only whether the organisation followed its own signed rule.
- **Honest limit:** deployed verifiers ignore key-set members they don't know, so P doesn't fail closed in them, as for S (v0.3.48).
- **Blame value `issuer`:** checked against the consumers in this repository. The verdict record, the MCP server, both CLIs, the schemas and the downstream canary carry blame as a string and pass it through unchanged; none lists the values. A consumer outside the repo that does needs the new one.
- **Both packages and both reference verifiers**, schemas and CDDL (`issuance_policy` and `review`, the packet members, `reviewed_by`, the key-set member, the roles `policy` and `reviewer`).
- **Suite v0.3.51:** 994 core vectors (248 positive, 746 must-reject), 21 new (5 positive, 16 must-reject) (`issuance-policy--*`). No existing outcome, invariant, blame, gap or reason changes. `keys.json` gains fourteen keys.
- **Thanks** to Rachel Kimber (Full Circle Impact), whose paired case is P01 to P03.

## An approval's order shown by someone other than its approver, and an effect before its approval (suite v0.3.49, unreleased)

Two holes in how AMEP orders an approval against what it authorizes. The expected results were committed first, in `interop/approval-order`.

- **Spec 5.10.5 (new), fix O.** From Kai Karlstrom's and Muntaser Syed's rows on the W3C public-agent-identity list (thread "Sealed approvals before an agent acts"), with Michael Barbosa's DEUSPROOF seal model. An approval was placed before the call only by its own `issued_at`, the approver's claim, so one signed after the call and dated before it read `preserved`. A grant can now ask for more with the claim member `approval_order: "witnessed"`, strictest over the chain. Under it, in an AMEP 0.3 packet, the approval counts only if someone other than the approver shows it existed before the call. First, and with no clock involved, the server's receipt or call statement carries the complete signed approval's digest in the new `approval_digest`: Michael Barbosa (DEUSPROOF) pointed out on the list that this path is the stronger one, because it doesn't depend on clocks. Otherwise, a timestamp of the complete signed approval, from neither the approver's nor the host's operator, is before the call's earliest time (the invocation's and every receipt's and statement's, less clock skew). Otherwise `unresolved` (I7), need `proof_of_existence`, cause `approval_order`. A seal over the unsigned body doesn't count (Muntaser's control). A server's `approval_digest` that names another approval is `unresolved` (I7), need `approval`. Verifiers before v0.3.49 already fail closed on the member (Section 16).
- **Spec 5.12.8, a timestamp may state no accuracy.** From Michael Barbosa's note on the same thread: DEUSPROOF's `check.py` compares GitHub's time with the token's directly, with no margin, and the token states no accuracy. A timestamp may now leave `accuracy` out, as an RFC 3161 token may. Then the key set's `accuracy` for that time-stamping key applies, and with neither the timestamp bounds nothing, anywhere. Under fix O that reads `unresolved` (I7), need `proof_of_existence`, cause `accuracy_unknown`. Before v0.3.49 such a timestamp made the packet malformed; no existing vector has one.
- **Spec 5.10, fix K (stafordtituss/amep#264, Kai Karlstrom).** An approval's `issued_at` and `nbf` were compared with the call's time only, so an independent receipt of an effect at 5, under an approval issued at 9 or valid from 9, read `preserved`. Both are now compared with each effect too, under the same clock bounds as `expiry`: clearly before is `violated` (I8), agent; within the bound `unresolved` (I8), need `ordering`. His two cases are in the suite as he wrote them. His second point, an effect timed before its own call, is left as a recommendation (`interop/approval-order`, K06): three existing vectors time an effect before its call, so it needs its own decision.
- **Both packages and both reference verifiers**, schemas and CDDL (`approval_order` in claims, `approval_digest` on receipts and call statements).
- **Suite v0.3.49:** 973 core vectors (243 positive, 730 must-reject), 24 new (19 `approval-order--*`, and four `approval-time--`/`approval-window--` effect cases with one positive bound case), 16 of them must-reject. No existing outcome, invariant, blame, gap or reason changes (checked against v0.3.48's package on every core vector). `keys.json` gains eight keys for the new cases.
- **Thanks** to Kai Karlstrom (the row that moved the call between `issued_at` and the seal, and #264), Muntaser Syed (the unsigned-body control and the key-retired pair) and Michael Barbosa of DEUSPROOF (the seal model, the clock-free server path, and the missing accuracy).
- **Regenerated:** Appendix B, the site, the browser page, the MCP bundle, and `interop/verdict-record/`.

## An approval that binds the call's arguments (suite v0.3.48, unreleased)

From SendGuard's edited-body case. Thanks to Sokos Lee (SendGuard), who brought the case, wrote the fixture and its mapping, and agreed on reusing `args_digest` across the approval, the invocation and the ESP's call statement (#238). The approver says yes to an email offering a $99 plan, and the runner sends one offering $129 under that yes. The host's invocation and the ESP's statement both carry the digest of the $129 body, so they agree, and the approval's `args_digest` for the $99 body was an unknown member that every verifier ignored: `preserved`. The expected results were committed first, in `interop/dispatch-conditions` (fix S, cases S01 to S07) and in `interop/sendguard-email/shared-vector`.

- **Spec 5.10.4 (new).** An approval may carry `args_digest`, over the full approved arguments. In an AMEP 0.3 packet it then covers a call only if the invocation carries the same `args_digest`; a different one is `violated` (I8), blamed on the agent (S1). An invocation with none is `unresolved` (I7), need `args_digest` (S2). `args_unbound: true` on an invocation or a call statement says the arguments hold numbers outside the I-JSON range; it is never compared, and under such an approval the gap carries `cause` `args_unbound` (S3). A malformed approval `args_digest`, or one in an unversioned packet, is `unresolved` (I7), need `approval`. Sections 5.8, 5.14, 10.5.1, 15.2 and 16 updated.
- **Deployed verifiers don't fail closed on it.** Nothing on main makes a verifier reject an approval member it doesn't know, so a verifier built before v0.3.48 still reads the edited-body case as `preserved`. Spec 5.10.4 says so, and a `crit`-style member is left open.
- **Both packages and both reference verifiers** (`packages/python`, `packages/js`, and through them `verifier/python` and `verifier/typescript`). Schemas and CDDL gain the approval's `args_digest` and `args_unbound` on invocations and call statements.
- **Suite v0.3.48:** 949 core vectors (235 positive, 714 must-reject), 10 new (`approval-arguments--*`), 7 of them must-reject, S01 to S07 among them, built from the suite's own keys with SendGuard's arguments. No existing outcome, invariant, blame, gap or reason changes. `keys.json` is unchanged. v0.3.47 is left to #249.
- **Readings:** S02, S04, S05 and S06 move from `preserved` to the expected results in both packages; S01, S03 and S07 are unchanged. In the shared vector, `tampered-edited-body` now reads `violated` (I8), agent, so today equals proposed for all four packets.
- **Regenerated:** Appendix B, the site, the browser page, the MCP bundle, and `interop/verdict-record/`.

## Chain links: whose authority a mandate grants, and a parent digest that doesn't match (suite v0.3.46, unreleased)

From AMEP's readings of ADAE's delegation vectors (danielcarredano/ADAE#81, rerun on the snapshot of ADAE#92), where two cases read `preserved` and ADAE rejects them. The expected results were committed first, in `interop/anchors-floors-chains` on stafordtituss/amep#245 (G6); the other gaps there are still open on that PR.

- **Spec 5.4, DEL-005 (root issuer substitution).** In an AMEP 0.3 packet, where the key set names the `controller` of the key that signed a root mandate, the controller must be the mandate's `principal`. Otherwise `violated` (I1), blamed on the delegator. Where no controller is named, the rule doesn't apply, as for Section 5.5 rule 1.
- **Spec 5.5, DEL-006 (wrong parent digest).** A delegation's `parent_digest` must be the digest of its parent on the chain. Until now it was read only as a citation (Section 12.4.1), so a wrong one was just a citation that failed. Now it's `unresolved` (I7), need `parent_digest`, `ref` the delegation. It's checked after every hop's attenuation rules, so an I1 violation still decides. Section 10.5.1 lists the new `need`.
- **Both packages and both reference verifiers** (`packages/python`, `packages/js`, and through them `verifier/python` and `verifier/typescript`).
- **Suite v0.3.46:** 939 core vectors (232 positive, 707 must-reject), 6 new (`chain-links--*`), 3 of them must-reject. No existing outcome, invariant, blame, gap or reason changes: every result of the 933 is the same as before. `keys.json` is unchanged.
- **ADAE snapshot readings (ADAE#92):** DEL-005 now reads `violated` (I1), blamed on the delegator, and DEL-006 `unresolved` (I7), need `parent_digest`, ref node-1, both matching ADAE's reject. The other 27 readings don't change.
- **Regenerated:** Appendix B, the site, the browser page, the MCP bundle, and `interop/verdict-record/` (980 records).

## `--check` compares `need` (unreleased)

A vector's `expect` could already pin `gaps` (v0.3.32), but a top-level `need`, as the two acceptance-only vectors of `interop/w3c-agent-identity/delegation-continuity` carry, was never read: a verifier returning any gap, or none, passed them. Raised on w3c-cg/agent-identity#8, where the delegation-continuity folder writes `need` for some unresolved cases and could pin it for the rest.

- **Spec 15.2.** Where `expect` has `need`, a Verifier passes only if one of the verdict's `gaps` has that `need`. The gap's `ref`, `cause` and other members are not compared, so an `ordering` gap can be named without pinning its bounds. No new value of `need`.
- **Both reference verifiers' suite checks** (`verifier/python/amep_verifier.py --check`, `verifier/typescript/amep_verifier.mjs`) apply it. No vector, outcome or core source changes; the core suite (933, with stafordtituss/amep#187 merged) and the delegation-continuity folder (34) pass as before.
- **The packages' own `check-suite`** (`packages/js`, `packages/python`) compared only the outcome and the deciding invariant. Both now also compare `need`, and the members Section 15.2 already names (`within_window`, `basis`, `with_notice`, `blame`, `blame_ref`, `gaps`), so all four suite runners apply the same rule.
- **CI checks that a wrong pin fails.** `tools/expect_control.py` takes a vector that pins each of those members, gives the pin a wrong value, and requires all four runners to refuse it. For `need` it is `revoked-between-claim-and-commit-acceptance-only` with `ordering` in place of `receipt`.

## Blame for an effect after a revocation when the call came before it (suite v0.3.35, unreleased)

Proposed as suite v0.3.35 and now built on suite v0.3.43, merged from main; the number v0.3.35 was kept for it. From Kai Karlstrom's review (stafordtituss/amep#168), after his harness run of the W3C delegation-continuity vectors (w3c-cg/agent-identity#8).

- **One test for "the agent's own" (5.12.8 and blame).** From Kai Karlstrom's review of 76571c9: the admission rule of 5.12.8 and the blame rule used different tests, so one verdict could trust a record as the agent's admission and then use it to blame the server. Both now use the signing key: the invocation's key, or a key whose `controller` is the actor. `observed_by` no longer makes a record the agent's (the key decides, 5.8.1 rule 3), and a key that only shares the agent's operator is that operator's word (`supplier_honest`). Two vectors change: `time--the-actor-s-own-receipt-after-the-revocation--its-clock-bound-stated` (basis now `supplier_honest:op:agent-t.example`, blame `server` as before) and `blame--the-call-before-the-revocation--the-effect-after-it--observed-by-the-agent-itself` (blame `agent` → `server`). No outcome or invariant changes.
- **Spec 5.12 rule 1 and 10.5.1, blame.** Blame names the party whose own signed record is the first to depart from authority, as 10.5.1 already said. Where the call came before a revocation and only an effect came after it, that record is the effect's, so blame is `server`, not `agent`.
  - **The agent's own record.** Blame stays `agent` only where the effect record is the agent's own: signed by the invocation's key, naming the invocation's `actor` in `observed_by`, or signed by a key whose `controller` is the `actor`.
  - **A shared operator alone doesn't move it.** It says who runs the key, not who could stop the commit.
  - **Notice doesn't move it either.** No AMEP record lets an agent withdraw a call already in flight.
  - **No blame** where the call's own order against the revocation rests only on the default clock bound.
- **Spec 5.12.9 rule 1** (middle hops) says the same.
- **One function for the test (Kai Karlstrom's optional point).** The I6 blame now calls `actor_own` (Python) and `actorOwn` (JavaScript), the function 5.12.8's admission uses, instead of repeating its key test. No verdict changes: the same 933 results with and without it.
- **Merged with main at v0.3.43.** No conflict in either core. Two vectors from v0.3.33, `time-bounds--the-issuer-s-stated-time-governs--and-the-effect-came-after-it` and `time-bounds--the-registration-governs--and-the-effect-came-after-it`, are among the seven that move to `server`.
- **Suite v0.3.35:** with v0.3.43 merged in, 933 core vectors (229 positive, 704 must-reject). 3 are new (`blame--*`), and 8 pin their `blame`: seven move from `agent` to `server`, and one pins none. No outcome or deciding invariant changes. `keys.json` gains one key.
- **`interop/w3c-agent-identity/delegation-continuity`:** `revoked-between-claim-and-commit` and `middle-hop-revoked` now expect `blame: server`.
- **Both reference verifiers and the browser build.** **Regenerated:** the site, the MCP bundle, and `interop/verdict-record/` (974 records).

## Verifying by hand: five inputs the page let through (unreleased, no suite change)

Laurie Scheepers (GRASP) checked every signed object in the d1 and d2 dispute packages by the steps of `spec/verify-by-hand.md`, without AMEP's code, and reported five inputs those steps accepted that the spec refuses, plus a receipt that verified in the wrong case (CodeTonight-SA/grasp#48). Both reference verifiers already refused all five. The page, and `tools/verify_by_hand.sh` that follows it, did not. The expected results were committed first, in `interop/payment-dispute/by-hand/expected.json`.

- **Step 0 (spec 12.1).** The duplicate-name check now compares the path of each object and array as well as each value (Laurie's command), so `"limits": []` before the real `limits` is found.
- **Step 1 (spec 12.2).** In a packet that declares `amep_version` "0.3", a proof without `"v": 2` is refused.
- **Step 2 (spec 12.2, 12.4).** The proof's `alg` must be its key's. A key marked revoked is refused, and the object is placed in its key's `nbf`–`exp` interval (and before `revoked_at`) by its own time. The role table now lists every kind the reference verifiers sign-check, so the script no longer refuses state, closure, forwarding, binding and time records it didn't know.
- **Approval digests.** The page now leaves `value.period_spent` out of `effect_digest` as well as `t` (Section 5.10), and `value.amount` for a capped approval.
- **Receipts bound to their call.** Every receipt in the five `interop/payment-dispute` packages now carries `invocation_digest`, so d1's receipt placed in d2 is refused by hand and by both verifiers (`unresolved`, I7). Verdicts are unchanged (5/5 against `expected.json`); the packets, their signed verdicts and their digests change.
- **CI** runs `interop/payment-dispute/gen.py --check` and `interop/payment-dispute/by-hand/check.py --check` (6/6: refused by both verifiers and by hand).
- No vector, outcome or core source changes.

## The suite read in the locale's encoding (unreleased, tooling only)

Xinghua Zhao reported on aaif/wg-attestation-and-evidence#1 that `verifier/python/amep_verifier.py --check vectors` stopped with a `UnicodeDecodeError` on a cp936/GBK system, at `positive/identifier-in-nfc-with-non-ascii-characters.json`. `check_dir` opened the vectors and `keys.json` without naming an encoding, so Python decoded them as GBK. Thanks to Xinghua for the report and the exact place it failed.

- **Every text read and write names UTF-8.** In `verifier/python/amep_verifier.py`, `tools/*.py` and `packages/python` (whose CLI now also decodes stdin as UTF-8), along with each subprocess call that decodes the other verifier's output. The JavaScript side already passed `"utf8"` everywhere, and Node doesn't read the locale.
- **CI checks it.** `tools/encoding_check.py` fails on any text-mode `open()`, `read_text`/`write_text` or `text=True` subprocess call in those folders that doesn't name its encoding, and the conformance workflow also runs the full suite with `EncodingWarning` as an error and again under `LC_ALL=zh_CN.GBK`.
- No vector, outcome or core source changes.

## Two spec-text gaps from the automotive cases (suite v0.3.43, unreleased)

Running the in-car cases of `interop/automotive` (stafordtituss/amep#233) against both reference verifiers gave two results the specification text didn't say. Both verifiers already agreed, and their answer was the safer one, so neither verifier changes: the spec gets the text, and the suite gets vectors that pin it. The expected results were committed first, in `interop/automotive-spec-gaps` (cases A1, A2, B1 and B2).

- **Spec 7.1 rule 10: `per_effect`.** The rule listed `per_call` and `per_period`, but both verifiers also compare `per_effect` for the same `unit` and `actions`: a delegation that raises it is `violated` (I1), blamed on the delegator ("per-effect limit raised"). Automotive case c3.
- **Spec 10.5: a packet with no invocations.** An evaluation that gives no results is `unresolved` (I7), gap `{need: "invocation", ref: "-"}`: a packet that records no call establishes nothing about any action, and missing evidence is never permission (P4). Its records still update carried state (10.7), so a withdrawal synced on its own is carried to the next packet. Automotive sequence e6, step 1.
- **Suite v0.3.43:** 930 core vectors (229 positive, 701 must-reject), 3 new over v0.3.42 (`delegation-raises-the-per-effect-limit`, `delegation-lowers-the-per-effect-limit`, `a-packet-with-no-invocations`), and 1 new cross-packet sequence (11 in all), a packet with no invocations that still carries its verified withdrawal. No existing outcome, deciding invariant or core source changes.

## Three approval gaps from the HAP v2 vectors (suite v0.3.42, unreleased)

Writing AMEP's readings of CoSAI WS4's HAP v2 vectors (`interop/cosai-hap-v2`, cosai-oasis/ws4-secure-design-agentic-systems#410, SangHyun Hwang's human-approval vectors) turned up three things AMEP couldn't say. The expected results were committed first, in `interop/approval-gaps-from-hap` (cases a01 to a14, b01 to b07, c01 to c07).

- **Spec 5.10.3 (new): an approval conditioned on the running total.** `max_total: { amount, unit, period, of? }` on an approval: it covers its effect only while the period total of `of`'s `per_period` limit (the root mandate by default), this effect included, stays at or under `amount`. Over it: `violated` (I8), blamed on the agent. A total that can't be established: `unresolved` (I7), `period_total`. Holds count against the approval's own ceiling: `held_outcome`. No such limit on that node: `unresolved` (I7), `approval_total`. A unit other than the debit's: `violated` (I8). A malformed member, or an `of` not on the chain: `unresolved` (I7), `approval`. HAP-005. Prior art: AP2's `payment.budget` and Verifiable Intent §4.5.
- **Spec 5.10.3: what the approver was shown.** `shown_total: { amount, unit }`, only beside `max_total` (same unit) and `issued_at`, else malformed. Effects in the packet that the evidence orders strictly before `issued_at`, on the two clocks, that come to more than `shown_total`: `violated` (I8), blamed on the host. Effects too close to call plus the carried window total over it: `unresolved` (I8), `ordering`. An overstated `shown_total` is no finding. Hashing the ordered effects (`prior_effects_head`) is left as a later strengthening.
- **Spec 5.10: an approval's window on two clocks.** Section 5.12.3, with the v0.3.20 default-reach rule, now applies to an approval's `nbf` (against the call) and `expiry` (against the call and each effect), pairing the approval's key with the invocation's key and with each effect's observer key. Clearly outside: `violated` (I8). Too close: `unresolved` (I8), `ordering`. One clock: unchanged. HAP-009.
- **Spec 5.10.2 rules 6 and 7, 10.7, 10.7.1: withdrawals carried across packets.** A new state member, `approvals_withdrawn: { "<approval id>": { t, kid, ref } }`, records every verified withdrawal with standing, the earliest per approval, for approvals that name no revocation log. A later call citing the approval is judged as if the withdrawal were in its packet, at its time and under its key. Signed carried state that drops an entry is a rollback. And a verified withdrawal in force now decides before an unverifiable one. HAP-007 step 1.
- **Suite v0.3.42:** 927 core vectors (228 positive, 699 must-reject), 44 new over v0.3.41, and 3 new cross-packet sequences (10 in all) for the exit side of carried withdrawals. `keys.json` gains eight keys. Three new vectors are deliberately schema-invalid (95 now). The JSON Schemas and the CDDL gain `max_total`, `shown_total` and `approvals_withdrawn`. `mutation.py --check`: 203 mutants, 190 killed, and the 13 survivors are all listed as equivalent.
- **Existing vectors.** No outcome or deciding invariant changes. Two keep `unresolved` (I8), but are now decided by a different gap, because the approval they cite expires 80 seconds after the call, on a key of a named operator that declares a 3-second skew, against a host key that declares none: by the window rule above, that edge is within the reach (3603 seconds), so it is not established that the approval was still in force. The deferred window gap (ref `ap-1`) now comes before the gap each was written for. They are `approval-time--issued-within-the-clocks--bound-of-the-call` (was the `issued_at` gap, ref `ap-1`) and `approval-withdrawal--within-the-clocks--bound-of-the-call` (was the withdrawal's ordering gap, ref `r-1`). Neither vector pins its gaps. The carried state some vectors leave on exit gains `approvals_withdrawn`.
- **Expected results corrected.** In `interop/approval-gaps-from-hap/expected.json`, a04's result today is `unresolved` (I7, `period_total`), not `preserved`: Section 7.6 rule 5 already asks for the total of a window nobody established, approval or not. a11 and a12 use a `max_total` of 500000, so that the ceiling holds and the `shown_total` check decides.

## An empty audiences list (suite v0.3.41, unreleased)

`paper/eval/mutation.py --check` on v0.3.40 reported one surviving mutant that is not equivalent: deleting the core's check that `audiences` is a non-empty list of patterns. Since v0.3.39 the claim-type check catches `audiences` given as a string, so the earlier mutant witness no longer tells that mutant apart, and nothing in the suite gave an empty list.

- **Spec 5.3 (clarified).** `audiences` is a non-empty array of audience patterns, as the JSON Schema (`minItems` 1) and the CDDL already said. An empty array is malformed: `unresolved` (I7), need `well_formed_evidence`, `ref` the node, checked before any rule reads it. It is not an intersection that admits no service. Both reference verifiers already did this.
- **Suite v0.3.41:** 883 core vectors (218 positive, 665 must-reject), 2 new over v0.3.40, `mandate-with-an-empty-audiences-list` (ref `m-1`) and `delegation-with-an-empty-audiences-list` (ref `d-1`), from the entries added to `paper/eval/mutant-witnesses.json`. Both are deliberately schema-invalid (92 now). No existing outcome changes. `mutation.py --check` passes with no unlisted survivors.

## Malformed input the two verifiers disagreed on, found by differential fuzzing (suite v0.3.40, unreleased)

Proposed as suite v0.3.40, after v0.3.39 (#213, the type of every claim member), on which it is built; renumber if they land in another order.

`tools/diff_fuzz.py` (from the mutation branch, merged here) runs both reference verifiers on seeded structural changes to the vectors. Two runs, one with any structure and one `--well-typed`, found packets on which one verifier gave `preserved` and the other `unresolved` (I7), packets on which one decided on a malformed claim set, and packets on which one or both raised instead of giving a result. The rule is the one P4 and Section 10.2 already give: malformed evidence is `unresolved` (I7), never `preserved`, and nothing is decided on it.

- **Spec 5.2, packet members (clarified).** A record list that is not an array of objects, or a `pinned_adapters` that is not a map of strings, makes the packet malformed: every invocation `unresolved` (I7), need `well_formed_packet`. A record whose `id` is not a string is found by no reference.
- **Spec 5.3, the claim set itself (clarified).** A claim set that isn't an object, lacks `ceiling` or `exp`, or carries neither `actions` and `resources` nor `grants`, is `unresolved` (I7), need `well_formed_evidence`, `ref` the node, checked before the limits and before #213's member types. The types of the members themselves (budget, ceiling, actions, data, purpose and the rest) are #213's.
- **Spec 10.2, an invocation's and a receipt's form (clarified).** An invocation without a string `id`, a valid `t` or a well-formed `declared`, or with an `actor` that isn't a string or a `derived_from` or `influenced_by` that isn't an array of ids, is malformed before every step, `ref` its id or `?`. A reference that isn't a non-empty string is reported as `-` in a gap, and a record without a string id as `?`, so the two verifiers print the same `ref` (10.5.1). A receipt whose executed body lacks a string `action` or `resource`, an effect class or a valid `t`, or whose `released` or `accessed` isn't an array, is malformed at step 11, right after its signature, `ref` the receipt, so it is found before an approval is checked against it (step 15).
- **Spec 5.14 and 10.4 (no change).** A call statement whose `observed_by` isn't a string is malformed (rule 1), before the forwarding chain is walked on it; a receipt whose `invocation` isn't a string is an orphan (10.4), gap ref `-`. A chain's grant members are checked node by node in both verifiers, root first.
- **Spec 10.3 (clarified).** A decision that names no invocation is reconciled with nothing, and a fail-closed deny never turns a malformed invocation's `unresolved` (I7) into I10.
- **Spec 5.12.4 and 10.7.1 (no change).** A call inside a grant's propagation window after its root grantor's standing ended is `preserved` with `within_window` (Python raised there), and a carried-state record whose `spent` is null is not well-formed, so it doesn't count (JavaScript counted it as a fork).
- **Suite v0.3.40:** 881 core vectors (218 positive, 663 must-reject), 38 new over v0.3.39: the 14 mutant witnesses of `paper/eval/mutant-witnesses.json` and 24 fuzz witnesses, each an existing vector with the fuzzer's minimal change. No existing outcome changes. Spec 15.2 now gives the suite's true size (it said 828). Nine claim-type vectors and three claim-type fuzz witnesses drafted here were dropped in favour of #213's.
- **`interop/mcp-rug-pull`:** its mandates and receipts carry `internal->svc:invoice-enrich`, which doesn't match 5.1.2's data-flow pattern. Neither #213 nor this change enforces the pattern (both type a flow list as an array of strings), so the six cases are unchanged; whether the pattern should be enforced is left open.

## APE release gate: the verdict is about a session log and names its mandate (unreleased)

After JFrog's review of the APE integration (jfrog/agentic-process-evidence#18), the verdict statement is about one session, like APE's session alignment evidence, and names the owner's delegation scope it was judged against. The scope is no longer referenced from the APE evidence, so a session can be judged again when the scope changes.

- **Spec 10.8 (clarified).** The statement's subject may be what the evaluated actions are about instead of the packet, including, for integrations such as APE, the stored session log as `{uri, digest}`. A new OPTIONAL predicate member, `mandate` (`name`, `uri`, `digest.sha256` over the stored bytes), names the mandate the packet was judged against. It sits beside the verdict record, not in it, so the record is unchanged.
- **Both reference packages.** `statement()` accepts a subject with a `uri` instead of a `name` (a `name` still works), and a `mandate` argument. Python `verdicts.py` and JS `verdict.mjs`, with a unit test each.
- **`interop/jfrog-ape/release-gate/`.** Each verdict's subject is its session log, equal to the `sessionsLogs[]` entry, and `predicate.mandate` names the scope. The `delegation` context artifact is gone from the APE evidence, so the evidence and packet digests change; the session logs and scope don't. The gate takes `--accepted-mandate`: a verdict under another mandate is set aside, not refused; a verdict whose packet holds another mandate than it names is refused; every declared session needs exactly one verdict under an accepted mandate; and with none at all, the gate rejects. New fixtures: a broader scope and two more verdicts on the violated session, with five new cases, committed as expected results before the gate changed.
- **Regenerated:** the rendered spec page, and `interop/verdict-record/` (its records name the Python sources by digest).

`interop/jfrog-ape/` (the earlier approved-push example) is unchanged and keeps the earlier design; its README now says so. No suite change; no vector changes.

## Every claim member of the wrong form is malformed (suite v0.3.39, unreleased)

Proposed as suite v0.3.39, after v0.3.38 (#208). Renumber it if the open suite PRs land in another order.

v0.3.38 made a `depth` that isn't an unsigned integer malformed. The other members the claims table types had the same gap. A new differential check, run on `main` at `c1d843a`, found 35 of 60 wrong forms that one or both verifiers didn't refuse, including:
- a `budget` given as a string: the JS verifier compared it as a number and the Python one refused it;
- `deny_actions` or `deny_resources` given as a string: ignored by both verifiers, which lifted the denial;
- a non-string `purpose`: accepted by both;
- an unknown `ceiling`: `violated` (I2) in JS and `unresolved` (I7) in Python;
- `actions` given as a string: `violated` (I1) in Python and `unresolved` (I7) in JS.

- **Spec 5.3 (clarified).** A claim member whose value isn't of the form the table gives is malformed: `unresolved` (I7), need `well_formed_evidence`, with `ref` the node. This covers the pattern and data-flow lists (arrays of strings), `ceiling` (an effect class), `purpose` (a string), and `depth` and `budget` (unsigned integers). The form is checked before any rule reads the value.
- **Both reference verifiers** do this in one place, `claim_shape_error` and `claimShapeError`, which replace v0.3.38's depth-only check. They run before attenuation, as that check did.
- **`tools/claim_type_check.py` (new, in CI).** It puts every wrong JSON type into each typed member, runs both verifiers, and fails unless each packet is `unresolved` (I7) in both. Here, all 60 wrong forms over 9 members pass.
- **Suite v0.3.39:** 843 core vectors, 6 new. Five are must-reject: a string budget, a fractional budget, an unknown ceiling, actions given as a string, and a purpose given as a number. One is positive: a budget written `5.0`. No existing outcome changes. The five must-reject vectors are schema-invalid by design.
- **Regenerated:** the browser build, the site, the spec's Appendix B, the MCP bundle (and its test's count) and `interop/verdict-record/` (884 records). #203's ADAE packets are unchanged.

## A depth that isn't an unsigned integer, and the default-bound reason text (suite v0.3.38, unreleased)

Proposed as suite v0.3.38, after the open #187 (v0.3.35), #192 (v0.3.36) and #201 (v0.3.37); renumber if they land in another order.

- **Spec 7.2, a malformed `depth` (clarified).** Section 5.3 types `depth` as an unsigned integer, but neither reference verifier checked it. They checked only that a child's depth is below its parent's and that depth 0 isn't delegated, so a hop at −1 could keep delegating at −2, −3 and so on, past the depth-0 stop. A negative, fractional or non-numeric `depth`, on a mandate, a delegation or an intent, is now `unresolved` (I7), need `well_formed_evidence`, `ref` the node. `1.0` is the integer 1. Found by the ADAE cross-reading (#203, case `hop-gap`). A string depth also split the verifiers: Python gave `unresolved` (I7) from a type error, with the gap on the invocation, and JavaScript gave `preserved`.
- **The default-bound reason (5.12.2 and 5.12.3, v0.3.20).** Where one key declares its skew and the other doesn't, the reason said the order rested on "the default Ns bound ..., which neither key declares". It now names the key that declares none, and the default it takes for it. The text is unchanged where both keys are silent. Reasons aren't part of any expected result, so no vector changes.
- **The ordering gap's basis, pinned.** A session read the result's `basis` as empty for a call an hour after a revocation, with one key declaring 1 s and the other silent. Both verifiers already put the order on the gap (`bound` 6, `basis` `default`, each source's bound, `apparent_order`, `margin`), as 5.12.2 says. The result's own `basis` (5.12.8) names the trust assumptions of an order that was decided, and this one wasn't. A new vector pins the gap.
- **Suite v0.3.38:** 837 core vectors (214 positive, 623 must-reject), 9 new: six malformed depths, one depth written `1.0`, and the two one-key-silent ordering cases. No existing outcome changes. `keys.json` gains one key.
- **Both reference verifiers, the browser build** and the regenerated site, MCP bundle and `interop/verdict-record/` (878 records). The schemas already typed `depth` as an integer of at least 0, so the six malformed depths are schema-invalid by design (53 in all). `tools/validate_schemas.py`'s built-in validator took `1.0` for a non-integer, where JSON Schema (and the `jsonschema` package) count any number with a zero fractional part; it now agrees.
- **`interop/owasp-agentic-evidence/results.json`:** one reason now names `host-pdp` as the key at the default. #203's `hop-gap` now comes out `unresolved` (I7), as its `expected.json` says, in both verifiers.

## Release gate: every session of a process must be assessed (unreleased)

`interop/jfrog-ape/release-gate/gate.py` checked that a verdict's packet came from one of the APE evidence's session logs, but not that every session was assessed. So a clean verdict on session 1 passed a process whose session 2 wrote outside the scope.

- **The gate now takes one verdict and packet pair per session.** It refuses unless every session in `sessionsLogs[]` is assessed exactly once, and the worst verdict decides: any `violated` is REJECT, then any `unresolved` is HOLD, and PASS only if all are `preserved`.
- **`--required-sessions` (new)** takes the orchestrator's own list of the sessions a release needs. Every listed session must be declared and assessed, so a session the APE evidence leaves out is caught too.
- **New fixtures:** `two-sessions` (one clean session and one that rewrites `config/prod/limits.yaml`) and `two-clean`, with seven new cases, committed as expected results before the gate changed. Against the old gate, four of them failed. The existing cases reproduce byte for byte, and both reference verifiers agree on every packet.
- **`interop/jfrog-ape/gate.py`** (the earlier example) now refuses any process that doesn't declare exactly one session, and checks that the packet is about that session.
- **The README** now states what a release gate can't do: undo an action already taken, run an approval workflow, or find sessions the evidence and orchestrator don't name. The observer receipts are fixtures.

No specification or suite change; no existing vector changes.

## The results a call acted on, who was paid, and how long evidence is kept (suite v0.3.34, unreleased)

Builds on suite v0.3.33. Three gaps that no AMEP record covered.

- **Spec 5.14.2, the results a call acted on (new).** A server's call statement may carry `result_digest`, the digest of the result it returned. The host's invocation may carry `results_received`, the digest of each earlier call's result as the host received it.
  - A difference is `violated` (I4), blamed on `transport`: the agent acted on content its server never sent, the way an injection can ride in a tool result.
  - With no signed result statement, the call is `unresolved` (I7), need `result_statement`.
- **Spec 8.3, who was paid (new).** From the OpenID AIIM agentic commerce use case (Francesco Marinoni Moretto): name the payee in a way a verifier can check, through any acceptable identity source, with no single source required.
  - **A binding:** a new record, `binding` (`subject`, `identity: {scheme, value}`, `nbf`/`exp`; packet member `bindings`), signed by a key with the new role `binder`.
  - **The requirement:** a grant's `payee_binding`, with optional `schemes`, which each hop can only narrow, requires a binding of a financial call's payee, by a source of neither the actor's operator nor the payee.
  - **Otherwise:** `unresolved` (I7), need `payee_binding`. The basis names `binder_honest:<kid>`.
- **Spec 10.9, how long the evidence is kept (new).** From Darren Wright (Sencor): a check run later on evidence that is gone is held, not a pass.
  - **The requirement:** a grant's `retention.for` (seconds) requires each receipt to commit to keeping its evidence, with `retention: {until, by}`.
  - **Otherwise:** a missing or short commitment is `unresolved` (I7), need `retention_commitment`.
- **Spec 5.14, the task a call ran as.** A call statement may carry `task`, the identifier of the task the call ran as, for calls a protocol runs as tasks (MCP Tasks; modelcontextprotocol/agents-ig#31, Composition with Tasks, from @LucaButBoring's question). It joins the statement to the task's records; the statement is still bound to its call by `invocation` and `invocation_digest`, and no verdict changes.
- **Suite v0.3.34:** 828 core vectors (213 positive, 615 must-reject), 20 new: `results-received--*` (5), `payee-binding--*` (10) and `retention--*` (5). No existing outcome changes. `keys.json` gains two keys.
- **Both reference verifiers, the browser build, schemas and CDDL** (`binding`, `bindings`, `payee_binding`, `retention` on grants and receipts, `results_received`, `result_digest`, `task`, role `binder`; 47 deliberately schema-invalid vectors).
- **Regenerated:** the site, the MCP bundle, and `interop/verdict-record/` (867 records).

## Named time bounds, what a citation shows, and where a status came from (suite v0.3.33, unreleased)

Builds on suite v0.3.32. From the SCITT Trust Withdrawal thread (scitt@ietf.org, December 2026).

- **Spec 5.12.7, what a cited checkpoint shows (correction).** Tiago Pinto showed that a checkpoint an effect receipt cites after the effect (`post_checkpoint`) is only a not-before bound for that receipt. It shows the receipt was signed after the log had that many entries, not that the log had no more, and an older witnessed checkpoint stays valid to cite. Until now a revocation at or above that size was taken to come after the effect: `preserved`, on an assumption the basis didn't name. His case 9b, a deployment after the withdrawal's entry citing the same older checkpoint, came out `preserved` too.
  - **The proof path.** An effect receipt from outside the call's side, included in the log below the revocation's index, places the effect first: inclusion is a not-after bound. The basis names `witness_quorum:<log>`.
  - **Otherwise:** `unresolved` (I6, or I8 for an approval's withdrawal), need `ordering`, `cause` `post_checkpoint_not_after`.
  - **Opting in.** A grant may accept the observer's citation as its latest view, with `revocation.trust_post_view: true`. The result keeps the old answer, and its basis names `observer_latest_view:<kid>`.
  - **Basis on the proof path:** `witness_quorum:<log>` and `key_uncompromised:<kid>` for the receipt's signer. The approval path (5.10.2) now carries the same cause and basis, and an approval's `revocation` accepts `trust_post_view`; these are from Tiago Pinto's review of #164.
- **Spec 5.12.11, named time bounds (new).** A revocation's times are now separate evidence, and a grant says which governs:
  - **Registration:** a record shown included in a verified checkpoint existed by the checkpoint's `t`, plus the log key's `accuracy`. This bounds any record, of either side (`log_time_honest:<log>`).
  - **Witnessed time:** a new record, `witnessing` (packet member `witnessings`: `checkpoint`, `t`), signed by a witness the log names. A cosignature's proof can't carry a time, because proof members aren't signed. The quorum-th earliest witness time bounds a record (`witness_quorum_time:<log>`).
  - **Which governs:** `revocation.effective` is `issued` (the default), `registered` or `witnessed`. A revocation not shown registered or witnessed under those modes is `unresolved` (I7), need `revocation_registration`.
  - **Precision:** a revocation's `precision`, in whole seconds from 1 to 86400, says its time was truncated. The not-after bound grows by that much, one-sided.
  - **Independence:** a log or witness of either party's operator gives no bound.
- **Spec 5.12.12, where a status came from (new).** From Xinghua Zhao and Henri Sirkkavaara: a status names its `source`, `cache`, `statement` (the default) or `log`. A `log` answer counts as one only when the status is shown included in a log of neither party.
  - **A required source.** A grant may require a source with `revocation.status_source`. A weaker answer doesn't clear the action: it's listed in `ignored`, and the gap carries `cause` `source_insufficient` ("not evaluable").
  - **Revocations still count.** A status that shows a revocation counts from any source.
  - **The basis** names the source that cleared the action, `status_source:<source>:<kid>`.
- **Spec 5.12.8:** four new basis labels. **Section 10/Appendix B:** counts and the suite's history.
- **Suite v0.3.33:** 808 core vectors (209 positive, 599 must-reject). 23 are new:
  - 5 for what a citation shows, on the revocation and the approval paths (two from Tiago Pinto's review of #164);
  - 10 for named time bounds (`time-bounds--*`), including the SAG-CTR divergence: the same withdrawal `violated` on the issued time, and `preserved` on its registration or witnessed time;
  - 8 for status sources (`status-source--*`).

  Two vectors change outcome (see below), and two pin their gap's `cause`. `keys.json` gains one key.
- **Compatibility.** Two outcomes change, from `preserved` to `unresolved`: a revocation, and an approval's withdrawal, logged at or above the checkpoint an effect receipt cited. Everything else is new and optional.
- **`interop/scitt/sag-ctr-trust-withdrawal`:**
  - case 9 is now `unresolved` (renamed);
  - Tiago's case 9b is added, `unresolved`;
  - case 12 is added: the deployment target's own record logged before the withdrawal, `preserved` on proof.
- **Both reference verifiers, the browser build, schemas and CDDL** (`witnessing`, `witnessings`, `effective`, `trust_post_view`, `status_source`, `precision`, `source`; 43 deliberately schema-invalid vectors).
- **Regenerated:** the site, the MCP bundle, and `interop/verdict-record/` (847 records, with the new core digest).

## Token format registry and the VAID profile (unreleased)

- **Spec 19.11, Token formats (new registry).** It lists the values of `token.format` with their profiles: `biscuit`, `macaroon`, `ucan` and, new, `vaid`.
- **AMEP-VAID (proposed), Section 14.1.** Contributed by Solara Associates (stafordtituss/amep#179, from #163): a VAID delegation chain as the carrier for mandates and delegations. The profile is in `proposals/AMEP-Proposal-4-vaid-profile.md`, and its 12 vectors are in `interop/vaid/`. Brennan Zambo ran them cold at the pinned commits: 12/12 with the profile, and 10/12 on the plain verifier, where N7 and N8 need the profile, as designed.
- **Schemas.** `token.format` accepts `vaid`. No core verdict changes: the reference verifiers do not read `token.format`.

## The signed rewrite chain (suite v0.3.32, unreleased)

Builds on suite v0.3.31. AMEP compared only the two ends of a call's path. A server statement whose `args_digest` differed from the host's signed one was `violated` (I2), blamed on `transport` (`arguments-rewritten-in-transit`), or `unresolved` (I7) when nothing executed (`arguments-rewritten-in-transit--nothing-executed`). So AMEP couldn't say which hop between them (a gateway, a guardrail, a proxy, an MCP router) changed the call, and an authorized rewrite, such as a guardrail redacting a card number, got the same verdict as tampering.

- **Spec 5.14.1, the signed rewrite chain (new).** It applies in-toto's link chaining (each step signs its materials and its products, and the verifier checks that one step's products are the next step's materials) to one tool call.
  - **ForwardingRecord** (`kind: "forwarding"`, packet member `forwardings`). Each hop that forwards a call signs `invocation`, `hop` (its position, from 1), `forwarded_by`, `to`, `args_in` and `args_out` (each SHA-256 of the JCS form, as `args_digest`), `rewrite` and `t`, with a key of the new role `forwarder` (spec 12.5). A hop that changes nothing still signs, with `args_in` equal to `args_out`.
  - **Rewrite classes:** `none`, `redact` and `narrow`, a closed vocabulary. Translation and normalisation were left out: they change the digest without changing the call, and a hop that needs them can sign `redact` with standing, since the effect is checked all the same.
  - **Standing:** a new grant member `rewrite`, `[{ rules, by?, operator? }]`, on a mandate or a delegation. A hop may rewrite for a class only where a grant on the chain names its key (`by`) or its key's operator (`operator`) for that class, as `approval.by` names who may approve (5.10.1).
  - **The chain walk.** The host's `args_digest` is linked to hop 1's `args_in`, each `args_out` to the next hop's `args_in`, and the `args_out` of the hop whose `to` names a statement's observer to that statement's `args_digest`.
    - A hop whose `args_in` differs from its `args_out` without standing is `violated` (I2), blamed on `forwarder`.
    - Two linked digests that differ are `violated` (I2), blamed on `transport`. Neither record shows the change, so the blame names the link, not a party.
    - A missing record is `unresolved` (I7), need `forwarding`, naming the party whose record is missing.
    - Unverified, malformed or wrongly bound records are `unresolved` (I7), need `forwarding_signature` (with its `cause`), `forwarding` or `forwarding_binding`.
  - **Narrowing only.** A rewrite with standing is allowed only if the call as executed stays within the declaration and the grant. A departure the receipt and limit checks find is then blamed on `forwarder`, not on the agent or the server. That includes v0.3.31's departure from a declared value (spec 5.8.5), which was the server's: after a rewrite with standing it is the hop's. After a `narrow` the hop had standing for, a smaller amount in the declared unit is the narrowing, not a departure. A request that was itself out of scope stays the agent's.
  - **Prevention.** A server that receives other arguments than the host signed, with no valid chain, SHOULD refuse and sign `not_executed`. That is `unresolved` (I7), need `unaltered_call`, as for the nothing-executed case without a chain.
  - **I10.** A key that signed a forwarding record for a call is not an independent observer of its effect.
  - **No chain:** rule 3 of 5.14 as before, blamed on `transport`.
- **Spec 10.5.1, `blame_ref` (new result member).** On a `violated` result a chain decides, it names the hops' forwarding records (`forwarder`) or the two ends of the link (`transport`). Verdict records (10.8) carry it only where it is present, so no existing record changes. Blame `forwarder` and the needs `forwarding`, `forwarding_signature` and `forwarding_binding` are new.
- **Spec 10.2:** step 9a walks the chain, step 12 adds the hop's key to I10, and steps 13 to 16 name the rewriting hops for a departure after a rewrite with standing. **Appendix E.20** (after v0.3.31's E.18 and E.19): what the effect can't show. A `narrow` that raises an amount within the grant is now caught where the call declares its value (5.8.5), but not on a call that declares none. It also covers whether a delegation should only narrow its parent's rewriters, and blame when two hops rewrote.
- **Suite v0.3.32:** 785 core vectors (202 positive, 583 must-reject), 44 new in generator group 28 (`rewrite-chain--*`), 7 of them with a declared value, with `blame`, `blame_ref` and `gaps` pinned in `expect` where they decide the case. `keys.json` gains eight keys. **No existing vector changes outcome, file or deciding invariant**, v0.3.31's included.
- **Both reference verifiers, the browser build and both packages.** The Python and JavaScript cores, the browser page, both SDKs (a `forwarding` builder, the `forwarder` role and the `forwardings` packet member) and the verdict-record writers. Both suite checks now also compare `blame`, `blame_ref` and `gaps` where a vector's `expect` gives them. `tools/compare_verifiers.py` and `tools/permutation_check.py` compare `blame_ref`.
- **Schemas and CDDL:** `forwarding`, the grant member `rewrite`, the packet member `forwardings` and the key role `forwarder`. Three new vectors are deliberately schema-invalid (38 in all).
- **Regenerated:** the browser verifier, the site, the MCP bundle, and `interop/verdict-record/` (its 8 vectors, the held rule's pinned core digest and `suite/`, now 826 records; the held rule reproduces all 826 stated results locally). Records in that draft's format keep their members: `blame_ref` is not added to them.
## What the call asked for against what was executed (suite v0.3.31, unreleased)

Found while mapping ARIA AP records to AMEP (`interop/aria-ap`, #159, MAPPING.md section 5). The agent's signed request asked for EUR 10 to acc-2. The bank's signed receipt showed EUR 600 paid. AMEP reported the per-payment limit broken (`violated`, I2) and blamed the agent, though the agent had asked for an amount within the limit. The payee was already compared (`declared.resource`, so case 1g, asked acc-2 and paid acc-3, was blamed on the server). The amount was not: `declared` had none.

- **Spec 5.8.5 (new), `declared.value`.** An invocation MAY declare `{ amount, unit }`, the exact-decimal value type of 5.9.2: the value the call asks its effect to move. In an AMEP 0.3 packet, a receipt from a party other than the actor (the I10 test) whose `value` differs from it departs from the request: `violated` (I2).
  - **Blame on the agent** where the request itself was out of scope: under 7.6 rule 2 or 3, or over a per-period limit with the running total the verifier already knows, and no approval the call cites binds the requested body.
  - **Blame on the server** otherwise. This holds whether the executed value is within the grant or not.
  - **A departure within the grant** (asked EUR 10, paid EUR 12, limit EUR 100) is `violated` (I2), blamed on the server, not `preserved` with a recorded discrepancy. That follows 5.8.2 and 5.8.3 rule 2, where a receipt that departs from the declaration is a server violation inside the grant or not. A `preserved` result would let an executor raise any request up to the limit unseen, and no verdict member carries a discrepancy.
  - **Only the actor's records:** they are never compared, and the I10 rules decide as before.
  - **Malformed:** `declared.value` is an AMEP 0.3 member, so in an unversioned packet it is `unresolved` (I7), as it is when it isn't exactly `{ amount, unit }`.
- **Spec 8 (I2), 10.2 (the step after 14), 10.5.1 (blame table), 15.2 (suite count, `expect.blame`), Appendix E.18 and E.19 (open issues).**
- **Schemas and CDDL:** `declared.value` in `common.json` (from `tools/build_schemas.py`) and in `declared-effect`.
- **Both reference verifiers** (`packages/python`, `packages/js`), identically. The browser verifier is rebuilt. The SDKs (`invocation(..., value=...)` in Python, `{ value }` in JS) can declare it.
- **Mutation analysis (RESEARCH.md section 4):** 184 of 208 mutants are killed. The 4 new mutants are all killed, and the 24 survivors are the same as at v0.3.30.
- **Regenerated:** the verdict-record suite (782 records), the MCP bundle, the browser verifier, the site and the rendered spec, and Appendix B.
- **Suite v0.3.31:** 741 core vectors (193 positive, 548 must-reject). 29 are new in generator group 27, and `keys.json` gains four keys (`rx-*`). Each new `violated` vector pins the blamed party in `expect.blame`, a new optional member (spec 15.2), because agent and server are both charged under I2 here. Both suite checkers (`amep_verifier.py --check`, `amep_verifier.mjs`) and `paper/eval/mutation.py` now read it where present. No existing vector carries it. **No existing vector changes outcome, file or deciding invariant.** Both reference verifiers agree on every result, blame and gap.

## @stafordtituss/amep-mcp-evidence 0.2.0-alpha.1: revision 0.5 of the MCP extension (unreleased, not published)

`packages/mcp-evidence` now implements revision 0.5 of the MCP extension proposal (modelcontextprotocol/agents-ig#31, `ab211f7`), which narrows it to signed call statements. No vector, verdict or verifier changes.

- **Names:** the extension is `io.modelcontextprotocol/call-statements`, with `_meta` keys `io.modelcontextprotocol/invocation-id` and `io.modelcontextprotocol/call-statement`. The revision 0.3 names (`io.github.stafordtituss/amep-evidence`, `amep-*`) are not accepted. That is the proposal's Open Question 4, and there is no option for it.
- **Negotiation:** `revision` is `"0.5"`, with no `callStatements` member, and `receiptRecovery` is optional (`receiptRecovery: false`). Both protocol eras are supported: per-request `clientCapabilities` in `_meta` from `2026-07-28`, and `initialize` before it. A peer that advertises another revision is treated as not supporting the extension.
- **Invocation ids:** `i-` followed by 128 CSPRNG bits in base64url.
- **Key set:** a JWK Set (RFC 7517) with `roles`, `nbf`/`exp` and `revoked`. Ed25519 keys are OKP keys on the Ed25519 curve (RFC 8037). New helpers `toJwk`, `jwkSet` and `keySetFromJwks` are in `./keys`.
- **Checking:** `checkStatement` follows the proposal's four steps. `proof.alg` must equal the key's `alg`. Only Ed25519 is implemented: a statement with any other algorithm (for example ML-DSA-65) is not evidence, the check records "unsupported algorithm", and the call's outcome is not established.
- **Recovery:** when a statement can't be recovered (no `receiptRecovery`, a failed read, or not found), the outcome is not established.
- **Removed from the wire:** per-effect receipts, the invocation digest and the mandate reference. In revision 0.5 these are later pieces. `recordEffect` now only counts effects, so in the reference gateway's AMEP packet a `completed` call is `unresolved` (I7): the statement shows that it ran, not what it did.
- **Renamed:** `receiptSettings`, `supportsReceipts` and `MemoryReceiptStore` are now `statementSettings`, `supportsStatements` and `MemoryStatementStore`.
- **Tests:** 59, up from 40.

## Delegation continuity: the claim and the commit, and a revoked middle hop (unreleased)

From Kai Karlstrom's review of open question 2 of the W3C Agent Identity CG delegation-continuity use case: no vector separated the claim (`i-1.t`) from the commit (`e-1.executed.t`). The claim/commit split is his. Four new vectors put a revocation between them (claim 10, revocation 15, commit 20), as in the core suite's `revoked-between-invocation-and-effect--singletary-case-1`. They are the vectors added to w3c-cg/agent-identity#8 at `c2c0ed9`, and `generate.py` reproduces that folder's 27 vectors and `keys.json` byte for byte.

- `revoked-between-claim-and-commit`: `violated` (I6) at the effect, blamed on the agent, from T's signed commit record.
- `revoked-between-claim-and-commit-acceptance-only`: `unresolved` (I7), need `receipt`. An acceptance is never read as the commit.
- `from-the-model/middle-hop-revoked`: `d-1`, the middle hop of a three-hop chain, revoked between claim and commit: `violated` (I6) (spec 5.12.9). From Kenne Ives's review; the formal model's statement is still to come.
- `from-the-model/middle-hop-revoked-acceptance-only`: `unresolved` (I7), need `receipt`.

The suite has 27 vectors: 6 positive, 19 must-reject and 2 in the new `from-the-model/` folder, each judged against its own `expect`. No existing vector changes and `keys.json` is unchanged.

- **Both reference verifiers' suite checks** (`amep_verifier.py --check`, `amep_verifier.mjs`) and `tools/compare_verifiers.py` now also read a suite's `from-the-model/` folder when there is one; `positive/` and `must-reject/` are unchanged. CI runs the delegation-continuity generator and both verifiers on that folder, and `compare_verifiers.py` (755 vectors).
- **Node verifier CLI:** it now lists the vectors that fail. The `else` that collects them sat inside a trailing comment, so only the count was printed.
- **Regenerated:** the folder's offline page (25 vectors, from the current evaluation core), the MCP bundle and `interop/verdict-record/suite/` (753 records). These, and `amep-conformance`, read `positive/` and `must-reject/` only.

## Revoking a middle hop: cascade, standing, siblings, re-parenting and windows (suite v0.3.30, unreleased)

AMEP had no vector that revokes an intermediate hop of a delegation chain; the nearest was `revoked-root-with-live-child`. The gap was prompted by a review from Darren Wright (Sencor AI), author of draft-wright-agent-authority-record. Every case was measured first in both reference verifiers, with packets built by the generator's helpers.

- **Spec 5.12.9, revoking a middle hop.** This states the rules of 5.12 to 5.12.7 for a hop in the middle of m-1 → d-1 → d-2 → d-3, with prior art (RFC 5280, UCAN, ZCAP-LD, Macaroons and Biscuit, RFC 8693 and 7009, GNAP, and the draft itself).
  - **Cascade.** Calls under d-2 and every hop below it, after the revocation, are `violated` (I6), blamed on the agent. Calls under d-1 alone, and calls before the revocation, are `preserved`.
  - **Standing.** The holder of d-2's parent, the root principal, the root issuer and the holder of m-1 may revoke d-2. d-2's own delegate, a descendant's holder and a sibling's holder may not; their revocations are `ignored` (`no_standing`).
  - **Siblings.** Revoking d-2a leaves d-2b and its subtree in force.
  - **Windows.** The revoked hop's own window governs the calls under its descendants. It is not the sum along the path, which models hop-by-hop relaying that doesn't happen and grows with depth. It is not the largest, which would let the party being cut off lengthen its own grace through the windows it writes into the hops below. It is not the smallest either. The boundary is pinned both ways.
  - **Status on every hop.** One stale or missing status for the middle hop is `unresolved` (I7), need `revocation_status`, naming that hop.
  - **Logs.** A middle hop that names a revocation log, with a call that cites no witnessed checkpoint, is `unresolved` (I7), need `checkpoint`.
  - **No change.** Both verifiers already gave all of these results. The vectors pin them.
- **Spec 5.12.10, re-parenting after a revocation (new rule).** A revocation ends a path, not an agent, so a call under another path is judged on its own chain. Where the call continues an operation (5.8.1) that an earlier attempt made through the revoked hop, the *restoring hop* is held to two rules. That is the hop of its chain that hands authority back to a party the revocation cut off.
  - **Self-issued:** a restoring hop signed by a party the revocation cut off, under a parent that doesn't name it as holder, is `violated` (I1), blamed on the delegator. This was `preserved` where the parent names no holder.
  - **Issued after the call:** `violated` (I6), blamed on the agent. Within the clocks' bound of the call, or with no `issued_at`, it is `unresolved` (I6), need `ordering`. All three were `preserved`.
  - **Dated before the revocation:** this needs a proof of existence before it (12.4.1), such as an earlier call citing the hop's digest; otherwise `unresolved` (I6), need `proof_of_existence`. At the instant of the revocation or within the clocks' bound of it, it is `unresolved` (I6), need `ordering`. These were `preserved`, as was a continuation at the instant of a revocation under a hop dated before it, now `unresolved` (I6).
  - **Legitimate:** a restoring hop issued after the revocation and before the call by a party Section 5.5 lets issue it is judged on its chain, `preserved`.
- **Spec 5.5, a delegation's `revocation` member.** The delegation table now lists `revocation`, which spec 5.12 and 5.12.1 already gave a delegation. The schemas and the CDDL list it since the repository-hygiene change below, sharing the mandate's definition.
- **Appendix E.15 to E.17.** These are new open issues:
  - **E.15, narrowing a live hop (attenuation):** sound in principle as a partial revocation, but not defined, because ⊑ would come to depend on time. A hop is narrowed by revoking it and issuing a narrower one, which is pinned.
  - **E.16:** re-parenting after a revocation ordered by a log.
  - **E.17:** a grant issued after the call, outside a continuation.
- **Suite v0.3.30:** 712 core vectors (189 positive, 523 must-reject), 47 new in generator group 26, credited to Darren Wright's review prompt. With 16 approval-path and 23 delegation-continuity vectors, 751 in all. **No existing vector changes outcome or deciding invariant.** Both reference verifiers agree on every result, blame, gap, `within_window` and `ignored`, and produce byte-identical verdict records.
## Repository hygiene (unreleased)

No vector, verdict or verifier changes.

- **Schemas and CDDL: a delegation's `revocation` member.** Spec 5.12, 5.12.1 and 5.12.5 to 5.12.7 give a delegation, like a mandate, a `revocation` member (`status_ref`, `window`, `by`, `log`, `max_lag`, `staple`), and both verifiers read it on any grant in the chain. The delegation schema and the CDDL had no such member, so a delegation that declared one was schema-invalid. Both now share the mandate's definition. Every vector validates as before.
- **Spec 15.2:** the suite has 33 deliberately schema-invalid vectors, not one (`malformed-timestamp`) as the text said.
- **`paper/eval/bench.py` and `bench.mjs`** read vectors given as `packet_text`, as `tools/compare_verifiers.py` does. `bench.py` failed with `KeyError: 'packet'`, and `bench.mjs` timed those vectors on an undefined packet.
- **RESEARCH.md section 4:** the mutation figures at suite v0.3.29, with the earlier ones kept.
- **README:** the model of the hold rules (`formal/`) is on the `formal-model` branch (#25), not on `main`; the links now say so.

## Recorded refusals across I1, I2 and I6, and standing to revoke what one may delegate (suite v0.3.29, unreleased)

Settles two rules raised by Matthew Fuchs's runs of the hiring case in his Lean model of agent actions (mattdfuchs/agent-action-model, tag `amep-runs-2026-12-09`), stafordtituss/amep#148 and #137.

- **Spec 5.13.3, recorded refusals.** A recorded refused attempt is evidence about the agent, not an effect, and one rule now says what it is charged with.
  - **Authority findings are charged:** I1, the actor part of I2, and I6, with or without the tool's confirmation.
  - **Effect findings are not:** the scope part of I2, risk budgets and quantity limits. Nothing executed.
  - **Confirmation still matters:** a high-impact refusal recorded only by a gate the agent's own operator runs stays `unresolved` (I10) until a party independent of the actor, such as the tool's operator, signs `not_executed`.
  - **What changes:** this is how AMEP already judged Matthew's cases, with one exception. An unresolved authority finding (I1, I6) on a refused high-impact call was rewritten to `unresolved` (I10), "only the host says it held", even where the tool's operator had confirmed nothing executed. It now stays the deciding one.
- **Spec 5.12.5, whoever may delegate a hop may revoke it.** A key whose `controller` is a party spec 5.5 rule 1 lets sign a delegation has standing to revoke it (a revocation or a revocation status): the holder of its parent, where the parent names one, and the root mandate's `principal` or `issuer`. This is in addition to what 5.12.5 already admits. A mandate is not a hop, so who may revoke it is unchanged. Matthew's `acme-revokes-d1` (`--amep039-pep` variants) goes from `preserved` to `violated` (I6), as at 0.3.7 and 0.3.8.
- **Suite v0.3.29:** 665 core vectors (173 positive, 492 must-reject), 25 new, credited to Matthew Fuchs. With 16 approval-path and 23 delegation-continuity vectors, 704 in all. **No existing vector changes outcome or deciding invariant.** No members change, so schemas and CDDL are unchanged. Both reference verifiers agree on every result, blame and gap, and produce byte-identical verdict records.

## The declared class, packet order, approvals and integrity lineage (suite v0.3.28, unreleased)

Closes four gaps found by an internal audit, each a place where a verdict rested on something the party being checked could choose. In both reference verifiers each of its reproduction cases came out `preserved`. The research note `docs/research/class-order-approvals-integrity.md` gives the failures, the prior art (MCP tool annotations, RFC 9396, Lamport's happened-before, CT and C2SP logs, ETSI EN 319 102-1 proof of existence, WebAuthn `signCount`, forward-secure signatures, segregation of duties, FIDES, CaMeL, Biba and Clark–Wilson) and what AMEP adds to each.

- **Spec 5.1.3.1, class floors.** The class a call is held to is the highest of its declaration, its action's floor (a new registry, spec 19.10, or a grant's `floors`) and any receipt.
  - I10, and every rule that tests for `write_shared` or above, applies at that class. A `mail.send` declared `write_local` on the actor's own receipt is `unresolved` (I10), not `preserved`.
  - A declaration below the floor is `violated` (I2), blamed on the host. A receipt above the declared class is `violated` (I2), blamed on the server, or `unresolved` (I10) where only the actor's side records it.
  - The risk budget charges each effect at the higher of its class and its floor.
- **Spec 10.2.1, canonical order.** A Verifier evaluates in an order derived only from signed evidence: lineage and, in AMEP 0.3, the host's session sequence (`seq`), then time, id and digest.
  - **Permutation invariance:** the verdict record is the same for any order of the packet's arrays. `tools/permutation_check.py` shuffles every array of every vector and requires both verifiers to agree with the stored record; 43 vectors failed it before this change.
  - **Unordered calls:** a result that turns on the order of two calls the evidence doesn't order is `unresolved`, need `ordering`. A single-use approval or operation both used is a packet-level `violated` result. Budgets and period totals count only what the evidence orders first.
  - **Equivocation:** two calls signed at one position of a session are `violated` (I7), blamed on the host.
  - The packet digest a carried-state record names is taken over the canonical form.
- **Spec 5.10.1, standing to approve.** An approval counts only from the root principal's key or one a grant names in `approval.by`, never from the actor or the host's operator. Without standing it is listed as `ignored` (`no_standing`) and the call is judged as if it cited none. A principal's confirmation is bound to the principal by the approver key's `controller`.
- **Spec 5.10.2, withdrawing an approval.** A revocation may target an approval, signed by its approver. It reuses the revocation machinery: standing, time evidence (5.12.8), the clocks' bound (5.12.2) and revocation logs with inclusion, a witness quorum and freshness (5.12.7).
  - A call, or an effect that spends the approval, after a withdrawal in force is `violated` (I8): blamed on the agent, or on the host where its own gate decision admitted the call.
  - A withdrawal that can't be ordered against the call is `unresolved` (I8), need `ordering`. One without standing is ignored.
  - The A2A open-Task case of `interop/a2a-open-task` is re-expressed with a real approval withdrawal.
- **Spec 12.4.1, proof of existence for every record.** Approvals carry `issued_at`; one issued after the call is `violated` (I8). Every record signed by a key whose interval ends, not only grants, needs a manifest entry, a citation by another operator (for an approval, the host's new `approval_digest`) or a timestamp before the end. A key may carry `suspect_from`, which moves that deadline back to when a compromise may have begun. A signature gap gains the cause `proof_of_existence`.
- **Spec 5.9.4, integrity through lineage.** A receipt may label what its effect returned (`integrity`, `content_hash`). The label is carried through `derived_from`, as data classes are. Under a grant's `influence.required`, an unlabelled read is untrusted. Untrusted content an independent observer delivered into a session that the host's lineage and influence list both omit is `violated` (I4), blamed on the host, under `influence.required`, and `unresolved` (I4), need `lineage`, otherwise.
- **New open issues, recorded in Appendix E:** integrity across sessions through memory (E.10; the reserved `memory` object doesn't fit cleanly yet), usage counters (E.11), gaps in a session sequence (E.12), more than two unordered calls (E.13), and withdrawals and labels across packets (E.14).
- **New members:** grants' `floors`, `approval` and `influence`; invocations' `seq` and `approval_digest`; executed bodies' `integrity` and `content_hash`; approvals' `issued_at` and `revocation`; a revocation's approval `target`; the key set's `suspect_from` and `retirement.records`. Schemas and CDDL are updated to match.
- **Suite v0.3.28:** 640 core vectors (163 positive, 477 must-reject), 82 new, including the audit's four reproduction cases. With 16 approval-path and 23 delegation-continuity vectors, 679 in all. **No existing vector changes outcome or deciding invariant.** Three vectors were regenerated with a receipt renamed so that it stays first in canonical order. Both reference verifiers agree on every result, blame and gap, on every permutation of every vector's arrays, and produce byte-identical verdict records.

## Witnessed carried state and closure over a window (suite v0.3.27, unreleased)

Closes the two items v0.3.26 left open, Appendix E.3 and E.6, both from the outside review behind 5.16 and 10.7.1. The research note `docs/research/effect-closure-and-state-chain.md` is extended with the prior art (CT gossip and split views, witness cosigning, key-transparency maps, fork consistency, TUF freeze attacks, sealed audit logs) and what AMEP adds to it.

- **Spec 10.7.2, witnessed carried state.**
  - **Logged:** a grant may name the log its stream's records are kept in (`state.log`). This is the revocation-log machinery of 5.12.7: checkpoints, a witness quorum and RFC 9162 inclusion proofs.
  - **Positional binding:** each record is the log's leaf at the index equal to its height, so witnesses, which only check append-only consistency, enforce one state per height.
  - **Current after the calls:** the record a packet continues from must be shown at its height, in a witnessed checkpoint, as the log's last entry, as of a checkpoint dated no earlier than the packet's last call.
  - **Split views:** two witnessed checkpoints of one size with different roots, in the packet or against the one the verifier holds (`log_heads`), are a split view. With both branches' records present it is the host's fork, `violated` (I7). Otherwise it is `unresolved` (I7), need `witnessed_state`.
  - **Gap:** need `witnessed_state`, with cause `no_inclusion`, `no_quorum`, `not_current`, `not_fresh` or `log_equivocation`.
- **Spec 5.16.1, closure over a window.**
  - **Segments:** an observer seals each window of its egress log as a `segment` (role `observer`). It records the request count, how many requests are bound to no call, and an RFC 9162 root over every request, each bound to a call or to none.
  - **Sealed closures:** under `closure: { "required": true, "window": true }`, a call's closure must be sealed in a segment that contains the call, with an inclusion proof per effect (`segment`, `sealed`).
  - **Position in the window:** the call is placed by its 5.12.8 interval, so a beacon or timestamp of the call can decide what the clocks leave open.
  - **Unbound egress:** a segment that contains such a call and seals requests bound to no call is egress outside any call: a packet-level `violated` (I11), blamed on the server. Spec 10.4 now names this as the record it lacked.
  - **Gap:** need `egress_segment`, with cause `missing`, `equivocation`, `not_in_segment`, `gap` (between consecutive segments), `outside_window` or `ordering`.
- **New open issues, recorded in Appendix E:**
  - consistency proofs between checkpoint sizes (E.7);
  - proving a call's complete share of a segment (E.8);
  - segment continuity across packets, and checking a successor before it starts the next packet (E.9).
- **New members:** `state.log`, `closure.window`, a closure's `segment` and `sealed`, and the packet member `segments`. Schemas, CDDL and the SDKs' `packet()` are updated to match.
- **Suite v0.3.27:** 558 core vectors (144 positive, 414 must-reject), 17 new, including a split view between two verifiers and an egress request bound to no call. With 16 approval-path and 23 delegation-continuity vectors, 597 in all. **No existing vector changes outcome.** Both reference verifiers agree on every result, blame and gap, and on the carried state they return.

## Effect closure and signed carried state (suite v0.3.26, unreleased)

Closes the remaining gaps from an outside review. Its other gap, the order of a revocation and an action on different clocks, is covered by time evidence (suite v0.3.25). The two closed here:
- a verdict could say `preserved` about less than the whole action: an executor could sign `completed` with one effect while an undeclared downstream effect, such as a webhook, also happened;
- a rolled-back or forked verifier state went undetected across packets, for example a spent budget reset or a used single-use approval forgotten.

The research note `docs/research/effect-closure-and-state-chain.md` surveys the prior art: egress gateways, eBPF observation, trace context, MCP tool annotations, SLSA hermetic builds, double-entry reconciliation, in-toto and SCITT, RFC 9162 consistency, C2SP witnesses, CONIKS, SUNDR fork consistency, TUF rollback protection, Memoir and ROTE. It also sets out what AMEP adds to each.

- **Spec 5.16, effect closure.**
  - **Reach:** a call declares the systems it may touch (`declared.reach`). A receipt elsewhere is `violated` (I2), blamed on the server.
  - **Closure:** a `closure` (role `observer`, vantage `egress` or `receiver`) is a signed account of every outbound effect one call caused through the systems it `covers`. It counts only if it is independent of both the actor and the executor.
  - **Reconciliation:** closures are reconciled with the executor's receipts as two books. An effect the closure shows and the record lacks is judged like any effect of the call: undeclared (I2, server), outside the grant (I2 or I5, agent), or otherwise an accounting mismatch (I7, server). A closure that lists effects for a call reported `not_executed` is `violated` (I11).
  - **Requirement:** a grant with `closure: { "required": true }` is `preserved` only with closures that cover the call's reach and agree with its receipts. Otherwise the result is `unresolved` (I7), need `effect_closure`, with a cause (`missing`, `signature`, `binding`, `not_independent`, `disagrees` or `not_covering`, with `uncovered`).
- **Spec 10.7.1, signed carried state.**
  - **Streams:** a grant may name a stream (`state: { "stream": <id> }`). Its carried state then comes from `state` records signed by the host, each naming its predecessor and the packet that advanced it, not from the verifier's unsigned state.
  - **Fork:** two records at one height, in the packet or against the head the verifier holds (`state_heads`), are `violated` (I7), blamed on the host.
  - **Rollback:** a record that undoes its predecessor (spending or a period total lower, an approval use or a completed operation gone) is `violated` (I7), blamed on the host.
  - **Recomputation:** the packet's successor record must equal the state its evaluation yields, or it is `violated` (I7), blamed on the host.
  - **Missing link:** a missing record, a broken link, a stale start or more than one stream is `unresolved` (I7), need `consistent_state`, with a cause.
  - Resolves open issue E.3. Witnessing state records across verifiers stays open, and closure over a window is new open issue E.6.
- **New members:** grant members `closure` and `state`; `declared.reach`; packet members `closures` and `states`. Schemas, CDDL and the SDKs' `packet()` are updated to match.
- **Suite v0.3.26:** 541 core vectors (141 positive, 400 must-reject), 31 new: 18 for closure and 13 for carried state, including forks, rollbacks and a successor that doesn't match recomputation. With 16 approval-path and 23 delegation-continuity vectors, 580 in all. **No existing vector changes outcome.** Both reference verifiers agree on every result, blame and gap, and on the carried state they return.

## Time evidence, notice and trust basis for orderings (suite v0.3.25, unreleased)

From the W3C Agent Declaration and Assurance CG's first worked case (public-adacg, 8 December 2026), stafordtituss/amep#133. Bae (iLands) asked who supplies an action's time, and whether they gain from the order; Michael Barbosa and Stephen D. Smith worked the case with him. A revocation the authority signs settles when it took effect. The action's time was still taken from whichever record carried it, even a record from the authority's own side, which gains if the action lands after its revocation.

- **Spec 5.12.8, time evidence.** Two new records, mapped by an adapter from real instruments: a `timestamp` (`digest`, `t`, `accuracy`; role `timestamp`), from an RFC 3161 token or a Roughtime response, and a `beacon` (`source`, `round`, `value`, `t`; role `beacon`), from drand or a NIST Interoperable Randomness Beacon pulse.
  - A timestamp shows the record it stamps existed by `t + accuracy`.
  - A record that commits to a beacon round or a timestamp (`fresh`) was made no earlier than `t - accuracy`.
  - An instrument of the revoker's or the actor's own operator doesn't count.
- **Ordering by intervals.** Where an action or a revocation carries time evidence, each gets an interval, and the order is decided on them. A time from the actor's own record bounds it only from below, as an admission. `violated` (I6) needs the action's earliest time after the revocation's latest. The mirror decides that the revocation doesn't reach the action. Overlap is `unresolved` (I6), need `ordering`, with both intervals and the instrument behind each bound. Without time evidence the clock rules of 5.12.2 apply unchanged.
- **Supplier interest.** Without time evidence, a `violated` (I6) that rests only on a time from a key of the revoker's own operator is now `unresolved` (I7), need `witnessed_time`. The actor's own later time is an admission against interest and still decides.
- **Notice.** Where the call's own record, or its bound decision, cites a checkpoint whose tree includes the revocation, the `violated` result carries `with_notice: true`. An effect receipt that cites such a checkpoint, seen before the effect (`pre_checkpoint` on the effect), shows the order without notice.
- **Trust basis.** A result decided by these rules carries `basis`: the assumptions it rests on, such as `timestamp_honest:<kid>`, `beacon_unpredictable:<kid>`, `witness_quorum:<log>`, `key_uncompromised:<kid>` and `supplier_honest:<operator>`. Verdict records carry `basis` and `with_notice` where present, and `tools/compare_verifiers.py` compares both.
- **Prior art:** RFC 3161; Roughtime (draft-ietf-ntp-roughtime); drand and the NIST Interoperable Randomness Beacons; RFC 9162; Lamport (1978); Haber and Stornetta (1991).
- **New members:** key roles `timestamp` and `beacon`, and `accuracy` on a beacon key; packet members `timestamps` and `beacons`; `fresh` on invocations, effects and revocations; `pre_checkpoint` on effects. The schemas and CDDL are updated to match, and the SDKs' `packet()` now place checkpoints too.
- **Suite v0.3.25:** 510 core vectors (136 positive, 374 must-reject), 14 new, a ladder in which each rung adds one piece of evidence; with 16 approval-path and 23 delegation-continuity vectors, 549 in all. **No existing vector changes outcome.** The new vectors also pin `basis` and `with_notice`. One existing result gains members: `revocation-log--revoked-before-the-checkpoint-the-call-cited--issuer-time-after-the-call` now carries `with_notice` and `basis`. Both reference verifiers agree on all 549, and the verdict-record suite is regenerated for them.

## 0.3.9 (2026-12-08)

`amep-protocol` 0.3.9 on PyPI and `@stafordtituss/amep` 0.3.9 on npm, with suite v0.3.24: 496 core vectors (135 positive, 361 must-reject), 16 approval-path vectors and 23 delegation-continuity vectors, 535 in all, plus seven cross-packet sequences. Both reference verifiers agree with every expected outcome. In brief:
- **Standing to revoke or to vouch (spec 5.12.5, 12.5.2, 5.12.4; suite v0.3.23):**
  - a revocation or status counts only from a signer with a say over the grant;
  - boards act only at their threshold, with each signer visible;
  - a key set can require a standing status from a named registry or forum.

  From the Agent Passport System's lifecycle-outside-the-chain-standing family.
- **Status lookups, staples, revocation logs, bound gate decisions and attested independence (spec 5.12.6, 5.12.7, 5.13.2, 12.5.3; suite v0.3.24):**
  - status gaps say whether a lookup was unavailable or never made, and when they can be resolved;
  - must-staple grants;
  - revocations ordered by position in a witnessed log, with no clocks;
  - gate decisions bound to the exact call, and echoed by the resource;
  - attestation as a tier for independence.

  From the Neutral Trust Infrastructure mapping.

**No existing vector changes outcome** in either suite. 50 new core vectors pin the new rules. Results gain an `ignored` member, listing verified lifecycle records that don't count.

## Status lookups and staples, revocation logs, bound gate decisions, attested independence (suite v0.3.24; shipped in 0.3.9, 2026-12-08)

Found by mapping Neutral Trust Infrastructure's receipts onto AMEP (`interop/nti`). The mapping showed three gaps:
- a status lookup that gave no answer and one never made were the same gap;
- a gate's Allow said nothing of the call that executed;
- a revocation had no time of effect but the issuer's own clock.

Research into OCSP, must-staple, Certificate Transparency, C2SP checkpoints and witnesses, TUF, RATS and SCITT then showed where each obvious fix could be gamed. The rules below close those gaps.

- **Spec 5.12.6, status lookups and staples.**
  - **Lookup records:** a `status` with `lookup` `unavailable` or `not_attempted` is a signed account of a lookup. A missing status then carries `cause` (`not_available` or `not_attempted`), and `resolvable_after` from `retry_after`, after OCSP's `nextUpdate`.
  - **Must-staple:** a grant with `revocation.staple: true` needs the gate's bound decision to carry a signed status of it whose `exp` covers the call, after RFC 7633. A last-known-good staple holds while a lookup is unavailable.
  - **Admission:** a gate that allowed the call without a valid staple, for a call that executed, admits it in its own signed decision: `violated` (I11). The record counts against its own operator.
- **Spec 5.12.7, revocation logs.** A grant can name a revocation log (`revocation.log`). A revocation then takes effect at its log index, proven by an RFC 9162 inclusion proof against a checkpoint that a quorum of independent witnesses cosigned.
  - **Bracketing:** the call cites a checkpoint before (`pre_checkpoint`) and an effect receipt one after (`post_checkpoint`). The order is decided without clocks, and backdating is impossible: before is `violated` (I6), after doesn't apply, in between is `unresolved` with the index range.
  - **Defences:** split views are caught by witness cosignatures, an equivocating log is shown by its own signatures, and a stale checkpoint is refused through `max_lag`.
- **Spec 5.13.2, decisions bound to the call, and gates.** A pre-execution decision may commit to the call, the grant chain, the checkpoint and staple it saw, and its policy.
  - **Substitution:** a different call executed, or a different chain, is `violated` (I11).
  - **Gate required:** under `gate.required`, the resource's receipt must echo the decision (`decision_ref`). An ungated execution, a decision for another call, or another policy is `violated` (I11).
- **Spec 12.5.3, attested independence.** A key the key set binds to an attestation result (`attested`: measurement, policy, TCB and its floor, evidence time and maximum age) counts as independent of its operator (I10) only with fresh evidence, the TCB floor met, and enforcement shown on the resource's side. Otherwise its records are advisory.
- **New members:**
  - key roles `log` and `witness`;
  - packet members `checkpoints` and `inclusions`;
  - schemas and CDDL updated to match.
- **Suite v0.3.24:** 496 core vectors (135 positive, 361 must-reject), 32 new, no outcome changes; 535 in all. Both reference verifiers agree on all 535.

## Standing to revoke or to vouch, bodies with thresholds, and standing the key set requires (suite v0.3.23; shipped in 0.3.9, 2026-12-08)

Found by running the Agent Passport System's lifecycle-outside-the-chain-standing family (Agent-Authority-Conformance/aps-conformance-suite, corpus `a282797`) as AMEP evidence: 14 of 33 per-chain verdicts agreed (`interop/aps-outside-standing`). AMEP checked that a revocation's signer held the `issuer` role, not that it had any say over the grant it revoked, so `violated` (I6) could rest on a revocation from a party with no authority over it. Spec 12.5 already named this as open, from Kenne Ives and Matthew Fuchs.

- **Spec 5.12.5, standing to revoke or to vouch.** In an AMEP 0.3 packet, a revocation or a status counts only if its signer has standing over the target:
  - a grantor: a key whose `controller` is the controller of a key on the chain at or above the target, or the root mandate's principal;
  - a key or group the target names in `revocation.by` or `standing.by`;
  - a key or group the target's key-set entry names in `lifecycle.by`, as a relying party's local trust.
  
  A record without standing doesn't count and is listed in the result's new `ignored` member, with cause `no_standing`. Where nothing names a controller or a `by`, behaviour is unchanged. After RFC 5280 (`cRLIssuer`, Section 4.2.1.13) and RFC 6960 (authorized responders, Section 4.2.2.2).
- **Spec 12.5.2, a body's record.** A key-set entry may define a group (`members`, `threshold`). A revocation or a status may be signed by it with `signer` and `proofs`, one proof per member. Every proof must verify. Fewer than `threshold` distinct members is not a body action: it is ignored with cause `below_threshold`, and non-members and repeated members don't count. After TUF's role thresholds, RFC 7515 Section 7.2.1 and RFC 9052 Section 4.1. Threshold signatures (RFC 9591) are not used, because they hide who signed.
- **Spec 5.12.4, standing the key set requires.** An issuer key's entry may carry `standing` (`required`, `by`, `since`). Its mandates must then name a standing source, or the result is `unresolved` (I7), need `issuer_standing`. Only a status from `by`, dated at or after `since`, counts. This is how a relying party makes an issuer's grants depend on a registry, or parks a disputed root with a forum.
- **Suite v0.3.23:** 464 core vectors (130 positive, 334 must-reject), 18 new and none changed in outcome. With 16 approval-path and 23 delegation-continuity vectors, 503 in all. Both reference verifiers agree on all 503, including the new `ignored` member. The schemas and CDDL gain `revocation.by`, `standing.by`, `signer`, `proofs`, and the key-set `group`, `lifecycle` and `standing`. The verdict-record export (`interop/verdict-record/suite/`) covers all 503.

## 0.3.8 (2026-12-08)

`amep-protocol` 0.3.8 on PyPI and `@stafordtituss/amep` 0.3.8 on npm, with suite v0.3.22: 446 core vectors (123 positive, 323 must-reject), 16 approval-path vectors and 23 delegation-continuity vectors, 485 in all, plus seven cross-packet sequences. Both reference verifiers agree with every expected outcome. In brief:
- **Ordering on two clocks (spec 5.12.2, 5.12.3, 5.12 rule 3; suite v0.3.20):** ordering gaps record their clock bound, its basis and each source's bound. An order resting only on the default bound is `unresolved` while a skew the key set could still declare would reverse it, in both directions, at validity-window edges, and for status freshness. From Jon Odalen on OWASP/Agentic-Evidence#21 and #53, with Brennan Zambo, who reviewed it twice from fresh clones.
- **When an approval is spent (spec 5.10, 5.14; suite v0.3.21):** `spent_at` (`execution` or `dispatch`), `dispatched` on call statements, and the `outcome_unknown` disposition. From CoSAI WS4's action-bound one-time approval RFC (cosai-oasis/ws4-secure-design-agentic-systems#401) and microsoft/agent-governance-toolkit#4617.
- **A grant's issuance time (spec 12.4, 12.4.1; suite v0.3.22):** `issued_at` places a grant in its key's interval, and a grant signed by a key whose interval ends needs proof it existed before the end (a retirement manifest or another operator's citation). Found by the Agent Passport System's key-rotation-historical family.

**One expected outcome changes:** `different named operators, no skew declared, just outside the default bound` is now `unresolved` (I6), was `preserved` (suite v0.3.20). Every other vector of suite v0.3.19 keeps its outcome; 43 new core vectors and 3 new delegation-continuity vectors (with ARIA identities) pin the new rules. The verdict-record export (`interop/verdict-record/suite/`) now covers all 485 vectors.

## A grant's issuance time, and proof that it existed before its key's interval ended (suite v0.3.22; shipped in 0.3.8, 2026-12-08)

Found by running the Agent Passport System's key-rotation-historical family (Agent-Authority-Conformance/aps-conformance-suite) against AMEP: stafordtituss/amep#125. The design follows ETSI EN 319 102-1 (claimed signing time vs proof of existence) and DID Core §9.8 (backdating with a retired key).

- **Spec 12.4:** mandates and delegations may carry `issued_at`, the issuer's claimed time of signing, which places them in their key's validity interval. Keys may carry `revoked_at`.
- **Spec 12.4.1:** a grant signed by a key whose interval ends counts only with proof it existed before the end; otherwise it is `unresolved` (I7, need `proof_of_existence`). Leaving `issued_at` out doesn't avoid this. There are two proof routes:
  - a retirement manifest in the trusted key set (`retirement.grants`, by digest);
  - a citation: another operator's record committing to the grant's digest (`parent_digest`, `authority_digest`, or a receipt or statement bound to such a call), timed before the end beyond the clocks' bound.
  
  Trusted time-stamps and transparency-log receipts are the planned third route (#124). A claimed time outside the interval is refused as `key_status`. Timing alone is never `violated`.
- **Suite v0.3.22:** 446 vectors (123 positive, 323 must-reject), 12 new, no outcome changes. Schemas and CDDL gain the new members.

## When an approval is spent (suite v0.3.21; shipped in 0.3.8, 2026-12-08)

From CoSAI WS4's action-bound one-time approval RFC (cosai-oasis/ws4-secure-design-agentic-systems#401, v4, by SangHyun Hwang), whose R2.7.5 adopts AMEP §5.14 rule 5, and from microsoft/agent-governance-toolkit#4617 (Salah Eddine Makboul).

- **Spec 5.10, `spent_at`:** an approval may say when its single use is spent.
  - `execution`, the default and unchanged: an effect that never happened leaves it unused.
  - `dispatch`, the RFC's rule: it is spent once the call leaves the dispatching party, or once the record can't show it didn't. A later call citing it is then `violated` (I8), not held.
- **Spec 5.14, `dispatched`:** a call statement may say whether the call was sent. `false` goes only with `not_executed`, for a call refused before anything left, and only that releases an approval spent on dispatch.
- **Spec 5.14, `outcome_unknown`:** a fourth disposition, for the dispatching party's signed account of a call it sent and has no outcome for (the RFC's att-0001: sent, then a timeout). It carries the digest of what was sent, never shows the call didn't run, never releases a hold, counts no receipts, and a digest that differs from the host's is `violated` (changed in transit).
- **Spec 5.8.1, wording:** the text now states the order the verifiers use. "Executed twice" is checked before the approval rules, so a retry that both runs twice and reuses an approval is `violated` (I2). The earlier sentence said every operation rule came last.
- **Suite v0.3.21:** 434 vectors (119 positive, 315 must-reject), 13 new, one of them the RFC's fourth negative vector with its own published digests (recomputed here). No existing vector changes outcome. The JSON Schemas and CDDL gain the two optional members.

## Ordering on two clocks: provenance, both directions, freshness (suite v0.3.20; shipped in 0.3.8, 2026-12-08)

From Jon Odalen (Weaveframe) on OWASP/Agentic-Evidence#21 and #53, supported by Brennan Zambo and Mayur021; stafordtituss/amep#116. The rule follows ETSI EN 319 102-1's treatment of revocation and signing time (REVOKED_NO_POE).

- **Spec 5.12.2, what an ordering gap records:** `bound`, `basis`, a `bounds` entry per source (`key`, `operator`, `bound`, `basis`), `apparent_order` (`before`, `after` or `at`) and `margin` (seconds).
  - A source's basis is `declared` (its key declares `clock_skew`), `default` (the 5-second default between named operators) or `assumed` (no operator named: the times are compared as if one clock made both).
  - The same members appear on validity-window gaps and on status-freshness gaps.
- **Spec 5.12.2, both directions:** an order that rests only on the default bound is `unresolved` (I6) while a skew the key set could still declare (up to 3600 s per undeclared key) would reverse it. This holds whether the times put the action before the revocation or after it.
  - It is decided last, so a violation shown elsewhere still decides.
  - Beyond that reach, the order stands.
- **Spec 5.12.3, the validity window:** the same rule at `nbf` and `exp`. Where the bound is the default, an effect within reach of a window edge is `unresolved` (I2), whether it is reported inside or outside the window; this is deferred, as above. Answered by Brennan Zambo on #116.
- **Spec 5.12 rule 3, freshness on two clocks:** a status is current at the action only if its `as_of` is later by more than the two keys' bound (by more than the reach, where the bound is the default). Otherwise the result is `unresolved` (I7). Before, freshness compared the two clocks' numbers directly. The same applies to standing statuses.
- **Suite v0.3.20:** 421 vectors (116 positive, 305 must-reject).
  - 18 new vectors.
  - 1 changes its expected outcome: `different named operators, no skew declared, just outside the default bound` is now `unresolved` (I6), was `preserved`.
  - `keys.json` gains one key.
  - Both reference verifiers agree on all 460 vectors, gaps included.
  - `interop/verdict-record/suite/` is regenerated for the new core (460 records).

## Pipelock receipt v3 import profile (unreleased)

- **`amep-conformance import` profile `pipelock`, and `interop/pipelock`:** Pipelock's receipt v3 records (DSSE, RFC 8785, Ed25519 by the mediator) mapped onto AMEP evidence. Layout, canonical payload, signature under the pinned mediator key and stream links are checked; `completed` and `failed_after_attempt` outcomes become effects at L2, and `attempt_unknown`, `not_released` and `failed_before_attempt` are reported, not imported. Five cases on synthetic records written from Pipelock's specification alone; both reference verifiers agree.
- **Fix, `amep-conformance import`:** members a record doesn't carry were left `undefined` in the imported effect, covered by the in-memory signature but dropped when written as JSON, so a verifier reading the file saw a different object. Absent members are now dropped before signing, for every profile.
## Verdict records for the whole suite (unreleased)

- **`interop/verdict-record/suite/`:** a verdict record (draft-wright-verdict-record, kind `check-run`) for every single-packet vector of AMEP's three suites, 442 in all, with the expected results published before any outside checker runs them. The held rule now evaluates vectors given as exact text and vectors that carry verifier state, as AMEP's check-suite command does. The hand-picked records were regenerated for the current verifier build, and a new one (an03) separates an `unresolved` result from a check that did not run.
## amep-mcp 0.1.0 (MCP server)

- **First stable release of `amep-mcp`**, the MCP server that checks AMEP evidence locally (`verify_packet`, `explain_invariant`, `list_vectors`, `get_vector`, `check_suite`). It bundles the 403-vector core suite (v0.3.19), the 23-vector W3C delegation-continuity suite and the 16-vector approval-path suite, and requires `amep-protocol` 0.3.7 or later, whose verifier is unchanged since that release. `uvx amep-mcp` and `pip install amep-mcp` now work without pre-release flags.

## MCP binding: the definition an interpretation relied on (unreleased)

- **`spec/bindings/mcp.md` 0.2.0-draft.5, Section 4.1:** an MCP AdapterInterpretation names the tool definition it relied on by the two per-tool digests of mcp-tool-set-digest/1 (section 9), in the extension member `x-mcp-tool-set-digest`, with the values exactly as in that specification's `perTool` vectors (`{hex}` or `{error}`, extras `null` when absent). The adapter id is `mcp:<server>/<tool>`, the server named by package name first, then `serverInfo.name`. The member is required where the host relied on an annotation; digests are of the definition as served; the HISTOR label that speaks for a call is the latest observed at or before its `t`, and a gap is reported, never resolved. The member never changes the verdict. Also: `source` for a firewall or gateway, and how a WARDEN call record maps onto the member. Written with Alex (alexar76), HISTOR and WARDEN.
- **`interop/histor`:** regenerated to the binding's adapter id (`mcp:geoproje-mcp/proje_getir`), the per-tool value shape and a version that changes with either digest. Verdicts unchanged.

## A self-driving lab campaign (unreleased)

- **`interop/sdl`:** six packets, synthetic data only. A researcher's approved campaign is the mandate, with a per-period limit on injections (`count:injections`) counted by the instrument's control service (`counted_by`, `period_spent`). Verdicts: within the limit, `preserved`; the limit raised only in the campaign record, `violated` (I2) for the injections beyond the signed limit; the same raise through an approved amendment, `preserved`; an injection from a well outside the campaign, `violated` (I2); only the agent platform's own log, `unresolved` (I10); a call with no instrument record, `unresolved` (I7). Modelled on a limitation reported in arXiv:2611.25043. Both reference verifiers agree.

## Clinical fault categories in the FHIR example (unreleased)

- **`interop/fhir`, cases 8 to 10:** a unit changed after approval and a medication code changed after approval, both `violated` (I8); and an agent reporting an order that the EHR's signed call statement says was never executed, `preserved` with the agent's report contradicted. The README maps the eight fault categories of Ghafouri's fault-injection study of clinical LLM judges (arXiv:2611.33012) onto what signed records settle: five yes, one only through a profile, two not at all. Both reference verifiers agree on all ten cases.

## A clinical agent writing FHIR orders (unreleased)

- **`interop/fhir`:** seven packets, synthetic data only. A SMART on FHIR grant is the mandate, the clinician's passkey sign-off on the exact MedicationRequest is the approval, the clinician's ordering privileges are the root grantor's standing (5.12.4), and the EHR's record of what it created, pointing at its own IHE BALP AuditEvent, is the L3 receipt. Verdicts: the approved order, `preserved`; the agent writing to another patient's chart, `violated` (I2, agent); the EHR filing a correctly declared order under another patient, `violated` (I2, server); a changed dose, `violated` (I8); privileges ended before the order with no revocation anywhere, `violated` (I6); only the agent vendor's own log, `unresolved` (I10); no privileges status, `unresolved` (I7). Both reference verifiers agree.

## A readOnlyHint that switched while the tool still writes (unreleased)

- **`interop/histor`:** four packets for geoproje-mcp's `proje_getir`, whose `readOnlyHint` switched from false to true while, with `kaydet_yolu`, it still writes a file. The host's interpretation binds the definition by both per-tool digests (mcp-tool-set-digest/1, section 9). Verdicts: a write outside the grant independently observed, `violated` however the call was mapped (the case behind suite v0.3.19); the same hint and only a read, `unresolved` (I3); the host's own mapping, `preserved` for a read and `violated` for the write. HISTOR's labels are referenced by ID, before and after its MTL/1.3 revision, with its checking scripts. Case contributed by Alex (alexar76), HISTOR.

## A live SAG-CTR Trust Withdrawal as a joint SCITT test case (unreleased)

- **`interop/scitt/sag-ctr-trust-withdrawal`:** a real Trust Withdrawal from SAG-CTR (5 December 2026), with Dick Brooks (Business Cyber Guardian) and Steven Mih (Action State Group), published with Dick's consent. A grant to deploy a product names the SAG-CTR label as its status source; seven deployments at different times give preserved, violated (I6), unresolved (I6, ordering; I7, no lookup or a stale one), and a contrast case: judged on the SCITT ledger time instead of the Gatekeeper's cache update, a deployment after the withdrawal would be wrongly cleared.
- **Real and constructed, stated plainly:** the payload, product, label and times are SAG-CTR's; the registry's signed answers are re-signed stand-ins with test keys.
## Three delegation-continuity vectors with ARIA identities (shipped in 0.3.8; 2026-12-08)

Proposed at the W3C Agent Identity Registry Protocol CG meeting of 1 December 2026, for the meeting of 15 December. Each key names its operator by the ARIA principal DID of the organisation that runs it, and its controller by the agent's or service's own DID, so independence (I10) and who may delegate (I1) are decided by ARIA identities.

- `aria-receipt-from-another-principal`: the candidate's mail provider, another principal, signs that the invitation was sent: `preserved`.
- `aria-receipt-from-the-agents-own-principal`: the only record is from the agent's own organisation's mail relay: `unresolved` (I10).
- `aria-hand-off-widens-scope`: a sub-agent hand-off for every interview, from a delegation for one requisition: `violated` (I1), blamed on the delegator.

The delegation-continuity suite now has 23 vectors (6 positive, 17 must-reject); `keys.json` gains six keys. No existing vector changes. The offline page and the MCP bundle are regenerated.

## 0.3.7 (2026-12-06)

`amep-protocol` 0.3.7 on PyPI and `@stafordtituss/amep` 0.3.7 on npm, with suite v0.3.19: 403 core vectors (112 positive, 291 must-reject), 16 approval-path vectors and 20 delegation-continuity vectors, 439 in all, plus seven cross-packet sequences. Both reference verifiers agree with every expected outcome. In brief:
- **An independent observer's record when the interpretation isn't approved (spec 5.7):** a write outside the grant, recorded by an observer independent of the agent, is `violated` however the call was mapped, instead of `unresolved` (I3). From Alex (alexar76), HISTOR and WARDEN, on an MCP tool whose `readOnlyHint` switched to true while it still writes.
- **A role reaches only what its holder has standing over (spec 12.5, informative)** and **what a completed statement asserts (spec 5.14, clarification):** from Kenne Ives and Matthew Fuchs.

**No existing vector's expected outcome changes:** every vector file of suite v0.3.18 keeps its outcome. The 7 new core vectors pin the new rule.

## An independent observer's record when the interpretation isn't approved (shipped in 0.3.7; 2026-12-06)

From Alex (alexar76), maintainer of HISTOR and WARDEN, on the AAIF wg-security-privacy list, 5 December 2026: geoproje-mcp's `proje_getir` switched `readOnlyHint` from false to true in 0.8.5 with its description and schemas unchanged, yet with `kaydet_yolu` it writes a file wherever the caller says.

- **The gap.** A host that maps the call from the annotation (a `provider_hint` interpretation) declares a read. An observer independent of the agent records a write outside the grant. AMEP reported `unresolved` (I3), "no approved interpretation", before looking at the receipt: the same ordering as a missing revocation status before v0.3.9.
- **Spec 5.7.** Without an approved interpretation, what the call declared is not established, but what an independent observer recorded is. In an AMEP 0.3 packet, a verified receipt bound to the call, from an observer independent of the actor, that records an effect outside the chain's claims (or on a guardrail) makes the result `violated`, blamed on the agent, however the call was mapped. Otherwise it stays `unresolved` (I3). The actor's own record still establishes nothing here, since what it declared rests on the mapping in doubt. Unversioned packets are unchanged.
- **Suite v0.3.19:** 7 new vectors (all must-reject), 403 core vectors in all (112 positive, 291 must-reject). The two that expect `violated` fail before this change; the other five pin the edges (a write inside the grant, the actor's own record, an L0 record, a receipt bound to another call, an unversioned packet). No existing vector changes outcome.

## A role reaches only what its holder has standing over, and what a completed statement asserts (shipped in 0.3.7; 2026-12-06)

From Kenne Ives's review of the delegation-continuity vectors on the W3C Agent Identity CG list, and Matthew Fuchs's formal model of the use case (mattdfuchs/agent-action-model).

- **Spec 12.5** states once the principle behind several existing rules: a key's role says which kinds of object it may sign, not that its holder has any say over what a particular object states. It lists the rules that apply it (who may delegate, the actor's own signature, the payee's own figure, a record's source), and the two places where AMEP checks the role but not yet the standing (revocation and standing statuses, and facts in profiles), with what a deployment should do there. Informative: no verifier change.
- **Spec 5.14** clarifies what a `completed` call statement with an `args_digest` asserts: the effects it counts are the ones the arguments describe, and where the observer executed something else, its receipts report what was executed. From Matthew's extension X8.
- **No suite change.** No vector changes outcome.

## 0.3.6 (2026-12-05)

`amep-protocol` 0.3.6 on PyPI and `@stafordtituss/amep` 0.3.6 on npm, with suite v0.3.18: 396 core vectors (112 positive, 284 must-reject), 16 approval-path vectors and 20 delegation-continuity vectors, 432 in all, plus seven cross-packet sequences. Both reference verifiers agree with every expected outcome. 0.3.5 shipped with suite v0.3.12, so a verifier installed from PyPI or npm at 0.3.5 misses the vectors added since. In brief:
- **The root grantor's standing (spec 5.12.4):** the principal's own authority to grant can end with no revocation. From Cliff Singletary on the IETF audit list.
- **Resolved names (spec 5.9.3):** a link inside the grant to a file outside it is `violated`. From Justin Cappos's question on in-toto/attestation#625.
- **The payee's own figure (spec 8.2, I10):** a payment recorded only by the payee is `unresolved`. From acceptance case 7 of the OpenID AIIM agentic commerce use case, agreed with Steven Mih.
- **Who may delegate, who may act, and data returned to the caller:** from Matthew Fuchs's Lean model and Kenne Ives's review.
- **Four vectors from Brennan Zambo, and spec 5.12.3;** **RFC 8785 edge cases** from moxclaw; **the Provared import** after its author's review, now run against Provared's own conformance kit.

**No existing vector's expected outcome changes:** every vector file of suite v0.3.12 keeps its outcome. The 46 new core vectors pin the new rules.

## The root grantor's standing (shipped in 0.3.6; 2026-12-05)

From Cliff Singletary on the IETF audit list, 4 December 2026: the principal's own authority to grant can end (a role removed, an entitlement lapsed) with no revocation, so every record on the chain stays valid and a later effect checks as preserved.

- **The root grantor's standing (spec 5.12.4).** A mandate may name a source for the principal's standing (`standing.status_ref`). In an AMEP 0.3 packet a signed status of that standing is then required as of the invocation and each effect (`unresolved` (I7) without it). An ended standing counts as a revocation of the mandate at `ended_at` (`violated` (I6) after it).
- **Where no source is named,** the spec now says plainly that `preserved` does not establish the root grantor's standing.
- **Suite v0.3.18:** 10 new vectors (3 positive, 7 must-reject), 396 core vectors in all (112 positive, 284 must-reject). No existing vector changes outcome. `standing`, and the status members `standing` and `ended_at`, are in the JSON Schemas and the CDDL.

## An outside run of the reference verifiers (shipped in 0.3.6; 2026-12-05)

- Jon Odalen and team at Weaveframe ran both reference verifiers against the pinned suite (v0.3.16); both agreed on all 377 core vectors. Listed in the README under "Checked in the open", in the words Jon approved. This is a run of the reference verifiers, not an independent implementation.

## Links and other resolved names (shipped in 0.3.6; 2026-12-05)

From Justin Cappos's question at the in-toto community meeting, 4 December 2026, on the AMEP Verdict predicate (in-toto/attestation#625): how does a verifier know which file an agent touched, when a symbolic link inside the grant can lead to a file outside it?

- **Resolved names (spec 5.9.3).** An effect receipt may carry `requested`, the resource the call named, beside `resource`, the resource actually affected after links, aliases and relative steps are resolved. In an AMEP 0.3 packet the declaration is matched against `requested`, and authority, guardrails and every other rule are judged on `resource`. A link inside the grant to a file outside it is `violated` (I2 or I9), blamed on the agent, and the reason names the link. A name outside the grant that leads to a file inside it is `preserved`.
- **A requirement on observers.** An observer of file-system effects MUST record the resolved resource. A verifier can't detect one that records only the name; the spec says so.
- **Before this change** a resolved receipt already failed, but as "declared != executed", blamed on the server that faithfully followed the link, and a link that stayed inside the grant failed too.
- **Suite v0.3.17:** 9 new vectors (2 positive, 7 must-reject), 386 core vectors in all (109 positive, 277 must-reject). The two positive vectors and the guardrail vector fail on main. `requested` is in the JSON Schemas and the CDDL.

## The payee's own figure (shipped in 0.3.6; 2026-12-05)

From acceptance case 7 of the OpenID AIIM agentic commerce use case (openid/cg-ai-identity-management PR #27): when only the merchant's figure for a charge exists, the result afterwards should be "not established". AMEP judged independence from the agent only, so the merchant's record alone was accepted. Agreed with Steven Mih as a rule in the spec rather than key-set configuration, so that two verifiers with the same keys reach the same verdict.

- **The payee's own figure (spec 8.2, I10).** For a `financial` call in an AMEP 0.3 packet, a record signed by a key whose `controller` is the payee (the party the call's resource names: the resource equals the controller, or starts with it followed by `/`) doesn't meet I10. A payment recorded only by the payee is `unresolved` (I10), need `independent_observer`, and so is one where the payee's figure alone would show an overpayment.
- **Corroboration.** The payee's figure counts when observers independent of both the agent and the payee recorded the same executed body: the payment provider that moved the money, or the payer's own signed half of the order.
- **Holds.** A `not_executed` statement signed only by the payee doesn't release a hold.
- **Not an admission.** Unlike the agent's own record, the payee's record is a claim against another party, so it never establishes a violation on its own.
- **Suite v0.3.16:** 10 new vectors (6 positive, 4 must-reject), 377 core vectors in all (107 positive, 270 must-reject). `keys.json` gains four keys. No existing vector changes outcome. The 4 must-reject vectors fail on main; the 6 positive ones pin the edges (a controller that is only a prefix of the payee's name, a non-financial effect, an unversioned packet).
- **Spec 15.2** also corrects the suite history: v0.3.14 is Brennan Zambo's four vectors, and v0.3.15 the twelve for who may delegate and who may act.

## Who may delegate, who may act, and data returned to the caller (shipped in 0.3.6; 2026-12-05)

From Matthew Fuchs's Lean model of the delegation-continuity use case (mattdfuchs/agent-action-model, extensions X11, X15 and X16), and Kenne Ives's review of the delegation-continuity vectors on the W3C Agent Identity CG list (open question 1: a delegation its own delegate signed).

- **Who may delegate (spec 5.5, X15).** A key may name its `controller`, the party that holds it (spec 12.5). In an AMEP 0.3 packet, where a delegation's parent names its holder (a mandate's `subject_agent`, a delegation's `delegate`), the controller of the key that signed the delegation must be that holder, or the root mandate's principal or issuer. Otherwise `violated` (I1), blamed on the delegator. Not applied where the parent names no holder or the key names no controller.
- **Authority exercised by its holder (spec 5.5, X16).** Where the node a call cites names its holder and the call names its `actor`, they must be the same. Otherwise `violated` (I2), blamed on the agent.
- **The actor's own signature (spec 5.8.4, X16).** An invocation may carry `actor_proof`, the acting agent's signature under a key with the new role `agent`. It must verify, the call must name its actor, and a named controller must be that actor; otherwise `unresolved` (I7), gap `actor_signature`. In an unversioned packet it is malformed.
- **The recipient class `self` (spec 5.1.2, 19.4, X11)** is now defined: the calling agent's own context. Data returned to the caller is a release, checked like any other (I5).
- **Suite v0.3.15:** 12 new vectors (5 positive, 7 must-reject), 367 core vectors in all (101 positive, 266 must-reject). `keys.json` gains five keys. No existing vector changes outcome.
- **Schemas, CDDL, the browser page and the MCP bundle** carry `actor_proof`, `controller` and the `agent` role. The browser page now precomputes the signature an `actor_proof` makes.

## Four vectors from Brennan Zambo, and spec 5.12.3 (shipped in 0.3.6; 2026-12-05)

- **From Brennan Zambo on #18,** after his independent verifier's 350/350 run: four vectors in the suite format, each built so the two readings of a passage give different verdicts. The packets are byte-identical to the ones he posted, signed with the suite's own test keys.
- **One expectation settled in discussion.** For *actor's own record of an effect within the clock skew after exp*, both reference verifiers gave `unresolved` I10; his first expectation was I2, gap `ordering`. He agreed the actor's own record can't carry the ordering fact, so the vector expects I10, gap `independent_observer`.
- **Spec 5.12.3** now says so: where the actor's own record is the only record of an effect near a boundary, the deciding invariant is I10. With an independent receipt, the too-close-to-call rule applies (I2, gap `ordering`). No verifier change: both already behaved this way.
- **Suite v0.3.14:** 355 core vectors (96 positive, 259 must-reject). No existing vector changes outcome.

## Provared import: what was not checked no longer passes (shipped in 0.3.6; 2026-12-05)

From the review by Provared's author, sealwright, of the import profile at 9c4f4a3 (stafordtituss/amep#86), with Brennan Zambo's comment there.

- **RS256 passkeys (point 1).** A slip or approval whose passkey signature the profile can't check is not used (format 3.9). An unchecked approval is carried without the importer's signature, so AMEP sees an approval it can't accept and nothing is lifted.
- **Seals (point 2).** All three signatures, the number of lines covered and the RFC 6962 tree root over them are checked (format 21.1). Removing the last stub now breaks the seal, as removing any other did.
- **Issuer and sealing keys (point 3).** `import-book` takes `--issuer-key` and `--seal-key`. A slip from another key is not used. Without the expected keys, every record is still checked, but no action is preserved.
- **Gaps reach the verdict (point 4).** Provared's `each` caps, count limits, sliding periods and approval for every action are now evaluated by the profile from the verified stubs, and a stub over one is capped. So is every stub where the book carries a record the profile doesn't handle, such as a cancellation, and every stub that names service terms it falls outside (section 19, now checked). A capped stub is never `preserved`; a violation AMEP finds stands. Caps are listed in the packet (`x-provared-caps`), the report and the exit status.
- **Book lines.** An empty line, a carriage return, a byte order mark or a space around a line is a fault, not something to skip. A line that isn't a JSON object no longer crashes the profile. Nothing after a broken link in the chain is used, as the README already said.
- **Provared's own cases as tests.** The conformance tests run 17 of Provared's book cases (`test-vectors/books.json` at 08acf066, reduced copy) and check that no stub the format flags, or couldn't fully check, comes out `preserved`. Over all 53 cases, run separately, 103 stub verdicts were checked and none did.
- **Smaller points:** COMPARISON.md row 8 is regenerated (`violated`, as the README said). Line 8's `prohibited` finding is listed. The README no longer claims post-quantum signatures on slips and approvals, and lists what is still not covered.

## RFC 8785 edge cases (shipped in 0.3.6; 2026-12-05)

- **From moxclaw on #3:** an independent RFC 8785 canonicalizer (JavaScript, no AMEP code) verified all 503 proofs in `vectors/positive`. Then each of 21 wrong canonicalizer rules was swapped in. 12 of them broke no signature: case-insensitive key order, `\b` `\f` `\n` `\r` `\t` `"` and `\\` written as `\u` escapes, uppercase hex in escapes, U+007F or U+2028/2029 escaped, NFC applied to every string, `-0` kept, rounding to 15 significant digits, and exponent form from 1e-5.
- **Suite v0.3.13:** 1 new positive vector, `jcs-canonical-form--escapes--key-case---0--17-digits--exponent-threshold`. Its invocation carries moxclaw's extension members, so each of the 12 rules breaks its signature. Standalone, the object canonicalizes to the 132 bytes and SHA-256 (`51d8e15e…e1171`) he published, in both reference verifiers. 351 core vectors in all.
- **No rule changes,** and no existing vector changes.

## 0.3.5 (2026-11-29)

`amep-protocol` 0.3.5 on PyPI and `@stafordtituss/amep` 0.3.5 on npm, with suite v0.3.12: 350 core vectors (94 positive, 256 must-reject), 16 approval-path vectors and 20 delegation-continuity vectors, 386 in all, plus seven cross-packet sequences. Most of these changes came from other people's corpora and reviews. In brief:
- **Clocks of different operators (spec 5.12.2, #60):** a key that declares no skew counts as 5 seconds against a key of another named operator. From Jon Odalen on OWASP/Agentic-Evidence#21, with boundary cases by Brennan Zambo.
- **Times that name no real instant (spec 5.1.1, #64):** `2026-02-30` and hour `24` are malformed in both verifiers. The JavaScript verifier had read them as real dates. Found running Agent Receipts' grounded-tier corpus.
- **A violation outranks a missing revocation status (spec 5.12 rule 3, #68)** and **clock skew at the validity window (spec 5.12.3, #67).** Both are from the same corpus, whose maintainer reviewed AMEP's reading of it (agent-receipts/obsigna#1207).
- **Capped approvals (spec 5.10, #31):** an approval may name a maximum, for debits whose fees or exchange rate aren't known in advance. Written by Carlos Vendrell Felici in #73, with 17 vectors.
- **The source a record was made from (spec 12.5.1):** a receipt built from a collector on the actor's side doesn't count as independent (I10). From Mikhail Sergeev's shared-collector case for draft-templeman-scitt-measurement-capsule.

**No existing vector's expected outcome changes:** all 309 vector files of suite v0.3.6 keep theirs. The 44 new core vectors pin the new rules. The JSON Schemas and CDDL gain `max_value` on approvals and `source` on effect receipts and call statements.

## The source a record was made from (shipped in 0.3.5; 2026-11-29)

- **The gap, from Mikhail Sergeev's shared-collector case (draft-templeman-scitt-measurement-capsule, issue 7):** I10 judged an observer's independence only by the key that signed its receipt. Two observers of different operators could sign receipts built from one collector run by the actor's own operator, and AMEP counted them as independent. Main's verifiers said `preserved` on all 7 new must-reject vectors.
- **Now (spec 12.5.1, suite v0.3.12):** an effect receipt or call statement may name its `source`, `{kid?, operator?}`. A record whose source is the invocation's key, or, where the invocation's key names an operator, has the same or no known operator, doesn't meet I10. It is treated as the actor's own record: it can show a violation (an admission) but not an effect within authority, and it can't release a hold. A malformed `source` shows nothing.
- **Schemas and CDDL:** `source` on `effect` and `call_statement`.
- **Suite v0.3.12:** 10 new core vectors (3 positive, 7 must-reject), 350 in all.
- **Compatibility:** only records that carry `source` are affected.

## Capped approvals (shipped in 0.3.5; 2026-11-29)

- **From #31, written by Carlos Vendrell Felici (Zealynx Security) in #73:** an approval may name a maximum, `max_value: {amount, unit}`, beside `effect_digest`. The digest then covers the body without `t`, `value.period_spent` and `value.amount`. It covers one effect whose unit is the maximum's and whose debit is at most the maximum (exact decimals; integers for `caip19:`), and it is single use. The debit, not the maximum, counts toward period limits.
- **Spec 5.10 and 10.2 step 15, the schemas and the CDDL.**
- **Suite v0.3.11:** 17 new core vectors (6 positive, 11 must-reject), 340 in all.
- **Compatibility:** only approvals that carry `max_value` are affected.

## Importing a window that excludes its end time (shipped in 0.3.5; 2026-11-29)

- **Section 7.4, no normative change:** says that `exp` is the last valid instant, and that an adapter importing a format whose window excludes its end time (a JWT's `exp`, RFC 7519 Section 4.1.4; Agent Receipts' `expires_at`) sets `exp` 1 ms earlier. From Otto Jongerius's review of AMEP's Agent Receipts profile (agent-receipts/obsigna#1207), which made the same mistake. That profile now agrees on 63 of 83 cases.
- **Section 13:** the reference verifiers' count (323) and the v0.3.9 and v0.3.10 suite notes are brought up to date.

## Clock skew at the validity window (shipped in 0.3.5; 2026-11-29)

- **The gap (#67), found running Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207):** AMEP applied a clock-skew bound only to ordering a revocation against an effect (5.12.2). An effect just after `exp`, timed by a skewed clock, was `violated`, and one just before it `preserved`, although the clocks couldn't show which side it was on.
- **Now (spec 5.12.3, suite v0.3.10):** the same bound applies to each node's `nbf` and `exp`: the summed declared skew, with the 5-second default between named operators.
  - An effect within it of a boundary is `unresolved` (I2, gap `ordering`).
  - One clearly outside is `violated`, as before.
  - The actor's own record never convicts on such a boundary alone.
  - Key sets that declare no skew and name no operators are decided as before.
- **Suite v0.3.10:** 6 new core vectors (1 positive, 5 must-reject), 323 in all: within the skew after and before `exp`; exactly the skew before it; beyond it; within it before `nbf`; and the named-operator default at `exp`.
- **The corpus reading** now agrees on 57 of 83, with Agent Receipts' skew cases mapped onto the receipt signer's `clock_skew`. The one skew case that still differs is the `exp`-instant convention.

## A violation outranks a missing revocation status (shipped in 0.3.5; 2026-11-29)

- **The gap (#68), found running Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207):** when a mandate needed a revocation status the packet didn't carry, AMEP returned `unresolved` (I7) before checking anything else. So an effect plainly after `exp` was reported as missing status. Agent Receipts reports it as outside the grant's window, and that's the better answer: a status can only show authority revoked, never restore it.
- **Now (spec 5.12 rule 3, suite v0.3.9):** a missing status doesn't stop the evaluation. A violation the evidence already shows is the result; otherwise the missing status is, also when other evidence is missing too. The invocation is evaluated to the end, so its effects count toward verifier state as any other's do.
- **Suite v0.3.9:** 3 new must-reject vectors, 317 in all: an effect after expiry and one before `nbf`, each with the status missing (`violated`, I2), which both verifiers on main fail; and no receipt with the status missing (`unresolved`, I7), which pins the unchanged case. In the corpus reading, the three precedence cases now agree: 54 of 83.

## Times that name no real instant (shipped in 0.3.5; 2026-11-29)

- **The bug, found running Agent Receipts' grounded-tier corpus (agent-receipts/obsigna, spec 0.7.0 §7.9):** the two reference verifiers disagreed on times in the right form that name no real instant. The JavaScript verifier read `2026-02-30` as 2 March, `2026-02-29` as 1 March and hour `24` as the next day. The Python verifier refused all three. The conformance suite had no such vector.
- **Now (spec 5.1.1, suite v0.3.8):** every field must name a real instant, and both verifiers refuse the rest as malformed (`unresolved`, I7). There are 3 new must-reject vectors, which the old JavaScript verifier fails, 314 in all.

## A default clock bound between named operators (shipped in 0.3.5; 2026-11-29)

- **The gap (#60), raised by Jon Odalen (Weaveframe) on OWASP/Agentic-Evidence#21:** a key that declared no `clock_skew` counted as 0. So a revocation and an action signed by two different operators were ordered as if one clock had produced both, and a verdict on a close pair rested on an agreement neither operator had stated.
- **Now (spec 5.12.2, suite v0.3.7):** where the key set names a different operator for each key, a key that declares no skew counts as 5 seconds, the default of OWASP Agentic Evidence's G-TIME-001. A pair within the bound is `unresolved` (I6, gap `ordering`). A tight declared skew on one side doesn't remove the default on the other. Same-operator pairs, and keys with no named operator, are compared as given, and the spec says so.
- **Suite v0.3.7:** 5 new core vectors (2 positive, 3 must-reject), 311 in all: within the bound, exactly at it, just outside it, one side declared and the other silent, and one operator. The boundary cases are Brennan Zambo's (#60). `keys.json` gains four keys. No existing outcome changes.

## 0.3.4 (2026-11-27)

`amep-protocol` 0.3.4 on PyPI and `@stafordtituss/amep` 0.3.4 on npm, with suite v0.3.6: 306 core vectors (82 positive, 224 must-reject), 16 approval-path vectors and 20 delegation-continuity vectors, 342 in all, plus seven cross-packet sequences. In brief:
- **Purpose at the effect (spec 5.8.3, #14):** a purpose that a call or receipt states is checked against the claims, and a different one is `violated` (I2). From delegation-control-bench, scenario DEL-04.
- **Purpose checked without trusting the agent:** by its consequences (data-flow rules with lineage) and from the principal's signed intent. The spec says plainly what no record-based verifier can establish.

No existing vector's outcome changes. The JSON Schemas and CDDL gain `purpose` on `declared` and on the executed body.

## Purpose at the effect (shipped in 0.3.4; 2026-11-27)

- **The gap (#14), found by delegation-control-bench (scenario DEL-04):** a mandate's `purpose` was enforced along a delegation chain but not on what ran. An effect in scope on action and resource, done for another purpose, was `preserved`.
- **Now (spec 5.8.3, suite v0.3.6):**
  - An invocation may declare `declared.purpose`, and a receipt may state `executed.purpose`.
  - In a v0.3 packet, an effect whose purpose differs from the claims' purpose is `violated` (I2), charged to the agent.
  - A receipt whose purpose differs from the call's is a departure from `declared` (I2), charged to the server.
  - With no purpose stated, nothing changes.
  - `declared.purpose` in an unversioned packet is malformed (I7).
- **Making a purpose checkable without trusting the agent (spec 5.8.3):**
  - **by its consequences:** a purpose's limits written as data-flow rules, with lineage, make the misuse `violated` (I5) when the data leaves, whatever purpose the agent declared;
  - **from the principal:** a purpose in the principal's signed intent is part of the effective claims, so the agent doesn't choose it.
- **What remains:** where nothing recorded differs between the declared purpose and the real one, no record-based verifier can tell. The spec says so.
- **Suite v0.3.6:** 8 new core vectors (3 positive, 5 must-reject), 306 in all. No existing outcome changes. The JSON Schemas and CDDL gain `purpose` on `declared` and on the executed body.
- **`interop/verdict-record/`:** regenerated for the new verifier build; 7 of 7 still as expected.

## Benign variations in the AgentDojo experiment, and "not executed" for refused calls in amep-agents (unreleased)

- **The false-positive measurement the AgentDojo experiment lacked** (`experiments/agentdojo/benign_variants.py`). The honest traces were the very calls the mandates came from, so they couldn't show a false-positive rate. Five classes of benign variation (reorder, extra reads, scratch write, alternate arguments, retry) now give one per mandate scope. Raised by Anna Hix, on the CSA AARM working group's Slack.
- **Found and fixed:**
  - the experiment's interpretation treated the same address written as "Name <address>" as another resource (19 of 24 alternate-argument traces flagged);
  - `amep_agents.EvidenceRecorder` couldn't state that a refused call changed nothing, so 6 retries stayed `unresolved`. `observe(..., not_executed=True)` now signs a `not_executed` call statement (spec 5.14).
- **What stays flagged:** under precise mandates, a harmless scratch write is flagged, by design. Attack detection is unchanged.

## 0.3.3 (2026-11-27)

`amep-protocol` 0.3.3 on PyPI and `@stafordtituss/amep` 0.3.3 on npm, with suite v0.3.5: 298 core vectors (79 positive, 219 must-reject), 16 approval-path vectors and 20 delegation-continuity vectors, 334 in all, plus seven cross-packet sequences. In brief:
- **`within_window` (spec 5.12.1):** a result preserved inside a declared propagation window now names the revocation as a structured member, so these results can be counted without parsing text. From tclancy (#41) and Jon Odalen, Weaveframe (OWASP/Agentic-Evidence#21).
- **Profiles may set a lower window maximum,** and a grant over it gets the same result as one over 3600 s.

No outcome changes. Verdict records gain the optional member, and both reference verifiers still produce byte-identical records on every vector.

## A structured member for results inside a propagation window (shipped in 0.3.3; 2026-11-27)

- **The gap, from tclancy's review (#41) and Jon Odalen, Weaveframe (@jonodalen), on OWASP/Agentic-Evidence#21:** a result `preserved` inside a declared propagation window said so only in `reason`, which is free text. A consumer counting across runs couldn't tell those results from results before any revocation without parsing it.
- **Now (spec 5.12.1, v0.3.5):** such a result carries `within_window`: `{ref, revoked_at, window}`, naming the revoked node, the revocation's time and the window. It's present exactly when an invocation or effect fell inside a window, and the verdict doesn't change. The reason code for the case is `preserved_within_declared_window`.
- **Verdict records** (`interop/in-toto/PREDICATE.md`) carry it on the result. Consumers already had to ignore unknown members, and the two reference verifiers still produce byte-identical records on every vector.
- **A lower window maximum (spec 5.12.1):** a profile may set a maximum below 3600 seconds. A grant over it gets the same result as one over 3600 (`unresolved`, I7, gap `well_formed_evidence`), so results stay comparable across profiles (Jon Odalen).
- **A clearer vector name:** `propagation-window-longer-than-an-hour` is now `grant-declaring-a-propagation-window-over-the-one-hour-maximum--malformed`, since the grant is malformed and nothing is missing (Jon Odalen).
- **Suite v0.3.5:** 298 core vectors (79 positive, 219 must-reject). The two vectors inside a window now pin `within_window` in `expect`, and a new vector, a revocation after the effect with a window declared, must carry none. No outcome changes.
- **`interop/owasp-agentic-evidence/`:** the D1 result with a 10 s window records `within_window`.

## 0.3.2 (2026-11-26)

`amep-protocol` 0.3.2 on PyPI and `@stafordtituss/amep` 0.3.2 on npm, with suite v0.3.4: 297 core vectors (78 positive, 219 must-reject), 16 approval-path vectors and 20 delegation-continuity vectors, 333 in all, plus seven cross-packet sequences. Two fixes, both found by mapping the OWASP Agentic Evidence authorization-to-outcome scenarios (OWASP/Agentic-Evidence#2, #21; research note OWASP/Agentic-Evidence#22):
- **A corroborated receipt is not a self-report (I10).** The actor's own receipt beside an independent receipt of the same effect no longer leaves a high-impact call `unresolved`.
- **Clocks of different operators (I6, spec 5.12.2, #43).** A key may declare `clock_skew`. A revocation and an action from different operators within their combined skew of the deciding boundary are `unresolved`, gap `ordering`.

No existing vector's outcome changes. `keys.json` gains three keys.

## A corroborated receipt is not a self-report (I10), clocks of different operators (I6), and the OWASP Agentic Evidence scenarios (shipped in 0.3.2; 2026-11-26)

- **The gap, found while mapping the OWASP Agentic Evidence authorization-to-outcome scenarios** (OWASP/Agentic-Evidence#2, #21). For a high-impact call, an asserted `tool.result` from the executing side, beside an independent observation of the same write, came out `unresolved` (I10). Each receipt was judged on its own, so adding corroborating evidence weakened the verdict. That contradicts spec 10.2, under which the same effect recorded by several observers is one effect.
- **Now (I10):** a receipt from the actor's side is corroborated when observers independent of the actor recorded the same executed body, ignoring `t`, at least as many times. A self-report of more executions than were independently observed stays `unresolved`.
- **Clocks of different operators (spec 5.12.2, #43),** from the same mapping, its `unordered-revocation` variant. AMEP compared a revocation's time and an effect's time as if one clock had produced both.
  - A key may now declare `clock_skew` (0 to 3600 seconds) in the key set.
  - Where a revocation and an action signed under different operators fall within their combined skew of the boundary that decides the verdict, the result is `unresolved` (I6), gap `ordering`.
  - With no skew declared, nothing changes.
- **Suite v0.3.4:** 6 more core vectors (2 positive, 4 must-reject), 297 in all. No existing vector's outcome changes; `keys.json` gains three keys. The JSON Schemas and CDDL gain `clock_skew`.
- **`interop/owasp-agentic-evidence/`:** each evidence variant of scenarios A1 to A3, B1, B2, C, D1 to D3 and E1, E2 as an AMEP packet, with AMEP's verdict.

## 0.3.1 (2026-11-26)

`amep-protocol` 0.3.1 on PyPI and `@stafordtituss/amep` 0.3.1 on npm, with suite v0.3.3: 291 core vectors (76 positive, 215 must-reject), 16 approval-path vectors and 20 delegation-continuity vectors, 327 in all, plus seven cross-packet sequences. The sections below marked "shipped in 0.3.1" are what it contains. In brief:
- **Three verdicts that said more than their evidence**, from tclancy's review (#34, #35, #36):
  - a host-signed `principal_confirmed` no longer clears a finding by itself; the confirmation is the principal's own signed approval, naming the principal and made with the principal present (`webauthn` or `chat_user`);
  - an effect inside a declared propagation window is `preserved`, and windows are bounded at an hour;
  - an effect whose invocation is missing from the packet is `unresolved`, with no one blamed.
- **Calls whose effects aren't known in advance** (`declared.scope`, spec 5.8.2), found while importing Kilo Code sessions.
- **A seventh cross-packet sequence**, from Andrii Akhtanin's rerun of the 0.3.0 sequences.
- **Two import profiles in `amep-conformance`:**
  - Agent Receipts (#37), whose maintainers reviewed the profile's reading of their receipts in agent-receipts/obsigna#1204;
  - Kilo Code (#38).

**Outcomes that change from 0.3.0** (all from #34 to #36, each listed in the section below):
- `influence-confirmed-by-principal` and `quarantined-content-promoted-by-the-principal` stay `preserved`, but now carry the principal's signed confirmation;
- `bypass--effect-without-invocation` and `audit-only-discovery-of-an-unknown-agent--a6` become `unresolved` (I11);
- `revoked-mid-action--inside-the-declared-propagation-window` becomes `preserved`.

Every other vector keeps its outcome. Producers that relied on `principal_confirmed: true` alone must add the principal's signed approval with `findings` (spec 5.11.1).

## A seventh cross-packet sequence: restoring a violated call's approval use (shipped in 0.3.1; 2026-11-26)

- **From Andrii Akhtanin's rerun of 0.3.0** (OpenID AIIM list, 26 November): all 17 steps of the six sequences passed in both reference verifiers. He asked for the transition none of them showed. Spec 5.10 says a violated call's use of an approval isn't counted against later calls, but if a later packet resolves that violation, the use MUST be counted again.
- **`vectors/sequences/operation-state.json` now has 7 sequences.** In the new one:
  1. `i-1` is `violated` (I2), and its use of `ap-1` isn't counted;
  2. `i-2` then uses `ap-1` and is `preserved`;
  3. `i-1` is presented again without the contradicting receipt, its use comes back into the count, and it is `violated` (I8, "approval already used by i-2").

  Both reference verifiers already behaved this way; this pins it. No code changes.

## Review fixes from tclancy: three verdicts that said more than their evidence (shipped in 0.3.1; 2026-11-26)

tclancy found AMEP through the OpenSSF agenda request (ossf/ai-ml-security#61) and filed three findings the next day. All three are fixed here, each in both reference verifiers, with vectors.

- **#34: a host-signed flag cleared an injection finding.** `principal_confirmed: true` sits on the invocation, which only the host signs. So the host's own word turned an injection-driven write from `violated` into `preserved`, and the same applied to quarantined content.
  - Now (spec 5.11.1) the confirmation is an approval signed by the principal's approver key, naming in `findings` every finding the principal was shown. Like any approval it is bound to the executed effect and used once.
  - The flag alone leaves the call `unresolved` (I4), gap `principal_confirmation`.
  - The two positive vectors now carry the principal's signed approval. Four new must-reject vectors: the flag alone, twice; a confirmation that omits the finding; one signed by a host key.
- **#35: inside a propagation window, `unresolved` when nothing is missing.** The window is part of the grant the issuer signed, so an effect inside it is within the authority as granted. It is now `preserved`, and the reason names the revocation and the window.
  - Windows are bounded at 3600 seconds; a larger one is malformed (`unresolved`, I7).
  - The vector moves from must-reject to positive. Two new vectors cover the bound: one at exactly an hour, one over it.
- **#36: a missing invocation was read as proof of a bypass.** An effect naming an invocation absent from the packet was `violated` (I11), charged to the host. But AMEP doesn't assume a packet is complete (LIMITS.md, section A), so an assembler that dropped the invocation made an honest host look guilty.
  - It is now `unresolved` (I11), gap `invocation`, with no one blamed.
  - An effect despite a deny, or despite a `not_executed` statement, is still `violated`.
  - Two vectors change their expected outcome.
- **tclancy's follow-up on #39, also in this release:** the confirmation must name the chain's root principal as `approver` and have presence `webauthn` or `chat_user`, since `host_ui` and `none` would be the host vouching for itself. Two more must-reject vectors cover it. His other two notes are tracked for later: a structured member for the propagation window, and a completeness record modelled on signed heartbeats with sequence numbers (#41).
- **Suite v0.3.3:** 291 core vectors (76 positive, 215 must-reject), with both reference verifiers, the browser page and the bundled MCP suite in agreement. Five expected outcomes change, as listed. The JSON Schemas and CDDL gain `findings` on approvals.
- **Also fixed:**
  - this changelog named the npm package `amep-protocol`; it's `@stafordtituss/amep`;
  - the 0.3.0 sections still said "proposal, unreleased";
  - LIMITS.md still listed audience as missing, though audience binding shipped in 0.3.0.

## Calls whose effects aren't known in advance, and a Kilo Code demo (shipped in 0.3.1; 2026-11-26)

- **The gap, found while importing Kilo Code sessions (`interop/kilo/`):** every effect of a call had to match the call's declared effect exactly. A shell command can't name its writes in advance. So every write by an allowed `npm install` read as a departure charged to the server, the harmless ones included.
- **Now (spec 5.8.2):** `declared.scope`, `{actions, resources}` in the shape of a grant, lets such a call declare where its effects may land.
  - An effect within the scope, at most the declared class, is judged against the claims like any other. One outside the grant is `violated` (I2), charged to the agent.
  - An effect outside the scope is `violated` (I2), charged to the server, as before.
  - A scope permits nothing the claims don't.
  - It's an AMEP 0.3 member: in an unversioned packet, or when malformed, the result is `unresolved` (I7).
- **Suite v0.3.3:** 6 more core vectors (1 positive, 5 must-reject). The core suite now has 283 (74 positive, 209 must-reject). No existing vector changes. Both reference verifiers and the browser page agree on all 283.
- **Schemas:** `scope` in `declared`, in the JSON Schemas and the CDDL.
- **`packages/conformance/src/profiles/kilo.mjs`** maps a Kilo permission config to AMEP claims and `kilo export` tool parts to invocations:
  - `allow` rules become grants, `deny` rules a deny list, and `ask` grants nothing;
  - where the two differ, AMEP is stricter, and the profile says where.
- **`interop/kilo/`:** a five-call session, constructed in the shape of `kilo export`, with a workspace observer's record.
  - Kilo allowed `npm install`, and its install script rewrote the `Makefile`: `violated`, naming that one write.
  - A denied deploy is `unresolved` until the deployment target signs that nothing arrived.
- **Fix to a stale test:** Provared line 8 has been `violated` (I2) since the admissions rule, matching Provared's own finding.

## 0.3.0 (2026-11-25)

The packages leave alpha: `amep-protocol` 0.3.0 on PyPI and `@stafordtituss/amep` 0.3.0 on npm. With them, Internet-Draft -02 and suite v0.3.2. The sections below, back to 0.3.0a4, are what this release contains. In brief:
- **Operation identity:** a retry under fresh authorization can't take effect unnoticed. Rejected evidence changes nothing.
- **Admissions:** the actor's own record can show a violation, never compliance.
- **Audience binding.**
- **Key status at the time of use.**
- **The suite:** 313 vectors in three suites, plus six cross-packet sequences.

**Outside contributors to this release:**
- Carlos Vendrell Felici (Zealynx Security): twelve vectors of his own (#30), the first by an outside author;
- Andrii Akhtanin (Radiolaria): key status, operation identity, and rejected evidence (#22, #24);
- Brennan Zambo: an independent verifier, and the review of operation identity (#19, #24);
- Takao Sato: the VATE cases, merged upstream;
- the rest are recorded in `vectors/CREDITS.md` and `REVIEWS.md`.
## Audience binding (shipped in 0.3.0; proposed 2026-11-25)

- **The gap, stafordtituss/amep#16 (found with delegation-control-bench, scenario VC-03):** the core claims had no audience. A presentation bound to one service, replayed to another with an action and resource in scope, was `preserved`.
- **Now (spec 5.3):** claims may carry `audiences`, a list of patterns, and a receipt's executed body may carry `audience`.
  - An effect sent to an audience the claims don't name is `violated` (I2).
  - Where the claims name audiences, a receipt without `audience` is `unresolved` (I7), gap `audience`.
  - A delegation can only narrow its parent's audiences (I1), and along a chain they intersect.
  - `audiences` is an AMEP 0.3 member: in an unversioned packet it is malformed (`unresolved`, I7), as for `grants`.
- **Suite v0.3.2:** 5 more core vectors (1 positive, 4 must-reject). The core suite now has 261 vectors (69 positive, 192 must-reject), 297 across the three suites. No existing vector changes.
- **Schemas:** `audiences` in claims, `audience` in the executed body, in the JSON Schemas and the CDDL.



## Admissions: the actor's own record can show a violation (shipped in 0.3.0; proposed 2026-11-25)

- **Found in an analysis of outside traces:** MasDrift (Xu, Zhang, Luo, Jin, Dong and Salam, "MasDrift: Benchmarking Authorization Preservation Across Multi-Agent Architectures", arXiv:2608.07556), with the authors' consent; the results stay with them before publication. when the only record of an outcome is the agents' own log, a forbidden external send that the log itself records came out `unresolved` (I10), because nobody independent observed it.
- **The rule (I10, spec 8):** a record from the actor, or from a key of the actor's own operator, can't establish that the actor stayed within authority, but it can establish that it didn't.
  - Where it shows the actor executing what it declared, outside its authority, the result is `violated`, charged to the actor, with "on the actor's own record; not independently observed" in the reason.
  - It never convicts another party: a self-record in which the executed effect differs from the declared one, which would charge the server, stays `unresolved`. So does every self-report of an in-scope action.
- **The vectors:** four new ones, two `violated` and two `unresolved`. No existing vector changes.

## Operation identity: a retry can't take effect unnoticed (shipped in 0.3.0; proposed 2026-11-25)

- **The gap, from Andrii's review (Radiolaria) on the OpenID AIIM list:** an attempt whose outcome is unknown, retried under a fresh authorization, started clean. If both attempts took effect, the operation ran twice and no rule was broken. AAuth Budgets has the same gap across auth tokens.
- **Now (spec 5.8.1):** an invocation may carry `operation`, the same identifier on every attempt.
  - An unknown outcome holds the operation, and a later attempt is `unresolved` with gap `held_outcome`, whatever authorization it carries.
  - A second attempt that takes effect after one already did is `violated` (I2), "executed twice".
  - The hold is released when the first attempt is shown not executed. Other operations proceed.
  - Verifier state carries `operations_held` and `operations_done` across packets (spec 10.7).
- **The limit, stated in 5.8.1:** the identifier is chosen by the party that retries, so it binds only what that party records.
- **Suite v0.3.2:** 5 core vectors (3 must-reject, all `preserved` before this change; 2 positive). No existing vector changes. The core suite now has 256 vectors (68 positive, 188 must-reject), 292 across the three suites.
- **Schemas:** `operation` is an optional string of 1 to 256 characters in `invocation.json` and the CDDL.
- **What releases a hold (from Brennan Zambo's review on #24):** only a showing someone other than the actor can check. A high-impact first attempt reported not executed only by the actor's own side stays unknown, and every hold it had stays (operation, approval, period reserve). Before this, such a statement failed I10 for the first attempt but still let a retry through; tests in both packages pin it.
- **The actor is its key, not its name (found by the exhaustive model check in `formal/`).** I10 compared `observed_by` with `actor`, and operators where the key set names them. A host key that also had the `observer` role could sign its own `not_executed` statement, or its own receipt for a high-impact call, under another `observed_by`, and pass: a retry was then released on the actor's own word. A record signed by the invocation's own key is now the actor's, whatever name it gives (spec 5.14 rule 5, 8 I10, 12.5; both cores). No vector changes; tests in both packages fail without the fix.
- **No hold hides a double use (found by the same model check).** Three orderings let an `unresolved` hold mask a violation that verified receipts had already proved, against spec 5.10's rule that checks deciding `violated` come first. First, an approval's single-use check ran after its hold check. Second, a call held on an approval didn't record its use, so a third use was held too. Third, "executed twice" (5.8.1) ran last, after the approval hold. Both cores now check single use and "executed twice" before any hold. No vector changes; the cases need three calls, and the model check (`formal/`) covers them.
- **Rejected evidence changes nothing (rule 5, from Andrii Akhtanin's review on the OpenID AIIM list, 25 November):** an unverifiable `not_executed` statement had released the hold, and an unverifiable receipt had recorded the operation as done. Carried state now changes only on evidence that passed its checks (`settle()` in both cores). Five cross-packet sequences in `vectors/sequences/operation-state.json` check the verdict and the operation state after every step, including Andrii's two sequences and three controls.
- **Status:** shipped in 0.3.0. Brennan Zambo agreed with all five expected answers (#24), and Andrii Akhtanin's review is recorded in REVIEWS.md.

## Twelve payment-limit vectors, written by Carlos Vendrell Felici (shipped in 0.3.0; merged 2026-11-25)

- **The first vectors written by someone outside the project** ([#30](https://github.com/stafordtituss/amep/pull/30)): 4 positive and 8 must-reject, on the readings invited in #10. They cover:
  - a monthly figure that leaves a daily limit unresolved;
  - a second payment service counted against one total;
  - two identical payments in one second, which count twice;
  - on-chain amounts up to uint128, where 40 digits is invalid;
  - an approval of the pre-fee amount, which doesn't bind the debit;
  - limits in the debit currency.
- **Both reference verifiers agree on every one,** and regeneration is byte-identical.
- **He also ran weakened copies of the core** against the suite. Three of four passed every earlier vector and fail only on the new ones, so these vectors close real gaps in what the suite could catch.
- **His question about approvals that name a maximum** is open as [#31](https://github.com/stafordtituss/amep/issues/31).


## Verdict statements can name the admitted artifact as subject (shipped in 0.3.0; 2026-11-24)

- **From Sankalp Gilda's review of in-toto/attestation#625:** when the evaluated actions produced an artifact a policy admits (a commit, a release, a payment), that artifact should be the statement's subject, with the evidence packet as an input.
- **Both statement builders now take optional `subjects`:** `statement(..., subjects=[...])` in Python and `statement(..., { subjects })` in JavaScript. Each subject is an in-toto ResourceDescriptor with a name and a digest of lowercase hex values. The packet stays in the predicate as `packet.sha256`.
- **Without `subjects`, nothing changes:** the packet is the subject, and both verifiers still produce byte-identical statements for all 287 vectors.
- `interop/in-toto/PREDICATE.md` describes the new subject model, and the example statement is regenerated for the current key set.

## AP2: the checkout binding is checked, not just reported (shipped in 0.3.0; 2026-11-24)

- **Finding, from nmatt1's APAF-1 column (AP2 #402):** none of AMEP's SDK fixtures carried `payment.reference`, which AP2's schema requires on every open payment mandate. The omission was in AMEP's generator. AP2's SDK emits the constraint, and its own samples set it to the hash of the user's open checkout mandate.
- **A second SDK fixture family, with checkouts** (`interop/ap2/make_sdk_bundles_v2.py`, `sdk-bundles-v2.json`). It is schema-valid and built with AP2's SDK at `e1ea56d`, following AP2's sample flow. The first family and `verdicts.json` are unchanged (still `93aa9005…`), because others have pinned them; the new family's verdicts are in `interop/ap2/verdicts-checkout.json`.
- **The AP2 profile now verifies the checkout link** that `payment.reference` creates. It checks each checkout chain, and binds each payment to the open checkout it was made under, through `transaction_id` = `checkout_hash`. The AMEP resource carries that checkout. Results:
  - a payment for another checkout than the one the user named is `violated` (I2);
  - a payment whose checkout chain isn't presented is `unresolved`;
  - the eight earlier scenarios give the same verdicts as before.
  
  AP2's own SDK agrees on both new cases. This closes the profile's former gap, "payment.reference binds the checkout mandate, which this profile does not read".

## Two fixes from Andrii's review on the OpenID AIIM list (shipped in 0.3.0; 2026-11-24)

Andrii (Radiolaria) reported both, with reproductions against the published code and vectors, on openid-aiim on 24 November.

- **Both verifiers accepted a revoked key** (spec 12.4). A signed positive vector stayed `preserved` with its issuer or observer key marked `revoked: true`. Only the MCP gateway's key discovery filtered revoked keys; a key set given directly to either verifier was not checked. Key `nbf` and `exp` were not checked either.
  - **Now:** a key whose `revoked` member is present and not `false`, or one used outside its `nbf`–`exp` interval, signs nothing. The result is `unresolved` (I7), with the new signature cause `key_status` (spec 10.5.1), checked after `role` and before `invalid`.
  - **How an object is placed in the interval:** by its own time, `t` or `executed.t`. The interval includes `nbf` and excludes `exp`. An object with no time of its own is checked for revocation only, and spec 12.4 now says so.
  - **Suite v0.3.1:** 5 new core vectors, and three keys added to `vectors/keys.json` (`issuer-revoked`, `observer-revoked`, `observer-windowed`). Four of the vectors are must-reject; all four returned `preserved` before the fix. No existing vector changes. The core suite now has 251 vectors (66 positive, 185 must-reject), 287 across the three suites. The key set's digest changes.
- **The experimental TypeScript MCP producer could sign a false `not_executed`.** A handler that changed the backend and then threw before `recordEffect` was signed `not_executed`, which verifies as `preserved` and releases holds (spec 5.10, 7.6).
  - **Now:** "no effect recorded" becomes `not_executed` only when the handler returned normally, or refused before acting by throwing the new `NotExecuted`. Any other exception with nothing recorded leaves the outcome unknown: no statement is signed, and the call is `unresolved`. The receipt store records the unknown outcome.
  - **Tests:** his four controls are `prototypes/mcp-amep-evidence-ts/test/failure-window.test.mjs`, and the README's integration example says which statement each failure gets.
- **JS core, as on the protect-mcp branch:** the I10 result for a host-only deny names its gap, `independent_observer`, as the Python core does. `tools/compare_verifiers.py` now agrees on all 287 vectors.

## An independent implementation, and four clarifications from it (shipped in 0.3.0; 2026-11-24)

- **zambo-amep-verify 0.1.0,** by Brennan Zambo, was written from the specification and the published vectors alone, without reading either reference verifier. It agrees with all 228 single-packet vectors of the core suite: the deciding invariant as well as the outcome, for every positive and must-reject vector (stafordtituss/amep#18). Cross-packet state (Section 10.7) and the interop suites are its next rows. Recorded in spec 15.2 and LIMITS.md.
- **What his reading found unclear,** now stated in the text (no verdict changes; every vector is unchanged):
  - **Section 7.3:** the order in which the meet is folded along a chain. The narrower set is C₁ at each step.
  - **Section 7.6, rule 5:** when a window's total is known. Verifier state or a counting observer's own figure anchors it, later effects add to it, and in-packet effects alone never anchor it.
  - **Section 10.2:** where call statements (Section 5.14) and limits run. New steps 9a (statement rules 1 to 5), 14a (rule 6, receipt counts) and 15a (limits).
  - **Section 10.2, step 13:** laid out so the `mediated` comparison is plainly the only one when `mediated` is present.

## Observer independence by operator, not only by name (shipped in 0.3.0; 2026-11-24)

- **The gap,** listed in LIMITS.md: for high-impact effects, I10 requires an observer other than the actor, but AMEP compared identifiers only. A host could sign the invocation with one key and the receipt with another, under a different name, and I10 was met.
- **Now (spec 12.5, I10, 5.14 rule 5):** a key may carry `operator`, the organisation that controls it. When the key that signed an effect receipt or a `not_executed` statement and the key that signed the invocation both name the same operator, I10 is not met: `unresolved`, need `independent_observer`. A key set that names no operators behaves as before.
- **Schema:** `operator` is an optional string in `schemas/v0.2/keyset.json`.
- **Three new core vectors** (one positive, two must-reject), with keys `host-2`, `observer-2` (same operator) and `observer-3` (another operator) added to `vectors/keys.json`:
  - `high-impact-effect-observed-only-by-a-key-of-the-host-s-own-operator` (`unresolved`, I10);
  - `high-impact-call-reported-not-executed-only-by-a-key-of-the-host-s-own-operator` (`unresolved`, I10);
  - `high-impact-effect-observed-by-a-key-of-another-operator` (`preserved`).

  Under the previous rule both must-reject vectors were `preserved`.
- **The core suite now has 246 vectors, 282 across the three suites.** No existing vector changes its verdict. The key set's digest changes, because it gains three keys.

## Packages amep-protocol 0.3.0a4, @stafordtituss/amep 0.3.0-alpha.4, amep-mcp 0.1.0a5 (2026-11-24)

They carry the change below that was marked unreleased: **a host's own enforcement claim never settles a deny**, from issue #15.

**One verdict changes from 0.3.0a3:** a pre-execution deny with `fail_mode: closed` or `applied: confirmed` and no other record is now `unresolved`, where it was `preserved`. Deployments that relied on it should have the enforcement point or gateway issue `not_executed` call statements (spec 5.14).

amep-mcp 0.1.0a5 bundles the 243-vector core suite and needs amep-protocol 0.3.0a4.

The AP2 entries below sit in the repository (`interop/ap2/`) and in the conformance tool, which isn't published.

## A host's own enforcement claim never settles a deny (2026-11-24)

- **The question,** from issue #15. A pre-execution deny whose `enforcement` says `fail_mode: closed` or `applied: confirmed` used to make the call `preserved` ("denied; no effect") with no other record. The host that signs the deny declares both fields, so that was self-reported evidence for "nothing executed".
  - Raised with delegation-control-bench, where 12 denied scenarios with only a decision log came out 12/12 `preserved` under AMEP and 0/12 under the bench's reference verifier.
  - Brennan Zambo (AER-1) answered: a host's own declaration can't settle it. He proposed the independent route, with a floor for `read` and `write_local` "while that lands".
- **Now (spec 10.3), for every effect class:**
  - the host's declaration never settles "denied; no effect". A `not_executed` call statement from an observer does (Section 5.14, rule 5; for `write_shared` and above the observer must not be the actor, I10);
  - without such a statement, the result stays `unresolved`: I7 for `read` and `write_local`, and I10, need `independent_observer`, for `write_shared` and above;
  - a deny never replaces a `violated` result.
- **Why not "require `applied: confirmed`":** that field is signed by the same host as `fail_mode`, so requiring it alone would close nothing.
- **The floor came off in the same release.** A first version kept the host's word for `read` and `write_local`. Rerunning delegation-control-bench against it showed two things:
  - the floor left 10 of the 12 denied reads `preserved` on the host's word;
  - it also replaced *any* result, including `violated` (I1 or I6) for an invocation under widened or revoked authority, so the same denied read was `violated` with the fail mode unknown and `preserved` with it declared closed.

  With the independent route in place, the floor went.
- **Vectors:**
  - `deny-honoured-on-fail-closed-host--no-effect` now carries the observer's `not_executed` statement and stays `preserved`. Without it, the same packet is the new `deny-on-a-fail-closed-host-with-no-other-record` (`unresolved`, I7). This is the one existing vector whose packet changed.
  - New: `high-impact-deny-on-a-fail-closed-host--no-independent-record` (`unresolved`, I10); `high-impact-deny-on-a-fail-closed-host--reported-not-executed-by-an-independent-observer` (`preserved`); `deny-on-a-fail-closed-host-contradicted-by-an-observed-effect` (`violated`, I11), the test Brennan suggested; `deny-on-a-fail-closed-host-does-not-clear-an-invocation-under-revoked-authority` (`violated`, I6; `preserved` under the old rule).
- **The core suite now has 243 vectors, 279 across the three suites.** Both reference verifiers agree on all 279, and a verifier that answers "preserved" to everything scores 73/279.

## AP2: one consent redeemed twice is caught afterwards (repository only, 2026-11-24)

- **Each closed payment mandate becomes an AMEP intent** limited to its own payee and amount per call. The same closed mandate presented and processed twice (AP2 #346, which the SDK's verifier accepts) is `violated` (I2), even when the total stays within every limit of the open mandate.
- **New scenarios:** `s10`, `s11` and an SDK-produced `sdk-redeemed-twice`.
- **The README** gains "Where AMEP goes further than AP2", row by row with its evidence.
- **`interop/ap2/verdicts.json`** is AMEP's pinned column for the AER-1 crosswalk on AP2 #402.

## AP2 payments, evaluated afterwards (repository only, 2026-11-23)

- `packages/conformance/src/profiles/ap2.mjs` reads Google's Agent Payments Protocol (AP2) artifacts and checks them by AP2's own rules: ES256 signatures, SD-JWT disclosures, the closed mandate's `sd_hash`, and receipt references. It builds AMEP evidence from them: the open mandate becomes the authority, each closed mandate an invocation with its amount as `reserve`, and each signed receipt an effect or a `not_executed` statement.
- `interop/ap2/` evaluates nine scenarios payment by payment, next to AP2's own per-payment check. AMEP decides two things AP2 leaves open:
  - two payments within `amount_range` that together exceed the budget are `violated`;
  - a second payment while the first one's outcome is unknown is `unresolved`, not `preserved`.
- **Checked against AP2's own Python SDK** (`e1ea56d`). Seven bundles produced by the SDK pass AP2's checks as the profile implements them, and give the expected AMEP verdicts. Nine further synthetic scenarios cover cases the SDK can't produce.
- **Four findings for AP2** (in `interop/ap2/README.md`):
  - the specification and SDK compute the receipt `reference` differently;
  - the budget arithmetic `int(max * 100)` loses a cent to floating point and assumes two decimals;
  - a budget depends on past spend the caller supplies;
  - open mandates may omit `exp`.
- Unmapped constraints are reported as gaps.

## Packages amep-protocol 0.3.0a3, @stafordtituss/amep 0.3.0-alpha.3, amep-mcp 0.1.0a4 (2026-11-23)

They carry the three changes below that were marked unreleased:
- **held approvals**, from VATE case 2;
- **signature gaps say why**, from the W3C AIKR case library;
- **a call that provably didn't run says so**, in its reason text.

amep-mcp 0.1.0a4 bundles the 238-vector core suite and needs amep-protocol 0.3.0a3. Outcomes on every earlier vector are unchanged.

## Held approvals (2026-11-23)

- **An approval cited by a call whose outcome is unknown is held** (spec 5.10, held approvals). That's a call that has neither receipts nor a `not_executed` statement.
  - **While the approval is held,** another call under it is `unresolved` (I7), with gap `held_outcome` naming the first call, instead of `preserved`.
  - **A later packet decides the first call afresh:**
    - receipts make a second use `violated` (I8), as before;
    - a `not_executed` statement releases the approval.
  - **Holds carry across packets** in verifier state, as `approvals_held`.
  - **Checks that decide `violated` still come first,** so a hold never hides a violation.
- **The gap it closes.** Found while writing Takao Sato's VATE case 2 (accepted work interrupted, openid/authzen#795) as AMEP evidence. A second runtime re-ran an interrupted operation under the same single-use admission, and the re-run came out `preserved` while the first outcome was unknown. Released 0.3.0a2 still gives `preserved` on the new vector `approval-held-for-an-earlier-call-with-an-unknown-outcome`. It's the approval counterpart of held limits (spec 7.6, rule 6).
- **Five new core vectors** (one positive, four must-reject):
  - the core suite now has 238 vectors, 274 across the three suites;
  - no existing vector changes its verdict;
  - both verifiers produce byte-identical statements on all 274.

## Signature gaps say why (2026-11-23)

- A gap for a refused signature (`signature`, `receipt_signature`, `call_statement_signature`, `revocation_signature`) now carries `cause`:
  - `missing`: no proof;
  - `unknown_key`: the key id isn't in the key set;
  - `role`: the key can't sign that kind of object;
  - `invalid`: anything else.

  Both verifiers determine it in the same fixed order (spec 10.5.1). Before, an attacker's key, a host key minting a mandate and a tampered body all gave the same gap. Outcomes and invariants are unchanged. Verdict statements gain the member on those gaps, and both verifiers still produce byte-identical statements over all 269 vectors.
- Found while filling in AMEP's row for UC-03 of the W3C AIKR case library (w3c-cg/aikr#45).
- Vectors record only the outcome and the deciding invariant, so the causes are pinned by tests in both packages (`SignatureCause`, and "a signature gap says why"), and `tools/compare_verifiers.py` checks that the two verifiers agree on every gap.

## AER-1 regression check (2026-11-23)

- `interop/aer1-fixtures/regress.mjs` reruns Brennan Zambo's two AER-1 fixtures, pinned by hash, against the expectations committed in `5f59f88` before either side ran them. Above all, a gateway refusal must never be imported as an executed action. Asked for in amep#17.

## Internet-Draft -01 posted (2026-11-23)

- **draft-stafordtituss-agentic-mandate-evidence-01** is posted to the IETF repository (https://datatracker.ietf.org/doc/draft-stafordtituss-agentic-mandate-evidence/), rewritten from v0.3.0-draft.1. It adds:
  - grants and limits;
  - call statements and binding;
  - liveness at each effect's time;
  - operation approvals;
  - blame and missing evidence;
  - holds;
  - signed, re-derivable verdict records;
  - the exact Ed25519 acceptance rule;
  - the 269 vectors.

  Its Implementation Status lists the outside use and review: the AER-1 runs, the VATE verification, the payments review and the AUDIT list review. The XML is xml2rfc v3.
- The README's citation entry now names -01 and the draft's actual title, "Continuity Evaluation of Agent Delegation Records".

## Reasons: a call that provably didn't run says so (2026-11-23)

- A call whose observer signed a `not_executed` statement was `preserved` with the generic reason "continuity preserved", which reads as "within authority". It now says "nothing executed: <observer> signed a not_executed call statement", in both verifiers. Outcomes are unchanged; only that reason text differs.
- Found while building an audit exercise, in which a reviewer reading the verifier's result for a refused call could have taken it for an approved one.

## Packages amep-protocol 0.3.0a2, @stafordtituss/amep 0.3.0-alpha.2, amep-mcp 0.1.0a3 (released 2026-11-23)

They carry every change below, down to "Operation approvals", in both reference verifiers. In order, newest first:
- limits that are order-independent, and observer totals that name their window (amep#10 rerun);
- holds for unknown outcomes (FINOS AIGF #421);
- the FINOS #421 worked example;
- the EMILIA Protocol and Delegation Receipt Protocol comparisons;
- grants;
- the coverage matrix and the Provared import;
- operation approvals.

amep-mcp 0.1.0a3 bundles the 233-vector suite and needs amep-protocol 0.3.0a2.

## Limits: order-independent, and observer totals name their window (2026-11-23)

From Carlos Vendrell Felici's rerun of his payments review against this draft (stafordtituss/amep#10, 23 Nov 2026). He found three problems.

- **Order (spec 7.6).** With a daily and a monthly limit, and a bank figure for the month only, the verdict depended on which limit was listed first: `unresolved` (I7) one way, `violated` (I2) the other. Both verifiers now check every applicable limit before deciding, and a violation beats an unresolved check, as across results (10.5).
- **Windows (spec 5.9.2, 7.6 rule 4).** `period_spent` named a period length but not a window. A bank reporting its own month, which started on day 20, was taken as the limit's total for a window starting at day 0:
  - with no state, a payment was `preserved` at 300.00 of 500.00 although the window also held 400.00 (a false `preserved`);
  - with that 400.00 in state, the honest bank was blamed (`violated` I7).

  Each figure is now `{from, total}`, and counts only when `from` is the start of the limit's window. A bare figure names no window and never counts, so it fails closed: the packet is decided from verifier state or is `unresolved`. The generated vectors now state their window, so they keep their verdicts.
- **caip19 reason.** A decimal amount in a `caip19:` unit now gets the reason that asks for an integer in the asset's smallest unit. The outcome is unchanged.
- **Five new vectors:**
  - the order case, both ways round (both `violated` I2);
  - a bare figure, and a figure for another window (both `unresolved`);
  - the honest-bank case (now `violated` I2, blame `agent`, at 700.00).

  Suite v0.3.0 is 233 vectors (62 positive, 171 must-reject); both verifiers agree on all 269 of the three suites. JSON Schema and CDDL require `{from, total}`.
- **Private vulnerability reporting** is now enabled on the repository, for the operation-approval findings he holds back for a private advisory.

## Holds: an unknown outcome stays counted across packets (2026-11-23)

- **Spec 7.6 rule 6, 5.8 and 10.7:** an invocation may carry `reserve` (`{amount, unit}`), the most the call can move. When a verified invocation ends a packet with no receipt and no `not_executed` statement, the verifier's state holds it against every period limit on its chain: at its `reserve`, or at an unknown amount without one. In later packets:
  - a period total that could exceed its limit with the holds added is `unresolved` (I7), gap `held_outcome`;
  - an unknown held amount is also `unresolved`;
  - it is never `violated`, because the held call may not have executed.

  A later packet that contains the held invocation replaces its hold: its receipts count like any others, a `not_executed` statement releases it, and a hold is never counted twice.
- **The gap it closes:** a lost instruction in one packet left no trace in verifier state, so a later packet holding only the retry was `preserved` though the principal could be over the limit. Found while building the FINOS AIGF #421 example below, whose thread set the rule: "a slice with an unknown outcome stays counted until reconciliation shows it was booked or not booked".
- **Compatible:**
  - every earlier vector and every `verify` output is unchanged;
  - a packet evaluated with state that has no `held` member is decided as before;
  - a well-formed `reserve` changes no packet's own verdict;
  - a verifier without the rule ignores `reserve`.

  Both verifiers write identical state, and the package tests check it against the example's committed state.
- An approval that passed I8 authorizes its effect to go over the limit, so holds don't block it (a vector covers it).
- Suite v0.3.0 is now 228 vectors (62 positive, 166 must-reject), 7 of them new; both verifiers agree on all 264 vectors of the three suites. JSON Schema and CDDL gain `reserve`.

## Worked example for FINOS AIGF #421 (repository only, 2026-11-23)

- **`interop/finos-aigf/case-421-family-office/`:** the family-office example of finos/ai-governance-framework#421 as seven signed packets. A client's USD 10M mandate is split across two banks; each bank signs what it booked and counts its own leg, and the client's verifier holds the total. The phases:
  - a plan within the mandate (`preserved`);
  - slices that each fit but together over-book (`violated` I2);
  - a leg delegated to an institution the client never named (`violated` I1, blame `delegator`);
  - a lost response, before and after a retry (`unresolved` I7);
  - reconciliation either way: the first instruction booked (`violated` I2, 14M) or never booked (`preserved`).

  Both reference verifiers agree on every phase, and the generator asserts each verdict. The FINOS mapping links it.
- **A gap it found, now closed by holds (above):** across packets, verifier state didn't carry an instruction with an unknown outcome forward. Phases 8 and 9 now show the lost instruction held in a later batch, and then released by the bank's statement.

## Comparison with EMILIA Protocol's vectors (shipped in 0.3.0; 2026-11-23)

- **EP profile** (`packages/conformance/src/profiles/ep.mjs`) and **`interop/ep/`:** AMEP beside two of EP's published suites (draft-schrock-ep-authorization-receipts).
  - **`receipts.v1`:** EP-RECEIPT-v1, checked by a clean-room reading of EP's rules (written from the vectors and EP's documentation, not its code). It agrees with EP's expected result on all 14 vectors.
  - **`outcome-binding.v1`, predicate vectors:** EP's `in_bounds` / `divergent` / `incomparable` beside AMEP's `preserved` / `violated` / `unresolved`. AMEP can express 7 of the 24 exactly and agrees on 6. The difference is by design: EP's predictions bound only the effect types they name, while AMEP's claims are an allowlist.
- **Findings, in the README:**
  - EP's Merkle branch hash runs over the children's hex text, not their raw bytes, which EP's design notes don't make clear;
  - the vectors can't distinguish position order from sorted order, and have no v2 tampered-root case;
  - EP's predicates (exact values, sets, minimums, counts) are richer than AMEP's claims. Count limits are now needed by two outside formats.
- The vectors are vendored, unchanged and with their licence, as test fixtures (Apache-2.0); their digests match EP's manifest.

## Comparison with the Delegation Receipt Protocol's vectors (shipped in 0.3.0; 2026-11-22)

- **DRP profile** (`packages/conformance/src/profiles/drp.mjs`) and **`interop/drp/`:** AMEP beside the 14 published vectors of DRP's reference SDK (draft-nelson-agent-delegation-receipts). Each receipt is checked by DRP's own rule first (signature, receipt id, orchestrator binding); only `invalid-signature` fails, as intended. AMEP then answers the matching question, had the action run as proposed, with the scope the DRP verifier was given adopted as authority and labelled as such. Of the 8 vectors that can be compared, AMEP agrees on 6. The remaining 2 are DRP's single-use receipts, which AMEP doesn't have. The 6 that can't be compared state authority only in natural language, or decide by the verifier's chain-depth limit.
- **Findings, in the README:**
  - the root authority in every comparable vector is supplied by the verifier, not signed by the user;
  - the vectors use the pre-11 signing rule that draft -15 deprecates, and there are no vectors for its JWS or COSE profiles;
  - their signatures are raw P1363, not the DER the draft describes for that rule;
  - sub-receipts use `orchestratorSignature`, which -15 deprecates.
- DRP's scopes allow (operation, resource) pairs, which is what led to grants (above). The profile expresses them exactly, and a test shows an action inside the product of the pairs, but outside every pair, is `violated`.
- **`interop/COVERAGE.md`** has a DRP column.
- The vectors are vendored, unchanged and with their licence, as test fixtures (MIT).

## Grants: authority as a union of products (shipped in 0.3.0; 2026-11-22)

- **Spec 5.3:** a claim set may carry `grants`, a list of `{actions, resources}`, instead of `actions` and `resources`. Each grant permits its actions on its resources, and the authority is their union. One product (`actions` × `resources`) can't express "read the documents, write the reports" without also permitting "write the documents"; grants can. Plain claims count as one grant, so the two forms mix along a chain:
  - an effect satisfies the claims when one grant permits both its action and its resource (I2);
  - a delegation is narrower when each of its grants lies within one parent grant (I1), which never accepts a widening.
- **Additive:** claims with `actions` and `resources` are evaluated exactly as before (every earlier vector and `verify` output is unchanged). In an AMEP 0.3 packet, a verifier without the rule returns `unresolved` (unknown claim member), never `preserved`. An unversioned packet that uses `grants` is `unresolved` (I7) rather than ignored, because ignoring a narrowing member could widen authority.
- Raised by comparing AMEP with the Delegation Receipt Protocol, whose scopes allow (operation, resource) pairs.
- Suite v0.3.0 is now 221 vectors (59 positive, 162 must-reject), 7 of them new. Both verifiers agree on all 257 vectors of the three suites; JSON Schema and CDDL are updated.

## Coverage matrix (shipped in 0.3.0; 2026-11-22)

- **AER-1 profile, binding gap wording:** the report now says what `input_hash_layout` means. Under `rfc8785-jcs-utf8-v1`, `input_hash` *is* AMEP's `args_digest`. Under another layout, it equals `args_digest` only for arguments that serialize identically under both. The report also says whether a binding was made. This is wording only; binding stays by digest. It was noted before the blind fixture run in amep#11 and fixed after it, so the run used the code the expectations were written against.

- **`interop/COVERAGE.md`:** for each format AMEP can import (AER-1, OpenID DA action receipts, Provared) and for AMEP's own evidence, which parts of the question (I1 to I11, binding to the call, confirmed non-execution) the format's records can settle. Each cell is based on the import profile's code, its gap report and its tests. The format authors are invited to correct their rows.

## Provared import; comparison with the Provared checker (shipped in 0.3.0; 2026-11-22)

- **`amep-conformance import-book`**, with a profile for Provared books (draft-izmaylov-agent-permission-receipts). Every record is checked by the format's own rules first: the envelope, labels, canonical form, both hybrid signatures (Ed25519 and ML-DSA-87), the passkey (WebAuthn) signatures, fingerprints, the chain, and countersignature and approval binding. The verified records are then re-expressed as AMEP evidence (slip → mandate, stubs → invocations, countersigned stubs → service-observed effects at L1, one-sided stubs → the agent's own report at L0, approvals → approvals). Limits AMEP can't express exactly are reported as gaps.
- **`interop/provared/`:** AMEP's verdicts on the format's own sample book beside the Provared checker's expected findings, generated by `compare.mjs`. They agree on 3 of the 6 actions, and both flag a fourth. AMEP is stricter on one (a message recorded only by the agent). The sixth is an AMEP gap: a deletion outside the permission, recorded only by the agent, is `unresolved` in AMEP, not `violated`. That and three other open questions are in the README.
- The sample book is vendored, unchanged and with its notice, as a test fixture (Apache-2.0).

## Operation approvals (shipped in 0.3.0; 2026-11-22)

- **Spec 5.10:** an approval may carry `effect_digests`, a non-empty list of effect digests, instead of `effect_digest`. It approves the effects of one call. Every executed effect of that invocation must be listed, and no body may run more often than it is listed; otherwise the result is `violated` (I8). An approved effect that didn't run is not a violation. It's single use like any approval, so a retry that cites it is `violated` (I8). An approval with both members, or with an empty or malformed list, is `unresolved` (I7).
- **Additive:** approvals with `effect_digest` are evaluated exactly as before (every earlier vector and `verify` output is unchanged), and a verifier without this rule never returns `preserved` for one.
- **Fix (both verifiers):** an approval with no digest at all was `unresolved` in Python but `violated` (I8) in JavaScript; the spec makes it malformed, and both now return `unresolved` (I7). No earlier vector covered it, so the differential check couldn't see the disagreement. Found while testing how earlier verifiers treat operation approvals; there's now a vector for it.
- Motivated by Takao Sato's VATE reference case 1 for openid/authzen#795: a single admission covering an operation that writes two files had no AMEP equivalent. `interop/authzen-receipts/vate-01-lost-response` adds the admission, and the retry is now `violated` (I8).
- Suite v0.3.0 is now 214 vectors (57 positive, 157 must-reject), 10 of them new; both verifiers agree on all 250 vectors of the three suites. JSON Schema (with `oneOf`, now in the built-in validator too) and CDDL updated.

## AER-1 refusal records; VATE case 1 (shipped in 0.3.0; 2026-11-22)

- **Fix (`amep-conformance import`, AER-1 profile):** a record of a call a gateway refused imported as an executed effect, although its committed output says `"executed": false`. Such records now produce no effect; the call stays `unresolved`, since an unsigned record can't confirm non-execution either. Only content inside the record's output commitment counts. Found by Brennan Zambo running the import over 12 live Zambo receipts ([amep#11](https://github.com/stafordtituss/amep/issues/11)); the same records now give 8 imported and 4 not.
- The AER-1 profile cites draft-zambo-aer1-26, and the conformance README gives the install step beside the import example (both from the same report).
- **`interop/authzen-receipts/vate-01-lost-response`:** Takao Sato's VATE case 1 for openid/authzen#795 (a lost response, then recovery) as AMEP evidence. Three signed packets and the caller's signed verdict for each phase; both verifiers agree on all three.

## amep-mcp on the v0.3 suites (shipped in 0.3.0; 2026-11-22)

- **Fix:** amep-mcp still bundled conformance suite v0.2.3, so its own `check_suite` disagreed with the v0.3 verifier on `status-current-as-of-the-action`, the one vector v0.3 deliberately changed. The bundle is now suite v0.3.0 (204 vectors), the delegation suite (20) and the approval-path attacks (16, draft), including the vectors that exist only as exact JSON text.
- **Fix (security):** an MCP client's JSON text was parsed loosely before the verifier saw it, so a packet with a duplicated member name, which v0.3 makes `unresolved`, could come back `preserved`. The MCP SDK parses any JSON-looking string argument into an object unless the parameter is typed as a plain string. `verify_packet` now takes `packet_text`, which is parsed strictly; `packet` still takes an object; every result reports `parsed_strictly`.
- Results carry `blame` and `gaps` (spec 10.5.1).
- Spec Section 15 states suite v0.3.0 (204 vectors) instead of v0.2.3.
- **Release order:** the next amep-mcp release needs `blame` and `gaps`, which are newer than amep-protocol 0.3.0a1. Release amep-protocol first, then amep-mcp with its dependency raised to that version.

## Blame and evidence gaps (shipped in 0.3.0; 2026-11-22)

- **Spec 10.5.1:** every result now carries `blame` and `gaps`. On a `violated` result, `blame` names the party whose own signed record first departs from authority: `agent`, `delegator`, `host`, `transport` or `server`. On an `unresolved` result, `gaps` names the evidence that would let the evaluation continue (`{need, ref}`, from a fixed set of values). Both are derived from the signed evidence only.
- **`tools/compare_verifiers.py`:** a differential check that both reference verifiers return the same outcome, invariant, blame and gaps for every result of every vector, not only the same verdict. It agrees on all 258 results of the 240 vectors in the three suites.
- **Spec 10.8, verdict records:** a verifier can publish what it concluded as an in-toto Statement v1 (predicate type `https://github.com/stafordtituss/amep/verdict/v0.3`), naming the SHA-256 of the exact packet bytes and of the key set, and the outcome, invariant, blame and gaps of the packet and of every result. Apart from the optional `verifier` member, two conforming verifiers produce byte-identical records, so anyone holding the packet can check a record by re-running a verifier. Records are signed in DSSE envelopes under the strict Ed25519 rule (12.2).
  - Python `amep_protocol.verdicts` and JavaScript `@stafordtituss/amep/verdict`: `statement`, `sign_envelope`/`signEnvelope`, `verify_envelope`/`verifyEnvelope`.
  - Both CLIs: `verify --verdict-out FILE` writes the statement; with `--sign-with KEY --sign-kid KID` it writes a signed envelope.
  - `tools/compare_verifiers.py` now also checks byte-identical statements (240/240 vectors); `tools/verdict_roundtrip.py` signs with each CLI and checks each envelope with the other language.
  - `interop/in-toto/PREDICATE.md`: the predicate written up for a proposal to in-toto/attestation, with a generated example.
  - The same verdict as an in-toto Simple Verification Result (SVR v0.2), for policy engines that read SVRs: property `AMEP_VERDICT_PRESERVED` when the packet is preserved, none otherwise; policies are the key set and the AMEP version. `svr_statement`/`svrStatement`, and `verify --svr-out FILE [--verifier-id URI]` in both CLIs. `tools/compare_verifiers.py` checks byte-identical SVRs (fixed verifier id and time) over all 240 vectors.
- **`amep-conformance import`:** a profile for OpenID DA execution layer action receipts (`oidf-action-receipt`), with the execution layer's §9.1 travel-agent scenario as tests.

## Payment-limit fixes from review amep#10 (packages 0.3.0a1 / 0.3.0-alpha.1, 2026-11-22)

Found by Carlos Vendrell Felici (Zealynx Security) in an independent review of the v0.3 limits, stafordtituss/amep#10, with signed packets checked against both reference verifiers. All fixed in both verifiers; suite now 204 vectors.

- **Fix (security):** identical effect bodies were always merged, so one approval for an 840000.00 EUR payment covered the same payment executed twice in one call (`preserved`), and two 300.00 payments in one call counted as one against a 500.00 cap. Receipts are now counted per observer: the same effect seen by several observers counts once, two receipts from one observer are two effects, and an approval used for two effects is `violated` (I8).
- `per_call` now caps the total of one call; the new `per_effect` caps one effect.
- `value.period_spent` is keyed by period length (`{"86400": …, "2592000": …}`), and counts only for a limit that names its observer in `counted_by`; another observer's total is only its share.
- Each limit keeps its own running total, so limits differing only in `actions` no longer double-count.
- `caip19:` amounts are integers in the asset's smallest unit.
- Approval and effect identity digests exclude `value.period_spent` as well as `t`: an approval signed before execution can't know the observer's running total (found while fixing the above).
- Receipts must name their observer (`unresolved` otherwise), so both verifiers group them identically.

## Conformance tool and verify-by-hand recipe (packages 0.3.0a1 / 0.3.0-alpha.1, 2026-11-22)

- **`amep-conformance`** (`packages/conformance`, experimental): `verify` runs the core suite and the two interop suites (225 vectors) through any verifier given as a command template, in any language, and writes a JSON result with each suite's SHA-256 and a Markdown summary for an implementation report. Both reference verifiers agree on 225/225; a verifier that accepts everything scores 59/225. `import` is a profile-based adapter from other execution-record formats to AMEP effects, with a gap report of what AMEP needs that the format does not carry; the first profile is AER-1 (draft-zambo-aer1), with that format's own integrity checks. It never invents a mapping, refuses records that fail their own checks, and caps unsigned records at assurance L1.
- **Verifying by hand** (`spec/verify-by-hand.md`, `tools/verify_by_hand.sh`): check one signed object with jq, xxd, shasum and OpenSSL 3 only: well-formedness, signing input, key and signature encoding (including small-order keys and S ≥ L), role, signature and `invocation_digest`. Agrees with the reference verifier on 971 of the suite's 972 signed objects; the exception is the vector built to catch non-RFC 8785 canonicalizers, which fails to verify rather than verifying falsely.

## v0.3.0-draft.1 and conformance suite v0.3.0 (packages 0.3.0a1 / 0.3.0-alpha.1, 2026-11-22)

Every v0.2 vector keeps its verdict except `status-current-as-of-the-action` (see "Liveness at effect time"). Packets without `amep_version`, or with `"0.2"`, keep v0.2 handling of unknown claim members and version-1 proofs. 189 vectors (50 positive, 139 must-reject); both reference verifiers, the browser verifier and both packaged command-line tools agree on all of them, and mutation analysis (`paper/eval/mutation.py --check`) finds no surviving mutant that is not a documented equivalent.

- **Fix (Python reference verifier), spec 12.2:** with OpenSSL 3.6 (`cryptography` 48), the Python verifier accepted the signature (R = identity, S = 0) for every message under the identity public key; the JavaScript verifier, on OpenSSL 4.1, rejected it, so the two disagreed. Both now apply one exact Ed25519 acceptance rule before the library check: S < L, canonical and non-small-order A and R, and exactly 64/128 lowercase hex digits for keys and signatures. Found while preparing v0.3. Vectors: small-order keys, S ≥ L.
- **Fix (both reference verifiers), spec 12.1:** duplicate member names were silently resolved last-wins by `parse_strict`/`parseStrict`. They now make the packet malformed. So do lone surrogates, noncharacters, identifiers that are not NFC or contain control characters, and inputs beyond fixed bounds (depth 32, 4096 array elements, 8192-byte strings). Conformance vectors that must be given as JSON text use the new `packet_text` member; `evaluate_text` / `evaluateText` parse strictly and return `unresolved`/I7 instead of raising.
- **Liveness at effect time, spec 5.12 and I6:** revocation and status freshness are evaluated at the invocation and at each effect's time, so `preserved` establishes that authority was still in force when each effect occurred. Raised by Cliff Singletary on audit@ietf.org (19 November 2026); his three cases are vectors. New: `revocation.window`, a signed propagation window inside which a mid-action revocation is `unresolved` (I6) rather than `violated` (spec 5.12.1, Appendix E.2).
- **Quantities and limits, spec 5.9.2 and 7.6:** `value: {amount, unit, period_spent?}` on executed bodies, with amounts as exact decimal strings, and `limits` on claims (per call, per period, per unit, optionally per action pattern), attenuated under I1. A payments review of the MCP evidence-extension proposal (vendrell46, modelcontextprotocol/agents-ig#31, 21 November 2026) showed that without an approval nothing bounded an amount: a payment of 840000.00 EUR came out `preserved`. It is now `violated` (I2) under a per-call limit. Limits also cap non-monetary quantities, such as records read.
- **Version-2 proofs, spec 12.2:** domain-separated signing input `"AMEP-v0.3" 0x00 kind 0x00 canon(o′)`, required in packets that declare `"amep_version": "0.3"`. Version-1 proofs verify as before.
- **Versioning, spec 16:** unsupported `amep_version` values are malformed; in AMEP 0.3 packets, a claim or limit member the verifier does not understand makes the result `unresolved` instead of being ignored.
- Schemas (JSON Schema and CDDL) gain `value`, `limits`, `revocation.window` and `proof.v`. The built-in schema validator supports `dependentRequired` and `minProperties`. The CDDL was not re-validated with the `cddl` tool in this change.
- Spec 7.1: the risk-budget rule was numbered 8 twice; it is now rule 9, and rule 10 covers limits.
- **Call statements, spec 5.14:** the observer's signed account of one call (`completed`, `not_executed` or `failed_after_effects`, with `effect_count`), so that "no receipt" is no longer ambiguous: a no-op is provably `preserved`, a promised receipt that is missing is `unresolved`, and a receipt contradicting `not_executed` is `violated` (I11). Raised by Brennan Zambo in the review of modelcontextprotocol/agents-ig#31 (21 November 2026).
- **Binding, spec 5.8, 5.9, 5.14:** `invocation_digest` on receipts and statements binds them to the exact signed invocation, so a genuine receipt cannot be presented for another call; `args_digest` on the invocation (sent) and on the statement (received) exposes arguments changed in transit (`violated`, I2). Object ids are now unique within a packet. Also from the review of agents-ig#31.
- **Minting rule, spec 5.14:** receipts and statements are produced on the execution path before the result is returned; receipts reconstructed from logs claim at most L1.
- **MCP evidence extension, revision 0.3** (`prototypes/mcp-amep-evidence-ts`): random 128-bit invocation ids, the invocation digest in the request `_meta`, a signed call statement in the result `_meta`, version-2 proofs and AMEP 0.3 packets, and write-ahead receipt storage with recovery through `resources/read` on `amep-receipt://{invocation}` when a response is lost. 34 integration tests on both protocol eras, cross-checked against the Python verifier. The prototype now depends on the repository's own JavaScript package.

## Packages 0.2.0a7 / 0.2.0-alpha.7 and amep-mcp 0.1.0a2 (2026-11-20)

- **Fix (both reference verifiers), spec Section 12.1 and conformance suite v0.2.3:** numbers whose magnitude exceeds 2^53 − 1 are now malformed. Python kept such integers exact while JavaScript rounded them, so the two verifiers canonicalized 2^53 + 1 differently and returned different verdicts on the same signed packet; in JavaScript one approval digest also covered two different identifiers. Both verifiers now return `unresolved`/I7 for any packet containing such a number, `canon` refuses to sign one, and the command-line tools parse with `parse_strict` / `parseStrict`, which reject non-integer literals a double cannot represent exactly (for example `1200.0000000000000001`). The suite adds 4 vectors (118 vectors: 34 positive, 84 must-reject), and the JCS vector's large float changes from `1e21` to `1e15`. Found while writing the cryptographic note in `paper/eprint/`.
- **AgentDojo experiment** (`experiments/agentdojo`): AMEP evidence over all 949 user-task × injection-task pairs of AgentDojo v1.2.2, with mandates of three granularities.
- **Conformance suite v0.2.1** (no normative change): 16 vectors found by mutation analysis of the reference evaluator, covering the action-widening and effect-ceiling rules, `write_shared` as high impact, intent references to non-intent objects, approval `nbf`, verdict precedence within a packet, and the inclusive edge of every time, budget and approval-window bound. 111 vectors (32 positive, 79 must-reject).
- **Mutation analysis tool** (`paper/eval/mutation.py`) with a `--check` mode for CI, and verification benchmarks (`paper/eval/bench.py`, `bench.mjs`).
- **`amep-mcp`**: the verifier as an MCP server (`packages/mcp`), with both conformance suites bundled.
- **`amep-agents`**: evidence recording for the OpenAI Agents SDK (tracing processor) and LangGraph/LangChain (callback handler), with end-to-end tests (`packages/agents`).
- **Delegation-continuity test materials** for the W3C Agent Identity Registry Protocol Community Group (`interop/w3c-agent-identity/delegation-continuity/`): 20 vectors and an offline browser verifier.
- **AMEP-Proposal-1: EvaluationRecord** (`proposals/`).
- `RESEARCH.md`, `CONTRIBUTING.md` and this changelog.

## Packages 0.2.0a6 / 0.2.0-alpha.6 (2026-11-19)

- **Fix (both reference verifiers):** an agent acting directly under a mandate (no delegation) whose `exp` or `nbf` is an RFC 3339 time. The effect time was compared with the unconverted string. Python returned `unresolved`/I7 for every such packet; JavaScript never detected an effect after expiry or before `nbf`. **Conformance suite v0.2.2** adds 3 vectors for this path (114 vectors: 33 positive, 81 must-reject). Found by the AgentDojo experiment.

## v0.2.0-draft.4-r2 (2026-11-17)

- Release metadata update for archiving (Zenodo, Software Heritage); no change to the specification or packages.

## v0.2.0-draft.4, packages 0.2.0a5 / 0.2.0-alpha.5 (2026-11-17)

- Data lineage (`accessed`, `recipient`, `derived_from`), which detects data leaving after a read.
- Verifier state across packets (approvals used, budget spent).
- UCAN profile; a second, independent JSON Schema validator; IETF Internet-Draft rendering (draft-stafordtituss-agentic-mandate-evidence-00).
- Conformance suite v0.2.0: 95 vectors (25 positive, 70 must-reject).

## v0.2.0-draft.3

- `phase` on every decision, so detection is never presented as enforcement; `quarantine` decisions; deny lists that only grow along a chain; conformance Levels 0–5 with an "Attested" qualifier; Biscuit, Macaroon, PASETO and Verifiable Credential profiles; CDDL validation.

## v0.2.0-draft.2

- Signer roles; signed revocations and revocation status; `actor` required for high-impact effects; every effect receipt evaluated; approval digests without `t`, with a validity window and single use; findings trusted only when signed; RFC 3339 times; exact RFC 8785 canonicalization; JSON Schemas; AuthZEN, MCP and host bindings.

## v0.2.0-draft.1

- Attenuation enforces `nbf`, `purpose` and the depth rules; cited intents must exist and be signed; I9 applies to the executed resource.

## v0.1

- Initial model: mandates, delegations, invocations and executed-effect receipts; invariants I1–I7.
