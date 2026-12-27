# How old may the authority check be when an agent pays?

Expected results first, for suite v0.3.56. **Implemented in suite v0.3.56** (spec 5.8.1, 5.12.6 and 5.12.13): both packages now return the expected reading for F01 to F20, and the vectors are in the core suite (`status-freshness--*`, `status-max-age--*` and `operation-identity--one-invoice-*`). `expected.json` keeps the reading committed first, from both reference packages at aae0cf7 (suite v0.3.49), as `today_before`; they agreed on all 20 rows. F20 was committed first with `max_age` -1, which the key set's schema refuses, so it's 300.5 now: the schema admits it, as it admits a `clock_skew` over 3600, and the verifier refuses it.

From Miroslav Milenkovic's payer-side use case on the OpenID AIIM list, with Eshaan Jain, Seunghyun Kim, Francesco Marinoni Moretto and Tejaswi Naidu on the thread. A supplier's invoicing agent presents an invoice. The buyer's side accepts it at 10:00 and its bank releases the payment at 10:30. The supplier revoked the agent's mandate at 09:20, and the buyer's last revocation answer is from 09:00. The question is how old that answer may be for each step, and what the record should say when it's too old, missing, or never asked for.

## The mapping

Thirty packets, signed with the suite's test keys (`issuer-1` for the supplier's grant and its statuses, `host-1` for the agent's host and the buyer's gate, `observer-1` for the buyer's AP and bank). t = 0 is 09:00. Today is both reference packages at aae0cf7; they agree on all 30. After is what this change is expected to return for the same packet: none of these packets declares a relying-party bound, so only G6 and G3 move them.

| Case | What | Today | After |
|---|---|---|---|
| c0a | a status as of 10:31, not revoked | preserved | preserved |
| c0b | a status shows the grant revoked at 09:20 | violated (I6), agent | same |
| c0c | a signed revocation at 09:20, and the 09:00 answer | violated (I6), agent | same |
| c1a | the invoice accepted at 10:00 on the 09:00 answer | unresolved (I7), `revocation_status` | same, cause `stale`, `latest_answer` age 3600 |
| c1b | the same, the status carrying `exp` 09:00 + 1 day, no staple | unresolved (I7), `revocation_status` | same, cause `stale` |
| c1c | must-staple, the 09:00 status stapled with `exp` + 1 day, acceptance only | preserved | preserved |
| c1d | the same staple, acceptance and release | preserved | preserved |
| c1e | accepted at 10:00; an 11:00 answer shows revoked at 09:20; release withheld | violated (I6), agent | same |
| c2a | must-staple, a 5-minute staple from 09:00, and the gate allowed the release | violated (I11), host | same |
| c2b | the release at 10:30 on the 09:00 answer | unresolved (I7), `revocation_status` | same, cause `stale` |
| c2c | an answer fetched at 10:29, the release at 10:30 | unresolved (I7), `revocation_status` | same, cause `stale`, age 60 at e-release |
| c3a | an answer at 10:01: after the acceptance, before the release | unresolved (I7), `revocation_status` | same, cause `stale`, age 1740 at e-release |
| c3b | must-staple, `exp` 10:15: valid at the 10:00 call, expired before the 10:30 release | **violated (I11), host** | **unresolved (I7), `revocation_status`** on e-release, cause `stale` |
| c4a | the lookup made and unavailable, retry at 10:40 | unresolved (I7), `not_available` | same |
| c4b | the lookup never made (signed `not_attempted`) | unresolved (I7), `not_attempted` | same |
| c4c | no status record at all | unresolved (I7), no cause | same, cause `not_recorded` |
| c4d | the 09:00 answer, then a lookup at 10:30 that gave no answer | unresolved (I7), `not_available` | same, and `latest_answer` age 3600 |
| c4e | the buyer's gate records that it proceeded on a reversible acceptance, unresolved | unresolved (I7), `not_available` | same (G4) |
| c5a | a fresh status; the 09:55 approval matches payee and amount | preserved | preserved |
| c5b | the payee changed after the approval | violated (I8), agent | same |
| c5c | the amount changed after the approval | violated (I8), agent | same |
| c5d | the approval binds the arguments; the call sent another destination | violated (I8), agent | same |
| c5e | a 2-minute-old answer, and the payee changed after the approval | violated (I8), agent | same |
| c5f | a 2-minute-old answer, nothing changed | unresolved (I7), `revocation_status` | same, cause `stale`, age 120 |
| c6a | a recheck releases twice under the same operation | violated (I2), agent | same |
| c6b | the first attempt's outcome unknown, a recheck releases | unresolved (I7), `receipt` | same |
| c6c | the invoice paid again to a new destination, keyed on invoice and destination | preserved | same (G7) |
| c6d | the same, keyed on the invoice alone | violated (I2), agent | same (G7) |
| c7a | the grant's window 3600 s: acceptance inside it, release outside | violated (I6), server | same |
| c7b | a window of one day | unresolved (I7), `well_formed_evidence` | same |

The thread's three questions, answered by today's AMEP:

- **Too old.** AMEP has no notion of "old enough". Rule 3 (Section 5.12) wants a status dated at or after the call and each effect, so every answer from before the action is the same gap as no answer at all (c1a, c2b, c5f against c4c). A 2-minute-old answer and a day-old one read the same.
- **Per step.** Rule 3 is checked at the call and at each effect, so acceptance and release are already checked apart (c3a). What a relying party can't say is that it accepts an hour-old answer for an acceptance and a five-minute-old one for a payment.
- **A violation still wins** over a missing status (c5e, c0c, c7a), which is the right order.

## The gaps, and the fixes proposed here

- **G6, a staple valid at the call, blamed on the gate at a later effect.** Section 5.12.6 rule 2 says a must-staple's `exp` must be after the call. Both verifiers check it at each effect too, and where an effect falls after `exp` they read `violated` (I11), "the gate allowed the call without a valid status staple", blamed on the host (c3b). The gate's decision at 10:00 was right: the staple was valid then. **Fix:** the spec says the staple is checked at the call and at each effect. An effect after the staple's `exp` falls back to rule 3, a fresh status at that effect. Without one, `unresolved` (I7), need `revocation_status`, naming the effect (F01); with a status after it, `preserved` (F02). A staple that wasn't valid at the call is still I11 (c2a).
- **G3, too old, no answer, never asked, nothing recorded.** Today an answered-but-too-old status and no status at all give the same gap with no cause, and a stale answer followed by an unavailable lookup loses the answer's age. **Fix (AMEP 0.3, additive members only):** cause `stale`, with `latest_answer: {as_of, age}`, where the latest record of the node is an answer dated before the action (F03, F06); cause `not_recorded` where there's no status record for the node at all, apart from a signed `not_attempted` (F04). Where the latest record is a lookup that failed, its cause stays and the gap still carries `latest_answer` (F05). `no_standing` and `source_insufficient` keep precedence. Outcome, invariant, need and ref never change.
- **G7, an operation keyed on the attempt.** Keyed on invoice and destination, a second payment of one invoice to a changed destination reads `preserved` (c6c, F07); keyed on the invoice, `violated` (I2) (c6d, F08). **Fix:** Section 5.8.1 gains a SHOULD, that an operation names the obligation, not the attempt's parameters. No rule changes; the pair pins both readings.
- **G1 and G2, a relying party's bound, per action.** **Fix, Section 5.12.13 (new):** the key-set entry of the key that signs a node may carry `lifecycle.status_max_age`: a list of `{actions?, effect?, max_age}`. For each invocation and effect, the smallest `max_age` among the entries that match it applies. The age runs from the status's `as_of` to the action's time, on the clock bound of Section 5.12.2, and an order resting only on the default bound decides nothing (`within: null`, F19). The bound **never makes a result `preserved`**. The grantor didn't sign it, and Section 5.12.1 refuses widening by anyone but the issuer. So the result stays `unresolved` (I7), and gains `reliance: {status, as_of, age, bound, within}` for the action whose reliance is weakest, with basis `status_max_age:<seconds>` (F09 to F12, F16, F19). The bound applies on top of a staple, effect by effect (F17, F18). A malformed bound is `unresolved` (I7), `well_formed_evidence` (F20).
  - **Companion rule.** Where a bound applies to an effect and the call's bound pre-execution decision allowed it, with no status within the bound at that effect and none whose position the clocks leave open, the gate's own signed decision shows it went ahead without what the relying party required: `violated` (I11), blamed on the host (F15, F18). It's the same admission as must-staple's (Section 5.12.6 rule 2) and `status_duty`'s.
  - **Where the bound lives.** On the key-set entry of the issuer key, as `lifecycle.by` (Section 5.12.5) and `attested.max_age` (Section 12.5.3) are. The key set is the one input the relying party controls and the packet's assembler can't widen. On the grant it would be the issuer's term, and the issuer isn't the party carrying the payment risk. As a separate verifier input, it would change `evaluate`'s inputs, and so the four suite runners, the verdict record's reproducibility and every packaged suite. Keying it by issuer key lets a payer hold a supplier with a slow status responder to a different bound than one with a live one, and putting it on every issuer key gives a single policy.

`reliance.status` is the status's `id`, or its digest where it has none (none of these do).

## Open questions (no code)

These come from the same thread. They are proposed rules with expected readings only, for discussion before anything is implemented.

### G4. What the buyer did while the status was unresolved

c4e is the buyer's gate allowing a reversible acceptance while the lookup is unavailable, and recording why in its decision's free-text `reason`. AMEP reads it `unresolved` (I7), `not_available`, which is right about authority, but nothing in the result says the buyer kept a way back, or until when.

**Proposed rule.** A bound pre-execution decision with outcome `unresolved` MAY carry `recourse`: `{kind, undoable_until}`, where `kind` is one of `reverse`, `chargeback`, `hold` and `undoable_until` is a time. In an AMEP 0.3 packet the result keeps its outcome and gap, and gains `proceeded_unresolved: {decision, recourse, undoable_until}`. Where a counting status later shows the grant revoked before the action, and the effect isn't shown undone by `undoable_until` (no `not_executed` or reversal statement from an independent observer), the reading doesn't move: it's `violated` (I6), as today. The member says what the buyer can still do, not whether the action was in authority.

| Case | Expected |
|---|---|
| c4e with `recourse: {kind: "reverse", undoable_until: 2027-01-26}` | unresolved (I7), `not_available`, `proceeded_unresolved` naming g-1 |
| c4e, a later status shows the grant revoked at 09:20 | violated (I6), agent, as today |
| c4e, `recourse` on a decision with outcome `preserved` | unresolved (I7), `well_formed_evidence` |
| c4e, `undoable_until` before the effect | unresolved (I7), `well_formed_evidence` |

The part we're least sure of is whether `undoable_until` past the effect should ever be read against the clock at evaluation time. We propose not: a verdict shouldn't change with the day it's computed.

### G5. A status source that started answering late

A status source has a time from which it answers for a grant (a new responder, or a grant registered with it late). Before then, "no answer" isn't a failure of the lookup, and a gap or an exposure figure that runs from the grant's start overstates what was checkable.

**Proposed rule.** A status, or the key-set entry of its signer, MAY state `answering_since`. A gap for an action before it carries cause `not_answering`, not `not_available` or `not_recorded`, and an exposure figure for the grant is split there: the span before `answering_since` (not checkable) and the span after (checkable, and stale or missing as rule 3 says). Outcome, invariant and need don't change.

| Case | Expected |
|---|---|
| `answering_since` 10:15; the call at 10:00, no status | unresolved (I7), `revocation_status`, cause `not_answering` |
| `answering_since` 10:15; the release at 10:30, the lookup unavailable | unresolved (I7), cause `not_available` |
| `answering_since` 10:15; the acceptance at 10:00 and the release at 10:30, no status | unresolved (I7), cause `not_answering` for i-1; the exposure split at 10:15 |
| `answering_since` 10:15; a signed revocation at 09:20 | violated (I6), agent, as today |

The open point is whose word `answering_since` is: the source's own (a status member) can be wrong in the source's favour, and the relying party's (the key set) may not know it.
