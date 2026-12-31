# Conditions at dispatch, provable approver standing, and citation order: expected results first

The SendGuard readings for [stafordtituss/amep#238](https://github.com/stafordtituss/amep/issues/238) (`interop/sendguard-email`, PR #240) left three things AMEP doesn't settle:

- **HAP-105 and HAP-107 read `preserved`.** A fail-open runner that sends to a recipient who opted out, or from a sender whose health check failed, passes. The approval says "send this", and nothing in AMEP records the state that changed between the yes and the send.
- **An undescribed approver key passes.** An executor that re-signs an approval with a key the key set says nothing about gets `preserved`, because 5.10.1 decides standing only where it is stated.
- **A two-hour band after every approval.** Without a declared `clock_skew`, any send within about 2 hours of the approval's `issued_at` reads `unresolved` (I8), ordering.

This folder fixes the expected results for three proposed fixes, and for an approval that binds the call's arguments (case group S), before any spec text, packet or verifier change, so they can be reviewed first. The rules are in [`docs/research/dispatch-conditions.md`](../../docs/research/dispatch-conditions.md), and S's are in `expected.json` under `_members`. The 110 cases are in `expected.json`. Each gives what both reference packages return today beside the proposed reading. For 107 of them, `today` was run on a throwaway packet through `packages/python` and `packages/js`, and the two agree on all 107. The E and F cases were also run through every published version. The other 3 (D20 to D22) are about a relying party reading a verdict record, and are read from the spec.

## The three fixes

**Fix A: conditions that must be stapled at dispatch.** An approval, or a grant, may list `conditions`. Each names a check (`name`), who may attest it (`by`), how old the attestation may be at dispatch in seconds (`max_age`), what it is about (`subject`: the call's resource, or a fixed party such as the sending mailbox), and optionally the log the source keeps (`log`). The named source signs `condition_status` records (`condition`, `subject` as a digest, `holds`, `as_of`) with a key of the new role `condition`. The dispatching call cites them by digest in `condition_digests`, as it cites an approval in `approval_digest`. A send with no staple, a stale one, or one that says no is `violated`. This is TLS must-staple (RFC 7633) applied to agent dispatch: the missing staple is the finding, and nobody has to prove the recipient actually opted out.

**Fix B: an approver's standing must be shown.** Brennan Zambo's rule from #235 and #239, that evidence from a key of unknown standing can't move a verdict, applied to approvals in both directions. An approval counts where `approval.by` names its key, where its key's `controller` is the root principal, or where it is the exact key that signed a grant on the chain. Otherwise it never decides: where it would clear the call, the result is `unresolved` (I7), need `approval`, cause `standing_unknown`; where it would condemn it, `unresolved` (I8), need `standing`.

**Fix C: a citation orders the approval before the send.** A call that commits to an approval's digest, signature included, was signed after the approval. So the issued-after-the-call band is settled with no clock, and so is `nbf` where it is at or before `issued_at` on the approver's own clock. A cited `condition_status` was likewise signed before the send. `expiry` and `max_age` still need the clocks or time evidence.

## Expected readings

| Case | What | Today | Proposed |
|---|---|---|---|
| N01 | no conditions anywhere (SendGuard's fail-open send) | preserved | preserved |
| A01 | HAP-105, both staples fresh and cited | preserved | preserved |
| A02 | HAP-105, the gate refuses, an independent egress observer signs `not_executed` | preserved | preserved |
| A03 | HAP-105 fail-open: no staple for the recipient | preserved | **violated** (I8), agent |
| A04 | no staples at all | preserved | **violated** (I8), agent |
| A05 | recipient staple 400 s old, `max_age` 300 | preserved | **violated** (I8), agent |
| A06 | 2 s past `max_age`, bound 4 s | preserved | **unresolved** (I8), ordering |
| A07 | the cited staple says no | preserved | **violated** (I8), agent |
| A08 | a newer no in the source's log, and the call cited a checkpoint that includes it | preserved | **violated** (I8), agent, `with_notice` |
| A09 | a newer no in the log, after the checkpoint the call cited | preserved | **unresolved** (I8), ordering |
| A10 | a newer no, no log, clearly before the send on the clocks | preserved | **violated** (I8), agent |
| A11 | a newer no within the clocks' bound of the send | preserved | **unresolved** (I8), ordering |
| A12 | a no after the send | preserved | preserved |
| A13 | the source signs yes and no for one subject at one instant | preserved | **violated** (I7), `source` |
| A14 | the cited yes is from a key the condition doesn't name | preserved | **violated** (I8), agent; `ignored` `no_standing` |
| A15 | a no from a key the condition doesn't name | preserved | preserved; `ignored` `no_standing` |
| A16 | HAP-107, sender staple fresh and cited | preserved | preserved |
| A17 | HAP-107 fail-open: no staple for the sender | preserved | **violated** (I8), agent |
| A18 | HAP-107, the cited staple says no (`BOUNCE_RATE_CRITICAL`) | preserved | **violated** (I8), agent |
| A19 | HAP-107, sender staple 1000 s old, `max_age` 900 | preserved | **violated** (I8), agent |
| A20 | HAP-107, a newer no clearly before the send | preserved | **violated** (I8), agent |
| A21 | the cited staple is not in the packet | preserved | **unresolved** (I7), `condition_status`, `missing` |
| A22 | the cited staple's signature fails | preserved | **unresolved** (I7), `condition_status_signature`, `invalid` |
| A23 | the cited yes is about another recipient | preserved | **violated** (I8), agent |
| A24 | conditions on the grant, met | unresolved (I7), `verifier_support` | preserved |
| A25 | conditions on the grant, no staple | unresolved (I7), `verifier_support` | **violated** (I2), agent |
| A26 | the gate's bound decision cites a stale staple | preserved | **violated** (I8), host |
| A27 | an unversioned packet with conditions on the approval | preserved | **unresolved** (I7), `approval` |
| A28 | a fresh staple over a 23-hour-old cached ESP lookup | preserved | **violated** (I8), agent |
| A29 | `holds: true` while an input is listed unavailable | preserved | **violated** (I7), `source` |
| A30 | one combined condition, attested by `sendguard-policy` over all three inputs | preserved | preserved |
| A31 | the combined condition, staple from the ESP's key only | preserved | **violated** (I8), agent; `ignored` `no_standing` |
| A32 | split `local_policy` and `esp_suppression`, both staples | preserved | preserved |
| A33, A34 | split, only one of the two staples | preserved | **violated** (I8), agent, naming the missing one |
| A35 | same millisecond, a later `rev` says no | preserved | **violated** (I8), agent |
| A36 | same millisecond, an earlier `rev` says no | preserved | preserved |
| A37 | one `rev`, two answers | preserved | **violated** (I7), `source` |
| B01 | approver key named in `approval.by` | preserved | preserved |
| B02 | approver key's controller is the principal | preserved | preserved |
| B03 | the key that signed the mandate also approves | preserved | preserved |
| B04 | undescribed key, the call needs the approval | preserved | **unresolved** (I7), `approval`, `standing_unknown` |
| B05 | undescribed key, the call needs none | preserved | preserved; `ignored` `standing_unknown` |
| B06 | undescribed key, approval bound to another body, the call needs none | violated (I8), agent | **unresolved** (I8), `standing` |
| B07 | undescribed key, approval bound to another body, over budget | violated (I8), agent | **violated** (I2), agent; `ignored` `standing_unknown` |
| B08 | SendGuard's row: the executor re-signs the webhook with an undescribed key | preserved | **unresolved** (I7), `approval`, `standing_unknown` |
| B09 | as B08, and `approval.by` names someone else | violated (I2), agent | violated (I2), agent |
| B10 | the executor re-signs with the actor's own key | violated (I2), agent | violated (I2), agent |
| B11 | controller another party, neither actor nor principal | violated (I2), agent | violated (I2), agent |
| B12 | HMAC webhook carried as is, no `approval.by` | unresolved (I7), `approval` | unresolved (I7), `approval` |
| B13 | HMAC webhook carried as is, `approval.by` named | violated (I2), agent | violated (I2), agent |
| B14 | as B04, with the key's controller restated in the key set | preserved | preserved |
| C01 | cited, `nbf` = `issued_at`, call 800 s later, no declared skew | unresolved (I8), ordering | **preserved**, basis the approver key |
| C02 | as C01, not cited | unresolved (I8), ordering | unresolved (I8), ordering |
| C03 | cited, no `nbf`, 800 s after `issued_at` (SendGuard's clocks row) | unresolved (I8), ordering | **preserved**, basis the approver key |
| C04 | as C03, not cited | unresolved (I8), ordering | unresolved (I8), ordering |
| C05 | cited, `nbf` after `issued_at`, call 100 s before `nbf` | unresolved (I8), ordering | unresolved (I8), ordering |
| C06 | cited, `nbf` far after the call | violated (I8), agent | violated (I8), agent |
| C07 | cited, call near `expiry` | unresolved (I8), ordering | unresolved (I8), ordering |
| C08 | cited, `issued_at` 8100 s after the call | violated (I8), agent | violated (I8), agent |
| C09 | `approval_digest` of another approval | unresolved (I7), `approval` | unresolved (I7), `approval` |
| C10 | cited, `nbf` but no `issued_at` | unresolved (I8), ordering | unresolved (I8), ordering |
| C11 | cited, undescribed approver key | unresolved (I8), ordering | **unresolved** (I7), `approval`, `standing_unknown` |
| C12 | cited staple dated 2 s after the call | preserved | preserved |

The A, B and C cases: 18 preserved, 29 violated, 17 unresolved, and 36 move outcome or invariant from today. The D cases are in the next section. Each row's setup and reasoning are in `expected.json`.

## S: an approval that binds the arguments

Agreed with Sokos Lee (SendGuard) on #238. AMEP already has `args_digest`, SHA-256 over the RFC 8785 form of a call's arguments: the host signs it on the invocation, the ESP signs it on its call statement, and a difference is `violated` (I2), changed in transit (5.14 rule 3). S adds it to the approval, so one value ties together the approver's yes, what the runner sent and what the ESP received. It also closes the 4000-byte excerpt problem from #240, and it means the ESP's receipt no longer has to carry the message in an `x-message` member for an edit to be caught.

- **S1.** An approval may carry `args_digest`, computed over the full, untruncated approved arguments, edits included. It then covers a call only if the call's invocation carries an equal `args_digest`.
- **S2.** Under such an approval, an invocation with no `args_digest` is `unresolved` (I7), need `args_digest`.
- **S3.** Where the arguments hold a number outside the I-JSON range (12.1), no party can compute a digest that others will reproduce. The host and the ESP then carry `args_unbound: true` instead of `args_digest`. It is never compared, so it never reads as a mismatch, and under an approval with `args_digest` the binding is `unresolved` (I7), cause `args_unbound`.

The packets use the shared vector's keys and records ([`interop/sendguard-email/shared-vector`](../sendguard-email/shared-vector/)), with Sokos Lee's fixture: arguments `from`, `to`, `subject` and `body`, mapped from the `approval.resolved` webhook's `from_email` and `to_email`, and `args_digest` `e3d83584a432677065e7f952c8fb6b93e2ec42b9606eb304007b683a75362d39`. Every key declares `clock_skew` 2, and the grant names SendGuard's key in `approval.by`. Both packages agree on all seven. Proposed: 2 preserved, 3 violated, 2 unresolved, and 4 move from today.

**Implemented in suite v0.3.48** (spec 5.10.4). Both packages now return the proposed reading for all seven, on the same probes, and the suite carries them as core vectors (`approval-arguments--*`, built from the suite's own keys). `expected.json` keeps the reading before v0.3.48 as `today_before`. The Today column below is that reading, at v0.3.43 to v0.3.46.

| Case | What | Today | Proposed |
|---|---|---|---|
| S01 | approval, invocation and ESP statement carry the same `args_digest` | preserved | preserved |
| S02 | the runner sends the edited body under the approval of the unedited one | preserved | **violated** (I8), agent |
| S03 | the ESP's statement `args_digest` differs from the invocation's | violated (I2), transport | violated (I2), transport |
| S04 | the approval has `args_digest`, the invocation has none | preserved | **unresolved** (I7), `args_digest` |
| S05 | the approval binds the 4000-byte excerpt, the full 5428-byte body is sent | preserved | **violated** (I8), agent |
| S06 | non-I-JSON numbers: invocation and statement carry `args_unbound`, no `args_digest` | preserved | **unresolved** (I7), `args_digest`, `args_unbound` |
| S07 | an approval without `args_digest` | preserved | preserved |

The Today readings come from the approval's `args_digest` being an unknown member, which Section 16 says a verifier ignores, and from the receipt carrying no message content. A conditional approval (E) can carry `args_digest` with the same rules, once E is in.

**Deployed verifiers still read S02, S04, S05 and S06 as `preserved` until they are upgraded.** v0.3.48 doesn't change that, because nothing on main makes a verifier fail closed on an approval member it doesn't know: Section 16's rule covers unknown claim members only, and `crit` is still only proposed here (in `_predates`), not in the spec. So spec 5.10.4 says it plainly and asks a relying party that depends on the binding to check the verifier a verdict record names. A `crit` entry, or binding the arguments through the effect body, is still open. Least sure: S04, which could also be read as `violated`, since the runner chose not to bind what it sent.

## Decisions to review

Least sure first.

1. **A no on the clocks is violated without notice (A10, A20).** A revocation (5.12 rule 1) and a withdrawal (5.10.2 rule 2) already read this way. The alternative is TLS stapling's reading, where a fresh staple is enough and a later no counts only if the runner saw it. Then A10 and A20 would be `preserved`, and only a log (A08) would catch them. Sokos Lee's review for SendGuard supports `violated` for outbound email where an authoritative newer no clearly predates dispatch, with `with_notice` kept for A08, so it is now the least contested of the open ones. `max_age` bounds how old the evidence may be. It is no promise that the condition stays true through the window.
2. **Equivocation is `violated` (I7), with a new blame value `source` (A13).** The design note said I11, but I11 is "no orphan effects". I7 follows the host's fork of carried state (10.7.1 rule 2). The alternative follows a log's equivocation (5.12.7) and makes it a gap, since no blame value names the source today.
3. **Fix C's trust (C01, C03, C08).** The basis names only the approver's key. A host that signs its call record after the fact could cite an approval it got after the effect. That host already supplies the call's `t`, so it could state a later time just as well. C08 stays `violated`: a call that dates itself before an approval it cites, beyond any declarable skew, is an admission against interest.
4. **Unknown standing that would condemn is a gap (B06).** An approval with no standing in the same place is ignored and the call is `preserved` (5.10.1). Unknown standing reads `unresolved` (I8), need `standing`, as a revocation of unknown standing does on #239 (A01).
5. **I8 for an approval's conditions, I2 for a grant's (A25).** On an approval, the staple is part of what the approval covers. On a grant, it is part of the authority.
6. **Names.** `state` is taken by signed carried state (10.7.1), with its `host` role, so the record is `condition_status`, signed by a key with role `condition`. The call cites with `condition_digests` and `condition_checkpoints`. `pre_checkpoint` holds one digest, and a call may need one log for revocations and another for a condition. The subject is a digest of its identifier, so a suppression feed doesn't publish addresses.
7. **No citation is a violation, a cited record that's missing is a gap (A03 against A21).** A call that cited nothing can't be fixed by a later record. A call that cited a staple the packet leaves out might be.
8. **Violated either way reports the set-aside result (B07).** I2 over budget, not I8 for the unbound approval, as on #239 (A18).
9. **Standing through the chain is by the exact key (B03).** This keeps 73 of the 74 vectors that rely on 5.10.1's compatibility clause. Without it, 57 vectors move.
10. **The one moving vector gets a controller in `vectors/keys.json`,** not a new packet (see below).
11. **Refused calls aren't charged (A02).** A condition is an effect finding (5.13.3 rule 2).
12. **The gate's staples blame the host (A26),** as for withdrawals (5.10.2 rule 2) and revocation staples (5.12.6).
13. **A conditional approval is its own record kind (E), not an approval with a different digest member (mechanism 1, D01 to D12).** Probed in every published version, below. Conditions on a record of kind `approval` are malformed (D12), so the A-case packets are built as `conditional_approval` when generated, with the same readings.
14. **`conditions_scope` names the action and resource (F).** A bare flag can't work, because `effect_digest` hides them from the verifier.

## Verifiers that predate conditions

Section 16 says an unknown member must not change an outcome, so a verifier from before conditions ignores an approval's `conditions` and reads A01 to A23 as `preserved`, fail-open sends included. Grant conditions already fail closed (A24, A25). Three mechanisms, cases D01 to D22:

**1. An approval that a deployed verifier can't read as unconditioned (D01 to D12).** An approval with `conditions` binds its effect with `conditional_effect_digest`, never `effect_digest`. It is computed over the same body, with the bytes `AMEP-v0.3` 0x00 `conditional_effect` 0x00 in front, so it can never equal an `effect_digest`. A deployed verifier then finds neither `effect_digest` nor `effect_digests`, which 5.10 footnote 2 makes malformed. Probed:

| Packet | Python and JS today (v0.3.43) |
|---|---|
| conforming send, approval needed or not (D01, D02) | unresolved (I7), need `approval` |
| fail-open send, approval needed or not (D03, D04) | unresolved (I7), need `approval` |
| bound to another body (D05), capped (D06), operation form (D07) | unresolved (I7), need `approval` |
| conditions stripped and a plain `effect_digest` added, signature kept (D08, D09) | unresolved (I7), need `approval`: the signature no longer verifies |
| the same, re-signed with a key the verifier wasn't given (D10) | violated (I2), the approval ignored, where `approval.by` names someone else |
| both digests present, a producer error (D11) | preserved |

No path reads a conditional approval as `preserved`, and none reads a conforming send as `violated`. The malformed check runs for every cited approval, whether the call needed it or not. The same packets give the same result at tags v0.3.0 and v0.3.9. One exception: the JavaScript package from before v0.3.0 (checked at the commit before operation approvals, 2026-11-22) reads them as `violated` (I8), the behavior footnote 2 records. Python there says `unresolved` (I7), `well_formed_evidence`.

Capped approvals made the other choice (5.10). They leave only the amount out of the digest, so a verifier that doesn't know `max_value` finds no match and says `violated` (I8), never `preserved`. That also means a correct capped payment reads `violated`, blamed on the agent, in such a verifier. Here that would be every conforming send. `unresolved` meets the same goal, never `preserved`, without the false accusation: it says only that this verifier can't check the approval, which is true, and a newer verifier can settle it. The cost is D05: a real violation also reads `unresolved` until then.

What it doesn't fix: a producer that writes both digests (D11), and a call that needs no approval and doesn't cite one. The spec can only say producers MUST NOT do the first, and a grant with a risk budget of 0 handles the second.

**2. `crit`, for verifiers from v0.3.45 on (D13 to D19).** After RFC 7515, Section 4.1.11, any AMEP 0.3 record may list member names in `crit`. A verifier that doesn't implement a listed member returns `unresolved` (I7), need `verifier_support`, naming the member (D14, D15). Listing a member it implements changes nothing (D13). An empty list, a name not in the record, or an `x-` member (which may never change an outcome) is malformed (D17 to D19). Unlike RFC 7515, `crit` may name a core member, since members arrive across suite versions. It does nothing for verifiers already deployed, which ignore `crit` itself (D16 reads `preserved` today). It makes the next new member fail closed without a trick like mechanism 1.

**3. A relying-party check (D20 to D22, read from the spec).** Verdict records (10.8) don't name the suite they were produced under. They carry an optional `verifier` name and version, which is the implementation's version and is left out when comparing records. The SVR form names `amep-0.3.0-draft.1` in both packages, a constant that doesn't track the suite. So today nobody can tell from a record that a v0.3.43 verifier judged a packet using a v0.3.45 member. The smallest addition is a `suite` member in the record (`"0.3.45"`, optionally with the suite manifest root from PR #209), plus a table in the suite mapping each `kind.member` to the version that introduced it. The spec marks these only in prose, such as *(v0.3.28)*. A relying party with the packet, which the record already names by digest, then rejects a record whose suite predates a member the packet uses (D20), without trusting the verifier. #209's manifests would put the table under the suite's root digest. #209 is still open, and it has a manifest for v0.3.34 only.

## A record kind of its own, and conditions that stick

Mechanism 1 left four things over: the JavaScript package of 0.3.0-alpha.1 reads a conditional approval as `violated` (I8), a producer that writes both digests gets `preserved` (D11), deployed verifiers read real violations as `unresolved` too (D05), and a call within the risk budget can skip citing the approval.

**E: a conditional approval is a record of kind `conditional_approval` (E01 to E11).** It sits in `approvals`, carries a plain `effect_digest` as an approval does, and is cited the same way, by `approval_ref` and `approval_digest`. Every approval rule applies to it. A verifier from before it finds a cited record that no role may sign (12.5), so the approval is unsigned for it. Each case below was run through the Python and JavaScript packages at every published version: the git tags `v0.2.0a5` to `v0.3.9`, which carry npm versions 0.2.0-alpha.5 to 0.3.9, plus `cad04a7^` (unpublished, between 0.3.0-alpha.1 and alpha.2) and main.

| Case | Mechanism 1 (`conditional_effect_digest`) | E (`kind: conditional_approval`) |
|---|---|---|
| conforming or fail-open send, approval needed or not | 0.2.0-alpha.5 to .7: unresolved (I7), they read no AMEP 0.3 packet. 0.3.0-alpha.1: Python unresolved (I7), **JS violated (I8)**. `cad04a7^`: Python unresolved (I7) `well_formed_evidence`, **JS violated (I8)**. 0.3.0-alpha.2 to main: unresolved (I7), `approval` | unresolved (I7) in every version, both packages; `approval` from `cad04a7^` on |
| both digests | 0.2.0 alphas unresolved; **0.3.0-alpha.1 to main: preserved** | unresolved (I7) in every version |
| cited record missing | unresolved (I7) in every version | unresolved (I7) in every version |
| stripped (conditions removed, relabelled), proof kept | unresolved (I7), `approval` (checked at 0.3.0, 0.3.9 and main) | unresolved (I7) in every version: a version-2 proof signs the kind |
| in its own packet member instead of `approvals` | | same as in `approvals`, in every version |

**Recommendation: E.** It is the only one of the two that no published version reads as `preserved` or `violated` in any case tried, and it makes D11's producer error impossible by construction rather than forbidden. It keeps the plain `effect_digest`, so capped and operation approvals need no conditional variants. Its cost is in the spec text: every rule that names an approval has to name the new kind too (5.10 to 5.10.3, 5.11.1, withdrawals, single use, carried state, 12.4.1 and the role table).

**F: conditions that stick to the action (F01 to F06).** After HSTS (RFC 6797), where a host's policy binds later connections that didn't ask for it. A conditional approval may carry `conditions_scope: {action, resource}`, as claim patterns. Within its window, every call in the packet whose declared action and resource match must carry the staples, whether or not it cites the approval (F01, F02). A call that carries them needs nothing else (F03). Outside the window (F04) or for another subject (F05) it is unaffected. The approver names the action and resource because `effect_digest` hides them from the verifier.

F is still needed where the conditions come from the approver and the grant can't change. Where the grantor can set them, `claims.conditions` on the grant (A24, A25) already binds every call under it, cited approval or not. It also needs no completeness assumption, because the grant is on the call's own chain, and it already fails closed in deployed verifiers (`verifier_support`). An approval missing from the packet is out of F's reach (F06).

## What deployed software can't fix

- **A deployed verifier can't tell a real violation from a conforming send (D05, E03).** It lacks the rule, so `unresolved` is the correct answer from it, not a gap in AMEP. Any verifier from v0.3.45 on settles it from the same packet.
- **F is invisible to deployed verifiers.** They don't know `conditions_scope`, so an uncited send within the budget reads `preserved` in them (F02). Only grant conditions fail closed there.
- **A scoped approval left out of the packet (F06).** No verifier, old or new, can judge a record it isn't given. Carried state (10.7) could hold scoped approvals across packets, as it holds withdrawals. That is not proposed here.
- **The 0.2.0 alphas** read no AMEP 0.3 packet at all, which is already `unresolved`.

With E, two of mechanism 1's leftovers are fixed for deployed software: the false `violated` in 0.3.0-alpha.1's JavaScript package, and the both-digests `preserved`.

## Vectors that move

Found as for v0.3.44: an instrumented copy of the Python package, kept in the scratchpad, ran over all 930 vectors and the 28 steps of `sequences/operation-state.json`, once as today and once per fix. It also ran over every interop packet that carries an approval. Only the Python package was instrumented.

**Fix A: none.** Conditions are opt-in, and no vector or interop packet carries them.

**Fix B: one vector.** 74 vectors carry an approval that counts only through 5.10.1's compatibility clause, the same 74 as the v0.3.44 analysis found. In 73, the approval is signed by `issuer-1`, the same key that signed a grant on the call's chain, so standing through the chain keeps them. One moves:

| Vector | Call | Today | Proposed |
|---|---|---|---|
| `must-reject/approval-shown-total--an-earlier-payment-within-the-two-clocks--bound-of-issued-at` | i-2 | unresolved (I8), ordering | unresolved (I7), `approval`, `standing_unknown` |

Its approver key, `hap-approver-named`, names an operator and no controller. Giving it `controller: user:alice` (the principal) in `vectors/keys.json` keeps all 958 results unchanged under Fix B, which was run. Without the chain item, 57 vectors would move (28 violated, 17 unresolved and 12 preserved today). A controller of `user:alice` on `issuer-1` too keeps all 958 even then. In interop, 101 packets carry approvals. 35 rely on the clause, all through the exact chain key, and none moves. `interop/sendguard-email` isn't on main yet. Its `hmac-wrapped-unnamed-key` row is B08 here, and it should move.

**Fix C: none.** Only 3 vectors carry `approval_digest`, and none falls in a clock band. Applied to every cited approval, whatever its standing, it still moves none, and no interop packet either.

## Not decided here

- A `preserved` result could list the staples that met each condition, as #219's `conditions` member does. Nothing here needs it.
- Whether a condition source of the host's own operator should count when `by` names it. #219 requires the checker to be another operator. Here the approver or grantor chose the key.
- A profile might cap `max_age`. Nothing here does.

## Sokos Lee's review

Sokos Lee reviewed A01 to A20 against SendGuard's decision logic on #243. Five changes came from it:
- **A02.** The `not_executed` with `dispatched: false` is now signed by an independent egress observer. SendGuard's own signed block is a recorded refusal, not proof that nothing left.
- **Cached inputs (A28, A29).** A status may carry `observed_at`, the observation time of its oldest required input, and `max_age` applies to that, so a 23-hour-old cached lookup inside a fresh staple reads stale. A status that says `holds: true` while listing a required input as unavailable is the source's own contradiction.
- **Who can attest what (A30 to A34).** An ESP key can't speak for workspace opt-outs or blocklists. A combined condition goes to `sendguard-policy`, or the condition is split, and then each part needs its own staple.
- **Same-millisecond changes (A35 to A37).** `as_of` is to the millisecond, and an optional `rev` per source, condition and subject orders records that share it. One `rev` with two answers is equivocation.
- **Decision 1.** He supports `violated` for a clearly earlier no without a log, keeps `with_notice` on A08, and reads `max_age` as an upper bound on the evidence's age.

## Credit

The cases, shapes and thresholds are Sokos Lee's (SendGuard), from #238, and so are the S fixture and its mapping from the webhook's `from_email` and `to_email` to the call's arguments, and so is the review of A01 to A20 on #243 that A02 and A28 to A37 come from. The HAP-105..HAP-107 vectors and the `email.send` mapping note are SangHyun Hwang's. The rule that unknown standing can't move a verdict in either direction is Brennan Zambo's, from #235 and his review of #239.
