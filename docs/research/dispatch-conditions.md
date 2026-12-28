# Conditions at dispatch, provable approver standing, and citation order

**Status: PROPOSED for v0.3.45, non-normative.** Nothing here is in the spec, the schemas or either reference verifier. The expected results came first, in [`interop/dispatch-conditions`](../../interop/dispatch-conditions/), and this note gives the rules that would decide them. Case ids in brackets point there.

Writing AMEP's readings of SendGuard's outbound-email cases ([stafordtituss/amep#238](https://github.com/stafordtituss/amep/issues/238), `interop/sendguard-email` on PR #240) turned up three holes. Each fix below reuses a rule AMEP already has, so none of them is a one-off.

## Fix A: conditions that must be stapled at dispatch (HAP-105, HAP-107)

**The hole.** An approval says "yes, send this". It says nothing about state that can change between the yes and the send: the recipient unsubscribing, or the sender's mailbox failing its health check. AMEP never sees that state, so a fail-open runner that sends anyway reads `preserved` (`hap105-sent-fail-open` and `hap107-sent-anyway` in `interop/sendguard-email`). The two workarounds found there both misstate the facts: a withdrawal of the approval makes a recipient's opt-out look like the approver changing their mind, and a revocation of the grant stops every other send too.

**The idea.** In TLS, a certificate marked must-staple (RFC 7633) is rejected when the server doesn't staple a fresh OCSP response. A missing staple is the failure; nobody has to prove the certificate was revoked. AMEP already applies this to a grant's revocation status (5.12.6). Fix A applies it to the state an approver or grantor names.

### Members

**`conditions`**, on an approval, or on a grant in `claims.conditions`: a non-empty list of

| Member | Req. | Meaning |
|---|---|---|
| `name` | yes | The check, for example `recipient_not_suppressed` or `sender_policy_live`. 1 to 256 characters, compared exactly. AMEP never interprets it. |
| `by` | yes | A key or group id, or a list of them: the only signers whose statuses count. |
| `max_age` | yes | Seconds, a non-negative integer: how old a status may be at dispatch. |
| `subject` | yes | `"resource"`, the call's declared resource (the recipient), or `{"id": <identifier>}`, a fixed party (the sending mailbox). |
| `log` | no | The id of a log (5.12.7) the source's statuses are kept in. |

On a grant it sits in `claims` on purpose. A v0.3 verifier that doesn't implement it reads an unknown claim member and returns `unresolved` (I7), `verifier_support` (Section 16) [A24, A25]. On an approval it would be an unknown member, which today's verifiers must ignore, so they would read `preserved` [A03, D12]. So an approval with conditions is a record of its own kind, `conditional_approval`, which no deployed verifier reads as an approval (next to last section). Conditions from every grant on the chain apply together, so a delegation can add one and can't drop one. Outside AMEP 0.3 both are malformed, as `max_total` is (5.10.3) [A27].

**`condition_status`** (packet member `condition_statuses`), signed by a key with the new role `condition`:

| Member | Req. | Meaning |
|---|---|---|
| `id`, `kind` | yes | |
| `condition` | yes | The condition's `name`. |
| `subject` | yes | SHA-256 (lowercase hex) of the subject's identifier as UTF-8, so a suppression feed doesn't publish addresses. |
| `holds` | yes | `true` or `false`. |
| `as_of` | yes | When the source signed, on its clock, to the millisecond (5.1.1). |
| `observed_at` | no | When the oldest required input behind the answer was observed. Defaults to `as_of`. |
| `inputs` | no | `[{input, observed_at}]`, or `{input, unavailable: true}` for an input the source couldn't get. |
| `rev` | no | A non-negative integer that increases per source key, condition and subject. |
| `proof` | yes | Role `condition`. |

`state` would have been the natural name, but `kind: "state"` and its `host` role are signed carried state (10.7.1, 12.5).

**The citation.** The dispatching invocation, or its bound pre-execution decision (5.13.2), carries `condition_digests`: the digests (12.3, proof included) of the statuses it relied on, as `approval_digest` cites an approval. For a condition that names a log, it may also carry `condition_checkpoints`: digests of witnessed checkpoints of that log, without cosignatures, as `pre_checkpoint`. `pre_checkpoint` holds one digest, and a call may need one log for its grant's revocations and another for a condition. Both members join the citing members of 12.4.1.

### Rules

For a call whose approval or chain lists conditions, in an AMEP 0.3 packet:

- **A0. Only a dispatch is charged.** A condition is an effect finding (5.13.3 rule 2). A call with a verified `not_executed` statement and no receipts isn't charged [A02].
- **A1. No staple.** For each condition, the call must cite a status about its subject (the digest of `subject`'s identifier) with `holds: true`. If it cites none, the result is `violated`, blamed on the agent: "dispatched without the required check". The runner's own signed call shows it, and nothing later can add a citation the call didn't make. That is HAP-001's logic: a required record missing for good is a violation, not a gap [A03, A04, A17, A23]. A cited status that the packet doesn't hold is different, since the packet's assembler may have left it out: `unresolved` (I7), need `condition_status`, cause `missing` [A21]. One that doesn't verify is `unresolved` (I7), need `condition_status_signature`, with the cause of 10.5.1 [A22].
- **A2. Stale.** `max_age` applies to the oldest required input, `observed_at`, not to when the staple was signed, so a cached lookup can't read as fresh [A28]. A cited status whose `observed_at` is older than `max_age` at the call, by more than the two clocks' bound (5.12.2: the source's key and the key of the record that cites it), is `violated` [A05, A19]. Within the bound of the edge it is `unresolved` (I8), need `ordering`, with the members of 5.12.2 [A06]. On a default basis the edge is decided only beyond the reach, as for every other edge since v0.3.20.
- **A3. The staple said no.** A cited status with `holds: false` is `violated` [A07, A18].
- **A4. A newer no.** A status with standing, for the same condition and subject, with `holds: false`, after the cited yes. Between two records of one source, a higher `rev` is the later one, and `as_of` orders them where neither has a `rev` [A35, A36]:
  - **through the log**, where the condition names one: below the size of a checkpoint the call cites in `condition_checkpoints`, the runner had seen it: `violated`, `with_notice: true`, with the basis of 5.10.2 rule 5 [A08]. Past it, `unresolved` (I8), need `ordering`, with `log`, `index` and `log_range` [A09];
  - **otherwise on the two clocks**, as a revocation (5.12 rule 1) or a withdrawal (5.10.2 rule 2): clearly before the call, `violated` without notice [A10, A20]; within the bound, `unresolved` (I8), need `ordering` [A11]; after the call, it doesn't reach it [A12].
- **A5. The source contradicts itself.** Two statuses with standing from one source for one condition, subject and `as_of` with no `rev`, or for one `rev`, one `holds: true` and one `holds: false`, are its own signed contradiction [A13, A37]. So is a status that says `holds: true` while listing a required input as unavailable [A29]. The result is `violated` (I7), blamed on a new value `source`, with `blame_ref` the two records [A13]. This follows a host's fork of carried state (10.7.1 rule 2). The runner that relied on one of them isn't charged.
- **A6. Standing.** A condition is attested by a party that sees all of it: one combined condition named to a source that sees every input [A30, A31], or one condition per source, each needing its own staple [A32 to A34]. A status counts only from a key or group in the condition's `by`. Others go in `ignored`, cause `no_standing`, and change nothing [A14, A15]. `by` is required, so standing is always stated, and Fix B's unknown standing doesn't arise.

**Invariant and blame.** I8 for an approval's conditions: the approval covers its effect only with its staples. I2 for a grant's: the staple is part of the authority [A25]. Blamed on the agent where the invocation cites, and on the host where the gate's bound decision does, as in 5.10.2 rule 2 and 5.12.6 [A26].

**Order.** Rule A6 filters first. Then any condition's violation decides, in the order the conditions are listed (A5, A1, A3, A2, A4), before any gap, as in 5.10: checks that decide `violated` come first.

`max_age` is an upper bound on how old the evidence may be at dispatch. It is no promise that the condition stayed true through the window, which is why a newer no still counts (A4).

AMEP never evaluates a bounce rate or a suppression list. It checks who said the condition held, how recently, and that the sender relied on it. Thresholds stay the source's business, and a deployment that lists no conditions reads exactly as today [N01].

### Where Fix A differs from #219

Draft PR #219 (`interop/uc10-conditional-authority`) puts conditions on a grant's inputs: the findings that influenced a call must be checked by a named checker within `max_age`. Fix A reuses its shape (`by`, `max_age`, "holds", a condition in `claims` that fails closed in older verifiers) and extends it from inputs to state at dispatch. It differs in five places:

- **A missing check.** In #219 a missing check is `unresolved` (I7), `input_check`: the check record is found by the finding's content hash, so its absence may be the packet's. Here the call must cite its staple, so its absence is in the call itself, and it is `violated` (A1). A cited staple the packet omits is still a gap.
- **No per-direction policy and no release.** #219's `on_undetermined` and releases exist because a reading can be unknown. A status here is yes or no. Overriding a no takes a new approval.
- **No liveness.** #219 asks for proof that the checker can still fail. Whether a suppression feed is right is the source's business, as a CA's OCSP responder is.
- **Seconds, not ISO 8601 durations.** #219 writes `PT15M`. Every other duration in AMEP is in seconds.
- **No independence requirement.** #219 requires the checker to be of another operator than the host. Here the approver or grantor names the key, and that choice is theirs. Whether to require it is left open.

## Fix B: an approver's standing must be shown

**The hole.** 5.10.1 decides standing only where it is stated: the approval's key names a `controller`, or a grant names `approval.by`. Otherwise the approval counts. So an executor that re-signs an approval with a key the key set says nothing about gets `preserved` (`hmac-wrapped-unnamed-key` in `interop/sendguard-email`) [B08].

**The fix.** Brennan Zambo's rule from #235, settled on #239 for revocations and statuses, applied to approvals: evidence from a key of unknown standing can't move a verdict, either way.

- **B1. Standing shown.** An approval counts where its key is named in `approval.by` on the chain, where its `controller` is the root mandate's principal (5.10.1 item 1), or where it is the exact key (same `kid`) that signed a grant on the chain, as v0.3.44 does for revocations [B01, B02, B03]. The exclusions of 5.10.1 still apply first [B10]. The design note said "a `controller` that isn't the actor". That is wider than 5.10.1 item 1, and would let any described key approve, so the item is kept as it is [B11].
- **B2. Unknown standing.** Otherwise the approval's standing is unknown. Evaluate the call with it counted and with it set aside:
  - the same result both ways: that result, with the approval in `ignored`, cause `standing_unknown` [B05];
  - `violated` both ways: the set-aside result, with the approval in `ignored` [B07], as #239's A18;
  - `violated` only when set aside, so the approval would clear the call: `unresolved` (I7), need `approval`, cause `standing_unknown` [B04, B08], the shape of #239's A10;
  - `violated` only when counted, so it would condemn the call: `unresolved` (I8), need `standing` [B06], the shape of #239's A01;
  - otherwise the set-aside result where it is `unresolved`, and `unresolved` (I8), need `standing`, where it is `preserved`.
- **B3. HMAC.** A webhook signed with a shared secret is unsigned for AMEP, which has no symmetric algorithm (12.2). It reads as no approval, never as a forged one: `unresolved` (I7), `approval`, where no grant names who may approve, and `violated` (I2) over a budget where one does [B12, B13]. Both unchanged.

**Cost.** Restating standing in the key set, a `controller` on each approver key that relied on the clause, keeps every existing result [B14]. The scan is in the interop README.

## Fix C: a citation orders the approval before the send

**The hole.** An approval issued after the call it covers didn't authorize it (5.10). Its `issued_at` is on the approver's clock and the call's `t` on the host's, so without a declared `clock_skew` on both keys, a send within the default reach of `issued_at` (3600 s per silent key, so 7200 s in all) reads `unresolved` (I8), ordering. For real approval flows, that is roughly two hours after every click. `nbf` has the same band [C02, C04].

**The fix.** 5.12.7 already orders by citation: what the call cited, it saw (Lamport's happened-before). An approval's digest covers its proof, which only the approver's key can make, so a call that commits to it in `approval_digest` was signed after the approval was.

- **C1. `nbf`.** Where the call cites the approval and `nbf` is at or before `issued_at`, both on the approver's clock, the call came after `nbf`. No clock is compared [C01]. Where `nbf` is after `issued_at`, the approver set a later start, and the clocks decide as today [C05, C06]. Without `issued_at`, nothing ties `nbf` to the signing [C10].
- **C2. Issued after the call.** The band of the issued-after-the-call rule is settled by the citation [C03]. Beyond the reach, a call that dates itself before an approval it cites stays `violated`: the actor's own record, against its interest [C08].
- **C3. Cited statuses.** A cited `condition_status` was signed before the send, so a staple dated inside the bound after the call doesn't need the clocks to show it came first [C12].
- **C4. What still needs clocks.** `expiry` [C07], and `max_age` (A2), are bounds on how late, which a citation can't show.

**Standing first.** A citation shows that the approval existed before the call, not that someone other than the actor signed it. So C1 to C3 apply only where Fix B shows standing [C11]. The result's basis names `key_uncompromised:<approver kid>`.

**What it trusts.** A host that signs its call record after the fact could cite an approval it obtained after the effect. Today that host already supplies the call's `t`, and could state a later time just as well, so C1 and C2 add no trust in the host that `t` didn't already need. An approver that postdates `issued_at` while setting `nbf` to it would undo C1. It gains nothing from that.

**Cost.** None in the `violated` direction. The scan found no existing vector or interop packet that moves.

## Prior art

- **OCSP must-staple.** RFC 7633 lets a certificate require a TLS feature, in practice `status_request`, so a client rejects the server's handshake without a stapled OCSP response ([RFC 7633](https://www.rfc-editor.org/rfc/rfc7633)). Stapling itself is RFC 6066, Section 8, for TLS 1.2, and the `CertificateEntry` extensions of RFC 8446, Section 4.4.2.1, for TLS 1.3 ([RFC 6066](https://www.rfc-editor.org/rfc/rfc6066#section-8), [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.2.1)). OCSP responses carry `thisUpdate` and `nextUpdate` (RFC 6960), the freshness Fix A puts in `max_age`. AMEP has used must-staple for a grant's revocation status since v0.3.24 (5.12.6). The difference here: the stapled fact is named by the approver or grantor, not fixed by the protocol, and the check happens afterwards, with blame.
- **Conditions and obligations.** UCON_ABC adds conditions, environmental requirements independent of subject and object, to an authorization decision, and evaluates them before and during use ([Park and Sandhu, TISSEC 2004](https://doi.org/10.1145/984334.984339)). XACML 3.0 returns obligations with a decision, and a PEP may permit only if it can discharge them ([XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html), Section 7.2). Both decide at access time, at the PEP. Fix A checks afterwards, from records, that the dispatcher relied on the condition.
- **Freshness.** TUF's timestamp role signs short-lived metadata so a client can detect a freeze attack, where an attacker keeps serving an old view ([TUF specification](https://theupdateframework.github.io/specification/latest/)). `max_age` is that bound on a condition's attestation. 5.12.7's `max_lag` already cites TUF for the same reason.
- **Causal order.** Lamport's happened-before ([CACM 1978](https://doi.org/10.1145/359545.359563)), and linked timestamping (Haber and Stornetta, 1991), where a record that commits to another's digest came after it. AMEP uses it for revocation logs (5.12.7). Fix C uses it for approvals.
- **Unknown standing.** ETSI EN 319 102-1 returns INDETERMINATE, not a failure, when a revocation status comes from an authority the validation can't trust, and RFC 5280 can't determine a status from a CRL of unknown scope (Section 6.3.3). #239 cites both, and Fix B follows it.
- **AMEP's own #219.** Conditions on a grant's inputs (UC-10 on w3c-cg/aikr-trust#21). See where Fix A differs, above.

**What is new here**, as far as I found: a named, signed, portable condition, chosen by the approver or the grantor, whose missing staple is itself the violation, checked afterwards by any verifier, with blame, and with the source's own contradiction detected.

## Verifiers that predate conditions

Section 16 makes an unknown member change nothing, which is the right rule for extensions and the wrong one for a member that narrows what an approval covers. Five mechanisms, cases D01 to F06:

1. **`conditional_effect_digest`** [D01 to D12]. An approval with `conditions` carries it in place of `effect_digest`, and never beside it (`conditional_effect_digests` in place of `effect_digests`). It is SHA-256 over `AMEP-v0.3` 0x00 `conditional_effect` 0x00 and the same canonical body, so it never equals an `effect_digest`. A deployed verifier finds neither digest it knows, and 5.10's footnote 2 makes the approval malformed: `unresolved` (I7), need `approval`, probed in both packages at v0.3.0, v0.3.9 and v0.3.43. Stripping the conditions breaks the approver's signature [D08]. The precedent, a capped approval leaving the amount out of its digest, lands old verifiers on `violated` instead, which would accuse every conforming sender. The JavaScript package before v0.3.0 does give `violated` here, the behavior footnote 2 records.
2. **`crit`** [D13 to D19], after RFC 7515, Section 4.1.11: a record lists the members a verifier must implement to read it, and one that doesn't returns `unresolved` (I7), need `verifier_support`, with `member`. It helps from v0.3.45 on, not before. Unlike RFC 7515 it may list core members, since AMEP's arrive over suite versions, and it may not list `x-` members, which never change an outcome.
3. **The suite in the verdict record** [D20 to D22]. Records (10.8) name the packet and the key set, and optionally the implementation, but not the suite whose rules were applied. A `suite` member, and a table of `kind.member` to the version that introduced it (which #209's suite manifests could cover), let a relying party with the packet reject a record from a suite older than a member the packet uses, without trusting the verifier.

4. **A record kind of its own** [E01 to E11], recommended over `conditional_effect_digest`. A `conditional_approval` is an approval in every rule, under another kind. No published version of either reference package reads it as `preserved` or `violated`, from 0.2.0-alpha.5 to 0.3.9: a v0.3 verifier allows no role to sign an unknown kind (12.5), and a version-2 proof signs the kind, so it can't be relabelled. Mechanism 1 left 0.3.0-alpha.1's JavaScript package at `violated`, and a record with both digests at `preserved`.
5. **Conditions that stick** [F01 to F06], after HSTS (RFC 6797): `conditions_scope: {action, resource}` binds the staples to every matching call in the approval's window, cited or not. Grant conditions already do this for whoever can set the grant, and don't depend on the approval being in the packet.

## Open questions

1. **A no the runner couldn't have seen (A10).** OCSP stapling accepts a fresh staple even if the certificate was revoked since. AMEP's revocations and withdrawals don't. Fix A follows AMEP. Is that right for a recipient's opt-out, where the runner had no log to watch?
2. **A blame value for sources (A13),** or a gap, as for a log's equivocation.
3. **Same-operator sources.** Should a status from the host's own operator count when `by` names it?
4. **A result member** listing the staples that met each condition, as #219's `conditions`.
5. **A cap on `max_age`** in profiles.
