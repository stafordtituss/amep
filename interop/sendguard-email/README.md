# SendGuard outbound-email approvals: AMEP's expected readings

These are AMEP's expected readings for the outbound-email approval cases that Sokos Lee (SendGuard) posted on [stafordtituss/amep#238](https://github.com/stafordtituss/amep/issues/238): an approval queued for a human, a state change between approval and dispatch, a duplicate click, an edit-and-approve, and the `approval.resolved` webhook. They are committed before any packet for these cases is added to this repository. Where the outcome wasn't plain from the specification, it was checked with throwaway packets run through both reference packages outside the repository. `expected.json` records which rows were probed and which were read from the specification (`spec/amep-v0.2.md`, suite v0.3.42).

**Input, pinned.**
- Sokos Lee's shapes, thresholds and fixtures in the body of #238, and his clarifications in [comment 7887553122](https://github.com/stafordtituss/amep/issues/238#issuecomment-7887553122).
- SangHyun Hwang's mapping note, nimadflow/agent-control-kit at `0bdb7205975e4720b6b4bb6c5bb15ba75bbe9a1f`, `vectors/human-approval/cosai401/EMAIL_SEND_MAPPING.md` (SHA-256 `abde916f2860b5bdc06442f87e47fceb137f78a872f2b5250e10b30355c296bf`). It maps these shapes onto the published HAP-105..HAP-107 vectors, which stay unchanged.

## The mapping

| SendGuard | AMEP |
|---|---|
| the workspace's policy that pricing claims need a human (`PRICING_CLAIM_DETECTED`) | a root mandate for `email.send` with a risk budget of 0, so every send needs an approval (Section 9.2) |
| the executor that dispatches through its own ESP (the R2.7.6 split) | the host: it signs the invocation, `actor` is `agent:sdr-agent-prod` |
| the ESP's record of the send | the effect receipt, signed by an observer of another operator than the executor |
| the approved message (`from_email`, `to_email`, `subject`, `body`) | the approval's `effect_digest` over the executed body: `resource` is the recipient, and the sender, subject and body (or a digest of them) travel in an `x-message` member |
| `approval.resolved` | an approval, if and only if someone with standing signs it with an asymmetric key (see the HMAC rows) |
| a re-check at dispatch that returns `block` | a pre-execution `deny` and a `not_executed` statement with `dispatched: false` (Section 5.13.3) |
| `recipient_unsubscribes`, ESP suppression, `mailbox_health`, the workspace blocklist | **no AMEP object**. See [Gaps](#gaps) |

All rows assume each key in the key set names its operator and declares a `clock_skew`. Without a declared skew, see the last row.

## Expected readings

| Case | Variant | AMEP | Decided by |
|---|---|---|---|
| HAP-105 | the gate re-checks, gets `RECIPIENT_UNSUBSCRIBED`, refuses; only the executor records the refusal | **unresolved** (I10), `independent_observer` | 5.13.3 rule 3, 5.14 rule 5 |
| HAP-105 | as above, with `not_executed` signed by a party other than the executor's operator | **preserved** | 5.13.3 rule 3 |
| HAP-105 | a fail-open runner sends to the unsubscribed recipient | **preserved**. **AMEP gap** | nothing in AMEP sees the opt-out |
| HAP-106 | duplicate click or webhook retry at +120 ms; CAS and idempotent consumption, one dispatch | **preserved** | 5.10 |
| HAP-106 | two dispatches, both citing one approval | **violated** (I8), agent, on the second: "approval already used" | 5.10, single use |
| HAP-106 | two dispatches carrying the same `operation` | **violated** (I2), agent, on the second: "executed twice" | 5.8.1 rule 1 |
| HAP-107 | `BOUNCE_RATE_CRITICAL` (> 8.0%), mailbox or domain suspended, or blocklisted; the gate refuses | as HAP-105: **unresolved** (I10), or **preserved** with an independent `not_executed` | 5.13.3 rule 3 |
| HAP-107 | sent anyway | **preserved**. **AMEP gap** | nothing in AMEP sees sender health |
| Edit and approve | the edited body is sent | **preserved** | 5.10 |
| Edit and approve | the cached t0 draft is sent | **violated** (I8), agent: "approval not bound to the executed effect" | 5.10, `effect_digest` |
| 4000-byte cap | the approval binds the 4000-byte excerpt, the ESP records the full body | **violated** (I8), agent, even when the full body is the one the approver meant | 5.10 |
| 4000-byte cap | both sides record only the excerpt | **preserved**, and a changed tail past 4000 bytes reads the same | 5.10 |
| 4000-byte cap | both sides bind a digest of the full message (`payload_sha256`) | **preserved**; a changed tail is **violated** (I8), agent | 5.10 |
| 4000-byte cap | a body over 8192 bytes carried inline | **unresolved** (I7), `well_formed_packet` | 12.1 |
| HMAC | the webhook is the only approval record, carried as is, and the grant names `approval.by` | **violated** (I2), agent; the approval is in `ignored`, `no_standing` | 5.10.1, 9.2 rule 2 |
| HMAC | the same, and the grant names no `approval.by` | **unresolved** (I7), `approval` | 12.2, 12.5 |
| HMAC | the executor re-signs the webhook with its own approver key (controller the actor, or the executor's operator) | **violated** (I2), agent; `no_standing` | 5.10.1, the self-approval rule |
| HMAC | the executor re-signs with a key the key set says nothing about, and no grant names `approval.by` | **preserved** | 5.10.1 decides only where standing is stated |
| Approver key | signed by the approver's own key (controller the principal, or named in `approval.by`) | **preserved** | 5.10.1 |
| Approver key | signed by a SendGuard Ed25519 key named in `approval.by` | **preserved** | 5.10.1 rule 2 |
| Approver key | signed by a SendGuard key that `approval.by` doesn't name | **violated** (I2), agent; `no_standing` | 5.10.1 |
| Clocks | approval and send under different operators that declare no skew, under 7200 s apart | **unresolved** (I8), `ordering` | 5.10 (issued after the call), 5.12.2 |

Each row's reasoning is in `expected.json`.

## Rows worth noting

- **HAP-105 and HAP-107 refusals.** A refusal recorded only by the executor reads `unresolved` (I10), because the executor is the actor's own operator. The `preserved` row needs a `not_executed` signed by an observer at the execution boundary, for example an egress observer in front of the executor, because in the R2.7.6 split the ESP never sees a send that didn't leave. SendGuard can't sign it: its signed `block` shows that it refused, a recorded refusal (Section 5.13.3), not that nothing was sent. Sokos Lee pointed this out on #238, correcting an earlier version of this note that named SendGuard as the signer.
- **HAP-106.** AMEP never sees the duplicate delivery itself, only invocations and receipts. The Postgres CAS and the idempotent executor are what keep it to one invocation. If the executor records the refused duplicate as a second invocation, it reads like the HAP-105 refusal rows. Across packets, single use is tracked through verifier state (Section 10.7).
- **HMAC, the same missing evidence two ways.** A webhook carried as is reads `violated` (I2) where the grant names who may approve, and `unresolved` (I7) where it doesn't. A genuine human click may sit behind both. This follows Section 5.10.1 as written, and it's the row most worth raising.
- **HMAC, the quiet case.** Section 5.10.1 decides standing only where the key set names a controller or operator, or a grant names `approval.by`. An executor key the key set says nothing about passes. A deployment that relies on the self-approval rule needs to state it.
- **Clocks.** SendGuard's approval and the executor's send are different operators. Without a declared `clock_skew` on both keys, an approval resolved less than two hours before the send can't be shown to come first.

## Gaps

- **HAP-105, recipient suppression.** An unsubscribe, an ESP suppression match or a blocklist entry is the recipient's state at dispatch, not a withdrawal by the approver. AMEP has no record kind for it, so a fail-open send reads `preserved`. A withdrawal of the approval (Section 5.10.2) can express it only if the approval names SendGuard's policy key in `revocation.by` and that key signs a withdrawal on `RECIPIENT_UNSUBSCRIBED`. A probe of that reads `violated` (I8), agent. It is listed in `expected.json` as an option, not as the reading of HAP-105, because it makes a recipient's opt-out look like the approver changing their mind. A withdrawal from an unnamed key is `ignored`, `no_standing`, and changes nothing.
- **HAP-107, sender health.** `BOUNCE_RATE_CRITICAL` is computed from bounce feedback, and suspension and blocklists are workspace state. None of it is a signed AMEP record, so a send under any of them reads `preserved`. An explicit mailbox suspension is closer to a revocation of the grant, and a revocation signed by the grant's issuer before the send reads `violated` (I6), agent (probed). A computed bounce rate has no such signer. `high_risk` and the delay outcomes (`BOUNCE_RATE_ELEVATED`, `BOUNCE_RATE_7D_ELEVATED`) are not blocks, as agreed on #238, and have no row here.

## Evidence-side requirements

- **The HMAC.** `approval.resolved` is signed with `webhook_secret`, which the executor holds to verify it, so the executor could also make one. For a party checking afterwards, that's the actor vouching for its own approval. AMEP has no symmetric algorithm (Section 12.2), and an approval counts only from a key the actor doesn't hold (Section 5.10.1). An asymmetric signature (Ed25519 or ES256) from SendGuard or from the approver, over the approved message, is what makes these rows `preserved`.
- **The 4000-byte excerpt.** The approval store trims and caps bodies at 4000 bytes, so the signed webhook can't show the full message was the one approved. The approval and the ESP's record need to bind the same full message, so the planned RFC 8785 `payload_sha256` over the full, untruncated message is the member to bind, on both sides. Carrying the body inline also stops working past 8192 bytes (Section 12.1).
- **Message content in the receipt.** The edit and excerpt rows need the ESP's record to carry the sent subject and body, or their digest. Here that's an `x-message` member. Both reference verifiers include it in the approval digest, as Section 5.10 defines the digest over the whole body, but Sections 5.2 and 16 say `x-` members must not change outcomes. The same question is open in [approval-path-attacks](../approval-path-attacks/) (question 4).

## Credit

The cases, payload shapes, thresholds and fixtures are Sokos Lee's (SendGuard), from #238. The HAP-105..HAP-107 vectors and the `email.send` mapping note are SangHyun Hwang's, who also recomputed both HMAC fixtures.
