# Three approval gaps found by the HAP v2 vectors: expected results first

Writing AMEP's readings of SangHyun Hwang's human-approval vectors for CoSAI WS4 (`interop/cosai-hap-v2`, commit f9204e6, cosai-oasis/ws4-secure-design-agentic-systems#410) turned up three things AMEP couldn't say. This folder fixes the expected results for each one before any spec text, packet or verifier change. The cases are in `expected.json`, and each one gives today's result beside the expected one.

## A. An approval conditioned on the running total (HAP-005)

**The gap.** A HAP approval says "this payment, and only while the total under this delegation stays at or under 370000". An AMEP approval can bind one effect exactly, or up to a maximum for that one effect (`max_value`). And under Section 7.6, any approval that passes I8 takes its effect over a grant's limit. So five approved transfers of 200000 each come out `preserved` at a total of 1000000, against a cap of 370000.

**Proposed: `max_total` on an approval.** It takes `{ amount, unit, period, of? }`:
- `of` is the id of a node on the call's chain, and defaults to the root mandate.
- The approval covers its effect only while that node's period total, for its `per_period` limit in `unit` and `period`, stays at or under `amount`, this effect included. Otherwise the result is `violated` (I8), blamed on the agent.
- The total is the one Section 7.6 already keeps: verifier state, the counting observer's own figure, and the canonical order of Section 10.2.1. There's no new counter. Where the total can't be established, the result is `unresolved` (I7), need `period_total`.
- Holds count against the approval's own ceiling (a05), unlike against a grant's limit. The approver set the ceiling, and a held call may already have spent it.
- If no limit of that node counts the named total, the result is `unresolved` (I7), need `approval_total` (a06).
- If the node is not on the chain, or the member doesn't have this shape, the approval is malformed: `unresolved` (I7) (a07).
- If `unit` isn't the debit's unit, the result is `violated` (I8), because amounts are never converted (a08).
- It is opt-in. An approval without `max_total` behaves as today (a03).

**Proposed: `shown_total` beside it (a10 to a14).** The approver's yes rests on the total they saw. `shown_total: { amount, unit }` is that total, signed into the approval. It is valid only beside `max_total` (same unit, and it is the total of the same limit) and beside `issued_at`. Otherwise the approval is malformed: `unresolved` (I7), need `approval` (a13).
- Count the effects under that limit window whose receipts are in the packet and that the evidence orders strictly before `issued_at`, on the two clocks (Section 5.12.2, with the default-reach rule). If they come to more than `shown_total`, the approver was shown less than had already been spent, so the approval doesn't cover the effect: `violated` (I8), blamed on the host (a11).
- Otherwise add the effects too close to `issued_at` to call, and the carried total for the window. Carried totals have no times, so they can't be ordered against `issued_at`. If that sum is more than `shown_total`, the result is `unresolved` (I8), need `ordering` (a12).
- An overstated `shown_total` is never a finding: it only made the approver more cautious (a14).

This puts into the approval itself the UC-10 point that an approval is only as good as what the approver was shown. A possible later strengthening is to sign a hash over the ordered list of effects counted so far (`prior_effects_head`), so that a packet missing one of them can't be read as matching.

## B. An approval's window on two clocks (HAP-009)

**The gap.** Section 5.12.3 widens chain nodes' and the intent's validity windows by the clocks' bound, and Section 5.10 does the same for an approval's `issued_at`. But an approval's `nbf` and `expiry` are still compared as given. So three seconds past an approval's expiry, on two operators' clocks that state no agreement, is `violated`, and three seconds before it is `preserved`.

**Proposed.** Apply Section 5.12.3 to an approval's `nbf` and `expiry`. The pair of keys is the approval's key against the invocation's key (for the call time) and against each effect's observer (for the effect time). Clearly outside the window is `violated` (I8). Too close to call is `unresolved` (I8), gap `ordering`, with the members of Section 5.12.2. Where the bound is the default, the order is decided only beyond the reach (v0.3.20). One clock is unchanged (b07).

## C. Withdrawals carried across packets (HAP-007 step 1)

**The gap.** Verifier state (Section 10.7) carries which single-use approvals were used, but not which were withdrawn. A later packet that leaves out a withdrawal the verifier has already verified looks clean. And within one packet, an unverifiable withdrawal returns `unresolved` (I7) even when a verified withdrawal is already in force.

**Proposed.**
- A new state member, `approvals_withdrawn: { "<approval id>": { "t", "kid", "ref" } }`, records each verified withdrawal with standing, with its time and its signer's key. A carried withdrawal is then ordered on the two clocks like one in the packet (c04, c07).
- Carried state only grows: a successor that drops an entry is a rollback, `violated` (I7), as for `approvals_used` (c06).
- A withdrawal can only take an approval away, so a verified withdrawal in force decides before an unverifiable one (c02, c03). This is the same reasoning as Section 5.12 rule 3 (v0.3.9).
- A withdrawal without standing isn't carried (c05).

## Related

- **HAP-001** (a high-impact call with no approval) maps to a risk budget of 0 today. stafordtituss/amep#222 proposes `approval.required` on a grant, which says it directly.
- **HAP-006** (an unsigned revocation view) isn't a gap. AMEP asks for the signed record by design.

## Prior art

**A.** The closest prior art is AP2's `payment.budget` on an open payment mandate (`max`, `currency`), where "the amount MUST be added to the accumulated total". Verifiable Intent draft 0.1, §4.5 `mandate.payment.budget`, is similar: it checks the "sum of all previously authorized" amounts against `max`. UK Open Banking VRP puts `PeriodicLimits` on the PSU's consent. In all three, the ceiling sits on the consent, and authorized amounts count, not settled ones. `max_total` follows them. Two things none of them says:
- **What happens when the total can't be counted.** Here it is `unresolved`: a04 for a missing total, a05 for an unknown outcome held against the ceiling.
- **Whether the approver saw the running total.** That is `shown_total` (a10 to a14).

x402's `upto` and UPI AutoPay's `max_amount` bound one debit, as `max_value` already does.

**B.** RFC 7519 allows "some small leeway" on `exp`/`nbf`, one-sided. ETSI EN 319 102-1 returns INDETERMINATE when time can't settle the order, and RFC 3161's `accuracy` turns a time into an interval. Section 5.12.3 already follows those two for nodes, and B extends it to approvals. DPoP (RFC 9449) avoids two clocks by having the server issue a nonce. The AMEP counterpart is the invocation's `approval_digest`, which already orders the approval before the call without a clock. It doesn't settle `expiry`, which still needs the clocks.

**C.** RFC 5280 makes revocation permanent (only `certificateHold` can be lifted), and Certificate Transparency monitors keep the last tree head and accept only consistent extensions. AMEP already has the second for approvals that name `revocation.log` (Section 5.10.2 rule 5). Carried `approvals_withdrawn` is the first, for approvals that don't name a log. Token Status List §13.8 recommends deleting retained status, for privacy. An auditor needs the opposite, and verifier state is already the verifier's own record (Section 10.7).
