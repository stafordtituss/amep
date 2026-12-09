# The declared class, packet order, approvals and integrity lineage

Research note for suite v0.3.28 (spec 5.1.3.1, 5.9.4, 5.10.1, 5.10.2, 10.2.1 and 12.4.1). An internal audit found four places where a verdict rested on something the party being checked could choose: the class of its own call, the order of a packet, the time and standing of an approval, and the list of its own findings. This note gives the failure, the prior art and what AMEP adds for each, then what is left open.

The audit ran each failure against both reference verifiers, with packets signed by fresh keys from the repository's own SDK. Every one came out `preserved` in both:

| | Failure | Before v0.3.28 | From v0.3.28 | Vector |
|---|---|---|---|---|
| P1 | `mail.send` to an external address, declared `write_local`, only the actor's own receipt | `preserved` | `unresolved` (I10) | `effect-class--a-send-declared-write-local--recorded-only-on-the-actor-s-own-receipt--p1` |
| P2 | A read listed before the call whose output a gateway quarantined, though its own time is later | `preserved` | `violated` (I4), host | `packet-order--quarantined-content-reaches-a-later-read-listed-before-the-quarantine--p2` |
| P3 | `mail.send` derived from a fetch of an attacker's page, observed at L2, with no finding | `preserved` | `violated` (I4), agent, with the observer's label | `integrity--a-send-derived-from-a-fetch-an-observer-labels-untrusted--with-no-finding--p3` |
| P4 | A payment over the risk budget, approved by a key the acting agent controls, revoked before the call | `preserved` | `violated` (I2), agent: the approval is ignored | `approval-standing--a-payment-over-the-budget-approved-by-a-key-the-actor-controls--revoked-before-the-call--p4` |

## 1. The declared class (spec 5.1.3.1)

**Failure.** Step 12 of spec 10.2 applied observer independence (I10) only where the host's declared class was `write_shared` or above. A host, or an agent runtime holding the host key, that declared an external send as `write_local` took it out of I10, and the actor's own receipt then established it. The same declaration set the risk-budget cost: 3 points for `write_local`, 15 for `external_send`. An honest independent receipt that recorded `external_send` under a `write_local` declaration was `preserved` too, with no departure reported.

**Prior art.**
- MCP tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) are the server's description of itself. The MCP specification says clients must treat them as untrusted unless they come from a trusted server, and AMEP's own vectors already show a `readOnlyHint` that switched while the tool still wrote (spec 5.7).
- RFC 9396 `authorization_details` and OpenID AuthZEN name actions but bind no impact class to an executed effect.
- CSA MAESTRO and OWASP ASI02 (tool misuse) name the risk, without an evidence rule.

None of them makes the impact class a checked property of what ran.

**What AMEP adds.** The class a call is held to is the join of every witness: the host's declaration, a floor for the action that neither the host nor the server chooses (a registry, spec 19.10, or the grantor's `floors`), and every receipt.
- I10 applies at that class, so the party it constrains can't opt out.
- A declaration below the floor is the host's own signed misstatement (I2, host); a receipt above the declaration is a departure (I2, server), the rule spec 5.8.2 already had for scoped calls. Where only the actor's side records the higher class, I10 comes first: the actor's record never convicts another party.
- The budget charges each effect at the higher of its recorded class and its floor.

The class only rises, so extra evidence never weakens a verdict: the same principle as corroborated receipts (I10) and deny lists that only grow (spec 7.3).

## 2. Packet order (spec 10.2.1)

**Failure.** Spec 5.2 said invocations appear "in the order they occurred", and spec 10.2 evaluated them in packet order. The quarantine check, the first use of an approval, operation identity, running budgets and period totals, and `derived_from` all depended on that order, which nobody signs. A packet's assembler could turn a quarantine violation into `preserved` (P2), move "executed twice" between two retries, or choose which of two payments crossed a limit. Verdict records hash the packet bytes, so two assemblers could publish conflicting, individually reproducible records about the same events.

**Prior art.**
- Spec 17 already said producers SHOULD include sequence numbers. No rule used them.
- Certificate Transparency ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)) and C2SP logs order their entries, but AMEP invocations are not logged by default.
- Lamport's happened-before relation (1978), already used for revocation logs (spec 5.12.7), orders events by causality.
- W3C Trace Context and OpenTelemetry span links give parentage, not order.
- Metamorphic testing checks a program against transformations of its input that must not change its output. Here it is a stated property of the protocol, not only a test method.

**What AMEP adds.**
- **Permutation invariance as a property.** The verdict and every result are functions of the evidence set and the key set, not of how a packet serializes them. The suite tests it mechanically: `tools/permutation_check.py` shuffles every array of every single-packet vector of the three suites (and reverses each), and requires both reference verifiers to return the identical verdict record. Before v0.3.28, 43 vectors failed it.
- **A canonical order derived only from signed evidence.** Calls follow the calls they are derived from and, in an AMEP 0.3 packet, the calls their own key numbered earlier in the session (`seq`); then their time; then id and digest. Every other array is sorted by its records' own time, id and digest. The order doesn't depend on the key set, so the packet digest a carried-state record names is taken over it.
- **Unordered calls are a named gap.** Two calls are ordered by lineage, by the host's sequence, or by times further apart than their clocks' bound (spec 5.12.2). A result that turns on the order of two unordered calls is `unresolved`, need `ordering`, the INDETERMINATE stance spec 5.12.2 took from ETSI EN 319 102-1. Where the fact is established whatever the order, such as a single-use approval used by both calls, a packet-level `violated` result keyed by what was used twice records it, while neither call's own result claims to be the second.
- **The host's equivocation.** Two calls signed at one position of one session are its own signed contradiction (I7, host), as two state records at one height are.

## 3. Approvals: time, standing and withdrawal (spec 5.10.1, 5.10.2, 12.4.1)

**Failure.**
- **No time.** An approval had `nbf` and `expiry` but no time of its own. A key's `revoked_at` placed records by their own time, so it did nothing to approvals, and the only remedy, `revoked: true`, voided every honest approval made earlier too. More generally, proof of existence (spec 12.4.1) applied only to grants, so any other record a stolen key signs could be backdated.
- **No standing.** The rule that a role reaches only what its holder has standing over (spec 12.5) covered delegation, the actor's signature, the payee, sources and revocations, not approvals. Spec 5.11.1 admitted that binding an approver key to the principal "AMEP doesn't define yet". A payment approved by a key the agent itself controls was `preserved` (P4): self-approval, OWASP ASI09.
- **No withdrawal.** A revocation targeted only grants. An approval could only lapse at its `expiry`, so the A2A open-Task case (`interop/a2a-open-task`) had to model "approval withdrawn" by revoking the whole grant.

**Prior art.**
- ETSI EN 319 102-1 proof of existence, which spec 12.4.1 adopted for grants.
- WebAuthn `signCount` detects a cloned authenticator, but only at the relying party, and nothing carries it into evidence.
- Forward-secure signatures (Bellare and Miner, 1999) and key-evolving schemes limit what a stolen key can sign, but don't fit hardware Ed25519 keys.
- Four-eyes rules and segregation of duties are product policy in identity systems, not portable evidence. The AuthZEN Access Request and Approval profile (draft) leaves the approver's authority to the policy decision point.
- OCSP and CRLs (RFC 6960, RFC 5280) revoke certificates, and spec 5.12.5 already took its standing rule from them. Nothing in the agent-authorization drafts revokes a single human approval.

**What AMEP adds.**
- **Every record has a time, and every time needs an anchor.** Approvals carry `issued_at`. Proof of existence applies to every kind of record whose key's interval ends: a retirement manifest, a citation by another operator (for an approval, the host's `approval_digest`), or a timestamp. An approval issued after the call didn't authorize it (I8).
- **A suspect interval.** A key may carry `suspect_from`, the earliest time its compromise may have begun. Records then need an anchor from before that time. The lag between a compromise and its detection becomes a named gap (`proof_of_existence`), never `preserved` and never `violated` on timing alone: post-compromise security for evidence.
- **Standing to approve.** An approval counts only from the root principal's key or one a grant names, never from the actor or the host's operator. Without standing it is listed as ignored and the call is judged as if it cited none. A principal's confirmation of influenced content is bound to the principal by the approver key's `controller`.
- **Withdrawal on the revocation machinery.** A revocation may target an approval, signed by its approver. It is ordered against the call, and against each effect that spends the approval, by time evidence, the two clocks, or a revocation log with inclusion, a witness quorum and freshness, exactly as a revocation of a grant is. A call after a withdrawal is `violated` (I8): blamed on the agent, or on the host where its own gate decision admitted the call. A withdrawal without standing is ignored, never a violation, which would rest on a party with no say.

## 4. Integrity through lineage (spec 5.9.4)

**Failure.** Influence (I4) was checked only on the findings the host chose to list. Lineage propagated confidentiality (`accessed`, carried classes, `d->r` flows) but had no integrity counterpart, so a host that left a finding out left no trace (P3). Content written to memory in one session and read in another has no link at all.

**Prior art.**
- FIDES (Costa et al., [arXiv:2505.23643](https://arxiv.org/abs/2505.23643)) tracks confidentiality and integrity labels with noninterference for integrity. CaMeL (Debenedetti et al., arXiv:2503.18813) separates control flow from data flow.
- Biba's integrity model and Clark–Wilson give the theory.

All of these enforce inside the runtime, and their labels are the runtime's own unsigned state. A third party can't check afterwards that a high-integrity action was not derived from low-integrity input.

**What AMEP adds.**
- **A signed label from the observer that delivered the content,** not from the host: `integrity` on a receipt. It is carried through `derived_from`, as data classes are. A `trusted` label counts only from an observer independent of the actor, and a grant may require labels (`influence.required`), so an unlabelled read fails closed.
- **Ingress reconciliation,** the double-entry counterpart of an effect closure (spec 5.16). An independent observer's record of untrusted content delivered into a session is reconciled against the host's lineage and influence list. An omission is the host's (I4, host, under `influence.required`); otherwise it is a gap (`lineage`).

As far as the audit found, this is the first integrity flow for agents that a third party can verify after the fact.

## What is left open

- **Memory across sessions (Appendix E.10).** The reserved `memory` object is the natural carrier, but it needs a signed record from the memory store, a rule for what an overwrite clears, and integrity per entry in carried state. Recorded as open rather than defined.
- **Usage counters (E.11)** for detecting a cloned key without a recorded compromise.
- **Gaps in a session sequence (E.12),** which would show a call left out of a packet.
- **More than two unordered calls (E.13).** The budget and period-limit rule is sound but conservative there.
- **Withdrawals and labels across packets (E.14).** Carried state doesn't hold them yet.
- **From the same audit, not in this change:** authority minted through effects (G5), the confused deputy across agents (G6), consent bound to what was displayed (G7), and the shortlist (per-verdict adversary structure, prefix-commitment redaction, a post-quantum sunset, cancellation, and `presence: none` overspend).
