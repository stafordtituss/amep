# Grant continuity: which grant an approval was given under (expected results first, proposed for v0.3.47)

This folder holds the expected results for a proposed suite v0.3.47, committed before any spec, package or verifier change so they could be reviewed first.

**Implemented in suite v0.3.61** (spec 5.10.7; v0.3.55 to v0.3.60 were taken by other open work). Both reference packages now read all 38 vectors exactly as `expect` pins them, the `ignored` lists and `reason_contains` included, and the 38 are in the core suite (`vectors/`, section 41 of the generator). [PROBE.md](PROBE.md) grades both packages against every pinned member; what both returned before the implementation is kept in [PROBE-759602e.md](PROBE-759602e.md). Every result that rests on a chain-bound approval names `approval_chain:<chain_digest>` in its basis. It was prompted by Laurent Lemonnier's grant-continuity cases (Laurent-Lemonnier/dps-scitt-decision-layer@53c6e669a3db6f84f910896954e1f86ac41dd817, `interop/decision-evidence/grant-continuity/cases.json`).

## The gap

Two grants, A and B, both cover the same effect E. The approver approves E at t=1 while looking at A. A is revoked at t=2. At t=4 the host runs E citing B, which is live.

AMEP reads that as `preserved` today. An approval (spec 5.10) binds the exact effect, its window, its key's standing and its single use, but not the grant it was given under. The call is judged under the grant it cites, and B is fine. So "approved under A, run under B" and "approved under B, run under B" read the same, and a host can move an approval from a withdrawn grant onto another grant the approver never weighed.

It is the approval twin of a case AMEP already catches for gate decisions. A decision that commits to `chain_digest` and was made over a different chain from the one the call relies on is `violated` (I11), host (spec 5.13.2, "A different chain"). Approvals never got that binding.

## The design, in short

[DESIGN.md](DESIGN.md) is the full design text, with the five sub-gaps and every option. The recommendation is:

- **Bind the approval to its chain (1b).** `approval.chain_digest` is the same value a gate decision already commits to: the digest of the list of the chain's digests, root first (spec 5.13.2). It catches a swap at any hop, and verifiers already compute it. The alternatives were `approval.authority_digest` (the leaf only, 1a) and binding through an `invocation_digest` (1c, which only works when the call exists before the approval).
- **Pinned by default, and the approver says if it may move (2a and 2b).** `approval.continuity` is `pinned` (only the named chain, the default), `reselect` (another chain only with a signed reselection) or `covering` (any live chain no broader than the named one).
- **The issuer sets a ceiling (2c).** A claim set MAY carry `approval_continuity_max`, the loosest policy any approval under it may use, and the strictest of the approval's, the named chain's and the call's chain's wins. `approval_binding: required` lets an issuer refuse approvals that name no chain. All three issuer members sit inside `claims` (review at a98a0e6, points 6 and 7).
- **A record of the switch (3a).** A new signed object, `reselection` (packet member `reselections`): `{ approval_ref, approval_digest, from_chain, to_chain, at, reason? }`, signed by a key with the approver role and standing (spec 5.10.1) over both chains. A host may sign one (3c) only where the claims of both chains set `host_may_reselect: true`, and the result then carries a notice. A fresh approval that supersedes the old one (3b) was the alternative, but it loses the link to the original consent and spends a second single use.
- **A switch never widens authority (S4, `covering`).** B must be no broader than A, checked structurally: at or under every node of A's chain in the order of spec 7.1, with every limit and budget of A's chain matched on B's (7.1 lets a child leave them out, a replacement can't), the same `subject_agent`, principal and issuer, `audiences` within A's, and A's other grant members unchanged. A member it doesn't compare fails closed. Otherwise it reads `unresolved` (I8), need `reselection`.
- **What still binds to A when an approval moves.** `max_total` is counted on A's total, not B's; an approval signed after A was withdrawn can't move; and a `pinned` approval doesn't move even with the approver's reselection. These came from the review at a98a0e6 (DESIGN.md, "Moved approvals").
- **The grant used, by digest (5a).** When an approval names a chain, the call it covers MUST carry `authority_digest`. Otherwise it reads `unresolved` (I8), need `authority_digest`.

Approvals without `chain_digest` read exactly as today.

## Expected readings

One vector per row of the design's verdict table, in its order, in [`proposed/`](proposed/), plus `gc-16` for the opt-in under the table, and `gc-17` to `gc-33` for the rows added after Laurent Lemonnier's review at a98a0e6. Each is a complete signed packet. `expect` holds the proposed reading; `why` says why. "Today" is what both reference packages return now, from [PROBE.md](PROBE.md).

| Vector | Situation | Proposed | Today (Python and JS) |
|---|---|---|---|
| `gc-01` | Approval names chain A; call under A, A live | preserved | preserved |
| `gc-02` | Approval names A; call under A, A withdrawn before the effect | violated (I6), agent, as today | violated (I6), agent |
| `gc-03` | Approval names A, `pinned`; call under B | **violated** (I8), host | preserved |
| `gc-04` | Approval names A, `reselect`; call under B, valid reselection A→B at 3, before the effect at 4 | preserved, reason names `rs-1` | preserved |
| `gc-05` | …reselection signed by a key without the approver role (`observer-1`) | **unresolved** (I8), need `reselection`, `rs-1` ignored (`no_standing`) | preserved |
| `gc-06` | …reselection at 5, after the effect at 4 | **violated** (I8), host | preserved |
| `gc-07` | …reselection can't be ordered against the effect (two operators, bound 5 s) | **unresolved** (I8), need `ordering` | preserved |
| `gc-08` | Approval names A, `reselect`; call under B, no reselection in the packet | **unresolved** (I8), need `reselection` | preserved |
| `gc-09` | Approval names A, `covering`; B no broader than A, B live | preserved, reason names `m-b` | preserved |
| `gc-10` | …B broader than A (`repo:app/*` against `repo:app/src/*`) | **unresolved** (I8), need `reselection` | preserved |
| `gc-11` | Ceiling `pinned` in A's claims, approval says `covering`; call under B | **violated** (I8), host | preserved |
| `gc-12` | Approval names a chain; call has no `authority_digest` | **unresolved** (I8), need `authority_digest` | preserved |
| `gc-13` | Approval names no chain (every approval before v0.3.47) | preserved, as today; reason notes "not bound to a grant" | preserved |
| `gc-14` | Host-signed reselection where both issuers allow it | preserved, `with_notice` | unresolved (I7), need `verifier_support` |
| `gc-15` | Host-signed reselection where the issuer doesn't allow it | **violated** (I8), host | preserved |
| `gc-16` | B's claims set `approval_continuity_max: pinned` and `approval_binding: required`; approval names no chain | **unresolved** (I8), need `approval_chain` | unresolved (I7), need `verifier_support` |
| `gc-17` | `covering`; B drops A's `deny_resources` | **unresolved** (I8), need `reselection` | preserved |
| `gc-18` | `covering`; B drops A's `per_period` limit (a payment) | **unresolved** (I8), need `reselection` | preserved |
| `gc-19` | `covering`; B issued to another `subject_agent` | **unresolved** (I8), need `reselection` | preserved |
| `gc-20` | `covering`, `max_total` 370000.00; A has spent 200000.00, the call under B pays 200000.00 | **violated** (I8), agent, on A's total | preserved |
| `gc-21` | …A's total not established | **unresolved** (I7), need `period_total` | preserved |
| `gc-22` | `reselect`; the reselection's key has standing over B only | **unresolved** (I8), need `reselection`, `rs-1` ignored (`no_standing`) | preserved |
| `gc-23` | `reselect`; approval's key has standing over A only, the reselection's over A and B | preserved, reason names `rs-1` | preserved, `ap-1` ignored (`no_standing`) |
| `gc-24` | `covering`; a payment over B's limit, the approval's key has no standing over B | violated (I2), agent, `ap-1` ignored (`no_standing`) | the same |
| `gc-25` | `covering`; approval signed at 3, after A was revoked at 2 | **violated** (I8), host | preserved |
| `gc-26` | `covering`; approval with no `issued_at`, A revoked | **unresolved** (I8), need `ordering` | preserved |
| `gc-27` | `reselect`; the reselection's `approval_digest` is another approval's | **unresolved** (I8), need `reselection`, `rs-1` ignored (`other_approval`) | preserved |
| `gc-28` | `reselect`; the reselection has no `approval_digest` | **unresolved** (I7), need `well_formed_evidence` | preserved |
| `gc-29` | A's root sets the ceiling `pinned`, its delegation loosens it to `covering` | **violated** (I1), delegator | unresolved (I7), need `verifier_support` |
| `gc-30` | `covering`; B's claims set the ceiling `pinned` | **violated** (I8), host | unresolved (I7), need `verifier_support` |
| `gc-31` | `covering`; A's root sets the ceiling `reselect`, its delegation none; no reselection | **unresolved** (I8), need `reselection` | preserved |
| `gc-32` | host-signed reselection; `host_may_reselect` on A only | **violated** (I8), host | preserved |
| `gc-33` | `pinned`; a valid reselection signed by the approver | **violated** (I8), host, `rs-1` ignored (`pinned`) | preserved |

Every vector but the payment rows (`gc-18`, `gc-20`, `gc-21`, `gc-24`) uses the same timeline: A and B issued by `issuer-1` with the same claims unless the row says otherwise, the approval at 1 (signed by `issuer-1`, which has the approver role), A revoked at 2, the reselection at 3, the call and its effect at 4. The keys are the suite's test keys (`vectors/keys.json`), signed with the suite's own generator (`verifier/python/amep_verifier.py`, `Signer`). `chain_digest` is computed exactly as `packages/python` computes it for the gate check of spec 5.13.2. The payment rows have a payment under A at 10, the approval at 15, A revoked at 30 and the call under B at 40, with a period limit of 370000.00 EUR, and carry `state` with each grant's period total at 0.

## Laurent Lemonnier's four cases

His four cases are shared vectors in [`shared/laurent-lemonnier/`](shared/laurent-lemonnier/), under his ids, each with `source` pinned to his commit and his own expected result in `his_expected`. His inputs: mandates A and B both cover effect E and start at 0, A is revoked at 2, B is never revoked, the approval is at 1, the effect at 4, and the reselection A→B at 3.

| His id | His case | His expected | AMEP proposed | AMEP today |
|---|---|---|---|---|
| `strict-approval-under-a` | strict, approval under A, effect under B | blocked | **violated** (I8), host (`pinned`) | preserved |
| `strict-approval-under-b` | strict, approval under B, effect under B | permitted | preserved | preserved |
| `explicit-reselection-from-a-to-b` | explicit reselection A→B at t=3 | permitted | preserved (`reselect`, reselection at 3 before the effect at 4) | preserved |
| `missing-effect-selection` | reselection allowed, the effect omits the grant used | undetermined | **unresolved** (I8), need `authority_digest`: the call names `m-b` by id, not by digest | preserved |
| `must-reject/not-named-at-all` | the same, as he wrote it: the call names no grant at all | undetermined | unresolved (I7), need `root_mandate`, ref `-` | the same |

His original case can't be written as a valid packet, because spec 5.8 requires `authority_ref` on an invocation, so it appears as a must-reject vector, `not-named-at-all`, refused before any grant-continuity rule.

## What the probe found

[PROBE.md](PROBE.md) has the full table, with each verifier's reason verbatim, and [`probe.json`](probe.json) has the raw readings. Both reference packages agree with each other on all 38 vectors. They return `preserved` on 24 vectors that should read `violated` or `unresolved`, because they ignore `chain_digest`, `continuity` and `reselections` entirely, count `max_total` on the call's chain, and judge standing over the call's grant only. 4 more (`gc-14`, `gc-16`, `gc-29`, `gc-30`) read `unresolved` (I7), need `verifier_support`, because the issuer members now sit inside the claims of the call's chain, which is the fail-closed reading the review asked for. Where they sit only in the claims of the chain the approval names and the call is under another (`gc-11`, `gc-31`, `gc-32`), today's verifiers never read those claims, so those still read `preserved`. That is a limit the design states rather than closes: DESIGN.md, "The limit for older verifiers". On 5 more, the outcome is already right but the reason doesn't yet name the reselection or the narrowing, carry the notice, or (`gc-23`) stop ignoring the approval. Only `gc-01`, `gc-02`, `gc-24`, `strict-approval-under-b` and `not-named-at-all` match today in full.

## Choices made writing the vectors

These are places where the design left something open. Each is a proposal, open to review.

- **`gc-02`'s blame.** The design's row says "violated I6 (as today)" and names the host. Both verifiers blame the agent today, so the vector keeps `agent`: the proposal doesn't touch I6, and a change of blame there would need its own case.
- **`continuity` is a string.** The design lists `pinned | reselect | covering`, and also mentions a `continuity.by` naming who may sign a reselection. The vectors use the string form only. An object form `{ mode, by }` would be needed for `by`, and no vector exercises it yet.
- **The issuer members sit inside `claims`.** At d193dbc they were top-level mandate members, beside `claims`, and silently ignored by today's verifiers. Laurent's review (point 6) asked for them inside, where a verifier that doesn't know them reads `unresolved` (I7). They now are, and they take part in the order of spec 7.1 and the meet of 7.3 (`gc-29`). That fails closed only on the call's chain; see DESIGN.md, review point 6.
- **Whose ceiling counts.** Answered in the review (point 7): the strictest over every hop of the chain the approval names, and the call's chain's where stricter (`gc-30`, `gc-31`). A host may reselect only where both chains allow it (`gc-14`, `gc-32`). `gc-16`'s members sit on B, because an approval that names no chain can't point a verifier at A.
- **The reselection names the approval by digest too** (`approval_digest`, review point 5), in every vector that has one.
- **Ignored records name a cause.** `no_standing` is spec 5.10.1's, and also covers a reselection by a key without the approver role (`gc-05`). `other_approval` (a reselection of another approval with the same id) and `pinned` (a reselection of a pinned approval) are new; Laurent agreed to both in his second read (3d88016), since they keep the record visible without letting it decide anything.
- **A record from a party without standing never makes a result worse.** `gc-05` read `violated` (I8), host, until 3d88016; it now reads like `gc-22`. `gc-15` stays `violated`, because there the host signed the switch itself.
- **The reselection's time is `at`**, as in the design, not `t`. Its order against the effect uses the reselection's key and the effect's observer key (`gc-07` uses `g14-approver-alice-skewed`, skew 3, and `observer-skewed`, skew 2).
- **The gap's `ref`.** `reselection` and `approval_chain` gaps name the approval (`ap-1`), `authority_digest` names the call (`i-1`), and `ordering` names the reselection (`rs-1`).
- **`missing-effect-selection` keeps the reselection, and the grant's id.** "Reselection allowed" is read as `continuity: reselect` with the reselection at 3 present. Laurent confirmed the outcome matches his, for a different reason: in his case nothing records which grant was used at the effect (not named at all), while here the call still says `authority_ref` `m-b` and only `authority_digest` is missing (named by id, not fixed by digest). That's a real case of its own, because an id can be reissued: another signed `m-b` with other claims would match the same `authority_ref`, and only the digest fixes which grant the call used. His literal case is `must-reject/not-named-at-all`.
- **The table rows revoke A at 2**, as in the design's motivating case, except `gc-01` and `gc-12`, where A is live to keep the case to one point. So `gc-03` and `gc-04` have the same packets as Laurent's `strict-approval-under-a` and `explicit-reselection-from-a-to-b`, which is intended.
- **`reason_contains` is informative.** It names text the deciding reason should include. The suite's pass rule (spec 15.2) would check outcome, invariant, blame, gaps and `with_notice`.

## Files

- `build.py` writes every vector (`--check` fails if a file would change).
- `probe.py` and `probe.mjs` run both reference packages on every vector, grade them against `expect` and write `PROBE.md` and `probe.json` (`--check` fails if either would change, or if either package departs from any expected result). `probe-759602e.json` and `PROBE-759602e.md` are the readings before the implementation, frozen.
- `DESIGN.md` is the design text.

At 759602e these vectors lived outside `vectors/`, and the suite both verifiers checked was unchanged. Since suite v0.3.61 the generator (`verifier/python/amep_verifier.py`) reads them from this folder into the core suite, so a change here is a change to the suite.

## Credits

Laurent Lemonnier for the grant-continuity cases this folder starts from, his four case ids, and his review of the design at a98a0e6 (seven points and one row, which added `gc-17` to `gc-33`). The precedent for the binding is spec 5.13.2, where a gate decision already commits to the chain it was made over.
