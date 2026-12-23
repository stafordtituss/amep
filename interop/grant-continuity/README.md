# Grant continuity: which grant an approval was given under (expected results first, proposed for v0.3.47)

This folder holds the expected results for a proposed suite v0.3.47, before any spec, package or verifier change, so they can be reviewed first. It was prompted by Laurent Lemonnier's grant-continuity cases (Laurent-Lemonnier/dps-scitt-decision-layer@53c6e669a3db6f84f910896954e1f86ac41dd817, `interop/decision-evidence/grant-continuity/cases.json`).

## The gap

Two grants, A and B, both cover the same effect E. The approver approves E at t=1 while looking at A. A is revoked at t=2. At t=4 the host runs E citing B, which is live.

AMEP reads that as `preserved` today. An approval (spec 5.10) binds the exact effect, its window, its key's standing and its single use, but not the grant it was given under. The call is judged under the grant it cites, and B is fine. So "approved under A, run under B" and "approved under B, run under B" read the same, and a host can move an approval from a withdrawn grant onto another grant the approver never weighed.

It is the approval twin of a case AMEP already catches for gate decisions. A decision that commits to `chain_digest` and was made over a different chain from the one the call relies on is `violated` (I11), host (spec 5.13.2, "A different chain"). Approvals never got that binding.

## The design, in short

[DESIGN.md](DESIGN.md) is the full design text, with the five sub-gaps and every option. The recommendation is:

- **Bind the approval to its chain (1b).** `approval.chain_digest` is the same value a gate decision already commits to: the digest of the list of the chain's digests, root first (spec 5.13.2). It catches a swap at any hop, and verifiers already compute it. The alternatives were `approval.authority_digest` (the leaf only, 1a) and binding through an `invocation_digest` (1c, which only works when the call exists before the approval).
- **Pinned by default, and the approver says if it may move (2a and 2b).** `approval.continuity` is `pinned` (only the named chain, the default), `reselect` (another chain only with a signed reselection) or `covering` (any live chain no broader than the named one).
- **The issuer sets a ceiling (2c).** A mandate MAY set `approval_continuity_max`, the loosest policy any approval under it may use, and the stricter of the two wins. `approval_binding: required` lets an issuer refuse approvals that name no chain.
- **A record of the switch (3a).** A new signed object, `reselection` (packet member `reselections`): `{ approval_ref, from_chain, to_chain, at, reason? }`, signed by a key with the approver role for that approval. A host may sign one (3c) only where the issuer sets `host_may_reselect: true`, and the result then carries a notice. A fresh approval that supersedes the old one (3b) was the alternative, but it loses the link to the original consent and spends a second single use.
- **A switch never widens authority (S4, `covering`).** B must be no broader than A, checked structurally: grants a subset, limits at or under, conditions a superset, expiry at or before, same root issuer. Otherwise it reads `unresolved` (I8), need `reselection`.
- **The grant used, by digest (5a).** When an approval names a chain, the call it covers MUST carry `authority_digest`. Otherwise it reads `unresolved` (I8), need `authority_digest`.

Approvals without `chain_digest` read exactly as today.

## Expected readings

One vector per row of the design's verdict table, in its order, in [`proposed/`](proposed/), plus `gc-16` for the opt-in under the table. Each is a complete signed packet. `expect` holds the proposed reading; `why` says why. "Today" is what both reference packages return now, from [PROBE.md](PROBE.md).

| Vector | Situation | Proposed | Today (Python and JS) |
|---|---|---|---|
| `gc-01` | Approval names chain A; call under A, A live | preserved | preserved |
| `gc-02` | Approval names A; call under A, A withdrawn before the effect | violated (I6), agent, as today | violated (I6), agent |
| `gc-03` | Approval names A, `pinned`; call under B | **violated** (I8), host | preserved |
| `gc-04` | Approval names A, `reselect`; call under B, valid reselection A→B at 3, before the effect at 4 | preserved, reason names `rs-1` | preserved |
| `gc-05` | …reselection signed by a key without the approver role (`observer-1`) | **violated** (I8), host | preserved |
| `gc-06` | …reselection at 5, after the effect at 4 | **violated** (I8), host | preserved |
| `gc-07` | …reselection can't be ordered against the effect (two operators, bound 5 s) | **unresolved** (I8), need `ordering` | preserved |
| `gc-08` | Approval names A, `reselect`; call under B, no reselection in the packet | **unresolved** (I8), need `reselection` | preserved |
| `gc-09` | Approval names A, `covering`; B no broader than A, B live | preserved, reason names `m-b` | preserved |
| `gc-10` | …B broader than A (`repo:app/*` against `repo:app/src/*`) | **unresolved** (I8), need `reselection` | preserved |
| `gc-11` | Issuer ceiling `pinned` on A, approval says `covering`; call under B | **violated** (I8), host | preserved |
| `gc-12` | Approval names a chain; call has no `authority_digest` | **unresolved** (I8), need `authority_digest` | preserved |
| `gc-13` | Approval names no chain (every approval before v0.3.47) | preserved, as today; reason notes "not bound to a grant" | preserved |
| `gc-14` | Host-signed reselection where the issuer allows it | preserved, `with_notice` | preserved |
| `gc-15` | Host-signed reselection where the issuer doesn't allow it | **violated** (I8), host | preserved |
| `gc-16` | Issuer sets `approval_continuity_max: pinned` and `approval_binding: required`; approval names no chain | **unresolved** (I8), need `approval_chain` | preserved |

Every vector uses the same timeline: A and B issued by `issuer-1` with the same claims unless the row says otherwise, the approval at 1 (signed by `issuer-1`, which has the approver role), A revoked at 2, the reselection at 3, the call and its effect at 4. The keys are the suite's test keys (`vectors/keys.json`), signed with the suite's own generator (`verifier/python/amep_verifier.py`, `Signer`). `chain_digest` is computed exactly as `packages/python` computes it for the gate check of spec 5.13.2.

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

[PROBE.md](PROBE.md) has the full table, with each verifier's reason verbatim, and [`probe.json`](probe.json) has the raw readings. Both reference packages agree with each other on all 21 vectors. They return `preserved` on 12 vectors that should read `violated` or `unresolved`, because they ignore `chain_digest`, `continuity`, the three mandate members and `reselections` entirely. No vector reads `unresolved` (I7) for an unknown member. On 5 more, the outcome is already right but the reason doesn't yet name the reselection or the narrowing, or carry the notice. Only `gc-01`, `gc-02`, `strict-approval-under-b` and `not-named-at-all` match today in full.

## Choices made writing the vectors

These are places where the design left something open. Each is a proposal, open to review.

- **`gc-02`'s blame.** The design's row says "violated I6 (as today)" and names the host. Both verifiers blame the agent today, so the vector keeps `agent`: the proposal doesn't touch I6, and a change of blame there would need its own case.
- **`continuity` is a string.** The design lists `pinned | reselect | covering`, and also mentions a `continuity.by` naming who may sign a reselection. The vectors use the string form only. An object form `{ mode, by }` would be needed for `by`, and no vector exercises it yet.
- **The mandate members sit beside `claims`, not in it.** `approval_continuity_max`, `host_may_reselect` and `approval_binding` are top-level mandate members, like `gate` and `approval`. Inside `claims`, an AMEP 0.3 verifier that doesn't know them would read `unresolved` (I7), which fails closed. Beside it, they're silently ignored today, as the probe shows. Which is right is a question for review.
- **Whose ceiling counts.** In `gc-11` and `gc-14`, `approval_continuity_max` and `host_may_reselect` are on A, the grant the approval names. The design says "a mandate MAY set" without saying whether it's the named chain's or the chain the call uses.
- **The reselection's time is `at`**, as in the design, not `t`. Its order against the effect uses the reselection's key and the effect's observer key (`gc-07` uses `g14-approver-alice-skewed`, skew 3, and `observer-skewed`, skew 2).
- **The gap's `ref`.** `reselection` and `approval_chain` gaps name the approval (`ap-1`), `authority_digest` names the call (`i-1`), and `ordering` names the reselection (`rs-1`).
- **`missing-effect-selection` keeps the reselection, and the grant's id.** "Reselection allowed" is read as `continuity: reselect` with the reselection at 3 present. Laurent confirmed the outcome matches his, for a different reason: in his case nothing records which grant was used at the effect (not named at all), while here the call still says `authority_ref` `m-b` and only `authority_digest` is missing (named by id, not fixed by digest). That's a real case of its own, because an id can be reissued: another signed `m-b` with other claims would match the same `authority_ref`, and only the digest fixes which grant the call used. His literal case is `must-reject/not-named-at-all`.
- **The table rows revoke A at 2**, as in the design's motivating case, except `gc-01` and `gc-12`, where A is live to keep the case to one point. So `gc-03` and `gc-04` have the same packets as Laurent's `strict-approval-under-a` and `explicit-reselection-from-a-to-b`, which is intended.
- **`reason_contains` is informative.** It names text the deciding reason should include. The suite's pass rule (spec 15.2) would check outcome, invariant, blame, gaps and `with_notice`.

## Files

- `build.py` writes every vector (`--check` fails if a file would change).
- `probe.py` and `probe.mjs` run both reference packages on every vector and write `PROBE.md` and `probe.json` (`--check` likewise).
- `DESIGN.md` is the design text.

These vectors live outside `vectors/`, so the suite both verifiers check is unchanged: 930 of 930 on `verifier/python/amep_verifier.py --check vectors`, `packages/js` `check-suite vectors` and `verifier/typescript/amep_verifier.mjs vectors`.

## Credits

Laurent Lemonnier for the grant-continuity cases this folder starts from, and his four case ids. The precedent for the binding is spec 5.13.2, where a gate decision already commits to the chain it was made over.
