# Grant continuity: which grant an approval was given under (v0.3.47 design)

22 Dec 2026. Prompted by Laurent Lemonnier's grant-continuity cases (Laurent-Lemonnier/dps-scitt-decision-layer @ 53c6e669, interop/decision-evidence/grant-continuity). Expected results first, then probes on both verifiers, then code.

## The gap

Two grants, A and B, both cover effect E. The approver approves E at t=1 while looking at A. A is withdrawn at t=2. The host executes E at t=4 citing B (`invocation.authority_ref` = B), and B is live.

AMEP today: **preserved**. An approval (§5.10) binds the exact effect (`effect_digest`), its window (`nbf`, `expiry`), its key's standing and single use, but **not the grant it was given under**. The call is judged under the grant it cites, and B is fine. So "approved under A, executed under B" and "approved under B, executed under B" read the same.

Why it matters: the approver consented to E *as authorised by A*, with A's limits, conditions and issuer. Swapping in B after A is withdrawn lets a host launder a withdrawn authority's approval onto another grant the approver never weighed. It's the approval twin of the gate case §5.13.2 already catches for decisions ("A different chain", violated I11, host). Approvals never got that binding.

## Five sub-gaps

| # | Sub-gap | Today |
|---|---|---|
| S1 | An approval doesn't say which grant (or chain) it was given under | not recorded |
| S2 | Nothing says whether the approval may move to another grant | no rule |
| S3 | A legitimate switch leaves no record of who made it, or when | no record |
| S4 | A switch can widen authority: B may have looser limits, conditions or expiry than A | not checked |
| S5 | The grant used is cited by id only, without its digest; an id can be reissued | `authority_digest` optional |

## Options

### S1: binding the approval to its grant

- **1a. `approval.authority_digest`**: digest of the single grant the approver saw. Simple; mirrors the invocation's field.
- **1b. `approval.chain_digest`** (recommended): the digest of the whole chain, root first, the same value a gate decision already commits to (§5.13.2). It catches a swap at any hop, not only the leaf, and reuses an existing definition and code path, so verifiers already compute it.
- **1c. Bind through the invocation**: the approval names an `invocation_digest` that includes `authority_digest`. It works only when the call exists before the approval, which isn't true for an approval issued ahead of the call. Kept as a second form for that case only.

### S2: may the approval move?

Who decides matters. If the host decides, the host can launder. If the approver decides, it's signed consent. If the issuer decides, it's part of the grant, like the propagation window (§5.12.1), which "a packet's assembler cannot widen".

- **2a. Pinned by default.** An approval that names its chain covers only calls under that chain. Fail-safe: a switch reads violated unless something else permits it.
- **2b. The approver's own policy** (recommended, with 2a as the default): `approval.continuity` = `pinned` | `reselect` | `covering`, signed by the approver:
  - `pinned`: only the named chain;
  - `reselect`: another chain only with a signed reselection record (S3);
  - `covering`: any live chain that is no broader than the named one (S4), with no new record needed.
- **2c. The issuer's ceiling.** A mandate MAY set `approval_continuity_max`, the loosest policy any approval under it may use. A verifier takes the stricter of the approval's and the issuer's. An organisation can then forbid `covering` for payments, whatever an approver clicks.

### S3: a record of the switch

- **3a. A new signed object `reselection`** (recommended): `{ approval_ref, from_chain, to_chain, at, reason? }`, signed by a key with the approver role for that approval, or by a key the approval's `continuity.by` names.
- **3b. A fresh approval** that supersedes the old one. It works with no new kind, but loses the link that it's the same consent moved, and spends a second single use.
- **3c. Host-signed reselection**, allowed only where the issuer's ceiling says `host_may_reselect: true`. It is recorded, but reads with a notice ("switched by the host, not the approver").

Ordering: a reselection must be ordered after its `from` grant was withdrawn, or at least before the effect, on the two clocks (the reselection key against the effect's observer key). If it can't be ordered, the result is unresolved, need `ordering`.

### S4: a switch must not widen authority (novel)

Under `covering`, the verifier checks that B is **no broader** than A, structurally, with no human judgment:
- B's grants are a subset of A's (each action and resource product of B is inside one of A's);
- B's limits are at or under A's (per-period amounts in the same unit and period);
- B's conditions include A's (A's condition ids are a subset of B's);
- B's expiry is at or before A's, and B has the same root issuer.

If all hold, the switch needs no new consent: the approver agreed to at least this much. If any fails, the result is unresolved (I8), need `reselection`. That's not violated, because a valid reselection could still exist outside the packet. If comparison isn't possible (different units, opaque conditions), it's also unresolved (I8), need `reselection`.

### S5: the grant used, by digest

- **5a.** When an approval names a chain, the invocation it covers MUST carry `authority_digest`. Otherwise the result is unresolved (I8), need `authority_digest`. This is Laurent's "missing selection" case.
- **5b.** An observer receipt that echoes the chain digest gives a second, independent witness of the grant used. With 5a, it's optional.

## Verdicts

| Situation | Result | Blame | Need |
|---|---|---|---|
| Approval names chain A; call under A, A live | preserved | | |
| Approval names A; call under A, A withdrawn before the effect | violated I6 (as today) | host | |
| Approval names A, `pinned`; call under B | violated I8 | host | |
| Approval names A, `reselect`; call under B, with a valid reselection A→B ordered before the effect | preserved, reason names the reselection | | |
| …reselection signed by a key without the approver role | violated I8 | host | |
| …reselection ordered after the effect | violated I8 | host | |
| …reselection not orderable against the effect | unresolved I8 | | ordering |
| Approval names A, `reselect`; call under B, no reselection in the packet | unresolved I8 | | reselection |
| Approval names A, `covering`; B no broader than A, B live | preserved, reason names the narrowing | | |
| …B broader than A on any dimension | unresolved I8 | | reselection |
| Issuer ceiling `pinned`, approval says `covering`; call under B | violated I8 (stricter wins) | host | |
| Approval names a chain; call has no `authority_digest` | unresolved I8 | | authority_digest |
| Approval names no chain (all approvals before v0.3.47) | as today; reason notes "approval not bound to a grant" | | |
| Host-signed reselection where the issuer allows it | preserved, with notice | | |
| Host-signed reselection where the issuer doesn't allow it | violated I8 | host | |

Backward compatibility: nothing changes for approvals without `chain_digest`. An issuer that wants old approvals refused can set `approval_continuity_max: pinned` together with `approval_binding: required`. Then an approval without a chain reads unresolved I8, need `approval_chain`.

## Laurent's four cases mapped

| His case | His expected | AMEP after the change |
|---|---|---|
| strict, approval under A, effect under B | blocked | violated I8, host (pinned) |
| strict, approval under B, effect under B | permitted | preserved |
| explicit reselection A→B at t=3 | permitted | preserved (reselect + reselection at 3, before the effect at 4) |
| reselection allowed, effect omits the grant used | undetermined | unresolved I8, need authority_digest |

## Recommendation

1b + 2a/2b + 2c + 3a (3c only under the issuer's flag) + S4 `covering` + 5a. It reuses `chain_digest` and §5.13.2's rule, keeps the default fail-safe (pinned), puts consent with the approver and the ceiling with the issuer, and adds one new object (`reselection`). The structural narrowing check (S4) is the novel part: it lets an approval follow an equal-or-narrower grant without new consent, and never a broader one.

## Next

1. Write the vectors as expected results (proposed/), each one pinned, including Laurent's four as shared vectors pinned to his commit.
2. Probe both verifiers: today, every case that should read violated or unresolved reads preserved. That's the evidence of the gap.
3. Draft PR, expected results only. Implementation follows review (Laurent's and Zambo's).
