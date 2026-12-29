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
- **2c. The issuer's ceiling.** A claim set MAY carry `approval_continuity_max`, the loosest policy any approval under it may use. A verifier takes the strictest of the approval's own policy, the ceiling over the chain the approval names, and the ceiling over the chain the call uses. An organisation can then forbid `covering` for payments, whatever an approver clicks. *(Review at a98a0e6, points 6 and 7.)* The member sits inside `claims`, with `approval_binding` and `host_may_reselect`, so it takes part in the order of Section 7.1 (`pinned` < `reselect` < `covering`; `approval_binding: required` is stricter than none; `host_may_reselect: true` is looser than none) and in the meet of Section 7.3, which takes the stricter value. A delegation that loosens one is `violated` (I1), blamed on the delegator, and an absent member inherits the parent's, as `budget` does (7.1 rule 9). "The strictest over a chain" is then simply the chain's effective claims. B's ceiling counts too, because B's issuer didn't agree to receive approvals moved from elsewhere; and a host may reselect only where both chains allow it.

### S3: a record of the switch

- **3a. A new signed object `reselection`** (recommended): `{ approval_ref, approval_digest, from_chain, to_chain, at, reason? }`, signed by a key with the approver role for that approval, or by a key the approval's `continuity.by` names. *(Review at a98a0e6, point 5.)* `approval_digest` is required: an id alone could match another approval called `ap-1`, the same reason S5 gives for grants. A reselection without it is malformed (`unresolved`, I7, need `well_formed_evidence`); one whose digest isn't the approval's in the packet moved some other approval, so it is listed in `ignored` (cause `other_approval`) and the call reads as if no reselection were in the packet. *(Point 3.)* Section 5.10.1 applies to the reselection's key over both chains, A and B. One without standing over either is listed in `ignored` (cause `no_standing`), as an approval without standing is.
- **3b. A fresh approval** that supersedes the old one. It works with no new kind, but loses the link that it's the same consent moved, and spends a second single use.
- **3c. Host-signed reselection**, allowed only where the claims of both chains say `host_may_reselect: true`. It is recorded, but reads with a notice ("switched by the host, not the approver"). This is an explicit exception to Section 5.10.1, which excludes the key that signed the call: the host's standing to move comes from both issuers' flag, never from the approver role.

Ordering: a reselection must be ordered after its `from` grant was withdrawn, or at least before the effect, on the two clocks (the reselection key against the effect's observer key). If it can't be ordered, the result is unresolved, need `ordering`.

### S4: a switch must not widen authority (novel)

Under `covering`, the verifier checks that B is **no broader** than A, structurally, with no human judgment. *(Revised after the review at a98a0e6, point 1.)* The first draft listed grants, limits, conditions, expiry and root issuer, which left out data flows, `ceiling`, `nbf`, `purpose`, denies and `budget`: a B that dropped one of A's `deny_resources` passed. B is now no broader than A when all of these hold:

1. **The order of Section 7.1.** B's claims are at or under the claims of **every** node of A's chain, not only its leaf, since a root's limit binds every call under it. Rule 8 there (depth) is read as B's `depth` at or under, not strictly under: B is a sibling of A, not its child.
2. **What Section 7.1 lets a child leave out.** 7.1 lets a child omit a parent's limit (rule 10) and reads an absent child budget as the parent's (rule 9), because on a chain the parent's own limit and budget still bind. B replaces A instead of sitting under it, so an omitted limit is a limit gone. So every limit on A's chain needs one on B's chain in the same `unit`, `actions` and `period`, at or under it, and A's `budget` needs a B `budget` at or under it. This goes further than the review asked; the probe shows the hole (`gc-18`).
3. **What the order doesn't list.** B's `audiences` within A's (an absent `audiences` on B is wider than any on A); the same `subject_agent` and the same root `principal` and issuer; A's condition ids a subset of B's.
4. **Other grant members.** Every member of a node on A's chain outside `claims` that tightens (`approval`, `gate`, `closure`, `state`, `standing`, `revocation`, `rewrite`, `floors`, `influence`) must be on B's chain with the same value. A member the comparison doesn't know makes the pair not comparable. So a member added later can't silently open `covering`.
5. **Standing over B.** Without a reselection nobody with a say over B consented, so under `covering` the approval needs standing (Section 5.10.1) over both chains: the named one and the call's. That is why `approval.by` isn't in the comparison: it decides who may approve, and the standing rule already checks it on both sides.

If all hold, the switch needs no new consent: the approver agreed to at least this much. If any fails, the result is unresolved (I8), need `reselection`. That's not violated, because a valid reselection could still exist outside the packet. If comparison isn't possible (different units, opaque conditions, a member the verifier doesn't compare), it's also unresolved (I8), need `reselection`.

### Moved approvals: what still binds to A *(review at a98a0e6, points 2 and 4)*

- **`max_total` stays on A's total.** `max_total` (Section 5.10.3) counts on a node of the call's chain, the root by default. Moved to B, B's total starts again, and A's spending stops counting; and an `of` naming a node of A makes the approval malformed (rule 1). Both are shown by the probe. On a moved approval, `of` is resolved on the chain the approval names, A's root by default, and the ceiling is checked against that node's total plus this effect. Where A's total can't be established, the result is `unresolved` (I7), need `period_total` (rule 5), and B's total doesn't stand in for it. B's own limits still apply to the call as for any call (Section 7.6).
- **An approval must be given under a live grant.** A moved approval counts only if its named chain was live when it was signed: an `issued_at` after a withdrawal of a node of that chain, ordered as a withdrawal and an approval are (Section 5.10.2, rule 4), is `violated` (I8), blamed on the host that relied on it, whatever the mode and whether or not a reselection is present. Within the bound it is `unresolved` (I8), need `ordering`; and a moved approval with no `issued_at`, whose named chain was withdrawn, is `unresolved` (I8), need `ordering` too. Under A itself, A's withdrawal is I6 as today.
- **`pinned` doesn't move, whoever signs the move.** A reselection of a `pinned` approval, even one the approver signed, is listed in `ignored` (cause `pinned`), and the call under B reads `violated` (I8), host, as without it. Otherwise `pinned` and `reselect` would differ only for a host. An approver who wants it under B signs a fresh approval under B (option 3b).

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
| …reselection signed by a key without the approver role | unresolved I8, reselection ignored (no_standing) | | reselection |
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

Rows added after the review at a98a0e6 (each a vector, `gc-17` to `gc-33`):

| Situation | Result | Blame | Need |
|---|---|---|---|
| `covering`; B drops A's `deny_resources` | unresolved I8 | | reselection |
| `covering`; B drops A's `per_period` limit | unresolved I8 | | reselection |
| `covering`; B issued to another `subject_agent` | unresolved I8 | | reselection |
| `covering`, `max_total`; A's total with this effect is over it | violated I8 | agent | |
| `covering`, `max_total`; A's total not established | unresolved I7 | | period_total |
| `reselect`; reselection's key has standing over B only | unresolved I8, reselection ignored (no_standing) | | reselection |
| `reselect`; approval's key has standing over A only, reselection's over A and B | preserved, reason names the reselection | | |
| `covering`; payment over B's limit, approval's key has no standing over B | violated I2, approval ignored (no_standing) | agent | |
| `covering`; approval signed after A was withdrawn | violated I8 | host | |
| `covering`; approval has no `issued_at`, A withdrawn | unresolved I8 | | ordering |
| `reselect`; reselection's `approval_digest` is another approval's | unresolved I8, reselection ignored (other_approval) | | reselection |
| `reselect`; reselection has no `approval_digest` | unresolved I7 | | well_formed_evidence |
| A delegation on A's chain loosens `approval_continuity_max` | violated I1 | delegator | |
| B's claims set the ceiling `pinned`, A's none; `covering` | violated I8 | host | |
| A's root sets the ceiling `reselect`, its delegation none; `covering`, no reselection | unresolved I8 | | reselection |
| Host-signed reselection; `host_may_reselect` on A only | violated I8 | host | |
| `pinned`; a valid reselection signed by the approver | violated I8, reselection ignored (pinned) | host | |

Backward compatibility: nothing changes for approvals without `chain_digest`. An issuer that wants old approvals refused can set `approval_continuity_max: pinned` together with `approval_binding: required` in its claims. Then an approval without a chain, cited by a call under that grant, reads unresolved I8, need `approval_chain`. It has to be on the chain the call uses: an approval that names no chain can't point a verifier at any other.

## Laurent's four cases mapped

| His case | His expected | AMEP after the change |
|---|---|---|
| strict, approval under A, effect under B | blocked | violated I8, host (pinned) |
| strict, approval under B, effect under B | permitted | preserved |
| explicit reselection A→B at t=3 | permitted | preserved (reselect + reselection at 3, before the effect at 4) |
| reselection allowed, effect omits the grant used | undetermined | unresolved I8, need authority_digest |

## Recommendation

1b + 2a/2b + 2c + 3a (3c only under the issuer's flag) + S4 `covering` + 5a. It reuses `chain_digest` and §5.13.2's rule, keeps the default fail-safe (pinned), puts consent with the approver and the ceiling with the issuer, and adds one new object (`reselection`). The structural narrowing check (S4) is the novel part: it lets an approval follow an equal-or-narrower grant without new consent, and never a broader one.

## Review at a98a0e6 (Laurent Lemonnier, stafordtituss/amep#249)

Laurent read this design against the specification at a98a0e6, without running the verifiers. Each point, what we did, and why. The probes below were run on both reference verifiers (`verifier/python/amep_verifier.py` and `packages/js`) with packets built from the suite's test keys.

1. **`covering` and Section 7.1. Accepted, with a change.** S4 missed data flows, `ceiling`, `nbf`, `purpose`, denies and `budget`; B ⊑ A under 7.1 is now the base. But 7.1 alone isn't enough for a replacement: it lets a child omit a parent's limit, because the parent's limit still binds on the chain. Probe: a delegation without its parent's 100.00 limit paying 150.00 is `violated` (I2), the parent's limit; the same claims as a separate grant B are `preserved`. So S4 now also asks for every limit and budget of A's chain on B's, compares against every node of A's chain, adds `audiences`, `subject_agent` and the other grant members, and fails closed on any member it doesn't compare. `approval.by` is handled by standing over both chains (point 3), not by the comparison. Rows `gc-17` to `gc-19`.
2. **`max_total` that starts again. Accepted, with a change.** Probe: the approval's ceiling 370000.00 with 200000.00 already spent under A, and 200000.00 more under B: `violated` (I8) when the call is under A, `preserved` under B, and `unresolved` (I7, need `approval`) with `of: m-a`, "not on the call's chain". Rather than reading every moved `max_total` as unresolved, `of` is resolved on the chain the approval names, so A's total is the one checked; it is unresolved only where A's total isn't carried. Rows `gc-20`, `gc-21`.
3. **Standing on both signatures. Accepted.** Probe: today 5.10.1 judges an approval over the call's grant only. A key named in A's `approval.by` but not B's is ignored (`no_standing`) for a call under B, and one named in B's but not A's counts. Now: the approval over the chain it names, the reselection over both, and under `covering`, with no reselection, the approval over both. The host-signed form is an explicit exception, its standing coming from `host_may_reselect` on both chains. Rows `gc-22` to `gc-24`.
4. **An approval given after A was withdrawn. Accepted.** Probe: an approval signed at 3, naming A revoked at 2, used under B: `preserved` today. Now `violated` (I8), host, whatever the mode, and `unresolved` (I8, need `ordering`) when it can't be ordered or has no `issued_at`. Rows `gc-25`, `gc-26`.
5. **The reselection names the approval by id. Accepted.** `approval_digest` is required on a reselection, as it already decides on an invocation (probe: an invocation whose `approval_digest` doesn't match reads `unresolved` (I7), need `approval`, on both). Every reselection in the vectors now carries it. Rows `gc-27`, `gc-28`.
6. **The members inside `claims`. Accepted, with a caveat the probe found.** Inside the claims of the call's chain, a verifier that doesn't know them reads `unresolved` (I7), need `verifier_support`, as Laurent said. But for a call under B, today's verifiers never read the claims of A, the chain the approval names, so a ceiling on A is still ignored there (`gc-11`, `gc-31` and `gc-32` read `preserved` today, members inside A's claims). Inside claims fails closed only for B's own ceiling. That limit is stated, not closed (below, "The limit for older verifiers"). Row `gc-29` (a delegation that loosens the ceiling), and `gc-11`, `gc-14` and `gc-16` moved their members inside claims.
7. **Whose ceiling. Accepted.** The strictest over the named chain's hops, and B's where stricter; with the members inside claims, that is each chain's effective claims (7.3). `gc-16`'s members moved to B, the call's chain, because an approval that names no chain can't point at A. Rows `gc-30` to `gc-32`.
8. **The extra row, `pinned` with a reselection signed by the approver.** `violated` (I8), host, with the reselection listed in `ignored` (cause `pinned`). `pinned` means the approval doesn't move; the approver's way to B is a fresh approval (3b). Row `gc-33`.

## The limit for older verifiers

An issuer that wants a verifier without this proposal stopped sets `approval_binding: required` in its claims. On the chain the call uses, that verifier then reads `unresolved` (I7), need `verifier_support`, never `preserved` (`gc-16`). What it can't stop: an A whose issuer sets a ceiling (`approval_continuity_max`, `host_may_reselect`) while B's claims set nothing. For a call under B, an older verifier never reads A's claims, so it reads `preserved` (`gc-11`, `gc-31`, `gc-32`). Only a verifier that implements this proposal catches it. The specification text will say so.

We considered closing it by taking the approval's `effect_digest` over the body with the chain digest added, as capped approvals leave out the amount (Section 5.10). An older verifier then finds no match. But it reads `violated` (I8) for a call that was correct under A: a finding against someone, not a statement that it can't tell, and a reader has no way to know that only an upgrade is missing. For a capped approval the approver chooses that cost with `max_value`; here every bound approval would carry it. So it is not part of the design. If it is ever offered, it is an option the approver signs, never the default. (Dropped after Laurent's second read, at 3d88016.)

## Second read at 3d88016 (Laurent Lemonnier)

Laurent read 3d88016, again without running the verifiers.
- **The digest over the grant chain:** leave it out. Done, as above.
- **Standing over both chains under `covering`:** agreed. Without a reselection, the approval is the only consent in the packet, so it has to come from someone with a say over B too (`gc-24`).
- **The causes `other_approval` and `pinned`:** agreed (`gc-27`, `gc-33`).
- **`gc-05`:** changed. Without a reselection the call is `unresolved` (`gc-08`); with one signed by `observer-1`, who has no say, it was `violated`, blamed on the host. A record from a party without standing made the result worse for someone else, which Section 5.10.2 rule 1 refuses for withdrawals. It now reads like `gc-22`: the reselection in `ignored` (cause `no_standing`), the call `unresolved` (I8), need `reselection`. `gc-15` stays `violated`, because there the host signed the switch itself.

## Next

1. Write the vectors as expected results (proposed/), each one pinned, including Laurent's four as shared vectors pinned to his commit.
2. Probe both verifiers: today, every case that should read violated or unresolved reads preserved. That's the evidence of the gap.
3. Draft PR, expected results only. Implementation follows review (Laurent's and Zambo's).
4. Implemented in suite v0.3.61 as spec 5.10.7, in both reference packages, with the 38 vectors in the core suite (see README.md and PROBE.md).
