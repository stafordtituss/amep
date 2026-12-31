"""Builds the proposed grant-continuity vectors (v0.3.47), expected results only, in this folder.

Every packet is signed with the suite's deterministic test keys (verifier/python/amep_verifier.py, class Signer; public
keys in vectors/keys.json), so running this again writes the same bytes. chain_digest is computed exactly as spec
5.13.2 defines it and as packages/python computes it for decisions: the digest of the list of the chain's digests,
root first.

  python3 -I interop/grant-continuity/build.py           write every vector file
  python3 -I interop/grant-continuity/build.py --check   exit 1 if any file here would change

These vectors live outside vectors/, so the suite the verifiers check is unchanged. TEST KEYS ONLY.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "packages", "python", "src"))
sys.path.insert(0, os.path.join(REPO, "verifier", "python"))

from amep_protocol.core import approval_digest, digest  # noqa: E402
from amep_verifier import Signer  # noqa: E402

KEYS = json.load(open(os.path.join(REPO, "vectors", "keys.json"), encoding="utf-8"))
ISSUER = Signer("issuer-1", ["issuer", "approver"])           # issues A and B, and signs the approval
HOST = Signer("host-1", ["host"])
OBSERVER = Signer("observer-1", ["observer"])
APPROVER_SKEWED = Signer("g14-approver-alice-skewed", ["approver"])   # controller user:alice, op:alice.example, skew 3
OBSERVER_SKEWED = Signer("observer-skewed", ["observer"])             # op:store.example, skew 2
DIRECTOR1 = Signer("director-1", ["approver"])                       # an approver key with no controller
for s in (ISSUER, HOST, OBSERVER, APPROVER_SKEWED, OBSERVER_SKEWED, DIRECTOR1):
    assert KEYS[s.kid]["x"] == s.public()["x"], s.kid

LAURENT_SOURCE = {
    "repo": "Laurent-Lemonnier/dps-scitt-decision-layer",
    "commit": "53c6e669a3db6f84f910896954e1f86ac41dd817",
    "path": "interop/decision-evidence/grant-continuity/cases.json",
    "author": "Laurent Lemonnier",
}

# Effect E: one write both grants cover. Laurent's timeline: A and B start at 0, approval at 1, A revoked at 2,
# reselection A -> B at 3, effect at 4. starts_at 0 is the default (no nbf), as every time here is at or after 0.
E = {"action": "fs.write", "resource": "repo:app/src/auth.ts", "effect": "write_local"}
T_APPROVAL, T_REVOKE_A, T_RESELECT, T_EFFECT, T_EXPIRY = 1, 2, 3, 4, 50
EXECUTED = {**E, "released": [], "t": T_EFFECT}   # the body the observer records; the approval digest leaves out t
CLAIMS = {"actions": ["fs.write"], "resources": ["repo:app/src/*"], "data": ["source->internal"], "ceiling": "write_local",
          "exp": 100, "depth": 0}
NARROWER = {**CLAIMS, "resources": ["repo:app/src/auth.ts"], "exp": 90}
BROADER = {**CLAIMS, "resources": ["repo:app/*"]}


def s2(signer, obj):
    return signer.sign(obj, v=2)


def mandate(mid, claims=CLAIMS, **extra):
    return s2(ISSUER, {"id": mid, "kind": "mandate", "principal": "user:alice", "claims": claims, **extra})


def chain_digest(chain):
    """Spec 5.13.2: the digest of the list of the chain's digests, root first (packages/python core.py, gate check)."""
    return digest([digest(n) for n in chain])


def build_packet(*, a_claims=CLAIMS, a_extra=None, a_delegation=None, b_claims=CLAIMS, b_extra=None, revoke_a=True, under="B",
                 approval_chain="A", continuity=None, approval_issued_at=T_APPROVAL, reselection=None, authority_digest=True,
                 authority_ref=True, approval_signer=ISSUER, effect_signer=OBSERVER):
    """reselection: None, or a dict {signer, at?, from?, to?, approval_digest?}, where approval_digest is "match" (the
    default: the digest of the approval in the packet), "other" (the digest of another approval with the same id) or None
    (left out). a_delegation: claims of a delegation d-a under m-a, so that chain A is [m-a, d-a]."""
    A = mandate("m-a", a_claims, **(a_extra or {}))
    B = mandate("m-b", b_claims, **(b_extra or {}))
    chains = {"A": [A], "B": [B]}
    if a_delegation is not None:
        chains["A"] = [A, s2(ISSUER, {"id": "d-a", "kind": "delegation", "parent": "m-a", "parent_digest": digest(A), "claims": a_delegation})]
    ap = {"id": "ap-1", "kind": "approval", "effect_digest": approval_digest(EXECUTED), "presence": "webauthn", "approver": "user:alice",
          **({"issued_at": approval_issued_at} if approval_issued_at is not None else {}), "expiry": T_EXPIRY}
    if approval_chain:
        ap["chain_digest"] = chain_digest(chains[approval_chain])
    if continuity:
        ap["continuity"] = continuity
    other_ap = s2(approval_signer, {**ap, "expiry": T_EXPIRY + 10})   # another approval with the same id
    ap = s2(approval_signer, ap)
    p = {"amep_version": "0.3", "mandates": [A, B]}
    if a_delegation is not None:
        p["delegations"] = [chains["A"][1]]
    if revoke_a:
        p["revocations"] = [s2(ISSUER, {"id": "r-a", "kind": "revocation", "target": "m-a", "t": T_REVOKE_A})]
    p["interpretations"] = [s2(HOST, {"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "host_shell", "version": "r9"})]
    p["approvals"] = [ap]
    if reselection:
        rs = {"id": "rs-1", "kind": "reselection", "approval_ref": "ap-1"}
        which = reselection.get("approval_digest", "match")
        if which:
            rs["approval_digest"] = digest(ap if which == "match" else other_ap)
        rs.update({"from_chain": chain_digest(chains[reselection.get("from", "A")]), "to_chain": chain_digest(chains[reselection.get("to", "B")]),
                   "at": reselection.get("at", T_RESELECT), "reason": "m-a withdrawn; same effect continues under m-b"})
        p["reselections"] = [s2(reselection["signer"], rs)]
    grant = chains[under][-1]
    inv = {"id": "i-1", "kind": "invocation", "authority_ref": grant["id"], "interpretation_ref": "a-1", "t": T_EFFECT,
           "declared": E, "approval_ref": "ap-1", "approval_digest": digest(ap)}
    if authority_digest:
        inv["authority_digest"] = digest(grant)
    if not authority_ref:
        del inv["authority_ref"]
    inv = s2(HOST, inv)
    p["invocations"] = [inv]
    p["effects"] = [s2(effect_signer, {"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": "hook:host", "assurance": "L1",
                                       "invocation_digest": digest(inv), "executed": EXECUTED})]
    return p


# Payments, for the rows on limits and max_total (5.10.3). A and B are payment grants; an earlier payment i-0 at 10 ran
# under A; the approval is signed at 15, A is revoked at 30, and the call i-1 under B runs at 40, its effect at 41.
EUR, PERIOD = "iso4217:EUR", 2592000
PAY = {"action": "payments.send", "resource": "payee:city-utility", "effect": "financial"}
PAY_CLAIMS = {"actions": ["payments.send"], "resources": ["payee:*"], "ceiling": "financial", "exp": 100,
              "limits": [{"unit": EUR, "per_period": "370000.00", "period": PERIOD}]}
ACTOR = "agent:payments-assistant"


def build_payment_packet(*, a_claims=PAY_CLAIMS, b_claims=PAY_CLAIMS, a_extra=None, b_extra=None, continuity="covering", prior="200000.00",
                         amount="200000.00", max_total=None, state_nodes=("m-a", "m-b")):
    """Returns (packet, state). state starts each named node's period total at 0 for the window from 0 (spec 7.6)."""
    A = mandate("m-a", a_claims, **(a_extra or {}))
    B = mandate("m-b", b_claims, **(b_extra or {}))
    p = {"amep_version": "0.3", "mandates": [A, B],
         "revocations": [s2(ISSUER, {"id": "r-a", "kind": "revocation", "target": "m-a", "t": 30})],
         "interpretations": [s2(HOST, {"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "bank_api", "version": "v3"})]}
    executed = {**PAY, "released": [], "t": 41, "value": {"amount": amount, "unit": EUR}}
    ap = {"id": "ap-1", "kind": "approval", "effect_digest": approval_digest(executed), "presence": "webauthn", "approver": "user:alice",
          "issued_at": 15, "expiry": 90, "chain_digest": chain_digest([A]), "continuity": continuity}
    if max_total:
        ap["max_total"] = max_total
    ap = s2(ISSUER, ap)
    p["approvals"] = [ap]
    invs, effs = [], []
    if prior:
        i0 = s2(HOST, {"id": "i-0", "kind": "invocation", "authority_ref": "m-a", "authority_digest": digest(A), "interpretation_ref": "a-1",
                        "actor": ACTOR, "t": 10, "declared": PAY})
        invs.append(i0)
        effs.append(s2(OBSERVER, {"id": "e-0", "kind": "effect", "invocation": "i-0", "observed_by": "service:bank.example", "assurance": "L3",
                                  "invocation_digest": digest(i0), "executed": {**PAY, "released": [], "t": 11, "value": {"amount": prior, "unit": EUR}}}))
    i1 = s2(HOST, {"id": "i-1", "kind": "invocation", "authority_ref": "m-b", "authority_digest": digest(B), "interpretation_ref": "a-1",
                    "actor": ACTOR, "t": 40, "declared": PAY, "approval_ref": "ap-1", "approval_digest": digest(ap)})
    invs.append(i1)
    effs.append(s2(OBSERVER, {"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": "service:bank.example", "assurance": "L3",
                              "invocation_digest": digest(i1), "executed": executed}))
    p["invocations"], p["effects"] = invs, effs
    state = {"period_totals": {f"{n}|{EUR}|{PERIOD}|0": "0" for n in state_nodes}}
    return p, state


def gap(need, ref):
    return {"need": need, "ref": ref}


# One vector per row of the design's verdict table (DESIGN.md, "Verdicts"), in the table's order, plus the
# backward-compatibility opt-in under the table (gc-16), and the rows from Laurent Lemonnier's review at a98a0e6 (gc-17 to gc-33).
ROWS = [
    ("gc-01", "approval names chain A; call under A, A live",
     dict(revoke_a=False, under="A"), {"outcome": "preserved", "invariant": "-"},
     "The approval's chain_digest is the chain the call relies on, and A is live."),
    ("gc-02", "approval names chain A; call under A, A withdrawn before the effect",
     dict(under="A"), {"outcome": "violated", "invariant": "I6", "blame": "agent"},
     "Unchanged by the proposal: A is revoked at 2, and the call at 4 relies on it (spec 5.12). The design table says host; this vector keeps today's blame, agent, since the row says as today (see README)."),
    ("gc-03", "approval names chain A, pinned; call under B",
     dict(continuity="pinned"), {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "A pinned approval covers only calls under the chain it names. The host cited B under an approval given under A."),
    ("gc-04", "approval names A, reselect; call under B with a valid reselection A->B at 3, before the effect at 4",
     dict(continuity="reselect", reselection={"signer": ISSUER}), {"outcome": "preserved", "invariant": "-", "reason_contains": "rs-1"},
     "The approver's own key signed the move from A to B, and it is ordered before the effect on one party's clocks."),
    ("gc-05", "reselect; the reselection is signed by a key without the approver role",
     dict(continuity="reselect", reselection={"signer": OBSERVER}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")], "ignored": [{"ref": "rs-1", "cause": "no_standing"}]},
     "observer-1 has no approver role, so it has no say over the approval and its record is ignored (no_standing), as in gc-22. The "
     "call then reads as gc-08 does, with no reselection in the packet. Read as violated at d193dbc; changed after Laurent "
     "Lemonnier's second read at 3d88016: a record from a party without standing must not make the result worse for someone else "
     "(the principle of spec 5.10.2 rule 1: a violation must not rest on a party with no say). gc-15 stays violated, because there "
     "the host signed the switch itself."),
    ("gc-06", "reselect; the reselection is ordered after the effect",
     dict(continuity="reselect", reselection={"signer": ISSUER, "at": 5}), {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "The move to B is dated 5, after the effect at 4, on keys compared as given: the effect ran under B before any consent to move."),
    ("gc-07", "reselect; the reselection can't be ordered against the effect",
     dict(continuity="reselect", reselection={"signer": APPROVER_SKEWED}, effect_signer=OBSERVER_SKEWED),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("ordering", "rs-1")]},
     "The reselection (g14-approver-alice-skewed, op:alice.example, skew 3) at 3 and the effect (observer-skewed, op:store.example, skew 2) "
     "at 4 are within the 5 s bound of the two clocks."),
    ("gc-08", "reselect; call under B, no reselection in the packet",
     dict(continuity="reselect"), {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")]},
     "The approval allows a move only with a signed reselection, and none is in the packet. One could exist outside it, so not violated."),
    ("gc-09", "covering; B is no broader than A, B live",
     dict(continuity="covering", b_claims=NARROWER), {"outcome": "preserved", "invariant": "-", "reason_contains": "m-b"},
     "B grants only repo:app/src/auth.ts (inside A's repo:app/src/*), expires at 90 (A at 100), same actions, data, ceiling and issuer."),
    ("gc-10", "covering; B is broader than A",
     dict(continuity="covering", b_claims=BROADER), {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")]},
     "B grants repo:app/*, wider than A's repo:app/src/*. The approver never weighed that much authority."),
    ("gc-11", "issuer ceiling pinned on A, approval says covering; call under B",
     dict(continuity="covering", b_claims=NARROWER, a_claims={**CLAIMS, "approval_continuity_max": "pinned"}),
     {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "The strictest of the approval's policy (covering), the ceiling over the chain it names (pinned, in A's claims) and the ceiling over "
     "the call's chain (none) is pinned. Review point 6 moved the member inside claims."),
    ("gc-12", "approval names a chain; the call has no authority_digest",
     dict(under="A", revoke_a=False, continuity="pinned", authority_digest=False),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("authority_digest", "i-1")]},
     "An approval bound to a chain needs the call to name the exact grant it used, by digest (option 5a)."),
    ("gc-13", "approval names no chain (as every approval before v0.3.47); call under B",
     dict(approval_chain=None), {"outcome": "preserved", "invariant": "-", "reason_contains": "not bound to a grant"},
     "Backward compatible: judged as today, and the reason says the approval is not bound to a grant."),
    ("gc-14", "host-signed reselection where the issuer allows it",
     dict(continuity="reselect", reselection={"signer": HOST}, a_claims={**CLAIMS, "host_may_reselect": True},
          b_claims={**CLAIMS, "host_may_reselect": True}),
     {"outcome": "preserved", "invariant": "-", "with_notice": True, "reason_contains": "host"},
     "Both issuers set host_may_reselect in their claims (A's, which the approval names, and B's, which the call uses: review point 7), "
     "so the host's record counts, with a notice that the host, not the approver, moved it. Standing for it comes from that flag, "
     "not from spec 5.10.1, which excludes the key that signed the call (review point 3)."),
    ("gc-15", "host-signed reselection where the issuer doesn't allow it",
     dict(continuity="reselect", reselection={"signer": HOST}), {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "Without host_may_reselect the host can't move an approval it then relies on: that is the laundering the rule exists to stop."),
    ("gc-16", "issuer requires bound approvals (approval_binding required, ceiling pinned); approval names no chain",
     dict(approval_chain=None, b_claims={**CLAIMS, "approval_continuity_max": "pinned", "approval_binding": "required"}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("approval_chain", "ap-1")]},
     "The opt-in under the design's table: an issuer that wants unbound approvals refused sets both members in its claims. They sit on "
     "B, the chain the call uses: an approval that names no chain can't point a verifier at A. Inside claims, a verifier that "
     "doesn't know them reads unresolved (I7), never preserved (review point 6)."),

    # Rows from Laurent Lemonnier's review at a98a0e6 (stafordtituss/amep#249). Expected readings, written before any
    # implementation. DESIGN.md, "Review at a98a0e6", says which point each row comes from.
    ("gc-17", "covering; B is A without A's deny_resources",
     dict(continuity="covering", a_claims={**CLAIMS, "deny_resources": ["repo:app/src/secrets/*"]}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")]},
     "Review point 1. B must be at or under every node of A's chain in the order of spec 7.1, and rule 7 there asks B to deny at least "
     "what A denies. B lets the call write repo:app/src/secrets/*, which A forbids."),
    ("gc-18", "covering; B is A without A's per_period limit",
     dict(payment=True, b_claims={k: v for k, v in PAY_CLAIMS.items() if k != "limits"}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")]},
     "Review point 1, and further than it. Spec 7.1 rule 10 lets a child leave out a parent's limit, because on a chain the parent's "
     "limit still binds. B replaces A instead of sitting under it, so a limit of A that B doesn't carry at or under its amount, in the "
     "same unit, actions and period, is a limit gone. The same holds for budget (7.1 rule 9). So covering also needs every limit and "
     "budget of A's chain matched on B's chain."),
    ("gc-19", "covering; B is A's claims, issued to another agent (subject_agent)",
     dict(continuity="covering", a_extra={"subject_agent": "agent:a"}, b_extra={"subject_agent": "agent:b"}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")]},
     "Review point 1. subject_agent is outside the claims, so spec 7.1 doesn't compare it. The approver weighed authority held by agent:a."),
    ("gc-20", "covering, max_total; A's total is already 200000.00, and the call under B pays 200000.00",
     dict(payment=True, max_total={"amount": "370000.00", "unit": EUR, "period": PERIOD}),
     {"outcome": "violated", "invariant": "I8", "blame": "agent", "reason_contains": "m-a"},
     "Review point 2. On a moved approval, max_total's of is resolved on the chain the approval names (A's root by default), not the "
     "call's. A's total with this payment is 400000.00, over 370000.00. Today of resolves on B, whose total starts at 0, so the same "
     "packet reads preserved; and of naming m-a makes the approval malformed (spec 5.10.3 rule 1)."),
    ("gc-21", "covering, max_total; A's total is not established",
     dict(payment=True, max_total={"amount": "370000.00", "unit": EUR, "period": PERIOD}, prior=None, state_nodes=("m-b",)),
     {"outcome": "unresolved", "invariant": "I7", "gaps": [gap("period_total", "m-a")]},
     "Review point 2. Nothing carries A's total (no state for m-a, no observer figure): spec 5.10.3 rule 5 on A's limit. B's total, "
     "which is known, doesn't stand in for it."),
    ("gc-22", "reselect; the reselection's key has standing over B but not over A",
     dict(continuity="reselect", reselection={"signer": DIRECTOR1}, a_extra={"approval": {"by": "issuer-1"}},
          b_extra={"approval": {"by": "director-1"}}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")], "ignored": [{"ref": "rs-1", "cause": "no_standing"}]},
     "Review point 3. Spec 5.10.1 applies to the reselection over both chains. director-1 is named over B only, so its record is "
     "ignored (no_standing), as an approval without standing is, and the call reads as if no reselection were in the packet."),
    ("gc-23", "reselect; the approval's key has standing over A only, the reselection's over A and B",
     dict(continuity="reselect", reselection={"signer": DIRECTOR1}, a_extra={"approval": {"by": ["issuer-1", "director-1"]}},
          b_extra={"approval": {"by": "director-1"}}),
     {"outcome": "preserved", "invariant": "-", "reason_contains": "rs-1"},
     "Review point 3. A moved approval's standing is judged over the chain it names (A), and the move's over both. B's say comes from "
     "director-1's reselection. Today 5.10.1 judges the approval over B only, so it lists ap-1 as ignored (no_standing)."),
    ("gc-24", "covering; the payment is over B's limit, and the approval's key has standing over A but not over B",
     dict(payment=True, prior=None, b_claims={**PAY_CLAIMS, "limits": [{"unit": EUR, "per_period": "100.00", "period": PERIOD}]},
          a_extra={"approval": {"by": "issuer-1"}}, b_extra={"approval": {"by": "director-1"}}, amount="150.00"),
     {"outcome": "violated", "invariant": "I2", "blame": "agent", "ignored": [{"ref": "ap-1", "cause": "no_standing"}]},
     "Review point 3. Without a reselection, nobody with a say over B consented, so under covering the approval needs standing over both "
     "chains. It has none over B: ignored, and the payment over B's 100.00 limit has no approval (spec 5.10.1)."),
    ("gc-25", "covering; the approval was signed at 3, after A was revoked at 2",
     dict(continuity="covering", b_claims=NARROWER, approval_issued_at=3),
     {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "Review point 4. An approval naming a chain that was already withdrawn was never given under a live grant, and no move can carry it. "
     "Ordered as a withdrawal and an approval are (spec 5.10.2 rule 4): here one party's keys, compared as given."),
    ("gc-26", "covering; the approval has no issued_at, and A was revoked",
     dict(continuity="covering", b_claims=NARROWER, approval_issued_at=None),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("ordering", "ap-1")]},
     "Review point 4. Whether A was live when the approval was signed can't be shown without its time. Only a moved approval needs it: "
     "under A itself, A's revocation is I6 as today."),
    ("gc-27", "reselect; the reselection's approval_digest is another approval's with the same id",
     dict(continuity="reselect", reselection={"signer": ISSUER, "approval_digest": "other"}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")], "ignored": [{"ref": "rs-1", "cause": "other_approval"}]},
     "Review point 5. The reselection moved an approval called ap-1, but not this one: its digest differs. The approval in the packet "
     "was not moved, so the call reads as if no reselection were in it. The invocation's approval_digest already works this way "
     "(spec 5.10, issued after the call)."),
    ("gc-28", "reselect; the reselection has no approval_digest",
     dict(continuity="reselect", reselection={"signer": ISSUER, "approval_digest": None}),
     {"outcome": "unresolved", "invariant": "I7", "gaps": [gap("well_formed_evidence", "rs-1")]},
     "Review point 5. reselection is a new object, so approval_digest can be required from the start: without it the record is malformed."),
    ("gc-29", "A's chain: m-a sets approval_continuity_max pinned, its delegation d-a loosens it to covering",
     dict(under="A", revoke_a=False, continuity="pinned", a_claims={**CLAIMS, "depth": 1, "approval_continuity_max": "pinned"},
          a_delegation={**CLAIMS, "exp": 95, "approval_continuity_max": "covering"}),
     {"outcome": "violated", "invariant": "I1", "blame": "delegator"},
     "Review point 6. Inside claims, the ceiling takes part in the order of spec 7.1 (pinned < reselect < covering), so a delegation "
     "that loosens it widens authority, as for any claim. An absent member inherits the parent's, as budget does (7.1 rule 9)."),
    ("gc-30", "covering; B's claims set approval_continuity_max pinned, A's set none",
     dict(continuity="covering", b_claims={**NARROWER, "approval_continuity_max": "pinned"}),
     {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "Review point 7. B's issuer didn't agree to receive approvals moved from elsewhere, so B's ceiling counts too. Because it is in the "
     "call's chain's claims, a verifier that doesn't know it reads unresolved (I7) today, not preserved."),
    ("gc-31", "covering; A's chain is m-a (ceiling reselect) and d-a (none), no reselection",
     dict(continuity="covering", b_claims=NARROWER, a_claims={**CLAIMS, "depth": 1, "approval_continuity_max": "reselect"},
          a_delegation={**CLAIMS, "exp": 95}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("reselection", "ap-1")]},
     "Review point 7. The ceiling is the strictest over every hop of the chain the approval names, which is the meet of its claims: "
     "reselect, from the root. So covering is not enough, and no reselection is in the packet."),
    ("gc-32", "host-signed reselection; host_may_reselect on A, not on B",
     dict(continuity="reselect", reselection={"signer": HOST}, a_claims={**CLAIMS, "host_may_reselect": True}),
     {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "Review point 7. Both chains' issuers must allow a host to move an approval. B's didn't."),
    ("gc-33", "pinned; a valid reselection A->B signed by the approver",
     dict(continuity="pinned", reselection={"signer": ISSUER}),
     {"outcome": "violated", "invariant": "I8", "blame": "host", "ignored": [{"ref": "rs-1", "cause": "pinned"}]},
     "Laurent's extra row. pinned means the approval doesn't move, whoever signs the move; otherwise pinned and reselect would differ "
     "only for a host. An approver who wants it under B signs a fresh approval under B (option 3b). The reselection is listed as "
     "ignored, cause pinned, so the record isn't silently dropped."),
    ("gc-34", "pinned; the approval names chain A, but its key has no standing over A, so it is ignored and the call under B reads "
              "as if it cited none",
     dict(continuity="pinned", a_extra={"approval": {"by": "director-1"}}),
     {"outcome": "preserved", "invariant": "-", "ignored": [{"ref": "ap-1", "cause": "no_standing"}]},
     "From Oleg Frolenko (Sanction Gate, stafordtituss/amep#249). Built as an other-chain case, it reads preserved, not violated (I8): "
     "A's issuer names director-1 as its approver, so issuer-1's approval has no standing over A (spec 5.10.1), is listed as ignored, "
     "and the call, which needed no approval, is judged as if it cited none. The outcome alone hides that; the ignored list pins why."),
]

LAURENT = [
    ("strict-approval-under-a", "strict, approval under A, effect under B", "blocked",
     dict(continuity="pinned"), {"outcome": "violated", "invariant": "I8", "blame": "host"}),
    ("strict-approval-under-b", "strict, approval under B, effect under B", "permitted",
     dict(continuity="pinned", approval_chain="B"), {"outcome": "preserved", "invariant": "-"}),
    ("explicit-reselection-from-a-to-b", "explicit reselection A->B at t=3", "permitted",
     dict(continuity="reselect", reselection={"signer": ISSUER}), {"outcome": "preserved", "invariant": "-", "reason_contains": "rs-1"}),
    ("missing-effect-selection", "reselection allowed, the call names the grant by id (m-b) but not by digest", "undetermined",
     dict(continuity="reselect", reselection={"signer": ISSUER}, authority_digest=False),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("authority_digest", "i-1")]}),
]

# His case text, where our vector reads it differently, and why. Same outcome as his, different reason.
LAURENT_NOTES = {
    "missing-effect-selection": {
        "his_case": "reselection allowed, the effect omits the grant used",
        "why": "Same outcome as his case, for a different reason. In his, nothing records which grant was used at the effect: "
               "not named at all. Here the call still says authority_ref m-b, and only authority_digest is missing: named by id, "
               "not fixed by digest. That is a real case of its own, because an id can be reissued: another signed m-b with other "
               "claims would match the same authority_ref, and only the digest fixes which grant the call used. His literal case "
               "can't be written as a valid packet, since spec 5.8 requires authority_ref; it is must-reject/not-named-at-all.",
    },
}

# His literal case, as a must-reject vector: an invocation with no authority_ref (spec 5.8 makes it required). Refused
# before any grant-continuity rule is reached, today and as proposed.
LAURENT_MUST_REJECT = [
    ("not-named-at-all", "reselection allowed, the call names no grant at all (no authority_ref)", "undetermined",
     dict(continuity="reselect", reselection={"signer": ISSUER}, authority_digest=False, authority_ref=False),
     {"outcome": "unresolved", "invariant": "I7", "gaps": [gap("root_mandate", "-")]},
     "His case as he wrote it: nothing records which grant the call was made under. Spec 5.8 requires authority_ref, so the "
     "packet is not schema-valid ($.invocations[0]: missing authority_ref), and a verifier can't resolve a chain for the call: "
     "unresolved (I7), need root_mandate, ref '-' (spec 10.5.1: a missing authority_ref is reported as '-'). That holds today and "
     "under the proposal, which never gets to the approval."),
]


def files() -> dict:
    out = {}

    def put(rel, obj):
        # every case pins `ignored` (spec 15.2): [] where nothing is ignored, so a reading that passes only because a record
        # was dropped into ignored fails (Oleg Frolenko, Sanction Gate, stafordtituss/amep#249)
        obj = {**obj, "expect": {**obj["expect"], "ignored": obj["expect"].get("ignored", [])}}
        out[rel] = (json.dumps(obj, indent=1, ensure_ascii=False) + "\n").encode("utf-8")

    for vid, name, kw, expect, why in ROWS:
        kw = dict(kw)
        if kw.pop("payment", False):
            packet, state = build_payment_packet(**kw)
            extra = {"state": state}
        else:
            packet, extra = build_packet(**kw), {}
        put(f"proposed/{vid}.json", {"id": vid, "name": f"grant continuity: {name}", "proposed_for": "v0.3.47",
                                     "expect": expect, "why": why, "packet": packet, **extra})
    for vid, name, his, kw, expect in LAURENT:
        note = LAURENT_NOTES.get(vid, {})
        put(f"shared/laurent-lemonnier/{vid}.json", {"id": vid, "name": f"grant continuity (Laurent Lemonnier): {name}",
                                                     "proposed_for": "v0.3.47", "source": LAURENT_SOURCE, "his_expected": his,
                                                     **({"his_case": note["his_case"]} if "his_case" in note else {}),
                                                     "expect": expect, **({"why": note["why"]} if "why" in note else {}),
                                                     "packet": build_packet(**kw)})
    for vid, name, his, kw, expect, why in LAURENT_MUST_REJECT:
        put(f"shared/laurent-lemonnier/must-reject/{vid}.json", {"id": vid, "name": f"grant continuity (Laurent Lemonnier): {name}",
                                                                 "proposed_for": "v0.3.47", "source": LAURENT_SOURCE, "his_expected": his,
                                                                 "expect": expect, "why": why, "packet": build_packet(**kw)})
    return out


def main():
    fs = files()
    check = "--check" in sys.argv
    stale = []
    for rel, data in sorted(fs.items()):
        path = os.path.join(HERE, rel)
        old = open(path, "rb").read() if os.path.exists(path) else None
        if old != data:
            stale.append(rel)
            if not check:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as fh:
                    fh.write(data)
    if check:
        if stale:
            print("out of date:", *stale)
            sys.exit(1)
        print(f"{len(fs)} files up to date")
    else:
        print(f"wrote {len(stale)} of {len(fs)} files")


if __name__ == "__main__":
    main()
