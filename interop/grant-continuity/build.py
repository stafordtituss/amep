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
for s in (ISSUER, HOST, OBSERVER, APPROVER_SKEWED, OBSERVER_SKEWED):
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


def build_packet(*, a_extra=None, b_claims=CLAIMS, revoke_a=True, under="B", approval_chain="A", continuity=None,
                 reselection=None, authority_digest=True, authority_ref=True, approval_signer=ISSUER, effect_signer=OBSERVER):
    """reselection: None, or a dict {signer, at, from, to}."""
    A = mandate("m-a", **(a_extra or {}))
    B = mandate("m-b", b_claims)
    chains = {"A": [A], "B": [B]}
    ap = {"id": "ap-1", "kind": "approval", "effect_digest": approval_digest(EXECUTED), "presence": "webauthn", "approver": "user:alice",
          "issued_at": T_APPROVAL, "expiry": T_EXPIRY}
    if approval_chain:
        ap["chain_digest"] = chain_digest(chains[approval_chain])
    if continuity:
        ap["continuity"] = continuity
    ap = s2(approval_signer, ap)
    p = {"amep_version": "0.3", "mandates": [A, B]}
    if revoke_a:
        p["revocations"] = [s2(ISSUER, {"id": "r-a", "kind": "revocation", "target": "m-a", "t": T_REVOKE_A})]
    p["interpretations"] = [s2(HOST, {"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "host_shell", "version": "r9"})]
    p["approvals"] = [ap]
    if reselection:
        rs = {"id": "rs-1", "kind": "reselection", "approval_ref": "ap-1", "from_chain": chain_digest(chains[reselection.get("from", "A")]),
              "to_chain": chain_digest(chains[reselection.get("to", "B")]), "at": reselection.get("at", T_RESELECT),
              "reason": "m-a withdrawn; same effect continues under m-b"}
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


def gap(need, ref):
    return {"need": need, "ref": ref}


# One vector per row of the design's verdict table (DESIGN.md, "Verdicts"), in the table's order, plus the
# backward-compatibility opt-in under the table (gc-16).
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
     dict(continuity="reselect", reselection={"signer": OBSERVER}), {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "observer-1 has no approver role, so the record is no consent to move, and the call under B has none."),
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
     dict(continuity="covering", b_claims=NARROWER, a_extra={"approval_continuity_max": "pinned"}),
     {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "The stricter of the approval's policy (covering) and the issuer's ceiling on the chain it names (pinned) is pinned."),
    ("gc-12", "approval names a chain; the call has no authority_digest",
     dict(under="A", revoke_a=False, continuity="pinned", authority_digest=False),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("authority_digest", "i-1")]},
     "An approval bound to a chain needs the call to name the exact grant it used, by digest (option 5a)."),
    ("gc-13", "approval names no chain (as every approval before v0.3.47); call under B",
     dict(approval_chain=None), {"outcome": "preserved", "invariant": "-", "reason_contains": "not bound to a grant"},
     "Backward compatible: judged as today, and the reason says the approval is not bound to a grant."),
    ("gc-14", "host-signed reselection where the issuer allows it",
     dict(continuity="reselect", reselection={"signer": HOST}, a_extra={"host_may_reselect": True}),
     {"outcome": "preserved", "invariant": "-", "with_notice": True, "reason_contains": "host"},
     "A's issuer set host_may_reselect, so the host's record counts, with a notice that the host, not the approver, moved it."),
    ("gc-15", "host-signed reselection where the issuer doesn't allow it",
     dict(continuity="reselect", reselection={"signer": HOST}), {"outcome": "violated", "invariant": "I8", "blame": "host"},
     "Without host_may_reselect the host can't move an approval it then relies on: that is the laundering the rule exists to stop."),
    ("gc-16", "issuer requires bound approvals (approval_binding required, ceiling pinned); approval names no chain",
     dict(approval_chain=None, a_extra={"approval_continuity_max": "pinned", "approval_binding": "required"}),
     {"outcome": "unresolved", "invariant": "I8", "gaps": [gap("approval_chain", "ap-1")]},
     "The opt-in under the design's table: an issuer that wants unbound approvals refused sets both members on its grant."),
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
        out[rel] = (json.dumps(obj, indent=1, ensure_ascii=False) + "\n").encode("utf-8")

    for vid, name, kw, expect, why in ROWS:
        put(f"proposed/{vid}.json", {"id": vid, "name": f"grant continuity: {name}", "proposed_for": "v0.3.47",
                                     "expect": expect, "why": why, "packet": build_packet(**kw)})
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
