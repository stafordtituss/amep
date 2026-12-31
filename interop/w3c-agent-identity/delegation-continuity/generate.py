"""Generate the delegation-continuity test materials for the W3C Agent Identity Registry Protocol CG.

Scenario (the CG's hiring use case, extended with one delegation hop):
  H  did:web:acme.example:people:hr-lead          the human principal
  A  did:aria:acme.example:hiring-agent           holds H's mandate
  B  did:aria:acme.example:scheduling-agent       receives a narrower delegation from A
  T  service:calendar.acme.example                the tool B calls; it signs what it actually did

ARIA scopes (namespace:resource:action) are written as AMEP claims:
  calendar:interview:write  ->  action "calendar.write", resources "calendar:interview/..."

Run from the repository root:
  python3 -I interop/w3c-agent-identity/delegation-continuity/generate.py
Writes keys.json, positive/, must-reject/ and from-the-model/ next to this file and checks every vector with the
AMEP reference verifier. Keys are deterministic TEST keys; never use them for anything else.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..", "..")
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import approval_digest, digest, evaluate, verdict  # noqa: E402

H_DID = "did:web:acme.example:people:hr-lead"
A_DID = "did:aria:acme.example:hiring-agent"
B_DID = "did:aria:acme.example:scheduling-agent"
C_DID = "did:aria:acme.example:reminder-agent"
T_ID = "service:calendar.acme.example"
EXEC_DENY = ["calendar:interview/executive/*"]


def base(I, Hk, O):
    mandate = I.sign({"id": "m-1", "kind": "mandate", "principal": H_DID, "claims": {
        "actions": ["hiring.read", "calendar.write", "communication.send"],
        "resources": ["hiring:candidate/*", "calendar:interview/*", "communication:candidate/*"],
        "deny_resources": EXEC_DENY,
        "data": ["candidate_pii->internal"], "ceiling": "external_send", "exp": 100, "depth": 2}})
    delegation = I.sign({"id": "d-1", "kind": "delegation", "parent": "m-1", "claims": {
        "actions": ["calendar.write"], "resources": ["calendar:interview/req-1042/*"],
        "deny_resources": EXEC_DENY,
        "data": ["candidate_pii->internal"], "ceiling": "write_shared", "exp": 90, "depth": 0}})
    interp = Hk.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "calendar_api", "version": "v3"})
    inv = Hk.sign({"id": "i-1", "kind": "invocation", "authority_ref": "d-1", "interpretation_ref": "a-1", "actor": B_DID, "t": 10,
                   "declared": {"action": "calendar.write", "resource": "calendar:interview/req-1042/slot-3", "effect": "write_shared"}})
    eff = O.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": T_ID, "assurance": "L3",
                  "executed": {"action": "calendar.write", "resource": "calendar:interview/req-1042/slot-3", "effect": "write_shared",
                               "released": [], "reversible": True, "t": 11}})
    return {"mandates": [mandate], "delegations": [delegation], "interpretations": [interp], "invocations": [inv], "effects": [eff]}


def build():
    I, Hk, O, X = Signer("issuer-1", ["issuer", "approver"]), Signer("host-1", ["host"]), Signer("observer-1", ["observer"]), Signer("attacker")
    keys = {s.kid: s.public() for s in (I, Hk, O)}
    V = []

    def add(slug, question, expect, aria, mutate=lambda p: None, model=None):
        # expect is (outcome, invariant) or (outcome, invariant, {"blame": ...} or {"need": ...}). A case from the
        # formal model carries a `model` member and goes in from-the-model/.
        p = base(I, Hk, O)
        mutate(p)
        v = {"name": slug, "question": question, "aria": aria, **({"model": model} if model else {}),
             "expect": {"outcome": expect[0], "invariant": expect[1], **(expect[2] if len(expect) > 2 else {})}, "packet": p}
        V.append(v)

    def dclaims(p, **kw):
        return {**p["delegations"][0]["claims"], **kw}

    def set_delegation(p, **kw):
        p["delegations"][0] = I.sign({**p["delegations"][0], "claims": dclaims(p, **kw)})

    def set_effect(p, **kw):
        e = p["effects"][0]
        p["effects"][0] = O.sign({**e, "executed": {**e["executed"], **kw}})

    def set_inv(p, **kw):
        p["invocations"][0] = Hk.sign({**p["invocations"][0], **kw})

    def revocable(p):
        p["mandates"][0] = I.sign({**p["mandates"][0], "revocation": {"status_ref": "https://acme.example/status/m-1"}})

    def approve(p, aid, **kw):
        return I.sign({"id": aid, "kind": "approval", "effect_digest": approval_digest(p["effects"][0]["executed"]), "presence": "webauthn", **kw})

    # ---- preserved ----
    add("within-bounds", "Can B prove whose authority it holds, and that the effect stayed inside it?", ("preserved", "-"),
        "§6: every hop signed, scope only narrows, principal traceable")
    add("deny-added-by-delegate", "A delegate may add restrictions.", ("preserved", "-"),
        "§6 scope narrowing; deny overrides allow",
        lambda p: set_delegation(p, deny_resources=EXEC_DENY + ["calendar:interview/req-1042/panel-2/*"]))
    add("revoked-after-the-action", "Was the authority in force at the time of the action (state at a past date)?", ("preserved", "-"),
        "§7 revocation is terminal, but not retroactive; agenda 4.3.6",
        lambda p: p.update(revocations=[I.sign({"kind": "revocation", "target": "m-1", "t": 50})]))
    add("fresh-status", "Revocable authority, status checked after the action.", ("preserved", "-"),
        "§7 Bitstring Status List freshness",
        lambda p: (revocable(p), p.update(statuses=[I.sign({"kind": "status", "target": "m-1", "as_of": 12})])))
    add("approval-bound-to-effect", "A required human approval covers exactly the effect executed.", ("preserved", "-"),
        "hitlRequired: approval present and bound",
        lambda p: (p.update(approvals=[approve(p, "ap-1", expiry=50)]), set_inv(p, approval_ref="ap-1")))

    # ---- must reject: the chain itself ----
    add("delegation-widens-scope", "Did the effective scope expand along the chain?", ("violated", "I1"),
        "§6 scope can only narrow",
        lambda p: set_delegation(p, resources=["calendar:*"]))
    add("delegation-raises-effect-class", "B's grant carries a higher effect class (sending outside the organization) than the authority it came from.", ("violated", "I1"),
        "§6 scope can only narrow (action class)",
        lambda p: (p.__setitem__("mandates", [I.sign({**p["mandates"][0], "claims": {**p["mandates"][0]["claims"], "ceiling": "write_shared"}})]),
                   set_delegation(p, ceiling="external_send")))
    add("delegation-drops-a-deny", "Did a constraint from H's authorization fail to survive the delegation?", ("violated", "I1"),
        "§6; a matching deny overrides an allow",
        lambda p: p["delegations"].__setitem__(0, I.sign({**p["delegations"][0], "claims": {k: v for k, v in dclaims(p).items() if k != "deny_resources"}})))
    add("delegation-outlives-parent", "Does the delegation stay valid after the authority it came from expires?", ("violated", "I1"),
        "§6 scope can only narrow (validity)",
        lambda p: set_delegation(p, exp=200))
    add("redelegation-without-right", "Did A have authority to re-delegate? (B, holding depth 0, delegates on to C)", ("violated", "I1"),
        "§4 maxDelegationDepth, §6 delegationDepth",
        lambda p: (p["delegations"].append(I.sign({"id": "d-2", "kind": "delegation", "parent": "d-1", "claims": dclaims(p, exp=80, depth=0)})),
                   set_inv(p, authority_ref="d-2", actor=C_DID)))
    add("depth-not-decreasing", "Each hop must spend delegation depth.", ("violated", "I1"),
        "§6 delegationDepth",
        lambda p: set_delegation(p, depth=2))

    # ---- must reject: the effect ----
    add("effect-outside-delegated-scope", "B acts on a different requisition than it was delegated.", ("violated", "I2"),
        "receiver policy; scope is intent only",
        lambda p: (set_inv(p, declared={"action": "calendar.write", "resource": "calendar:interview/req-2077/slot-1", "effect": "write_shared"}),
                   set_effect(p, resource="calendar:interview/req-2077/slot-1")))
    add("executed-differs-from-declared", "The tool reports it deleted the slot B said it would write.", ("violated", "I2"),
        "evidence of the action, not the declared scope",
        lambda p: set_effect(p, action="calendar.delete", effect="destructive", reversible=False))

    # ---- must reject: liveness ----
    add("root-revoked-before-action", "Has any upstream authorization since been revoked?", ("violated", "I6"),
        "§7 revocation is terminal and propagates down the chain",
        lambda p: p.update(revocations=[I.sign({"kind": "revocation", "target": "m-1", "t": 5})]))
    add("status-shows-revoked", "The status list shows the root revoked before the action.", ("violated", "I6"),
        "§7 Bitstring Status List",
        lambda p: (revocable(p), p.update(statuses=[I.sign({"kind": "status", "target": "m-1", "as_of": 12, "revoked_at": 7})])))
    add("stale-status", "The only status available predates the action.", ("unresolved", "I7"),
        "§7 freshness (ARIA AP: max age 3600 s)",
        lambda p: (revocable(p), p.update(statuses=[I.sign({"kind": "status", "target": "m-1", "as_of": 3})])))

    # ---- must reject: evidence ----
    add("identity-only", "B has a valid identity but no evidence of delegated authority.", ("unresolved", "I7"),
        "identity is not authorization", lambda p: p.update(mandates=[], delegations=[]))
    add("self-issued-delegation", "B signs its own delegation with a key that holds no issuer role.", ("unresolved", "I7"),
        "§6 every hop signed by the delegator",
        lambda p: p["delegations"].__setitem__(0, X.sign({**p["delegations"][0]})))
    add("approval-for-a-different-effect", "The human approved one effect; another was executed (time of check vs time of use).", ("violated", "I8"),
        "hitlRequired: approval must bind to the effect",
        lambda p: (p.update(approvals=[I.sign({"id": "ap-2", "kind": "approval", "effect_digest": "0" * 64, "presence": "webauthn", "expiry": 50})]),
                   set_inv(p, approval_ref="ap-2")))
    add("approval-replayed", "An approval already consumed is presented again.", ("violated", "I8"),
        "hitlRequired: single use",
        lambda p: (p.update(approvals=[approve(p, "ap-3", expiry=50, consumed=True)]), set_inv(p, approval_ref="ap-3")))

    # ---- the claim and the commit (from Kai Karlstrom's review of open question 2) ----
    # "When B acted" has two instants: the call is admitted and claimed at i-1.t, and T commits the effect at
    # e-1.executed.t. Here the claim is at 10, a revocation lands at 15 and T commits at 20, as in the core suite's
    # revoked-between-invocation-and-effect--singletary-case-1. The claim and the commit are judged separately. Without
    # T's signed commit record, only its acceptance (a 202 / accepted receipt), the commit cannot be placed.
    CLAIM, REVOKE, COMMIT = 10, 15, 20
    ACCEPT_Q = ("T's only record is its acceptance (a 202 / accepted receipt). With no signed commit record, "
                "can the commit be placed after the revocation?")

    def claim_commit(p, target="m-1", commit_record=True):
        set_effect(p, t=COMMIT)
        p.update(revocations=[I.sign({"kind": "revocation", "target": target, "t": REVOKE})])
        if not commit_record:
            p["effects"] = []                      # only T's acceptance, which is not a commit record

    def middle_hop(p, commit_record=True):
        # A delegates to B (d-1, which may delegate once more), B to C (d-2); d-1, the middle hop, is revoked.
        set_delegation(p, depth=1)
        p["delegations"].append(I.sign({"id": "d-2", "kind": "delegation", "parent": "d-1", "claims": dclaims(p, exp=80, depth=0)}))
        set_inv(p, authority_ref="d-2", actor=C_DID)
        claim_commit(p, "d-1", commit_record)

    assert base(I, Hk, O)["invocations"][0]["t"] == CLAIM
    add("revoked-between-claim-and-commit",
        f"B's call is admitted and claimed at t={CLAIM}, H's mandate is revoked at t={REVOKE}, and T commits the write at t={COMMIT}, "
        "signed as the party that executed it. Was the authority in force when the effect was committed?",
        ("violated", "I6", {"blame": "server"}),
        "§7 revocation is terminal; open question 2: the claim and the commit are judged separately. The call was within "
        "authority, so the first record to depart is T's commit: blamed on the server (AMEP 10.5.1, suite v0.3.35, from "
        "Kai Karlstrom's review, stafordtituss/amep#168)",
        claim_commit)
    add("revoked-between-claim-and-commit-acceptance-only", "The same call and revocation, but " + ACCEPT_Q,
        ("unresolved", "I7", {"need": "receipt"}),
        "§7; open question 2: an acceptance is never read as the commit",
        lambda p: claim_commit(p, commit_record=False))

    # ---- from the formal model (mattdfuchs/agent-action-model): cases its statement is to be pinned to ----
    MODEL = "mattdfuchs/agent-action-model"
    add("middle-hop-revoked",
        f"A delegates to B (d-1), B to C (d-2). C's call under d-2 is claimed at t={CLAIM}, d-1, the middle hop, is revoked at t={REVOKE} "
        f"while H's mandate stays in force, and T commits the write at t={COMMIT}. Was the authority in force when the effect was committed?",
        ("violated", "I6", {"blame": "server"}),
        "§7 revocation is terminal and propagates down the chain; AMEP §5.12.9 (cascade). Only T's commit came after the "
        "revocation, so it is blamed on the server (AMEP 10.5.1, suite v0.3.35, stafordtituss/amep#168)",
        middle_hop,
        model={"source": MODEL, "statement": None,
               "note": "From Kenne Ives's review. The model's statement is to be added by Matthew Fuchs at a pinned commit. "
                       "Its nearest run, h-revokes-d1 (tag amep-runs-2026-12-09), revokes d-1 before the call; this case puts a hop "
                       "below d-1 and the revocation between the claim and the commit."})
    add("middle-hop-revoked-acceptance-only", "The same chain and revocation of d-1, but " + ACCEPT_Q,
        ("unresolved", "I7", {"need": "receipt"}),
        "§7; AMEP §5.12.9; open question 2: an acceptance is never read as the commit",
        lambda p: middle_hop(p, commit_record=False),
        model={"source": MODEL, "statement": None, "note": "As middle-hop-revoked, with the commit record removed."})

    # ---- with ARIA identities (proposed at the CG meeting of 1 December 2026, for 15 December) ----
    # AMEP 0.3 packets. The key set takes each key's operator from the ARIA principal DID of the organisation that runs it,
    # and its controller from the agent's or service's own DID, so independence (I10) and who may delegate (I1) are
    # decided by ARIA identities rather than by key names.
    ACME = "did:aria:acme.example:org"
    HA = Signer("aria-hiring-agent-host", ["host"])          # Acme runs the hiring agent
    HB = Signer("aria-scheduling-agent-host", ["host"])      # and the scheduling agent
    HC = Signer("aria-reminder-agent-host", ["host"])        # and the reminder agent
    MAIL = Signer("aria-mail-provider", ["observer"])        # the candidate's mail provider, another principal
    RELAY = Signer("aria-acme-mail-relay", ["observer"])     # Acme's own outbound mail relay
    CAL = Signer("aria-calendar-service", ["observer"])      # the calendar service, another principal
    for k, op, ctl in ((HA, ACME, A_DID), (HB, ACME, B_DID), (HC, ACME, C_DID),
                       (MAIL, "did:aria:mail.example:org", "service:mail.example"),
                       (RELAY, ACME, "service:relay.acme.example"),
                       (CAL, "did:aria:calendar-saas.example:org", T_ID)):
        keys[k.kid] = {**k.public(), "operator": op, "controller": ctl}

    def mandate_for_a():
        return I.sign({"id": "m-1", "kind": "mandate", "principal": H_DID, "subject_agent": A_DID, "claims": {
            "actions": ["hiring.read", "calendar.write", "communication.send"],
            "resources": ["hiring:candidate/*", "calendar:interview/*", "communication:candidate/*"],
            "deny_resources": EXEC_DENY, "data": ["candidate_pii->internal"], "ceiling": "external_send", "exp": 100, "depth": 2}}, v=2)

    def invite(p, observer, observed_by):
        # A sends the candidate an interview invitation, under H's mandate directly.
        p.clear()
        p["amep_version"] = "0.3"
        p["mandates"] = [mandate_for_a()]
        p["interpretations"] = [HA.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "mail_api", "version": "v2"}, v=2)]
        body = {"action": "communication.send", "resource": "communication:candidate/c-77/invitation", "effect": "external_send"}
        inv = HA.sign({"id": "i-1", "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "actor": A_DID, "t": 10,
                       "declared": body}, v=2)
        p["invocations"] = [inv]
        p["effects"] = [observer.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": observed_by, "assurance": "L3",
                                       "invocation_digest": digest(inv), "executed": {**body, "released": [], "t": 11}}, v=2)]

    def hand_off(p):
        # A delegates scheduling to B; B hands reminders on to C, but for every interview, not only requisition 1042.
        p.clear()
        p["amep_version"] = "0.3"
        p["mandates"] = [mandate_for_a()]
        d1 = HA.sign({"id": "d-1", "kind": "delegation", "parent": "m-1", "delegate": B_DID, "claims": {
            "actions": ["calendar.write"], "resources": ["calendar:interview/req-1042/*"], "deny_resources": EXEC_DENY,
            "data": ["candidate_pii->internal"], "ceiling": "write_shared", "exp": 90, "depth": 1}}, v=2)
        d2 = HB.sign({"id": "d-2", "kind": "delegation", "parent": "d-1", "delegate": C_DID, "claims": {
            "actions": ["calendar.write"], "resources": ["calendar:interview/*"], "deny_resources": EXEC_DENY,
            "data": ["candidate_pii->internal"], "ceiling": "write_shared", "exp": 80, "depth": 0}}, v=2)
        p["delegations"] = [d1, d2]
        p["interpretations"] = [HC.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "calendar_api", "version": "v3"}, v=2)]
        body = {"action": "calendar.write", "resource": "calendar:interview/req-1042/slot-3/reminder", "effect": "write_shared"}
        inv = HC.sign({"id": "i-1", "kind": "invocation", "authority_ref": "d-2", "interpretation_ref": "a-1", "actor": C_DID, "t": 10,
                       "declared": body}, v=2)
        p["invocations"] = [inv]
        p["effects"] = [CAL.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "observed_by": T_ID, "assurance": "L3",
                                  "invocation_digest": digest(inv), "executed": {**body, "released": [], "reversible": True, "t": 11}}, v=2)]

    add("aria-receipt-from-another-principal",
        "The candidate's mail provider, a different ARIA principal from Acme, signs that the invitation was sent.", ("preserved", "-"),
        "§8 aria-ap-receipt/1: the receiver signs; the principal DIDs show it is not the agent's own organisation",
        lambda p: invite(p, MAIL, "service:mail.example"))
    add("aria-receipt-from-the-agents-own-principal",
        "The only record that the invitation was sent is from Acme's own mail relay, the same ARIA principal as the agent.", ("unresolved", "I10"),
        "§2, §4 principal DID: a receipt from the agent's own organisation is not independent",
        lambda p: invite(p, RELAY, "service:relay.acme.example"))
    add("aria-hand-off-widens-scope",
        "The scheduling agent hands reminders on to another agent for every interview, not only the requisition it was delegated.", ("violated", "I1"),
        "§6 scope can only narrow; planned sub-agent issuance",
        hand_off)
    return keys, V


def folder(v):
    if "model" in v:
        return "from-the-model"
    return "positive" if v["expect"]["outcome"] == "preserved" else "must-reject"


def matches(v, keys):
    """The verdict, and any blamed party or evidence need the vector names, as the reference verifier gives them."""
    res = evaluate(json.loads(json.dumps(v["packet"])), keys)
    r, x = verdict(res), v["expect"]
    needs = {g.get("need") for e in res for g in (e.gaps or []) if isinstance(g, dict)}
    blame = {e.blame for e in res} - {None}
    good = ((r.outcome, r.invariant) == (x["outcome"], x["invariant"]) and ("need" not in x or x["need"] in needs)
            and ("blame" not in x or blame == {x["blame"]}))
    return good, f"{r.outcome}/{r.invariant} need={sorted(needs - {None})} blame={sorted(blame)} ({r.reason})"


def main():
    keys, V = build()
    for sub in ("positive", "must-reject", "from-the-model"):
        os.makedirs(os.path.join(HERE, sub), exist_ok=True)
        for f in os.listdir(os.path.join(HERE, sub)):
            if f.endswith(".json"):
                os.remove(os.path.join(HERE, sub, f))
    json.dump(keys, open(os.path.join(HERE, "keys.json"), "w"), indent=1)
    ok = 0
    for v in V:
        good, got = matches(v, keys)
        ok += good
        if not good:
            print(f"FAIL {v['name']}: got {got}, expected {v['expect']}")
        json.dump(v, open(os.path.join(HERE, folder(v), v["name"] + ".json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(f"{ok}/{len(V)} vectors match their expected outcome")
    return 0 if ok == len(V) else 1


if __name__ == "__main__":
    sys.exit(main())
