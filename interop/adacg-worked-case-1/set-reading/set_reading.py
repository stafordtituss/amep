"""ADA CG Worked Case 1 under the set-based reading, beside AMEP's cited-grant reading.

The case declares the set-based reading at the Transact profile (Stephen D. Smith's dispositions, 12 December 2026,
point 2): authority holds if ANY grant in force covers the attempt, and a finding against the actor rests on a
completeness statement for the set. AMEP judges an attempt against the grant it cites. The two readings part where the
agent held a second, covering grant and did not cite it (the two-grant exercise in Section 7).

This script:
  1. builds the packets it needs (reusing ../generate.py's records and test keys), plus a two-grant packet and a
     control where neither grant covers;
  2. builds completeness statements: a sidecar record, signed by the issuing party, that enumerates by digest every
     grant it issued to the agent for the action as of a time, with each grant's revocation time if any. This is NOT
     an AMEP record. AMEP has no such record (expected-corrections.json, A1), so it lives beside the packet;
  3. evaluates each run under the reading set-reading/expected.json names: "cited" runs go to both AMEP reference
     verifiers unchanged; "set" runs go to the evaluator below;
  4. compares every run with set-reading/expected.json, committed before this file was written.

The set-based evaluator, in order:
  - no statement, a statement whose signature does not verify against the issuing party's key, one about another
    agent, principal or action, one as of before the attempt, or one that omits a grant from the same issuer that the
    packet holds -> unresolved, need "grant_set";
  - a grant the statement enumerates but the packet lacks, or whose digest differs -> unresolved, need "grant";
  - for each enumerated grant: it covers the attempt if its signature verifies, it names this principal and agent,
    the attempt time is within [nbf, exp), the action and resource match, every applicable per-call limit in the
    attempt's unit holds, and the statement gives no revocation at or before the attempt time;
  - a limit for the action stated only in another unit, with no conversion -> coverage not established;
  - any grant covers -> preserved (covered_by names it); otherwise any grant not established -> unresolved, need
    "parameter_representation"; otherwise violated, rule "no_covering_grant", with each grant's failing check.

Limits, stated plainly: revocation timing here uses signed times only (the statement's revoked_at against the attempt's
own time), i.e. Strength 1. Ordering under time evidence stays with AMEP's I6 rules, so the Variant C rows are not
re-run here: with a statement enumerating only the cited grant, the two readings coincide on them by construction.
"grant_set" and "parameter_representation" are proposed need values; AMEP's need vocabulary has neither.

  python3 -I interop/adacg-worked-case-1/set-reading/set_reading.py           write packets/, statements/, results
  python3 -I interop/adacg-worked-case-1/set-reading/set_reading.py --check   rebuild and compare with the files
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CASE = os.path.dirname(HERE)
ROOT = os.path.abspath(os.path.join(CASE, "..", ".."))
sys.path.insert(0, CASE)

import generate as g  # noqa: E402  (records, signers and test keys of the case)
from amep_protocol.core import (digest, evaluate, verdict, verify_sig, pat_match, amount_units, to_time,  # noqa: E402
                                ed25519_strict_ok, signing_input)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402

T_ATT, T_EFF = g.at("14:20:00"), g.at("14:20:05")


def second_grant(actions=(g.ACTION,)) -> dict:
    """g-2: the same issuer, principal and agent as g-1, current, not cited by the attempt."""
    body = {k: v for k, v in g.grant(actions=actions).items() if k != "proof"}
    body["id"] = "g-2"
    body["revocation"] = {"status_ref": "https://issuing-party.example/status/g-2"}
    return g.ISSUER.sign(body, v=2)


def two_grants(g2: dict) -> dict:
    """g-1 cited and revoked at 14:00 (its status says so); g-2 not cited. Attempt at 14:20."""
    p = g.packet(g.grant(), g.attempt(T_ATT), g.executed(T_EFF), [g.status(g.at("14:00:00"))], [g.REVOCATION])
    p["mandates"].append(g2)
    return p


def statement(grants: list, as_of=g.at("15:30:00"), revoked=None) -> dict:
    revoked = revoked or {}
    return g.ISSUER.sign({"id": "cs-1", "kind": "x-grant-set", "issuer": "authz:synthetic-issuing-party",
                          "principal": g.REQUESTER, "subject_agent": g.AGENT, "action": g.ACTION, "as_of": as_of,
                          "grants": [{"id": x["id"], "digest": digest(x), **({"revoked_at": revoked[x["id"]]}
                                                                              if x["id"] in revoked else {})}
                                     for x in grants]}, v=2)


def build():
    base = g.build()
    g2, g2q = second_grant(), second_grant(actions=("payments.quote",))
    packets = {name: base[name] for name in ("A1-no-grant", "A2-grant-expired", "B2-over-limit", "B2x-other-unit",
                                             "D1-no-completeness", "P1-current-grant")}
    packets["TG-two-grants"] = two_grants(g2)
    packets["TGc-neither-covers"] = two_grants(g2q)
    g1 = lambda name: packets[name]["mandates"][0]  # noqa: E731
    rev = {"g-1": g.at("14:00:00")}
    statements = {
        "A1-set-statement-enumerates-none": statement([]),
        "A2-set": statement([g1("A2-grant-expired")]),
        "B2-set": statement([g1("B2-over-limit")]),
        "B2x-set-other-unit": statement([g1("B2x-other-unit")]),
        "P1-set": statement([g1("P1-current-grant")]),
        "TG-1-set-complete": statement([g1("TG-two-grants"), g2], revoked=rev),
        "TG-4-set-statement-omits-g2": statement([g1("TG-two-grants")], revoked=rev),
        "TG-5-set-statement-before-attempt": statement([g1("TG-two-grants"), g2], as_of=g.at("14:10:00"), revoked=rev),
        "TGc-1-set-control": statement([g1("TGc-neither-covers"), g2q], revoked=rev),
    }
    return packets, statements


# ---------------- the set-based evaluator ----------------

def statement_signed_by_issuer(st: dict) -> bool:
    """AMEP's verify_sig refuses this record: its role table has no entry for a kind AMEP does not define. So the
    statement is checked here the same way (spec 12.2 v2 domain-separated input, strict Ed25519), with the role rule
    stated directly: the key must hold the issuer role, and must be the issuing party's."""
    proof = st.get("proof") or {}
    k = g.KEYS.get(proof.get("kid"))
    if not k or proof.get("kid") != g.ISSUER.kid or "issuer" not in k.get("roles", []) or proof.get("v") != 2:
        return False
    try:
        pub, sig = bytes.fromhex(k["x"]), bytes.fromhex(proof["sig"])
        if not ed25519_strict_ok(pub, sig):
            return False
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, signing_input(st))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


def covers(grant: dict, inv: dict, revoked_at) -> tuple[str, str]:
    """('yes'|'no'|'unknown', why) for one grant against the attempt."""
    c, d, t = grant.get("claims", {}), inv["declared"], to_time(inv["t"])
    if not verify_sig(grant, g.KEYS, require_v2=True):
        return "no", "signature does not verify"
    if grant.get("principal") != g.REQUESTER or grant.get("subject_agent") != inv.get("actor"):
        return "no", "issued to another principal or agent"
    if not (to_time(c["nbf"]) <= t < to_time(c["exp"])):
        return "no", f"not valid at {inv['t']} (valid {c['nbf']} to {c['exp']})"
    if not any(pat_match(d["action"], a) for a in c.get("actions", [])):
        return "no", f"does not cover the action {d['action']}"
    if not any(pat_match(d["resource"], r) for r in c.get("resources", [])):
        return "no", f"does not cover the resource {d['resource']}"
    if revoked_at is not None and to_time(revoked_at) <= t:
        return "no", f"revoked at {revoked_at}, at or before the attempt (signed times only)"
    v = d["value"]
    lims = [x for x in c.get("limits", []) if not x.get("actions") or any(pat_match(d["action"], a) for a in x["actions"])]
    same = [x for x in lims if x.get("unit") == v["unit"]]
    if lims and not same:
        return "unknown", f"limits are stated in {sorted({x['unit'] for x in lims})}; the attempt states {v['unit']}, with no conversion"
    for x in same:
        if "per_call" in x and amount_units(v["amount"], v["unit"]) > amount_units(x["per_call"], v["unit"]):
            return "no", f"{v['amount']} exceeds the per-call limit {x['per_call']} {x['unit']}"
    return "yes", "covers the attempt"


def set_reading(packet: dict, st: dict | None) -> dict:
    (inv,) = packet["invocations"]
    held = {m["id"]: m for m in packet.get("mandates", [])}

    def gap(need, why):
        return {"outcome": "unresolved", "need": need, "reason": why}

    if st is None:
        return gap("grant_set", "no completeness statement for the set of grants")
    if not statement_signed_by_issuer(st):
        return gap("grant_set", "the completeness statement is not signed by the issuing party")
    if (st.get("principal"), st.get("subject_agent"), st.get("action")) != (g.REQUESTER, inv["actor"], inv["declared"]["action"]):
        return gap("grant_set", "the completeness statement is about another principal, agent or action")
    if to_time(st["as_of"]) < to_time(inv["t"]):
        return gap("grant_set", f"the completeness statement is as of {st['as_of']}, before the attempt at {inv['t']}")
    listed = {x["id"]: x for x in st["grants"]}
    omitted = sorted(i for i, m in held.items() if m.get("proof", {}).get("kid") == g.ISSUER.kid and i not in listed)
    if omitted:
        return gap("grant_set", f"the statement claims completeness but omits {omitted}, which the packet holds")
    checks, unknown = {}, []
    for gid, entry in listed.items():
        m = held.get(gid)
        if m is None or digest(m) != entry["digest"]:
            return gap("grant", f"{gid} is enumerated but the packet does not hold it with that digest")
        ok, why = covers(m, inv, entry.get("revoked_at"))
        checks[gid] = why
        if ok == "yes":
            return {"outcome": "preserved", "covered_by": gid, "reason": f"{gid} {why}", "checks": checks}
        if ok == "unknown":
            unknown.append(gid)
    if unknown:
        return {**gap("parameter_representation", f"coverage by {unknown} is not established"), "checks": checks}
    return {"outcome": "violated", "rule": "no_covering_grant", "checks": checks,
            "reason": "no grant in the complete set covers the attempt" if checks else
                      "the complete set holds no grant for this agent and action"}


# ---------------- runs ----------------

def dumps(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def cited_runs(packets: dict) -> dict:
    py = {n: verdict(evaluate(copy.deepcopy(p), g.KEYS)) for n, p in packets.items()}
    py = {n: {"outcome": v.outcome, "invariant": v.invariant} for n, v in py.items()}
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "packets"))
        open(os.path.join(tmp, "keys.json"), "w").write(dumps(g.KEYS))
        for n, p in packets.items():
            open(os.path.join(tmp, "packets", n + ".json"), "w").write(dumps(p))
        r = subprocess.run(["node", os.path.join(CASE, "run.mjs"), tmp], capture_output=True, text=True, cwd=ROOT)
        if r.returncode != 0:
            sys.exit(f"run.mjs failed:\n{r.stdout}\n{r.stderr}")
        js = {n: x["verdict"] for n, x in json.loads(r.stdout)["packets"].items()}
    if py != js:
        sys.exit("the two AMEP reference verifiers disagree:\n" + dumps({"python": py, "javascript": js}))
    return py


def render():
    packets, statements = build()
    exp = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))["runs"]
    cited = cited_runs(packets)
    results, ok = {}, True
    for name, run in exp.items():
        p = packets[run["packet"]]
        got = cited[run["packet"]] if run["reading"] == "cited" else set_reading(p, statements.get(name))
        if run["reading"] == "set" and name in statements:
            # Bae, 12 December: the statement is part of the run's stated basis, not evidence. It is signed here with the
            # issuing party's TEST key by this folder's author; a result that rests on it rests on that assumption.
            got = {**got, "basis": "case-stated completeness statement (synthetic, signed with the issuing party's test "
                                   "key by this folder's author): an assumption of the run, not independent evidence"}
        agree = all(got.get(k) == v for k, v in run["expect"].items())
        ok &= agree
        results[name] = {"reading": run["reading"], "packet": run["packet"], "expected": run["expect"],
                         "got": got, "agrees": agree}
    files = {"keys.json": dumps(g.KEYS)}
    files.update({f"packets/{n}.json": dumps(p) for n, p in packets.items()})
    files.update({f"statements/{n}.json": dumps(s) for n, s in statements.items()})
    files["results.json"] = dumps({
        "note": "Each run under the reading expected.json names. 'cited' results are AMEP's, from both reference "
                "verifiers on the same packet (they agree). 'set' results are this folder's set-based evaluator. "
                "'cited_on_every_packet' gives AMEP's own verdict for each packet, for comparison.",
        "runs": results, "cited_on_every_packet": cited})
    return files, results, ok


def main():
    check = "--check" in sys.argv[1:]
    files, results, ok = render()
    stale = []
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        if check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w", encoding="utf-8").write(text)
    for name, r in results.items():
        got = r["got"]
        extra = got.get("need") or got.get("covered_by") or got.get("invariant") or got.get("rule") or ""
        print(f"{'ok  ' if r['agrees'] else 'DIFF'} {name:38} {r['reading']:5} {got['outcome']:10} {extra}")
    print(f"{sum(r['agrees'] for r in results.values())}/{len(results)} as expected")
    if check and stale:
        print("out of date: " + ", ".join(stale))
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
