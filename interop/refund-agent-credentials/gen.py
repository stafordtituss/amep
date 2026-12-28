"""Credential-bound effects: an unreported refund (spec 10.4 and 12.4.2, v0.3.61). From Isabella Butera's refund-agent case.

A watch-only checker reads the payment backend after an AI agent issues refunds, and signs a receipt for each refund it
finds, naming the backend credential the backend says performed it (`performed_with`, the SHA-256 of the key's id, never
the key). The key set registers which credential belongs to whom. This builds the packets and key set in this folder,
runs both reference packages on them, and checks them against expected.json, which was committed before any of this.

Every record is synthetic: the charges, refunds, request ids and key ids are made up, and the backend is Stripe-shaped
only. The signing keys are the suite's deterministic test keys.

  python -I interop/refund-agent-credentials/gen.py           write packets/, keys.json and results.json, then check
  python -I interop/refund-agent-credentials/gen.py --check   check that the files are current and match expected.json
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import approval_digest, digest, evaluate, verdict  # noqa: E402

T = 1798761600   # 2027-01-01T00:00:00Z
SHOP, CHECKER, EGRESS = "op:shop.example", "op:checker.example", "op:egress.example"
AGENT, PERSON = "agent:refund-bot", "person:ops-lead"
API = "api.payments.example"


def fp(key_id: str) -> str:
    """A credential's fingerprint: the SHA-256 of its key id, never of the secret."""
    return hashlib.sha256(key_id.encode()).hexdigest()


KEY_AGENT, KEY_OLD, KEY_DASH, KEY_SHARED, KEY_UNKNOWN = (
    "key_SYNTHETIC_agent_refunds_2", "key_SYNTHETIC_agent_refunds_1", "key_SYNTHETIC_dashboard_ops", "key_SYNTHETIC_shared_support",
    "key_SYNTHETIC_not_in_key_set")
ISS, HOST = Signer("rac-shop-issuer", ["issuer"]), Signer("rac-agent-host", ["host"])
CHK, OWN = Signer("rac-checker", ["observer"]), Signer("rac-shop-observer", ["observer"])
EG, OWN_EG = Signer("rac-egress", ["observer"]), Signer("rac-shop-egress", ["observer"])


def keyset() -> dict:
    ks = {}
    for s, op in ((ISS, SHOP), (HOST, SHOP), (CHK, CHECKER), (OWN, SHOP), (EG, EGRESS), (OWN_EG, SHOP)):
        ks[s.kid] = {**s.public(), "operator": op, "clock_skew": 1}

    def cred(kid, key_id, controller, **validity):
        ks[kid] = {"kid": kid, "credential": {"fingerprint": fp(key_id), "service": API}, "controller": controller, "operator": SHOP, **validity}
    cred("cred:agent-refunds", KEY_AGENT, AGENT, nbf=T - 86400, exp=T + 86400 * 90)
    cred("cred:agent-refunds-old", KEY_OLD, AGENT, nbf=T - 86400 * 90, exp=T - 86400)   # rotated out the day before
    cred("cred:dashboard-ops", KEY_DASH, PERSON)
    cred("cred:support-agent", KEY_SHARED, AGENT)
    cred("cred:support-person", KEY_SHARED, PERSON)   # the same key, given to a person too
    return ks


def refund(n: int, t: int, key_id: str, source: str = "api", amount: str = "25.00") -> tuple[dict, dict]:
    """The executed body, and the backend's own record of the refund (Stripe-shaped, synthetic)."""
    body = {"action": "payments.refund", "resource": f"payments:charge/ch_SYNTHETIC_{n:04d}", "effect": "financial",
            "audience": API, "value": {"amount": amount, "unit": "iso4217:USD"}, "t": t}
    backend = {"object": "refund", "id": f"re_SYNTHETIC_{n:04d}", "charge": f"ch_SYNTHETIC_{n:04d}", "amount": int(amount.replace(".", "")),
               "currency": "usd", "status": "succeeded", "created": t,
               "request": {"id": f"req_SYNTHETIC_{n:04d}", "source": source, "key_id": key_id}}
    return body, backend


def receipt(eid, inv, body, backend, key_id, signer=CHK, v=2):
    return signer.sign({"id": eid, "kind": "effect", "invocation": inv, "observed_by": "checker:payments-watch" if signer is CHK else "shop:refund-log",
                        "assurance": "L3", "executed": body, "backend_receipt": backend, "performed_with": fp(key_id)}, v=v)


def leaf(call, effect) -> bytes:
    return hashlib.sha256(b"\x00" + digest({"call": call, "effect": effect}).encode()).digest()


def packet(case: str) -> dict:
    v = 1 if case == "r12" else 2
    p = {} if v == 1 else {"amep_version": "0.3"}
    p["mandates"] = [ISS.sign({"id": "m-1", "kind": "mandate", "principal": "org:shop", "subject_agent": AGENT,
                               "claims": {"actions": ["payments.refund"], "resources": ["payments:charge/*"], "ceiling": "financial", "exp": T + 86400}}, v=v)]
    p["interpretations"] = [HOST.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "payments_mcp", "version": "r3"}, v=v)]
    inv = HOST.sign({"id": "i-1", "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "actor": AGENT, "t": T + 600,
                     "declared": {"action": "payments.refund", "resource": "payments:charge/ch_SYNTHETIC_0001", "effect": "financial"}}, v=v)
    claimed, claimed_backend = refund(1, T + 601, KEY_AGENT)
    effects = [receipt("e-1", "i-1", claimed, claimed_backend, KEY_AGENT, v=v)]
    key_id, source, signer = {"r02": (KEY_DASH, "dashboard", CHK), "r03": (KEY_DASH, "dashboard", CHK), "r04": (KEY_UNKNOWN, "api", CHK),
                              "r05": (KEY_OLD, "api", CHK), "r06": (KEY_SHARED, "api", CHK), "r07": (KEY_AGENT, "api", OWN)}.get(case, (KEY_AGENT, "api", CHK))
    body, backend = refund(2, T + 1800, key_id, source)
    # the checker found the refund in the backend, not in any call: it names what the backend's request log shows
    orphan = receipt("e-2", f"unreported:{backend['id']}", body, backend, key_id, signer=signer, v=v)
    if case == "r08":
        orphan["executed"] = {**orphan["executed"], "value": {"amount": "2.50", "unit": "iso4217:USD"}}
    if case == "r03":
        p.update(effects=[orphan])
        return p
    p["invocations"], p["effects"] = [inv], effects + [orphan]
    if case in ("r09", "r10", "r11"):
        # an egress proxy on the agent's path to the payment API seals the hour's outbound requests (spec 5.16.1)
        seal = OWN_EG if case == "r11" else EG
        call = digest(inv)
        leaves = [leaf(call, approval_digest(claimed))] + ([leaf("c" * 64, "d" * 64)] if case == "r10" else [])
        root = leaves[0] if len(leaves) == 1 else hashlib.sha256(b"\x01" + leaves[0] + leaves[1]).digest()
        p["segments"] = [seal.sign({"id": "g-1", "kind": "segment", "observed_by": "proxy:egress", "vantage": "egress", "covers": [API], "seq": 0,
                                    "from": T, "to": T + 3600, "count": len(leaves), "unbound": 0, "root": root.hex(), "t": T + 3601}, v=v)]
        p["closures"] = [seal.sign({"id": "z-1", "kind": "closure", "invocation": "i-1", "invocation_digest": call, "observed_by": "proxy:egress",
                                    "vantage": "egress", "covers": [API], "effects": [claimed], "t": T + 3601, "segment": "g-1",
                                    "sealed": [{"index": 0, "path": [x.hex() for x in leaves[1:]]}]}, v=v)]
    return p


def summary(res) -> dict:
    def one(r):
        get = (lambda m: getattr(r, m, None)) if not isinstance(r, dict) else r.get
        return {"id": get("invocation") if not isinstance(r, dict) else r["id"], "outcome": get("outcome"), "invariant": get("invariant"),
                "blame": get("blame"), "gaps": get("gaps") or [], "credential_use": get("credential_use")}
    rs = [one(r) for r in res]
    v = next((r for o in ("violated", "unresolved") for r in rs if r["outcome"] == o), rs[0] if rs else None)
    return {"verdict": {k: x for k, x in v.items() if k in ("outcome", "invariant", "blame", "gaps")}, "results": rs}


def meets(row, want) -> bool:
    v, e = row["verdict"], next((r for r in row["results"] if r["id"] == "e-2"), None)
    wv, we = want["verdict"], want["effect"]
    if (v["outcome"], v["invariant"], v["blame"]) != (wv["outcome"], wv["invariant"], wv["blame"]):
        return False
    if "need" in wv and not any(g["need"] == wv["need"] for g in v["gaps"]):
        return False
    if e is None or (e["outcome"], e["invariant"], e["blame"]) != (we["outcome"], we["invariant"], we["blame"]):
        return False
    if [{k: g[k] for k in ("need", "cause") if k in g} for g in e["gaps"]] != we["gaps"]:
        return False
    cu = e["credential_use"]
    if (cu or {}).get("held_by") != we.get("held_by") or bool((cu or {}).get("segment")) != bool(we.get("segment")):
        return False
    return True


def main() -> int:
    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    cases = [c["id"] for c in expected["cases"]]
    keys = keyset()
    files = {"keys.json": json.dumps(keys, indent=1) + "\n"}
    for c in cases:
        files[f"packets/{c}.json"] = json.dumps(packet(c), indent=1) + "\n"
    if "--check" in sys.argv:
        stale = [f for f, s in files.items() if not os.path.exists(os.path.join(HERE, f)) or open(os.path.join(HERE, f), encoding="utf-8").read() != s]
        if stale:
            print("out of date:", ", ".join(stale))
            return 1
    else:
        os.makedirs(os.path.join(HERE, "packets"), exist_ok=True)
        for f, s in files.items():
            with open(os.path.join(HERE, f), "w", encoding="utf-8") as fh:
                fh.write(s)
    py = {c: summary(evaluate(json.loads(files[f"packets/{c}.json"]), keys)) for c in cases}
    js = json.loads(subprocess.run(["node", os.path.join(HERE, "run.mjs")], capture_output=True, text=True, check=True).stdout)
    results = json.dumps({"_note": "Written by gen.py: both reference packages' results on each packet. Must equal each other.", "results": py},
                         indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if open(os.path.join(HERE, "results.json"), encoding="utf-8").read() != results:
            print("out of date: results.json")
            return 1
    else:
        with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8") as fh:
            fh.write(results)
    bad = 0
    for case in expected["cases"]:
        c = case["id"]
        agree, ok = json.dumps(py[c], sort_keys=True) == json.dumps(js[c], sort_keys=True), meets(py[c], case["expected"])
        bad += not (agree and ok)
        e = next((r for r in py[c]["results"] if r["id"] == "e-2"), {})
        print(f"{'ok  ' if agree and ok else 'FAIL'} {c}  verdict {py[c]['verdict']['outcome']} {py[c]['verdict']['invariant']}"
              f"{' ' + py[c]['verdict']['blame'] if py[c]['verdict']['blame'] else ''};  e-2 {e.get('outcome')} {e.get('invariant')}"
              f"  {[{k: g[k] for k in ('need', 'cause') if k in g} for g in e.get('gaps', [])]}" + ("" if agree else "  (the two packages differ)"))
    print(f"{len(cases) - bad}/{len(cases)} cases: both packages agree and match expected.json")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
