"""Christian Munoz's shared-budget cases (cosai-oasis/ws4-secure-design-agentic-systems#400) as signed AMEP packets.

A parent agent holds a $100 daily budget from its organisation (mandate m-1). It hands two agents, A and B, a slice each
(delegations d-A and d-B). Every payment goes through the parent's gate, which signs the call, and the bank that executes
it signs a receipt. The gate also keeps the allocation ledger: signed state records (spec 10.7.1) carrying the running
total of each budget window, which is what a verifier starts from.

  packets/<case>.json      the evidence for one case (case 4 is two packets, in order, in packets/c4-delayed-report/)
  keys.json                the key set (deterministic TEST keys; never use them for anything else)

Both reference verifiers judge every packet: Python here, JavaScript through run.mjs. The script checks that they agree
with each other and with expected.json, which was committed before this file existed.

  python3 -I interop/cosai-400-shared-budget/gen.py           write everything and check
  python3 -I interop/cosai-400-shared-budget/gen.py --check   rebuild in memory and compare with the files on disk
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import digest, evaluate, period_key  # noqa: E402

TREASURY = Signer("acme-treasury", ["issuer"])            # the organisation: issues the parent's $100 budget
GATE = Signer("parent-gate", ["issuer", "host"])          # the parent's gate: allocates, revokes, signs each call, keeps the ledger
BANK = Signer("bank-payments", ["observer"])              # the bank that executes every payment
OPERATORS = {"acme-treasury": "org:acme", "parent-gate": "org:acme", "bank-payments": "bank-co"}
KEYS = {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in (TREASURY, GATE, BANK)}

T0 = 1798588800                   # 2026-12-30 00:00:00 UTC
DAY = 86400
USD = "iso4217:USD"
STREAM = "ledger:parent"


def at(h, m, s=0):
    return T0 + h * 3600 + m * 60 + s


def claims(per_period=None, depth=0):
    c = {"actions": ["payments.send"], "resources": ["payee:*"], "ceiling": "financial", "nbf": T0, "exp": T0 + DAY, "depth": depth}
    if per_period is not None:
        c["limits"] = [{"unit": USD, "per_period": per_period, "period": DAY}]
    return c


M1 = TREASURY.sign({"id": "m-1", "kind": "mandate", "principal": "org:acme", "subject_agent": "agent:parent",
                    "claims": claims("100.00", depth=1), "state": {"stream": STREAM}}, v=2)
ADAPTER = GATE.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "payments", "version": "v1"}, v=2)


def allocation(nid, agent, per_period):
    """The parent hands an agent a slice of its budget. per_period None: no cap of its own, it draws on the pool."""
    return GATE.sign({"id": nid, "kind": "delegation", "parent": "m-1", "delegate": agent, "claims": claims(per_period)}, v=2)


def call(cid, agent, auth, t, reserve=None):
    inv = {"id": cid, "kind": "invocation", "authority_ref": auth, "interpretation_ref": "a-1", "actor": agent, "t": t,
           "declared": {"action": "payments.send", "resource": "payee:supplier", "effect": "financial"}}
    if reserve is not None:
        inv["reserve"] = {"amount": reserve, "unit": USD}
    return GATE.sign(inv, v=2)


def paid(inv, amount, t):
    """The bank's receipt, bound to the exact signed call (spec 5.14)."""
    return BANK.sign({"id": "e-" + inv["id"][2:], "kind": "effect", "invocation": inv["id"], "invocation_digest": digest(inv),
                      "observed_by": "service:bank", "assurance": "L3",
                      "executed": {"action": "payments.send", "resource": "payee:supplier", "effect": "financial", "released": [],
                                   "t": t, "value": {"amount": amount, "unit": USD}}}, v=2)


def window(node):
    return period_key(node, node["claims"]["limits"][0], USD, T0)


def ledger_start(*nodes):
    """The ledger when the day's windows open: nothing spent in any of them."""
    return GATE.sign({"id": "s-0", "kind": "state", "stream": STREAM, "seq": 0,
                      "state": {"period_totals": {window(n): "0" for n in nodes}}, "t": T0}, v=2)


def packet(nodes, invocations, effects=(), revocations=(), states=()):
    p = {"amep_version": "0.3", "mandates": [n for n in nodes if n["kind"] == "mandate"],
         "delegations": [n for n in nodes if n["kind"] == "delegation"], "interpretations": [ADAPTER],
         "invocations": list(invocations), "effects": list(effects)}
    if revocations:
        p["revocations"] = list(revocations)
    if states:
        p["states"] = list(states)
    return p


def with_successor(p, seq, t):
    """Adds the ledger's next record: the state this packet yields from the latest record, signed by the gate. A verifier
    recomputes it (spec 10.7.1 rule 4), so the ledger's totals after the packet are checked, not just carried."""
    st: dict = {}
    evaluate(json.loads(json.dumps(p)), KEYS, state=st)
    work = {k: v for k, v in st.items() if k not in ("state_heads", "log_heads")}
    prev = max(p["states"], key=lambda r: r["seq"])
    rec = GATE.sign({"id": f"s-{seq}", "kind": "state", "stream": STREAM, "seq": seq, "prev": digest(prev),
                     "packet": digest({k: v for k, v in p.items() if k != "states"}), "state": work, "t": t}, v=2)
    return {**p, "states": p["states"] + [rec]}, rec


D_A60, D_B40 = allocation("d-A", "agent:A", "60.00"), allocation("d-B", "agent:B", "40.00")
D_B60 = allocation("d-B", "agent:B", "60.00")
D_B_POOL = allocation("d-B", "agent:B", None)

# 1. A gets $60 and spends $50; B gets $40 and spends $30.
A1, B1 = call("i-a1", "agent:A", "d-A", at(9, 0)), call("i-b1", "agent:B", "d-B", at(9, 10))
C1, _ = with_successor(packet([M1, D_A60, D_B40], [A1, B1], [paid(A1, "50.00", at(9, 0, 2)), paid(B1, "30.00", at(9, 10, 2))],
                              states=[ledger_start(M1, D_A60, D_B40)]), 1, at(9, 11))

# 2a. The parent allocates $60 to each, $120 against its $100. Each spends $60.
C2A = packet([M1, D_A60, D_B60], [A1, B1], [paid(A1, "60.00", at(9, 0, 2)), paid(B1, "60.00", at(9, 10, 2))],
             states=[ledger_start(M1, D_A60, D_B60)])

# 2b. The parent allocates $60 and $40. B spends $60, past its own $40.
C2B = packet([M1, D_A60, D_B40], [A1, B1], [paid(A1, "60.00", at(9, 0, 2)), paid(B1, "60.00", at(9, 10, 2))],
             states=[ledger_start(M1, D_A60, D_B40)])

# 3. The original grant and both payments ($40 and $30), but B's allocation and the ledger are missing.
C3 = packet([M1, D_A60], [A1, B1], [paid(A1, "40.00", at(9, 0, 2)), paid(B1, "30.00", at(9, 10, 2))])

# 4. A gets $60. It pays $20 at 09:30; at 09:58 the gate sends its next call (up to the $40 A has left) and gets no
# answer before A drops off. The gate revokes A at 10:00. At 10:02 B, which draws on whatever is left of the pool, spends
# $65. At 10:05 A reconnects and the bank's receipt shows $15 paid at 09:59.
A1_4, A2_4 = call("i-a1", "agent:A", "d-A", at(9, 30)), call("i-a2", "agent:A", "d-A", at(9, 58), reserve="40.00")
B1_4 = call("i-b1", "agent:B", "d-B", at(10, 2))
REVOKE_A = GATE.sign({"id": "r-1", "kind": "revocation", "target": "d-A", "t": at(10, 0), "reason": "agent disconnected"}, v=2)
S0_4 = ledger_start(M1, D_A60)
C4_1, S1_4 = with_successor(packet([M1, D_A60], [A1_4, A2_4], [paid(A1_4, "20.00", at(9, 30, 2))], [REVOKE_A], [S0_4]), 1, at(10, 0, 30))
C4_2 = packet([M1, D_B_POOL], [B1_4], [paid(B1_4, "65.00", at(10, 2, 2))], states=[S0_4, S1_4])


def reconciled(late_t):
    """Everything as the ledger can count it at 10:05: the late receipt included."""
    p = packet([M1, D_A60, D_B_POOL], [A1_4, A2_4, B1_4],
               [paid(A1_4, "20.00", at(9, 30, 2)), paid(A2_4, "15.00", late_t), paid(B1_4, "65.00", at(10, 2, 2))],
               [REVOKE_A], [S0_4])
    return with_successor(p, 1, at(10, 5, 30))[0]


C4B = reconciled(at(9, 59))            # the $15 was paid a minute before the revocation
C4C = reconciled(at(9, 59, 57))        # three seconds before it: within the two clocks' bound of 4 seconds

CASES = {"c1-valid-spending": C1, "c2a-parent-over-allocated": C2A, "c2b-agent-past-its-allocation": C2B,
         "c3-missing-history": C3, "c4-delayed-report/1-at-revocation": C4_1,
         "c4-delayed-report/2-b-spends-after-revocation": C4_2, "c4b-reconciled": C4B,
         "c4c-late-spend-too-close-to-revocation": C4C}


def row(results, state):
    out = {r.invocation: [r.outcome, r.invariant, [g["need"] for g in r.gaps], r.blame] for r in results}
    totals = state.get("period_totals", {})
    out["_totals"] = {k.split("|")[0]: v for k, v in sorted(totals.items())}
    return out


def build():
    files, rows = {"keys.json": json.dumps(KEYS, indent=1) + "\n"}, {}
    for name, pkt in CASES.items():
        text = json.dumps(pkt, indent=1) + "\n"
        st: dict = {}
        results = evaluate(json.loads(text), KEYS, state=st)
        files[f"packets/{name}.json"] = text
        rows[name] = row(results, st)
    return files, rows


def compare(name, got, want):
    """Per call: outcome, invariant, needs and blame. Where expected.json states the pool's or A's total after the
    packet, the parent's ($100) or A's ($60) window total must equal it."""
    ok = all(got.get(k) == v for k, v in want.items() if k.startswith("i-")) and set(k for k in got if k.startswith("i-")) == set(k for k in want if k.startswith("i-"))
    num = lambda s: None if s is None else float(s)  # noqa: E731
    if "pool_spent_after" in want:
        ok &= num(got["_totals"].get("m-1")) == num(want["pool_spent_after"])
    if "a_spent_after" in want:
        ok &= num(got["_totals"].get("d-A")) == num(want["a_spent_after"])
    return ok


def main() -> int:
    files, rows = build()
    if "--check" in sys.argv:
        stale = [p for p, c in files.items() if not os.path.exists(os.path.join(HERE, p)) or open(os.path.join(HERE, p)).read() != c]
        if stale:
            print("out of date:", ", ".join(stale))
            return 1
    else:
        for p, c in files.items():
            os.makedirs(os.path.dirname(os.path.join(HERE, p)), exist_ok=True)
            open(os.path.join(HERE, p), "w").write(c)
    js = json.loads(subprocess.run(["node", os.path.join(HERE, "run.mjs")], capture_output=True, text=True, check=True).stdout)
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    bad = 0
    for name in CASES:
        py, j, want = rows[name], js[name], expected[name]
        agree, ok = py == j, compare(name, py, want)
        bad += not (agree and ok)
        print(f"{'ok  ' if agree and ok else 'DIFF'} {name:48} python={json.dumps(py)}" + ("" if agree else f"  js={json.dumps(j)}")
              + ("" if ok else f"  expected={json.dumps({k: v for k, v in want.items()})}"))
    print(f"{len(CASES) - bad}/{len(CASES)} cases: both verifiers agree and match expected.json")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
