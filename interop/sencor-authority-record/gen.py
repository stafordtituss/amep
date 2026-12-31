"""Breaks 1, 2 and 3 of the review of draft-wright-agent-authority-record-00 as signed AMEP packets.

Darren Wright (Sencor) asked for signed test vectors for the first three breaks of the 10 December review, each with the
result the draft gives today beside the result after the fix. expected.json, committed before this file, gives for every
case the draft-00 result (our reading of its Section 5.6 rule steps), the draft-02 result as Darren described it on
31 December 2026, and AMEP's reading of the packet here.

The story is the draft's own: a principal grants an agent authority to pay a supplier, the agent signs a request (an
item new since -00), and the bank (the relying party) signs the instruction and executes it. In the packets the agent's
gate signs the call, which stands for the request, and the bank's receipt stands for its instruction and execution.

  packets/<case>.json   the evidence for one case
  keys.json             the key set (deterministic TEST keys; never use them for anything else)

Both reference verifiers judge every packet: Python here, JavaScript through run.mjs. The script checks that they agree
with each other and with expected.json.

  python3 -I interop/sencor-authority-record/gen.py           write everything and check
  python3 -I interop/sencor-authority-record/gen.py --check   rebuild in memory and compare with the files on disk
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
from amep_protocol.core import digest, evaluate  # noqa: E402

PRINCIPAL = Signer("acme-principal", ["issuer"])     # the principal: grants, revokes, and runs its own status service
GATE = Signer("agent-gate", ["issuer", "host"])     # the agent's gate: signs each call, the draft's request
BANK = Signer("bank-rp", ["observer"])              # the relying party: executes the payment and signs its receipt
TSA = Signer("tsa-witness", ["timestamp"])          # an independent time-stamp authority (the draft's witness)
OPERATORS = {"acme-principal": "org:acme", "agent-gate": "org:agentco", "bank-rp": "bank-co", "tsa-witness": "tsa-co"}
KEYS = {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in (PRINCIPAL, GATE, BANK, TSA)}
KEYS["tsa-witness"]["accuracy"] = 1

T0 = 1798704000                   # 2026-12-31 00:00:00 UTC
EUR = "iso4217:EUR"
STATUS = "https://status.acme.example/grants/m-1"


def at(h, m, s=0):
    return T0 + h * 3600 + m * 60 + s


def mandate(status=False):
    m = {"id": "m-1", "kind": "mandate", "principal": "org:acme", "subject_agent": "agent:payer",
         "claims": {"actions": ["payments.send"], "resources": ["payee:supplier"], "ceiling": "financial",
                    "nbf": T0, "exp": T0 + 86400, "depth": 0}}
    if status:
        m["revocation"] = {"status_ref": STATUS}
    return PRINCIPAL.sign(m, v=2)


ADAPTER = GATE.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "payments", "version": "v1"}, v=2)


def call(t, fresh=None):
    inv = {"id": "i-1", "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "actor": "agent:payer", "t": t,
           "declared": {"action": "payments.send", "resource": "payee:supplier", "effect": "financial"}}
    if fresh is not None:
        inv["fresh"] = fresh
    return GATE.sign(inv, v=2)


def paid(inv, t):
    """The bank's receipt, bound to the exact signed call (spec 5.14): the draft's instruction and its execution."""
    return BANK.sign({"id": "e-1", "kind": "effect", "invocation": "i-1", "invocation_digest": digest(inv),
                      "observed_by": "service:bank", "assurance": "L3",
                      "executed": {"action": "payments.send", "resource": "payee:supplier", "effect": "financial", "released": [],
                                   "t": t, "value": {"amount": "250.00", "unit": EUR}}}, v=2)


def revoke(t, fresh=None):
    r = {"id": "r-1", "kind": "revocation", "target": "m-1", "t": t, "reason": "principal withdrew the agent's authority"}
    if fresh is not None:
        r["fresh"] = fresh
    return PRINCIPAL.sign(r, v=2)


def stamp(record, t):
    """The witness's token over a record: it existed by t + 1 (not after)."""
    return TSA.sign({"kind": "timestamp", "digest": digest(record), "t": t, "accuracy": 1}, v=2)


def packet(m, inv, eff, revocations=(), statuses=(), timestamps=()):
    p = {"amep_version": "0.3", "mandates": [m], "interpretations": [ADAPTER], "invocations": [inv], "effects": [eff]}
    if revocations:
        p["revocations"] = list(revocations)
    if statuses:
        p["statuses"] = list(statuses)
    if timestamps:
        p["timestamps"] = list(timestamps)
    return p


M = mandate()
M_STATUS = mandate(status=True)

# Break 1. Under "notice", draft-00 counts a revocation only through the bank's own notice_receipt, so a bank that never
# signs one, and signs a notice statement listing none, produces within_authority on its word alone.
# 1a: the principal revoked at 10:00, the agent's request came at 10:05, the bank paid at 10:05:02.
I1 = call(at(10, 5))
C1A = packet(M, I1, paid(I1, at(10, 5, 2)), revocations=[revoke(at(10, 0))])
# 1b (control): the principal revoked at 10:10, after the payment had gone; the bank confirmed notice after its point of
# no return. Every reading agrees the payment was within authority.
C1B = packet(M, I1, paid(I1, at(10, 5, 2)), revocations=[revoke(at(10, 10))])

# Break 2. Under "issue", draft-00 learns of revocations only from items the record's builder lists, and the principal's
# own revocation statement; nothing checks the principal's status service, so a revocation left out is never missed.
# The grant names its status service (revocation.status_ref), as the review proposed.
# 2a: the revocation exists at the status service but nobody read it: no status in the evidence.
C2A = packet(M_STATUS, I1, paid(I1, at(10, 5, 2)))
# 2b: the status service's answer, read after the payment, shows the grant revoked at 10:00.
STATUS_REVOKED = PRINCIPAL.sign({"id": "st-1", "kind": "status", "target": "m-1", "as_of": at(10, 30), "revoked_at": at(10, 0)}, v=2)
C2B = packet(M_STATUS, I1, paid(I1, at(10, 5, 2)), statuses=[STATUS_REVOKED])

# Break 3. Draft-00 orders two items only by digest links, never by two witness times, so a revocation witnessed at 09:00
# and an instruction witnessed at 12:00 stay unordered: undecided:order_not_established.
# Each record carries the witness's token over it (not after), and commits with "fresh" to a token issued just before it
# was made (not before), the draft's "after" member. Both anchors cover the grant, not each other: if the 11:59:59 token
# covered the revocation, the instruction naming it would be a digest link, and draft-00 would already give
# outside_authority (Darren Wright, 31 December 2026).
ANCHOR_09 = TSA.sign({"kind": "timestamp", "digest": digest(M), "t": at(8, 59, 59), "accuracy": 1}, v=2)
R3A = revoke(at(9, 0), fresh=digest(ANCHOR_09))
ANCHOR_12 = TSA.sign({"kind": "timestamp", "digest": digest(M), "t": at(11, 59, 59), "accuracy": 1}, v=2)
I3A = call(at(12, 0), fresh=digest(ANCHOR_12))
C3A = packet(M, I3A, paid(I3A, at(12, 0, 2)), revocations=[R3A],
             timestamps=[ANCHOR_09, stamp(R3A, at(9, 0)), ANCHOR_12, stamp(I3A, at(12, 0))])
# 3b: the revocation's token and the instruction's token are half a second apart, inside their stated accuracy.
ANCHOR_B = TSA.sign({"kind": "timestamp", "digest": digest(M), "t": at(11, 59, 58), "accuracy": 1}, v=2)
R3B = revoke(at(12, 0), fresh=digest(ANCHOR_B))
I3B = call(at(12, 0, 0.5), fresh=digest(ANCHOR_B))
C3B = packet(M, I3B, paid(I3B, at(12, 0, 2)), revocations=[R3B],
             timestamps=[ANCHOR_B, stamp(R3B, at(12, 0)), stamp(I3B, at(12, 0, 0.5))])

CASES = {"1a-revocation-the-bank-never-confirmed": C1A, "1b-control-bank-confirmed-after-the-point-of-no-return": C1B,
         "2a-revocation-left-out-and-no-log-read": C2A, "2b-the-log-shows-the-revocation": C2B,
         "3a-witness-times-three-hours-apart": C3A, "3b-witness-times-within-their-accuracy": C3B}


def row(results):
    """A preserved result has no deciding invariant; both verifiers write it "-", expected.json null."""
    return {r.invocation: [r.outcome, None if r.invariant == "-" else r.invariant, [g["need"] for g in r.gaps], r.blame] for r in results}


def build():
    files, rows = {"keys.json": json.dumps(KEYS, indent=1) + "\n"}, {}
    for name, pkt in CASES.items():
        text = json.dumps(pkt, indent=1) + "\n"
        files[f"packets/{name}.json"] = text
        rows[name] = row(evaluate(json.loads(text), KEYS, state={}))
    return files, rows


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
        py, want = rows[name], expected[name]["amep"]
        j = {k: [v[0], None if v[1] == "-" else v[1], v[2], v[3]] for k, v in js[name].items()}
        agree, ok = py == j, py == want
        bad += not (agree and ok)
        print(f"{'ok  ' if agree and ok else 'DIFF'} {name:58} python={json.dumps(py)}" + ("" if agree else f"  js={json.dumps(j)}")
              + ("" if ok else f"  expected={json.dumps(want)}"))
    print(f"{len(CASES) - bad}/{len(CASES)} cases: both verifiers agree and match expected.json")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
