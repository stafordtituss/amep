"""Laziz Kironov's approved-repeat cases R01-R07 (provenza#249, agent 293), from his gen_approved.py: the packets are
built exactly as gen_live.py and gen_synthetic.py build them (same TEST keys, same packet shape), on his second report
from the same live deployment, completeness-agent-293-approved.json, unchanged and pinned by SHA-256 in
expected-approved.json. Case names are his. Run from anywhere:

  python3 -I gen_approved.py <path/to/completeness-agent-293-approved.json> <path/to/approved.json>

Agent 293 asked to e-mail a file from outside its work folder, and policy held it for a person: 1055 pending_approval.
It was approved with a passkey (approval #2), and the agent made the same call again within the hour: 1056 allowed,
approval.granted, a new action at its own time, naming the approval. Both have the same input digest.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
from amep_verifier import Signer  # noqa: E402

report_path, out_path = sys.argv[1], sys.argv[2]
REPORT = json.load(open(report_path))
AUDIT_KEY = "SHA256:Bp8pKrvoppMCH62z3c6M4jxWUPhfUv2cXOdsadSIoWE"
A = {a["action_id"]: a for s in REPORT["seals"] for a in s["members"] if a["agent_id"] == 293}

P = Signer("principal", ["issuer"]); H = Signer("agent-host", ["host"])
OPS = {"principal": "principal-org", "agent-host": "agent-org"}
KEYS = {s.kid: {**s.public(), "operator": OPS[s.kid], "clock_skew": 2} for s in (P, H)}
CLAIMS = {"actions": ["files.delete", "email.send_file", "files.write"], "resources": ["fs:*", "mail:*"],
          "ceiling": "write_external", "exp": 1798000000}
MANDATE = P.sign({"id": "m-1", "kind": "mandate", "principal": "org:test", "claims": CLAIMS}, v=2)
GRANT = P.sign({"id": "d-1", "kind": "delegation", "parent": "m-1", "delegate": "agent:ops", "claims": CLAIMS}, v=2)
ADAPTER = H.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "provenza-mcp", "version": "v1"}, v=2)
EFFECT = {"files.delete": "write_local", "files.write": "write_local", "email.send_file": "write_external"}


def inv(n, tool, digest, t):
    return H.sign({"id": f"i-{n}", "kind": "invocation", "authority_ref": "d-1", "interpretation_ref": "a-1",
                   "actor": "agent:ops", "t": t, "declared": {"action": tool, "resource": f"fs:x/{n}", "effect": EFFECT[tool]},
                   "x-provenza": {"input_sha256": digest}}, v=2)


def call(aid): a = A[aid]; return inv(aid, a["tool_name"], a["input_sha256"], a["recorded_at"])
def packet(*i): return {"amep_version": "0.3", "mandates": [MANDATE], "delegations": [GRANT], "interpretations": [ADAPTER], "invocations": list(i)}


def trust(sole_path=True, claim_complete=False):
    return {"audit_fingerprint": AUDIT_KEY, "provenza_operator": "provenza-gateway-org", "actors": {"agent-host": 293},
            "sole_path": sole_path, "claim_complete": claim_complete}


last_sealed = max(a["recorded_at"] for a in A.values())
assert A[1055]["decision"] == "pending_approval" and A[1056]["decision"] == "allowed"
assert A[1055]["input_sha256"] == A[1056]["input_sha256"] and A[1056]["reason_code"] == "approval.granted"
DIGEST = A[1055]["input_sha256"]
between = (A[1055]["recorded_at"] + A[1056]["recorded_at"]) // 2
CASES = {
    "R01 complete, both calls: the held 1055 and the approved repeat 1056 each match their own action":
        (packet(call(1055), call(1056)), trust(claim_complete=True)),
    "R02 complete, only the approved repeat 1056: the held call ran nothing, so nothing is unreported":
        (packet(call(1056)), trust(claim_complete=True)),
    "R03 complete, only the held call 1055: the approved repeat 1056 ran and is the one unreported effect":
        (packet(call(1055)), trust(claim_complete=True)),
    "R04 a call matching the approved repeat 1056, sole_path": (packet(call(1056)), trust()),
    "R05 a call matching the held 1055, sole_path: not executed": (packet(call(1055)), trust()),
    # halfway between the two, so more than the host's 2-second skew from each
    "R06 the same digest between the held call and the repeat, outside the skew of both: ambiguous":
        (packet(inv(1, "email.send_file", DIGEST, between)), trust()),
    "R07 the same digest after the repeat (the last sealed action), before the report was issued: not covered":
        (packet(inv(1, "email.send_file", DIGEST, (last_sealed + REPORT["issued_at"]) // 2)), trust()),
}
json.dump({"keys": KEYS, "cases": {k: {"packet": p, "trust": t} for k, (p, t) in CASES.items()}}, open(out_path, "w"), indent=1)
print("wrote", len(CASES), "approved-repeat cases; last sealed", last_sealed, "issued", REPORT["issued_at"])
