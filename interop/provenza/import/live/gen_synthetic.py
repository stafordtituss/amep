"""Synthetic cases S01-S03 on Laziz Kironov's live report (provenza#249, agent 293): the packets are built exactly as
his gen_live.py builds them (same TEST keys, same packet shape), only the calls are ours. The report itself is his,
unchanged and pinned by SHA-256 in expected-live.json. Run from anywhere:

  python3 -I gen_synthetic.py <path/to/completeness-agent-293.json> <path/to/synthetic.json>

A pending_approval action never runs. An approval only lets the agent make the same call again (same agent, chain,
tool and input digest, once, within 60 minutes), and that repeat is a new action, recorded as allowed at its own time.
An approved repeat the report holds needs a report from the gateway, and his has none, so it is not built here.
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


last_sealed = max(a["recorded_at"] for s in REPORT["seals"] for a in s["members"])
pending = A[1010]
assert pending["decision"] == "pending_approval"
CASES = {
    # the agent makes the call again ten minutes after the last seal, as an approval would let it: the report doesn't
    # reach that far, so the repeat is not_covered, and the pending call itself still reads as not executed
    "S01 the approved repeat of the pending 1010, after the proven part of the period: not_covered, the pending call not executed":
        (packet(call(1010), inv(2, "email.send_file", pending["input_sha256"], last_sealed + 600)), trust()),
    "S02 complete, every action has its call but the pending 1010: still complete, no I11":
        (packet(call(1008), call(1009), call(1011), call(1012)), trust(claim_complete=True)),
    # same digest as 1010, but two minutes later: time keeps it apart from the pending action
    "S03 a call with 1010's digest inside the proven part, two minutes after it: a repeat the report doesn't hold, ambiguous, 1010 left unmatched":
        (packet(inv(3, "email.send_file", pending["input_sha256"], pending["recorded_at"] + 120)), trust()),
}
json.dump({"keys": KEYS, "cases": {k: {"packet": p, "trust": t} for k, (p, t) in CASES.items()}}, open(out_path, "w"), indent=1)
print("wrote", len(CASES), "synthetic cases; last sealed", last_sealed)
