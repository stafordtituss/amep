"""Builds the cases for the Provenza completeness import profile (PROFILE.md): AMEP packets, the trust each relying party
states, and the Provenza completeness report each case uses. Run from anywhere:  python3 -I gen.py

The report is Provenza's own published sample (sdk/testdata/authority/completeness.json at Provenza 9745863,
Apache-2.0), unchanged, with the audit key from sdk/testdata/authority-vectors.json. One case uses a copy with one
action removed from a seal. AMEP keys are deterministic TEST keys; never use them for anything else.
"""
from __future__ import annotations

import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_verifier import Signer  # noqa: E402

AUDIT_KEY = "SHA256:8Dfs8n8BdnurhKaC7pvUCjLJNNzcq1ldYcyd1ADLj+E"     # Provenza's TEST audit key (authority-vectors.json)
AGENT_KEY = "SHA256:wOw+eOggbG9TZQrYDDGsE0pRCh9cZhWtwbE4RbdM1Mw"     # a key that is not the audit key
REPORT = json.load(open(os.path.join(HERE, "reports", "completeness.json")))
T = 1795921828                                                        # when the sample's actions were recorded
ACTIONS = {a["action_id"]: a for s in REPORT["seals"] for a in s["members"]}

P = Signer("principal", ["issuer"])
H = Signer("agent-host", ["host"])
OPERATORS = {"principal": "principal-org", "agent-host": "agent-org"}
KEYS = {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in (P, H)}
CLAIMS = {"actions": ["files.read", "files.write"], "resources": ["fs:*"], "ceiling": "write_local", "exp": 1796000000}
MANDATE = P.sign({"id": "m-1", "kind": "mandate", "principal": "org:synthetic-principal", "claims": CLAIMS}, v=2)
GRANT = P.sign({"id": "d-1", "kind": "delegation", "parent": "m-1", "delegate": "agent:one", "claims": CLAIMS}, v=2)
ADAPTER = H.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "provenza-mcp", "version": "v1"}, v=2)


def inv(n: int, tool: str, input_sha256: str, t: int = T) -> dict:
    """One call. The host signs which Provenza input digest it sent, in x-provenza, so the binding is the host's word."""
    effect = "read" if tool == "files.read" else "write_local"
    return H.sign({"id": f"i-{n}", "kind": "invocation", "authority_ref": "d-1", "interpretation_ref": "a-1",
                   "actor": "agent:one", "t": t, "declared": {"action": tool, "resource": f"fs:reports/{n}", "effect": effect},
                   "x-provenza": {"input_sha256": input_sha256}}, v=2)


def packet(*invocations) -> dict:
    return {"amep_version": "0.3", "mandates": [MANDATE], "delegations": [GRANT], "interpretations": [ADAPTER],
            "invocations": list(invocations)}


def trust(sole_path=True, claim_complete=False, operator="provenza-gateway-org", agent=1, audit=AUDIT_KEY) -> dict:
    """What the relying party states, outside the packet: the audit key it trusts, who runs the gateway, which
    Provenza agent each AMEP host key is, whether the gateway is the only path to the tools, and whether it is checking
    the packet as the agent's complete record for the period."""
    return {"audit_fingerprint": audit, "provenza_operator": operator, "actors": {"agent-host": agent},
            "sole_path": sole_path, "claim_complete": claim_complete}


def case(pk, tr, report="completeness.json") -> dict:
    return {"packet": pk, "trust": tr, "report": report}


d = {n: ACTIONS[n]["input_sha256"] for n in (1, 2, 7)}
UNSEEN, FAKE = "00" * 32, "ff" * 32
CASES = {
    "c01-consistent": case(packet(inv(1, "files.read", d[1]), inv(2, "files.read", d[2]), inv(3, "files.read", d[7])),
                           trust(claim_complete=True)),
    "c02-unreported-action": case(packet(inv(1, "files.read", d[1]), inv(2, "files.read", d[2])), trust(claim_complete=True)),
    "c03-not-executed-sole-path": case(packet(inv(1, "files.write", UNSEEN)), trust()),
    "c04-not-executed-without-sole-path": case(packet(inv(1, "files.write", UNSEEN)), trust(sole_path=False)),
    "c05-fake-digest-for-a-recorded-tool": case(packet(inv(1, "files.read", FAKE)), trust()),
    "c06-report-action-dropped": case(packet(inv(1, "files.write", UNSEEN)), trust(), report="completeness-action-dropped.json"),
    "c07-wrong-audit-key": case(packet(inv(1, "files.write", UNSEEN)), trust(audit=AGENT_KEY)),
    "c08-gateway-run-by-the-actor-operator": case(packet(inv(1, "files.write", UNSEEN)), trust(operator="agent-org")),
    "c09-call-outside-the-period": case(packet(inv(1, "files.write", UNSEEN, t=REPORT["period"]["until"] + 67)), trust()),
    "c10-actor-mapped-to-another-agent": case(packet(inv(1, "files.write", UNSEEN)), trust(agent=2)),
    "c11-unreported-without-a-completeness-claim": case(packet(inv(1, "files.read", d[1]), inv(2, "files.read", d[2])),
                                                         trust(claim_complete=False)),
    # inside [since, until], but after issued_at and after the last sealed action (Laziz Kironov, provenza#249)
    "c12-call-after-the-report-was-issued": case(packet(inv(1, "files.write", UNSEEN, t=REPORT["issued_at"] + 2)), trust()),
}

dropped = copy.deepcopy(REPORT)
seal = next(s for s in dropped["seals"] if len(s["members"]) > 1)
seal["members"].pop()                                                 # one action removed: the seal's root no longer matches

json.dump(dropped, open(os.path.join(HERE, "reports", "completeness-action-dropped.json"), "w"), indent=1)
json.dump(KEYS, open(os.path.join(HERE, "keys.json"), "w"), indent=1)
json.dump(CASES, open(os.path.join(HERE, "cases.json"), "w"), indent=1)
print(f"wrote {len(CASES)} cases")
