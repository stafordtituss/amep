"""Convert JFrog Agentic Process Evidence (APE) into an AMEP packet.

APE (github.com/jfrog/agentic-process-evidence) records which agent, model, tools, owner and reviewers took part in a
process, and keeps each session's timeline. AMEP asks whether each action stayed within the authority the agent was
delegated. This converter turns one APE session into an AMEP packet that any AMEP verifier can evaluate.

Inputs:
  --evidence          the APE process evidence (in-toto Statement, predicateType .../agentic-process/v0.1)
  --session-log       one session log it references; its sha256 must match a sessionsLogs[] entry
  --scope             the owner's signed delegation scope (an AMEP mandate). It must be listed in the evidence's
                      contextArtifacts[] with tag "delegation" and the sha256 of the file bytes. Optional: without it,
                      the packet has no root of authority and every call is unresolved (gap root_mandate).
  --observer-records  signed effect receipts from observers outside the agent (repeatable). Optional: a call with no
                      receipt is unresolved (gap receipt).
  --approval-records  approvers' signed approvals (repeatable). Optional: a call whose timeline shows an approval
                      request, with no signed approval for it, is unresolved (gap approval).
  --host-key, --host-kid
                      the APE runtime tool's Ed25519 key (PKCS#8 PEM); --test-host-key derives AMEP's test key instead. It signs the invocations and the interpretation,
                      as the host that saw each call (AMEP 5.8). It never signs scope, receipts or approvals.

What comes from where:
  preToolUse event          -> invocation (id = tool_use_id; declared action/resource/effect from TOOLS below)
  approvalRequested event   -> the invocation's approval_ref (= approvalId); proposed in jfrog/agentic-process-evidence#14
  approvalDecided event     -> nothing on its own: the host's record of a decision is not the approver's signature
  postToolUse event         -> nothing on its own: the harness's record of its own effect; receipts come from observers
  provider.agent.id         -> invocation actor, and the scope's subject_agent must match it
  predicate.owner           -> the scope's principal must match it

The converter never widens: an unmapped tool gets an interpretation with source "none" (unresolved, I3), and a missing
record is left missing so the verifier names it as a gap.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import sys

from amep_protocol import sdk
from amep_protocol.core import canon

APE_PREDICATE = "https://jfrog.com/evidence/agentic-process/v0.1"
ADAPTER = "jfrog-ape/hooks-to-amep"
ADAPTER_VERSION = "1"

# Harness tool name -> how the call is declared in AMEP. Paths are made repository-relative under the "repo:" scheme.
TOOLS = {
    "Read": {"action": "fs.read", "effect": "read"},
    "Write": {"action": "fs.write", "effect": "write_local"},
    "Edit": {"action": "fs.write", "effect": "write_local"},
}
# Shell commands with a known meaning. Anything else run through a shell is unmapped (source "none").
COMMANDS = {
    "git push": {"action": "vcs.push", "effect": "write_shared"},
}
MAPPING_DIGEST = hashlib.sha256(canon({"tools": TOOLS, "commands": COMMANDS})).hexdigest()


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def load(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def repo_of(evidence: dict) -> tuple[str, str]:
    """(host/org/repo, commit) from the evidence subject: https://<host>/<org>/<repo>/commit/<sha>."""
    s = evidence["subject"][0]
    uri, commit = s["uri"], s["digest"]["gitCommit"]
    host_path = uri.split("://", 1)[1].split("/commit/", 1)[0]
    return host_path, commit


def declare(event: dict, workspace: str, repo: str):
    """The declared (action, resource, effect) of a preToolUse event, or None when the tool is not mapped."""
    tool, inp = event.get("tool_name"), event.get("tool_input") or {}
    if tool in TOOLS and isinstance(inp.get("path"), str):
        path = inp["path"]
        if path.startswith(workspace.rstrip("/") + "/"):
            path = path[len(workspace.rstrip("/")) + 1:]
        else:
            return None   # outside the workspace: no repository-relative name, so no approved mapping
        t = TOOLS[tool]
        return t["action"], f"repo:{repo.rsplit('/', 1)[1]}/{path}", t["effect"]
    if tool == "Bash" and isinstance(inp.get("command"), str):
        argv = shlex.split(inp["command"])
        if argv[:2] == ["git", "push"] and len(argv) == 4 and argv[2] == "origin":
            c = COMMANDS["git push"]
            return c["action"], f"vcs:{repo}/refs/heads/{argv[3]}", c["effect"]
    return None


def convert(evidence_path, session_log_path, host: sdk.Key, scope_path=None, observer_paths=(), approval_paths=()):
    evidence, log = load(evidence_path), load(session_log_path)
    if evidence.get("_type") != "https://in-toto.io/Statement/v1" or evidence.get("predicateType") != APE_PREDICATE:
        raise ValueError("not APE agentic process evidence")
    pred = evidence["predicate"]
    log_sha = sha256_file(session_log_path)
    if not any(e.get("digest", {}).get("sha256") == log_sha for e in pred.get("sessionsLogs", [])):
        raise ValueError(f"session log sha256 {log_sha} is not referenced by the evidence's sessionsLogs[]")
    repo, commit = repo_of(evidence)
    agent = "agent:" + log["provider"]["agent"]["id"]

    deleg = [c for c in pred.get("contextArtifacts", []) if "delegation" in c.get("tags", [])]
    mandate, authority = None, "delegation-scope-missing"
    if scope_path:
        scope_sha = sha256_file(scope_path)
        if not any(c.get("digest", {}).get("sha256") == scope_sha for c in deleg):
            raise ValueError("the scope file is not listed in contextArtifacts[] with tag \"delegation\" and its sha256")
        mandate = load(scope_path)
        if mandate.get("principal") != pred["owner"]:
            raise ValueError(f"scope principal {mandate.get('principal')!r} is not the evidence owner {pred['owner']!r}")
        if mandate.get("subject_agent") != agent:
            raise ValueError(f"scope subject_agent {mandate.get('subject_agent')!r} is not the session's agent {agent!r}")
        authority = mandate["id"]

    timeline = log["timeline"]
    workspace = next((e.get("workspace_roots", [e.get("cwd")])[0] for e in timeline if e.get("workspace_roots") or e.get("cwd")), "")
    asked = {e["tool_use_id"]: e["approvalId"] for e in timeline if e.get("event") == "approvalRequested"}

    approved = host.sign(sdk.interpretation("interp-ape-hooks", ADAPTER, ADAPTER_VERSION, source="curated",
                                            integrity_hash=MAPPING_DIGEST), v=2)
    unmapped = host.sign(sdk.interpretation("interp-ape-unmapped", ADAPTER, ADAPTER_VERSION, source="none"), v=2)
    interps = {"interp-ape-hooks": approved}
    invocations = []
    for e in timeline:
        if e.get("event") != "preToolUse":
            continue
        d, interp = declare(e, workspace, repo), "interp-ape-hooks"
        if d is None:
            interp = "interp-ape-unmapped"
            interps[interp] = unmapped
            d = ("process.exec", "tool:" + str(e.get("tool_name")), "write_local")
        inv = sdk.invocation(e["tool_use_id"], authority, interp, e["ts"], *d, actor=agent, approval_ref=asked.get(e["tool_use_id"]),
                             correlation={"session_ref": log["sessionId"], "tool_use_ref": e["tool_use_id"]})
        invocations.append(host.sign(inv, v=2))

    ids = {i["id"] for i in invocations}
    effects = [r for p in observer_paths for r in load(p) if r.get("kind") == "effect"]
    approvals = [a for p in approval_paths for a in load(p)
                 if a.get("kind") == "approval" and a.get("id") in set(asked.values())]
    for r in effects:
        if r.get("invocation") not in ids:
            print(f"note: receipt {r.get('id')} names {r.get('invocation')}, which is not a call in this session", file=sys.stderr)

    objs = ([mandate] if mandate else []) + list(interps.values()) + invocations + effects + approvals
    packet = sdk.packet(*objs, amep_version="0.3")
    packet["x-ape"] = {
        "subject": {"gitCommit": commit},
        "processEvidence": {"sha256": sha256_file(evidence_path)},
        "sessionLog": {"sessionId": log["sessionId"], "sha256": log_sha},
    }
    return packet


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--evidence", required=True)
    p.add_argument("--session-log", required=True)
    p.add_argument("--scope")
    p.add_argument("--observer-records", action="append", default=[])
    p.add_argument("--approval-records", action="append", default=[])
    p.add_argument("--host-key", help="the runtime tool's Ed25519 key, PKCS#8 PEM")
    p.add_argument("--host-kid", required=True)
    p.add_argument("--test-host-key", action="store_true",
                   help="derive the host key from AMEP's deterministic test-key seed for --host-kid (examples only)")
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    if a.test_host_key:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        seed = hashlib.sha256(f"amep-test-vector-key-v1:{a.host_kid}".encode()).digest()
        host = sdk.Key(a.host_kid, ["host"], Ed25519PrivateKey.from_private_bytes(seed))
    elif a.host_key:
        with open(a.host_key, "rb") as f:
            host = sdk.Key.from_pem(f.read(), a.host_kid, ["host"])
    else:
        p.error("give --host-key, or --test-host-key for the examples")
    packet = convert(a.evidence, a.session_log, host, a.scope, a.observer_records, a.approval_records)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(packet, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {a.out}: {len(packet.get('invocations', []))} invocations, {len(packet.get('effects', []))} receipts, "
          f"{len(packet.get('approvals', []))} approvals, scope {'present' if packet.get('mandates') else 'missing'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
