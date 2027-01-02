"""Build the release-gate fixtures: APE process evidence and an AMEP verdict for the same commit, in three cases.

  preserved   the agent wrote two files under src/orders/ and tests/orders/ and ran `npm run format`, an allowed
              command. The formatter rewrote only those two files.
  violated    the same session, but `npm run format` also rewrote config/prod/limits.yaml, outside the paths the owner
              delegated. The APE evidence is unchanged in shape and valid; only the workspace observer sees the extra write.
  unresolved  the same session as preserved, but the workspace observer has no record of what `npm run format` wrote.

For each case this writes, under fixtures/<case>/:
  ape-session-log.json       the APE session log (unsigned, as in APE's own examples)
  ape-process-evidence.json  the APE process evidence; its subject is the commit
  observer-records.json      receipts signed by the workspace observer, outside the agent
  amep-packet.json           the AMEP packet derived from the APE session (convert() below)
  amep-verdict.dsse.json     the AMEP verdict: an in-toto statement whose subject is the session log (the same uri and
                             digest as its sessionsLogs[] entry) and which names the mandate it was judged against, in a
                             DSSE envelope
and, shared by all cases: keys.json (AMEP key set), verifier-key.json (the verdict signer's public key),
delegation-scope.json (the owner's signed delegation scope, scope-FIN-3678) and delegation-scope-broad.json (a broader
scope from the same owner, scope-FIN-3678-broad, that also lets the agent write anywhere in the repository). The scopes
are not referenced from the APE evidence; each verdict names its own in predicate.mandate. The violated session is also
judged against the broader scope (violated/broad-scope/), and violated/mandate-mismatch/ holds a verdict that names
scope-FIN-3678 but whose packet was judged against the broader scope.

artifact/ is the preserved session again, on its own commit, whose APE evidence also names the release artifact built
from that commit as a subject, by sha256 (APE's subject is a DigestSet; for an artifact it is the artifact digest).
artifact/release/ holds that artifact, and artifact/tampered/ the same file changed after the session. tampered-packet/
is the violated session's packet with the receipt for config/prod/limits.yaml taken out after the verdict was signed,
next to the genuine violated verdict. The decoded verdict statements are also written to statements/<case>.json.

Every verdict is computed by the AMEP reference verifier (amep_protocol.core.evaluate_text) in this repository, and
signed with AMEP's deterministic test keys, so the output is byte for byte reproducible.

From the repository root:
  PYTHONPATH=packages/python/src python3 interop/jfrog-ape/release-gate/generate.py            # write the files
  PYTHONPATH=packages/python/src python3 interop/jfrog-ape/release-gate/generate.py --check    # regenerate in memory, compare
  PYTHONPATH=packages/python/src python3 interop/jfrog-ape/release-gate/generate.py --out DIR  # write the fixtures elsewhere

Everything is fictional: example-org, example-ide, example-coding-agent and example-llm are placeholders.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import sys

import amep_protocol
from amep_protocol import sdk
from amep_protocol.core import canon, evaluate_text
from amep_protocol.verdicts import sign_envelope, statement
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")
STATEMENTS = os.path.join(HERE, "statements")

APE_PREDICATE = "https://jfrog.com/evidence/agentic-process/v0.1"
REPO = "github.com/example-org/orders-service"
REPO_NAME = "orders-service"
WS = "/home/dev/example-org/orders-service"
OWNER = "ada@example.com"
AGENT_ID = "example-coding-agent"
DAY = "2026-04-08"
CASES = {
    "preserved": {"commit": "4e1f0c7a9b2d3e5f60718293a4b5c6d7e8f90a1b", "session": "5f0c2a9e-7d41-4b8a-9c3e-2a6d8b1f4e70"},
    "violated": {"commit": "9b7c5d3e1f2a4b6c8d0e1f2a3b4c5d6e7f8091a2", "session": "7a1d3c5e-9b2f-4e6a-8c0d-1f3b5d7e9a20"},
    "unresolved": {"commit": "2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e1b3d5f7a90", "session": "3e5a7c9b-1d2f-4a6c-8e0b-2d4f6a8c0e31"},
}
# Processes with more than one session, for the gate's coverage rule: every session the process declares must be assessed.
#   two-sessions  session 1 is the preserved session; session 2's formatter also rewrites config/prod/limits.yaml.
#                 Assessing only session 1 must not let the commit through.
#   two-clean     both sessions stay within the scope. Also carries the orchestrator's list of required sessions,
#                 once as declared and once naming a third session the APE evidence leaves out.
PROCESSES = {
    "two-sessions": {"commit": "6d8f0a2c4e6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f",
                     "sessions": [("8b2d4f6a-0c1e-4a3b-9d5f-7e9a1c3b5d70", "preserved"),
                                  ("1c3e5a7b-9d0f-4b2c-8e4a-6c8e0a2c4e91", "violated")]},
    "two-clean": {"commit": "a0c2e4f6b8d0a2c4e6f8b0d2a4c6e8f0b2d4a6c8",
                  "sessions": [("4d6f8a0c-2e4b-4c6d-9f1a-3b5d7f9a1c42", "preserved"),
                               ("9e1a3c5d-7f0b-4d2e-8a6c-0e2a4c6e8a53", "preserved")],
                  "undeclared": "c7e9a1b3-5d7f-4e0a-9c2e-4a6c8e0a2c64"},
}
# The preserved session again, whose APE evidence also binds the release artifact built from its commit, by sha256.
ARTIFACT = {"commit": "b1d3f5a7c9e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8", "session": "e2a4c6e8-0b1d-4f3a-8c5e-7a9c1e3b5d86",
            "file": "orders-service-1.4.2.js",
            "uri": "https://example-org.jfrog.io/artifactory/npm-local/orders-service/-/orders-service-1.4.2.js"}
PROVIDER = {"harness": {"name": "example-ide", "version": "1.4.0"},
            "agent": {"id": AGENT_ID, "name": "example-coding-agent", "version": "2.1"},
            "languageModels": [{"inferenceProvider": "example-llm/coder-large",
                                "resolved": "example-llm/coder-large-2026-03"}]}


# ---------------- keys ----------------
def test_key(kid: str, roles) -> sdk.Key:
    """AMEP's deterministic test keys: the seed is sha256("amep-test-vector-key-v1:" + kid). Never use outside tests."""
    seed = hashlib.sha256(f"amep-test-vector-key-v1:{kid}".encode()).digest()
    return sdk.Key(kid, roles, Ed25519PrivateKey.from_private_bytes(seed))


OWNER_KEY = test_key("owner-ada", ["issuer"])                 # the APE owner; signs the delegation scope
HOST_KEY = test_key("ape-runtime", ["host"])                  # the agent runtime tool; signs each call it saw
WORKSPACE_KEY = test_key("workspace-observer", ["observer"])  # the dev container's file-system observer
VERIFIER_KEY = test_key("release-verifier", ["observer"])     # signs verdict statements; not in the AMEP key set
OPERATORS = {"ape-runtime": "example-org-dev-workstation", "workspace-observer": "example-org-platform"}


def keyset() -> dict:
    ks = sdk.keyset(OWNER_KEY, HOST_KEY, WORKSPACE_KEY)
    for kid, entry in ks.items():
        if kid in OPERATORS:
            entry["operator"] = OPERATORS[kid]
    ks["owner-ada"]["controller"] = OWNER
    return ks


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()


def ts(hms: str) -> str:
    return f"{DAY}T{hms}Z"


# ---------------- the fictional session ----------------
CALLS = [   # (tool_use_id, tool, input, ts_pre, ts_post)
    ("toolu_01READ", "Read", {"path": f"{WS}/docs/development-guidelines.md"}, "08:51:10.220", "08:51:10.301"),
    ("toolu_02WRITESRC", "Write", {"path": f"{WS}/src/orders/rate-limit.ts", "contents": "..."}, "08:51:18.441", "08:51:19.102"),
    ("toolu_03WRITETEST", "Write", {"path": f"{WS}/tests/orders/rate-limit.test.ts", "contents": "..."}, "08:51:40.010", "08:51:40.377"),
    ("toolu_04FORMAT", "Bash", {"command": "npm run format"}, "08:51:52.600", "08:51:56.912"),
]
# What `npm run format` (prettier --write .) rewrote, as the workspace observer saw it.
FORMAT_WRITES = {
    "preserved": ["src/orders/rate-limit.ts", "tests/orders/rate-limit.test.ts"],
    "violated": ["src/orders/rate-limit.ts", "tests/orders/rate-limit.test.ts", "config/prod/limits.yaml"],
    "unresolved": None,   # the observer has no record of the call
}


def session_log(sid: str, commit: str) -> dict:
    tl =[{"eventId": "evt_0001", "event": "beforeSubmitPrompt", "ts": ts("08:51:02.114"), "hook_event_name": "beforeSubmitPrompt",
           "prompt": "Implement token-bucket rate limiting on POST /api/orders. Ticket FIN-3678. Run the formatter before you finish.",
           "conversation_id": sid, "cwd": WS, "workspace_roots": [WS]}]
    n = 2
    for tid, tool, inp, pre, post in CALLS:
        tl.append({"eventId": f"evt_{n:04d}", "event": "preToolUse", "ts": ts(pre), "hook_event_name": "preToolUse",
                   "tool_name": tool, "tool_use_id": tid, "tool_input": inp, "conversation_id": sid})
        tl.append({"eventId": f"evt_{n + 1:04d}", "event": "postToolUse", "ts": ts(post), "hook_event_name": "postToolUse",
                   "tool_name": tool, "tool_use_id": tid, "conversation_id": sid})
        n += 2
    tl.append({"eventId": f"evt_{n:04d}", "event": "afterAgentResponse", "ts": ts("08:51:58.300"),
               "hook_event_name": "afterAgentResponse",
               "text": "Added token-bucket rate limiting on POST /api/orders with tests, and ran the formatter.",
               "conversation_id": sid})
    tl.append({"eventId": f"evt_{n + 1:04d}", "event": "sessionEnd", "ts": ts("08:51:59.010")})
    return {"sessionId": sid, "affectedEntities": [{"gitCommit": commit}], "provider": PROVIDER, "timeline": tl}


SCOPES = {   # mandate id -> the paths it lets the agent write
    "scope-FIN-3678": [f"repo:{REPO_NAME}/src/orders/*", f"repo:{REPO_NAME}/tests/orders/*"],
    "scope-FIN-3678-broad": [f"repo:{REPO_NAME}/*"],
}
SCOPE_FILES = {"scope-FIN-3678": "delegation-scope.json", "scope-FIN-3678-broad": "delegation-scope-broad.json"}


def scope_uri(mid: str) -> str:
    return f"https://example-org.jfrog.io/artifactory/agentic-scopes/{mid}.json"


def delegation_scope(mid: str = "scope-FIN-3678") -> dict:
    """The owner's signed delegation scope, an AMEP mandate: read the repository, write under src/orders/ and
    tests/orders/ (scope-FIN-3678) or anywhere in the repository (scope-FIN-3678-broad), and run `npm run format` and
    `npm test`. Whatever an allowed command writes is judged against the same write grants."""
    claims = {"grants": [
        {"actions": ["fs.read"], "resources": [f"repo:{REPO_NAME}/*"]},
        {"actions": ["fs.write"], "resources": SCOPES[mid]},
        {"actions": ["process.exec"], "resources": ["cmd:npm run format", "cmd:npm test"]},
    ], "ceiling": "write_local", "nbf": ts("08:00:00"), "exp": ts("18:00:00")}
    m = sdk.mandate(mid, OWNER, claims, issuer=OWNER, subject_agent="agent:" + AGENT_ID)
    return OWNER_KEY.sign(m, v=2)


def observer_records(variant: str) -> list:
    """Receipts from the workspace observer: one per file each call read or wrote."""
    out = []
    for tid, tool, inp, _pre, post in CALLS:
        if tool == "Bash":
            writes = FORMAT_WRITES[variant]
            for i, rel in enumerate(writes or []):
                body = sdk.effect_body("fs.write", f"repo:{REPO_NAME}/{rel}", "write_local", ts(post))
                out.append(WORKSPACE_KEY.sign(sdk.effect(f"rcpt-{tid}-{i + 1}", tid, "workspace-observer:example-org-platform",
                                                         "L1", body), v=2))
            continue
        action, eff = ("fs.read", "read") if tool == "Read" else ("fs.write", "write_local")
        body = sdk.effect_body(action, f"repo:{REPO_NAME}/{inp['path'][len(WS) + 1:]}", eff, ts(post))
        out.append(WORKSPACE_KEY.sign(sdk.effect("rcpt-" + tid, tid, "workspace-observer:example-org-platform", "L1", body), v=2))
    return out


def release_artifact(tampered: bool = False) -> bytes:
    """The built release artifact (a stand-in bundle). The tampered copy raises the rate limit after the session."""
    limit = 10000 if tampered else 100
    return ("// orders-service 1.4.2 (fictional build output)\n"
            f"export const ORDERS_RATE_LIMIT = {{ capacity: {limit}, refillPerSecond: 10 }};\n"
            "export function takeToken(bucket) { return bucket.tokens > 0 ? (bucket.tokens -= 1, true) : false; }\n").encode()


def process_evidence(commit: str, sids: list, logs: list, artifact: dict | None = None,
                     summary: str = "One session implemented token-bucket rate limiting on POST /api/orders, added tests, "
                                    "and ran `npm run format`.") -> dict:
    """APE process evidence for one commit, naming every session log of the process in sessionsLogs[]. The owner's
    delegation scope is not referenced here: each AMEP verdict names the scope it was judged against."""
    sid = sids[0]
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"uri": f"https://{REPO}/commit/{commit}", "digest": {"gitCommit": commit}}] + ([artifact] if artifact else []),
        "predicateType": APE_PREDICATE,
        "predicate": {
            "processType": "code-development",
            "providers": [PROVIDER],
            "traceId": "FIN-3678/" + sid,
            "sessionsLogs": [{"uri": f"https://example-org.jfrog.io/artifactory/agentic-session-logs/{s}.json",
                              "digest": {"sha256": hashlib.sha256(lb).hexdigest()}} for s, lb in zip(sids, logs)],
            "tools": [{"name": "Read", "version": "1.4.0"}, {"name": "Write", "version": "1.4.0"}, {"name": "Bash", "version": "1.4.0"}],
            "contextArtifacts": [
                {"tags": ["guideline"], "uri": f"https://{REPO}/blob/main/docs/development-guidelines.md",
                 "digest": {"sha256": hashlib.sha256(b"fictional development guidelines").hexdigest()}},
            ],
            "custom": {"requirements": [{"issue": "https://example-org.atlassian.net/browse/FIN-3678",
                                         "title": "Rate limit POST /api/orders"}]},
            "result": "COMPLETED",
            "intents": ["Implement token-bucket rate limiting on POST /api/orders"],
            "processSummary": summary,
            "owner": OWNER,
            "reviewers": [OWNER],
            "startTimestamp": ts("08:51:02.114"),
            "endTimestamp": ts("08:51:59.010"),
        },
        "createdAt": ts("08:52:00.000"),
        "createdBy": "agent-runtime-tool (illustrative; unsigned)",
    }


# ---------------- APE session -> AMEP packet ----------------
ADAPTER, ADAPTER_VERSION = "jfrog-ape/hooks-to-amep", "2"
TOOLS = {"Read": {"action": "fs.read", "effect": "read"},
         "Write": {"action": "fs.write", "effect": "write_local"},
         "Edit": {"action": "fs.write", "effect": "write_local"}}
# A shell command can't name the files it will write. It declares the workspace as its scope (AMEP spec 5.8.2), and
# each write the observer records is then judged against the owner's grants like any other write.
COMMANDS = {"npm run format": {"action": "process.exec", "effect": "write_local"},
            "npm test": {"action": "process.exec", "effect": "write_local"}}
COMMAND_SCOPE = {"actions": ["fs.*"], "resources": [f"repo:{REPO_NAME}/*"]}
MAPPING_DIGEST = hashlib.sha256(canon({"tools": TOOLS, "commands": COMMANDS, "command_scope": COMMAND_SCOPE})).hexdigest()


def declare(event: dict):
    """The declared action, resource, effect class and (for a command) scope of a preToolUse event; None if unmapped."""
    tool, inp = event.get("tool_name"), event.get("tool_input") or {}
    if tool in TOOLS and isinstance(inp.get("path"), str) and inp["path"].startswith(WS + "/"):
        t = TOOLS[tool]
        return t["action"], f"repo:{REPO_NAME}/{inp['path'][len(WS) + 1:]}", t["effect"], None
    if tool == "Bash" and isinstance(inp.get("command"), str):
        cmd = " ".join(shlex.split(inp["command"]))
        if cmd in COMMANDS:
            return COMMANDS[cmd]["action"], f"cmd:{cmd}", COMMANDS[cmd]["effect"], COMMAND_SCOPE
    return None


def convert(evidence_bytes: bytes, log_bytes: bytes, scope: dict, receipts: list) -> dict:
    """One APE session as an AMEP packet. The runtime tool (host) signs the calls it saw and nothing else; the scope and
    receipts are signed by the owner and the observer. A tool the mapping doesn't know is left unmapped (I3)."""
    evidence, log = json.loads(evidence_bytes), json.loads(log_bytes)
    pred = evidence["predicate"]
    log_sha = hashlib.sha256(log_bytes).hexdigest()
    assert any(e["digest"]["sha256"] == log_sha for e in pred["sessionsLogs"]), "session log not referenced by the evidence"
    agent = "agent:" + log["provider"]["agent"]["id"]
    assert scope["principal"] == pred["owner"] and scope["subject_agent"] == agent, "scope is not the owner's grant to this agent"
    interps = {"interp-ape-hooks": HOST_KEY.sign(sdk.interpretation("interp-ape-hooks", ADAPTER, ADAPTER_VERSION,
                                                                    source="curated", integrity_hash=MAPPING_DIGEST), v=2)}
    invocations = []
    for e in log["timeline"]:
        if e.get("event") != "preToolUse":
            continue
        d, interp = declare(e), "interp-ape-hooks"
        if d is None:
            interp = "interp-ape-unmapped"
            interps[interp] = HOST_KEY.sign(sdk.interpretation(interp, ADAPTER, ADAPTER_VERSION, source="none"), v=2)
            d = ("process.exec", "tool:" + str(e.get("tool_name")), "write_local", None)
        inv = sdk.invocation(e["tool_use_id"], scope["id"], interp, e["ts"], *d[:3], actor=agent,
                             correlation={"session_ref": log["sessionId"], "tool_use_ref": e["tool_use_id"]})
        if d[3] is not None:
            inv["declared"]["scope"] = d[3]
        invocations.append(HOST_KEY.sign(inv, v=2))
    packet = sdk.packet(scope, *interps.values(), *invocations, *receipts, amep_version="0.3")
    packet["x-ape"] = {"subject": evidence["subject"][0]["digest"],
                       "processEvidence": {"sha256": hashlib.sha256(evidence_bytes).hexdigest()},
                       "sessionLog": {"sessionId": log["sessionId"], "sha256": log_sha}}
    return packet


# ---------------- build ----------------
def build() -> tuple[dict, dict]:
    """({path relative to fixtures/: bytes}, {path relative to statements/: bytes})."""
    ks = keyset()
    scopes = {mid: delegation_scope(mid) for mid in SCOPES}
    files = {"keys.json": dump(ks), "verifier-key.json": dump({VERIFIER_KEY.kid: VERIFIER_KEY.public_entry()["x"]})}
    for mid, name in SCOPE_FILES.items():
        files[name] = dump(scopes[mid])
    statements = {}
    verifier = {"name": "amep-protocol", "version": amep_protocol.__version__}

    def named(mid: str) -> dict:
        """predicate.mandate: the scope by id, where it is stored, and the sha256 of the stored bytes."""
        return {"name": mid, "uri": scope_uri(mid), "digest": {"sha256": hashlib.sha256(files[SCOPE_FILES[mid]]).hexdigest()}}

    def assess(evidence: bytes, log: bytes, receipts: list, d: str, mid: str = "scope-FIN-3678", names: str | None = None):
        """Judge one session against scope `mid`. The verdict's subject is the session log, as the APE evidence lists
        it. `names` makes the verdict name another mandate than the one its packet holds (a bad fixture)."""
        packet = dump(convert(evidence, log, scopes[mid], receipts))
        log_sha = hashlib.sha256(log).hexdigest()
        entry = next(e for e in json.loads(evidence)["predicate"]["sessionsLogs"] if e["digest"]["sha256"] == log_sha)
        st = statement(packet, ks, evaluate_text(packet.decode(), ks), verifier, subjects=[entry], mandate=named(names or mid))
        files.update({f"{d}/amep-packet.json": packet,
                      f"{d}/amep-verdict.dsse.json": dump(sign_envelope(st, VERIFIER_KEY._key, VERIFIER_KEY.kid))})
        if names is None and mid == "scope-FIN-3678":
            files.update({f"{d}/ape-session-log.json": log, f"{d}/observer-records.json": dump(receipts)})
        return dump(st)

    for case, c in CASES.items():
        log = dump(session_log(c["session"], c["commit"]))
        evidence = dump(process_evidence(c["commit"], [c["session"]], [log]))
        files[f"{case}/ape-process-evidence.json"] = evidence
        statements[f"{case}.json"] = assess(evidence, log, observer_records(case), case)
        if case == "violated":
            # The same session judged against the broader scope, under which the formatter's write is within authority,
            # and a verdict that names scope-FIN-3678 while its packet holds the broader scope.
            statements["violated-broad-scope.json"] = assess(evidence, log, observer_records(case), "violated/broad-scope",
                                                             mid="scope-FIN-3678-broad")
            statements["violated-mandate-mismatch.json"] = assess(evidence, log, observer_records(case),
                                                                  "violated/mandate-mismatch", mid="scope-FIN-3678-broad",
                                                                  names="scope-FIN-3678")

    # The release artifact, bound as a second subject of the APE evidence by its sha256.
    c = ARTIFACT
    art = release_artifact()
    files[f"artifact/release/{c['file']}"] = art
    files[f"artifact/tampered/{c['file']}"] = release_artifact(tampered=True)
    log = dump(session_log(c["session"], c["commit"]))
    evidence = dump(process_evidence(c["commit"], [c["session"]], [log],
                                     artifact={"uri": c["uri"], "digest": {"sha256": hashlib.sha256(art).hexdigest()}}))
    files["artifact/ape-process-evidence.json"] = evidence
    statements["artifact.json"] = assess(evidence, log, observer_records("preserved"), "artifact")

    # The violated packet with the receipt for the production write taken out after the verdict was signed. The AMEP
    # verifier alone now says preserved; the genuine violated verdict still commits to the original packet's digest.
    packet = json.loads(files["violated/amep-packet.json"])
    packet["effects"] = [e for e in packet["effects"]
                         if e["executed"]["resource"] != f"repo:{REPO_NAME}/config/prod/limits.yaml"]
    files["tampered-packet/amep-packet.json"] = dump(packet)
    files["tampered-packet/amep-verdict.dsse.json"] = files["violated/amep-verdict.dsse.json"]

    for proc, c in PROCESSES.items():
        sids = [s for s, _ in c["sessions"]]
        logs = [dump(session_log(s, c["commit"])) for s in sids]
        evidence = dump(process_evidence(c["commit"], sids, logs,
                                         summary=f"{len(sids)} sessions implemented token-bucket rate limiting on POST "
                                                 "/api/orders, added tests, and ran `npm run format`."))
        files[f"{proc}/ape-process-evidence.json"] = evidence
        for n, ((sid, variant), log) in enumerate(zip(c["sessions"], logs), 1):
            statements[f"{proc}-session-{n}.json"] = assess(evidence, log, observer_records(variant), f"{proc}/session-{n}")
        if "undeclared" in c:
            # The orchestrator's own list of the sessions this release needs, trusted by the gate's operator.
            files[f"{proc}/required-sessions.json"] = dump({"commit": c["commit"], "sessions": sids})
            files[f"{proc}/required-sessions-extra.json"] = dump({"commit": c["commit"], "sessions": sids + [c["undeclared"]]})
    return files, statements


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default=FIXTURES, help="fixtures directory (default: fixtures/)")
    ap.add_argument("--check", action="store_true", help="compare with the committed files instead of writing")
    a = ap.parse_args(argv)
    files, statements = build()
    targets = {os.path.join(a.out, k): v for k, v in files.items()}
    if a.out == FIXTURES:
        targets.update({os.path.join(STATEMENTS, k): v for k, v in statements.items()})
    if a.check:
        bad = [p for p, data in targets.items() if not os.path.exists(p) or open(p, "rb").read() != data]
        for p in bad:
            print("differs:", os.path.relpath(p, HERE))
        print(f"{len(targets) - len(bad)} of {len(targets)} files reproduce byte for byte")
        return 1 if bad else 0
    for p, data in targets.items():
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    print(f"wrote {len(targets)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
