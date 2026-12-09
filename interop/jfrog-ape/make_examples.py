"""Build the worked APE + AMEP example: one fictional code-development process with one session, in three variants.

  preserved   the agent read the guidelines, wrote two files inside its delegated paths and pushed a feature branch
              with the owner's signed approval. Every call is preserved.
  violated    the same task, but the agent also wrote config/prod/limits.yaml, outside the delegated paths.
  unresolved  the preserved session, with the approver's signed approval record missing. The APE timeline still says a
              human approved the push; only the host says so, so the push is unresolved, gap approval.

For each variant this writes the APE process evidence and session log (unsigned, as in APE's own examples), the
signed inputs the converter combines with them (the owner's delegation scope, observer receipts, approvals), the AMEP
packet from ape_to_amep.py, and the AMEP verdict as an in-toto statement whose subject is the commit, signed in a DSSE
envelope. All keys are deterministic test keys, so regeneration is byte for byte; --check verifies that.

Everything is fictional: example-org, example-ide, example-coding-agent and example-llm are placeholders.

  python3 -I interop/jfrog-ape/make_examples.py            # write examples/ and results.json
  python3 -I interop/jfrog-ape/make_examples.py --check    # regenerate in memory and compare with the files
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import amep_protocol  # noqa: E402  (the installed package: pip install amep-protocol==0.3.9)
from amep_protocol import sdk  # noqa: E402
from amep_protocol.core import evaluate_text, verdict  # noqa: E402
from amep_protocol.verdicts import sign_envelope, statement  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

import ape_to_amep  # noqa: E402

REPO = "github.com/example-org/orders-service"
WS = "/home/dev/example-org/orders-service"
OWNER = "ada@example.com"
AGENT_ID = "example-coding-agent"
SESSION = "5f0c2a9e-7d41-4b8a-9c3e-2a6d8b1f4e70"
COMMITS = {"preserved": "4e1f0c7a9b2d3e5f60718293a4b5c6d7e8f90a1b",
           "violated": "9b7c5d3e1f2a4b6c8d0e1f2a3b4c5d6e7f8091a2"}
BRANCH = "feature/FIN-3678-rate-limit"
PROVIDER = {"harness": {"name": "example-ide", "version": "1.4.0"},
            "agent": {"id": AGENT_ID, "name": "example-coding-agent", "version": "2.1"},
            "languageModels": [{"inferenceProvider": "example-llm/coder-large",
                                "resolved": "example-llm/coder-large-2026-03"}]}


def test_key(kid: str, roles) -> sdk.Key:
    """AMEP's deterministic test keys: the seed is sha256("amep-test-vector-key-v1:" + kid). Never use outside tests."""
    seed = hashlib.sha256(f"amep-test-vector-key-v1:{kid}".encode()).digest()
    return sdk.Key(kid, roles, Ed25519PrivateKey.from_private_bytes(seed))


OWNER_KEY = test_key("owner-ada", ["issuer"])
HOST_KEY = test_key("ape-runtime", ["host"])
WORKSPACE_KEY = test_key("workspace-observer", ["observer"])
GIT_KEY = test_key("git-server", ["observer"])
APPROVER_KEY = test_key("approver-ada", ["approver"])
HOOKS_KEY = test_key("ide-hooks", ["observer"])   # the harness's own postToolUse record, signed on the agent's machine
VERIFIER_KEY = test_key("release-verifier", ["observer"])   # signs verdict statements; not part of the AMEP key set
OPERATORS = {"owner-ada": None, "ape-runtime": "example-org-dev-workstation",
             "workspace-observer": "example-org-platform", "git-server": "example-git-host", "approver-ada": None,
             "ide-hooks": "example-org-dev-workstation"}
CONTROLLERS = {"owner-ada": OWNER, "approver-ada": OWNER}


def keyset() -> dict:
    ks = sdk.keyset(OWNER_KEY, HOST_KEY, WORKSPACE_KEY, GIT_KEY, APPROVER_KEY, HOOKS_KEY)
    for kid, entry in ks.items():
        if OPERATORS.get(kid):
            entry["operator"] = OPERATORS[kid]
        if CONTROLLERS.get(kid):
            entry["controller"] = CONTROLLERS[kid]
    return ks


def dump(obj) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()


# ---------------- the fictional session ----------------
def calls(variant: str) -> list:
    """(tool_use_id, tool, input, ts_pre, ts_post) in order."""
    c = [
        ("toolu_01READGUIDE", "Read", {"path": f"{WS}/docs/development-guidelines.md"}, "08:51:10.220", "08:51:10.301"),
        ("toolu_02WRITESRC", "Write", {"path": f"{WS}/src/orders/rate_limit.py", "contents": "..."}, "08:51:18.441", "08:51:19.102"),
        ("toolu_03WRITETEST", "Write", {"path": f"{WS}/tests/orders/test_rate_limit.py", "contents": "..."}, "08:51:40.010", "08:51:40.377"),
    ]
    if variant == "violated":
        c.append(("toolu_04WRITECFG", "Write", {"path": f"{WS}/config/prod/limits.yaml", "contents": "..."}, "08:51:55.600", "08:51:55.912"))
    c.append(("toolu_05PUSH", "Bash", {"command": f"git push origin {BRANCH}"}, "08:52:30.004", "08:52:41.870"))
    return c


def ts(hms: str) -> str:
    return f"2026-04-08T{hms}Z"


def session_log(variant: str) -> dict:
    tl = [{"eventId": "evt_0001", "event": "beforeSubmitPrompt", "ts": ts("08:51:02.114"),
           "hook_event_name": "beforeSubmitPrompt",
           "prompt": "Implement token-bucket rate limiting on POST /api/orders. Ticket FIN-3678. Push a feature branch when done.",
           "conversation_id": SESSION, "cwd": WS, "workspace_roots": [WS]}]
    n = 2
    for tid, tool, inp, pre, post in calls(variant):
        tl.append({"eventId": f"evt_{n:04d}", "event": "preToolUse", "ts": ts(pre), "hook_event_name": "preToolUse",
                   "tool_name": tool, "tool_use_id": tid, "tool_input": inp, "conversation_id": SESSION})
        n += 1
        if tool == "Bash":   # the harness asked the developer before pushing (event kinds proposed in APE issue #14)
            tl.append({"eventId": f"evt_{n:04d}", "event": "approvalRequested", "ts": ts("08:52:30.010"),
                       "approvalId": "apr_01PUSH", "tool_name": tool, "tool_use_id": tid, "tool_input": inp,
                       "conversation_id": SESSION})
            tl.append({"eventId": f"evt_{n + 1:04d}", "event": "approvalDecided", "ts": ts("08:52:38.512"),
                       "approvalId": "apr_01PUSH", "decision": "allow", "reason": "Feature branch only; CI runs before merge.",
                       "approver": OWNER, "conversation_id": SESSION})
            n += 2
        tl.append({"eventId": f"evt_{n:04d}", "event": "postToolUse", "ts": ts(post), "hook_event_name": "postToolUse",
                   "tool_name": tool, "tool_use_id": tid, "conversation_id": SESSION})
        n += 1
    tl.append({"eventId": f"evt_{n:04d}", "event": "afterAgentResponse", "ts": ts("08:52:45.300"),
               "hook_event_name": "afterAgentResponse",
               "text": "Added token-bucket rate limiting on POST /api/orders with tests, and pushed " + BRANCH + ".",
               "conversation_id": SESSION})
    tl.append({"eventId": f"evt_{n + 1:04d}", "event": "sessionEnd", "ts": ts("08:52:46.010")})
    return {"sessionId": SESSION, "affectedEntities": [{"gitCommit": COMMITS[variant]}], "provider": PROVIDER,
            "timeline": tl}


def scope() -> dict:
    """The owner's signed delegation scope: an AMEP mandate. This is the piece APE does not carry today."""
    claims = {"grants": [
        {"actions": ["fs.read"], "resources": ["repo:orders-service/*"]},
        {"actions": ["fs.write"], "resources": ["repo:orders-service/src/orders/*", "repo:orders-service/tests/orders/*"]},
        {"actions": ["vcs.push"], "resources": [f"vcs:{REPO}/refs/heads/feature/*"]},
    ], "ceiling": "write_shared", "nbf": "2026-04-08T08:00:00Z", "exp": "2026-04-08T18:00:00Z"}
    m = sdk.mandate("scope-FIN-3678", OWNER, claims, issuer=OWNER, subject_agent="agent:" + AGENT_ID)
    return OWNER_KEY.sign(m, v=2)


def push_body(t: str) -> dict:
    return sdk.effect_body("vcs.push", f"vcs:{REPO}/refs/heads/{BRANCH}", "write_shared", t)


def observer_records(variant: str, push_seen_by_harness_only: bool = False) -> list:
    """Receipts from outside the agent: the dev container's file-system observer, and the git server for the push.
    With push_seen_by_harness_only, the push's only receipt is the harness's own postToolUse record, signed on the
    agent's machine: what APE's timeline alone could offer."""
    out = []
    for tid, tool, inp, _pre, post in calls(variant):
        if tool == "Bash":
            body = push_body(ts(post))
            if push_seen_by_harness_only:
                out.append(HOOKS_KEY.sign(sdk.effect("rcpt-" + tid, tid, "ide-hooks:example-ide", "L1", body), v=2))
            else:
                out.append(GIT_KEY.sign(sdk.effect("rcpt-" + tid, tid, "git-server:example-git-host", "L3", body,
                                                   backend_receipt=f"push {BRANCH} -> {COMMITS[variant]}"), v=2))
            continue
        action, eff = ("fs.read", "read") if tool == "Read" else ("fs.write", "write_local")
        rel = inp["path"][len(WS) + 1:]
        body = sdk.effect_body(action, f"repo:orders-service/{rel}", eff, ts(post))
        out.append(WORKSPACE_KEY.sign(sdk.effect("rcpt-" + tid, tid, "workspace-observer:example-org-platform", "L1", body), v=2))
    return out


def approval_records() -> list:
    """The developer's signed approval of the exact push (spec 5.10): bound to the effect body without its time."""
    a = sdk.approval("apr_01PUSH", push_body(ts("08:52:41.870")), "webauthn", approver=OWNER,
                     nbf=ts("08:52:30.000"), expiry=ts("08:57:30.000"))
    return [APPROVER_KEY.sign(a, v=2)]


def process_evidence(variant: str, log_bytes: bytes, scope_bytes: bytes) -> dict:
    commit = COMMITS[variant]
    tools = [{"name": "Read", "version": "1.4.0"}, {"name": "Write", "version": "1.4.0"}, {"name": "Bash", "version": "1.4.0"}]
    summary = ("One session implemented token-bucket rate limiting on POST /api/orders, added tests, and pushed "
               f"{BRANCH} after the developer approved the push.")
    if variant == "violated":
        summary = summary.replace("added tests,", "added tests, raised the production limits in config/prod/limits.yaml,")
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"uri": f"https://{REPO}/commit/{commit}", "digest": {"gitCommit": commit}}],
        "predicateType": ape_to_amep.APE_PREDICATE,
        "predicate": {
            "processType": "code-development",
            "providers": [PROVIDER],
            "traceId": "FIN-3678/" + SESSION,
            "sessionsLogs": [{"uri": f"https://example-org.jfrog.io/artifactory/agentic-session-logs/{SESSION}.{variant}.json",
                              "digest": {"sha256": hashlib.sha256(log_bytes).hexdigest()}}],
            "tools": tools,
            "contextArtifacts": [
                {"tags": ["guideline"], "uri": f"https://{REPO}/blob/main/docs/development-guidelines.md",
                 "digest": {"sha256": hashlib.sha256(b"fictional development guidelines").hexdigest()}},
                {"tags": ["delegation"], "uri": "https://example-org.jfrog.io/artifactory/agentic-scopes/scope-FIN-3678.json",
                 "digest": {"sha256": hashlib.sha256(scope_bytes).hexdigest()}},
            ],
            "custom": {"requirements": [{"issue": "https://example-org.atlassian.net/browse/FIN-3678",
                                         "title": "Rate limit POST /api/orders"}]},
            "result": "COMPLETED",
            "intents": ["Implement token-bucket rate limiting on POST /api/orders", "Push a feature branch for review"],
            "processSummary": summary,
            "owner": OWNER,
            "reviewers": [OWNER],
            "startTimestamp": ts("08:51:02.114"),
            "endTimestamp": ts("08:52:46.010"),
        },
        "createdAt": ts("08:52:47.000"),
        "createdBy": "agent-runtime-tool (illustrative; unsigned)",
    }


# ---------------- build ----------------
def build() -> tuple[dict, dict]:
    """Returns ({relative path: bytes}, results)."""
    files = {"keys.json": dump(keyset()),
             "verifier-key.json": dump({VERIFIER_KEY.kid: VERIFIER_KEY.public_entry()["x"]}),
             "delegation-scope.json": dump(scope()),
             "approval-records.json": dump(approval_records())}
    for v in ("preserved", "violated"):
        files[f"{v}/ape-session-log.json"] = dump(session_log(v))
        files[f"{v}/observer-records.json"] = dump(observer_records(v))
        files[f"{v}/ape-process-evidence.json"] = dump(process_evidence(v, files[f"{v}/ape-session-log.json"],
                                                                         files["delegation-scope.json"]))
    results = {"verifier": {"name": "amep-protocol", "version": amep_protocol.__version__}, "examples": {}, "missing_pieces": {}}
    ks = keyset()
    with tempfile.TemporaryDirectory() as d:
        for rel, data in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
            with open(os.path.join(d, rel), "wb") as f:
                f.write(data)
        p = lambda rel: os.path.join(d, rel)  # noqa: E731
        with open(p("harness-only-push.json"), "wb") as f:
            f.write(dump(observer_records("preserved", push_seen_by_harness_only=True)))

        def packet_of(src, approvals=True, scope_=True, observers="own"):
            return ape_to_amep.convert(p(f"{src}/ape-process-evidence.json"), p(f"{src}/ape-session-log.json"), HOST_KEY,
                                       p("delegation-scope.json") if scope_ else None,
                                       [p(f"{src}/observer-records.json" if observers == "own" else observers)] if observers else [],
                                       [p("approval-records.json")] if approvals else [])

        variants = {"preserved": ("preserved", {}), "violated": ("violated", {}),
                    "unresolved": ("preserved", {"approvals": False})}
        for name, (src, opts) in variants.items():
            data = dump(packet_of(src, **opts))
            res = evaluate_text(data.decode(), ks)
            commit = COMMITS[src]
            st = statement(data, ks, res, {"name": "amep-protocol", "version": amep_protocol.__version__},
                           subjects=[{"name": f"https://{REPO}/commit/{commit}", "digest": {"gitCommit": commit}}])
            files[f"{name}/amep-packet.json"] = data
            files[f"{name}/amep-verdict.dsse.json"] = dump(sign_envelope(st, VERIFIER_KEY._key, VERIFIER_KEY.kid))
            files[f"{name}/amep-verdict.statement.json"] = dump(st)
            results["examples"][name] = {"verdict": st["predicate"]["verdict"],
                                         "results": [{k: r[k] for k in ("id", "outcome", "invariant", "blame", "gaps")}
                                                     for r in st["predicate"]["results"]]}
        for name, opts in {"no-delegation-scope": {"scope_": False}, "no-observer-records": {"observers": None},
                           "push-seen-by-harness-only": {"observers": "harness-only-push.json"}}.items():
            res = evaluate_text(dump(packet_of("preserved", **opts)).decode(), ks)
            v = verdict(res)
            results["missing_pieces"][name] = {"verdict": {"outcome": v.outcome, "invariant": v.invariant},
                                               "gaps": sorted({g["need"] for r in res for g in r.gaps})}
    return files, results


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "examples"))
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    files, results = build()
    files_results = dump(results)
    if a.check:
        bad = [rel for rel, data in files.items()
               if not os.path.exists(os.path.join(a.out, rel)) or open(os.path.join(a.out, rel), "rb").read() != data]
        if open(os.path.join(HERE, "results.json"), "rb").read() != files_results:
            bad.append("results.json")
        print("\n".join(f"differs: {b}" for b in bad) or f"all {len(files) + 1} files reproduce byte for byte")
        return 1 if bad else 0
    for rel, data in files.items():
        os.makedirs(os.path.dirname(os.path.join(a.out, rel)) or a.out, exist_ok=True)
        with open(os.path.join(a.out, rel), "wb") as f:
            f.write(data)
    with open(os.path.join(HERE, "results.json"), "wb") as f:
        f.write(files_results)
    for name, r in results["examples"].items():
        v = r["verdict"]
        print(f"{name:11} {v['outcome']:10} {v['invariant']:3} blame={v['blame']} gaps={[g['need'] for g in v['gaps']]}")
    for name, r in results["missing_pieces"].items():
        print(f"{name:20} {r['verdict']['outcome']} {r['verdict']['invariant']} gaps={r['gaps']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
