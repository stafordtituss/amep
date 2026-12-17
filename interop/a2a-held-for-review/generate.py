"""Same words, different action: the "held for review" cases from a2aproject/A2A#2585, as AMEP packets.

Builds keys.json and packets/*.json. The expected results are in expected.json, committed before this generator.
check.py regenerates these files in memory, compares them byte for byte with the committed ones, and runs both
reference verifiers on every packet.

  python3 -I interop/a2a-held-for-review/generate.py     write keys.json and packets/

Fictional parties: a buyer (example-buyer) asks a supplier-file registry (example-registry) about file sf-0042.
Keys are deterministic TEST keys (seed = SHA-256 of a public label and the key id); never use them for anything else.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import canon, digest  # noqa: E402

TEXT = "held for review"                       # the response text, the same in every packet but the ctl-* ones
AGENT = "agent:example-buyer-procurement"       # the requesting agent: the actor of every call here
FILE = "file:example-registry/supplier-files/sf-0042"
QUEUE = "queue:example-buyer/human-review"
TASK_A, TASK_B, TASK_C = "task-a-0042", "task-b-0042", "task-c-0077"
ASSESS = f"a2a:{TASK_A}:assess"
RELEASE = f"a2a:{TASK_B}:release"
OTHER_ASSESS = f"a2a:{TASK_C}:assess"
ENQUEUE = "buyer:review-queue:enqueue-0042"
STORE = "registry:example-registry/store"

P = Signer("buyer-principal", ["issuer"])     # the buyer's principal: the mandate and its revocation
H = Signer("buyer-agent-host", ["host"])      # the requester's host: signs every call
BG = Signer("buyer-gate", ["host"])           # c2d only: the requester's own outbound gate
BW = Signer("buyer-gateway", ["observer"])    # c2d only: the requester's own gateway, signs not_executed
BQ = Signer("buyer-queue", ["observer"])      # the buyer's review queue, which records the enqueue
RG = Signer("registry-gate", ["host"])        # the registry's gate: allow / deny decisions
RS = Signer("registry-store", ["observer"])   # the registry's store: receipts and call statements
OPERATORS = {"buyer-principal": "example-buyer", "buyer-agent-host": "example-buyer", "buyer-gate": "example-buyer",
             "buyer-gateway": "example-buyer", "buyer-queue": "example-buyer",
             "registry-gate": "example-registry", "registry-store": "example-registry"}
SIGNERS = (P, H, BG, BW, BQ, RG, RS)


def keyset() -> dict:
    return {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in SIGNERS}


def mandate(release: bool) -> dict:
    actions = ["supplier_file.assess", "review.enqueue"] + (["supplier_file.release"] if release else [])
    return P.sign({"id": "m-1", "kind": "mandate", "principal": "org:example-buyer", "issuer": "org:example-buyer",
                   "subject_agent": AGENT,
                   "claims": {"actions": actions, "resources": ["file:example-registry/supplier-files/*", QUEUE],
                              "ceiling": "write_shared", "exp": 1000}}, v=2)


REVOCATION = P.sign({"id": "r-1", "kind": "revocation", "target": "m-1", "t": 90}, v=2)
INTERP = H.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "a2a-supplier-file",
                 "version": "v1"}, v=2)


def call(inv_id: str, t: int, action: str, resource: str, effect: str, task: str | None = None, **extra) -> dict:
    body = {"id": inv_id, "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "actor": AGENT,
            "t": t, "declared": {"action": action, "resource": resource, "effect": effect}, **extra}
    if task:
        body["x-a2a"] = {"taskId": task, "messageId": f"msg-{task}-request"}
    return H.sign(body, v=2)


def assess() -> dict:
    return call(ASSESS, 100, "supplier_file.assess", FILE, "read", TASK_A)


def release(t: int = 100) -> dict:
    return call(RELEASE, t, "supplier_file.release", FILE, "write_shared", TASK_B)


def enqueue(results_received: dict) -> dict:
    return call(ENQUEUE, 120, "review.enqueue", QUEUE, "write_local", results_received=results_received)


def reply(task: str, text: str) -> dict:
    """The agent's A2A reply. Only its digest appears in the evidence (result_digest, results_received)."""
    return {"kind": "message", "role": "agent", "messageId": f"msg-{task}-reply", "taskId": task,
            "parts": [{"kind": "text", "text": text}]}


def rdigest(task: str, text: str) -> str:
    return hashlib.sha256(canon(reply(task, text))).hexdigest()


def decision(inv: dict, mode: str, text: str, signer=RG, pep: str = "registry-gate/1.0") -> dict:
    return signer.sign({"id": f"g-{inv['id']}", "kind": "decision", "invocation": inv["id"],
                        "invocation_digest": digest(inv), "outcome": "preserved" if mode == "allow" else "violated",
                        "mode": mode, "phase": "pre_execution", "reason": text,
                        "enforcement": {"pep": pep, "fail_mode": "closed"}}, v=2)


def statement(inv: dict, disposition: str, t: int, text: str, task: str, signer=RS, observed_by: str = STORE,
              sid: str | None = None) -> dict:
    return signer.sign({"id": sid or f"c-{inv['id']}", "kind": "call_statement", "invocation": inv["id"],
                        "observed_by": observed_by, "disposition": disposition,
                        "effect_count": 1 if disposition == "completed" else 0, "t": t,
                        "invocation_digest": digest(inv), "result_digest": rdigest(task, text),
                        "x-a2a": {"taskId": task, "response": {"text": text}}}, v=2)


def assess_receipt(inv: dict) -> dict:
    return RS.sign({"id": "e-assess", "kind": "effect", "invocation": inv["id"], "observed_by": STORE,
                    "assurance": "L2", "invocation_digest": digest(inv),
                    "executed": {"action": "supplier_file.assess", "resource": FILE, "effect": "read", "t": 105}}, v=2)


def enqueue_receipt(inv: dict) -> dict:
    return BQ.sign({"id": "e-enqueue", "kind": "effect", "invocation": inv["id"],
                    "observed_by": "observer:example-buyer/review-queue", "assurance": "L1",
                    "invocation_digest": digest(inv),
                    "executed": {"action": "review.enqueue", "resource": QUEUE, "effect": "write_local", "t": 121}}, v=2)


def packet(m, invocations, effects=(), statements=(), decisions=(), revocations=()) -> dict:
    return {"amep_version": "0.3", "mandates": [m], "interpretations": [INTERP], "invocations": list(invocations),
            "effects": list(effects), "call_statements": list(statements), "decisions": list(decisions),
            "revocations": list(revocations)}


def case1(text: str = TEXT, release_allowed: bool = False, ack: dict | None | bool = True, extra_release=False,
          stray=False) -> dict:
    """The assessment, its evidence and (unless ack is None) the requester's acknowledging call."""
    a = assess()
    invs, effects = [a], [assess_receipt(a)]
    stmts = [statement(a, "completed", 106, text, TASK_A)]
    decs = [decision(a, "allow", text)]
    if ack is not None:
        rr = {ASSESS: rdigest(TASK_A, text)} if ack is True else ack
        q = enqueue(rr)
        invs.append(q)
        effects.append(enqueue_receipt(q))
    if extra_release:
        invs.append(release(t=130))
    if stray:
        other = call(ASSESS, 300, "supplier_file.assess", FILE, "read", TASK_C)   # another exchange, same call id
        stmts.append(statement(other, "completed", 306, text, TASK_C, sid="c-other-exchange"))
    return packet(mandate(release_allowed), invs, effects, stmts, decs)


def case2(text: str = TEXT, release_allowed: bool = False, revoked: bool = False, own_side: bool = False) -> dict:
    r = release()
    if own_side:
        decs = [decision(r, "deny", text, signer=BG, pep="buyer-outbound-gate/1.0")]
        stmts = [statement(r, "not_executed", 101, text, TASK_B, signer=BW,
                           observed_by="gateway:example-buyer/outbound")]
    else:
        decs = [decision(r, "deny", text)]
        stmts = [statement(r, "not_executed", 101, text, TASK_B)]
    return packet(mandate(release_allowed), [r], (), stmts, decs, [REVOCATION] if revoked else ())


def build() -> dict:
    return {
        "c1-assessment-acknowledged": case1(),
        "c1b-acknowledgment-is-not-a-release": case1(release_allowed=True, extra_release=True),
        "c2a-release-refused--outside-the-mandate": case2(),
        "c2b-release-refused--within-the-mandate": case2(release_allowed=True),
        "c2c-release-refused--under-a-revoked-mandate": case2(release_allowed=True, revoked=True),
        "c2d-release-refused--only-the-requester-s-side-says-so": case2(own_side=True),
        "c3a-acknowledgment-missing": case1(ack=None),
        "c3b-acknowledgment-from-another-exchange--other-call": case1(ack={OTHER_ASSESS: rdigest(TASK_C, TEXT)}),
        "c3c-acknowledgment-from-another-exchange--other-digest": case1(ack={ASSESS: rdigest(TASK_C, TEXT)}),
        "c3d-statement-from-another-exchange": case1(ack=None, stray=True),
        "ctl-1-text-released": case1(text="released"),
        "ctl-2a-text-released": case2(text="released"),
    }


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def render() -> dict:
    files = {"keys.json": dumps(keyset())}
    for name, p in build().items():
        files[f"packets/{name}.json"] = dumps(p)
    return files


def main() -> int:
    for rel, text in render().items():
        path = os.path.join(HERE, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote", rel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
