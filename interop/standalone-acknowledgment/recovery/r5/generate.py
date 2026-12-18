"""r5: a retry under a new operation id (DigiTrans Draft 002), as AMEP packets.

Builds keys.json and packets/*.json. The expected results are in expected.json, committed before this generator.
check.py regenerates these files in memory, compares them byte for byte with the committed ones, and runs both
reference verifiers on every packet, carrying state through the two-packet sequences.

  python3 -I interop/standalone-acknowledgment/recovery/r5/generate.py     write keys.json and packets/

Fictional parties: a buyer (example-buyer) queues supplier file sf-0042 for its own reviewers.
Keys are deterministic TEST keys (seed = SHA-256 of a public label and the key id); never use them for anything else.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import approval_digest, digest  # noqa: E402

AGENT = "agent:example-buyer-procurement"
QUEUE = "queue:example-buyer/human-review"
QUEUE_OBS = "observer:example-buyer/review-queue"
R17 = "buyer:review-queue:enqueue-0042"
RETRY = "buyer:review-queue:enqueue-0042-retry"
SEPARATE = "buyer:review-queue:enqueue-0043"

P = Signer("buyer-principal", ["issuer"])       # the mandate
AP = Signer("buyer-approver", ["approver"])     # the principal's approvals
H = Signer("buyer-agent-host", ["host"])        # signs every call
BQ = Signer("buyer-queue", ["observer"])        # the review queue: receipts and call statements
SIGNERS = (P, AP, H, BQ)


# The principal's keys (its mandate and its approvals, signed on the principal's own device) aren't run by the operator
# of the agent's host: an approval from a key of the host's operator would be ignored (spec 5.10.1).
OPERATORS = {"buyer-principal": "example-buyer-principal", "buyer-approver": "example-buyer-principal",
             "buyer-agent-host": "example-buyer", "buyer-queue": "example-buyer"}


def keyset() -> dict:
    return {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in SIGNERS}


MANDATE = P.sign({"id": "m-1", "kind": "mandate", "principal": "org:example-buyer", "issuer": "org:example-buyer",
                  "subject_agent": AGENT,
                  "claims": {"actions": ["review.enqueue"], "resources": [QUEUE], "ceiling": "write_local", "exp": 1000}}, v=2)
INTERP = H.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "review-queue", "version": "v1"}, v=2)


def executed(t: int) -> dict:
    """The enqueue as executed: file sf-0042 at revision V2. Same identity at every t (spec 5.10 binds it without time)."""
    return {"action": "review.enqueue", "resource": QUEUE, "effect": "write_local", "t": t}


def approval(aid: str, spent_at: str | None = None) -> dict:
    body = {"id": aid, "kind": "approval", "effect_digest": approval_digest(executed(0)), "presence": "webauthn",
            "expiry": 900}
    if spent_at:
        body["spent_at"] = spent_at
    return AP.sign(body, v=2)


def call(inv_id: str, t: int, operation: str, approval_ref: str) -> dict:
    return H.sign({"id": inv_id, "kind": "invocation", "authority_ref": "m-1", "interpretation_ref": "a-1", "actor": AGENT,
                   "t": t, "declared": {"action": "review.enqueue", "resource": QUEUE, "effect": "write_local"},
                   "operation": operation, "approval_ref": approval_ref}, v=2)


def took_effect(inv: dict, job: str) -> tuple[list, list]:
    """The queue's record of a call that took effect: a receipt and a completed call statement (J8, J9)."""
    t = inv["t"] + 1
    e = BQ.sign({"id": f"e-{job}", "kind": "effect", "invocation": inv["id"], "observed_by": QUEUE_OBS, "assurance": "L1",
                 "invocation_digest": digest(inv), "executed": executed(t)}, v=2)
    c = BQ.sign({"id": f"c-{job}", "kind": "call_statement", "invocation": inv["id"], "observed_by": QUEUE_OBS,
                 "disposition": "completed", "effect_count": 1, "t": t, "invocation_digest": digest(inv)}, v=2)
    return [e], [c]


def not_executed(inv: dict) -> list:
    return [BQ.sign({"id": f"c-{inv['id'].rsplit(':', 1)[-1]}", "kind": "call_statement", "invocation": inv["id"],
                     "observed_by": QUEUE_OBS, "disposition": "not_executed", "effect_count": 0, "t": inv["t"] + 1,
                     "invocation_digest": digest(inv)}, v=2)]


def packet(approvals, invocations, effects=(), statements=()) -> dict:
    return {"amep_version": "0.3", "mandates": [MANDATE], "interpretations": [INTERP], "approvals": list(approvals),
            "invocations": list(invocations), "effects": list(effects), "call_statements": list(statements)}


def build() -> dict:
    out = {}
    for spent_at in (None, "dispatch"):
        ap = approval("ap-0042", spent_at)
        r17, retry = call(R17, 120, "OP17", "ap-0042"), call(RETRY, 140, "OP99", "ap-0042")
        e8, c8 = took_effect(r17, "j8")
        e9, c9 = took_effect(retry, "j9")
        tag = "execution" if spent_at is None else "dispatch"
        if spent_at is None:
            out["r5a-first-took-effect--one-packet"] = packet([ap], [r17, retry], e8 + e9, c8 + c9)
            out["s5a-1-first"] = packet([ap], [r17], e8, c8)
            out["s5a-2-retry"] = packet([ap], [retry], e9, c9)
            out["s5b-1-first"] = packet([ap], [r17])
            out["s5b-2-retry"] = packet([ap], [retry], e9, c9)
            out["r5d-second-packet-alone"] = packet([ap], [retry], e9, c9)
            sep = call(SEPARATE, 140, "OP99", "ap-0043")
            es, cs = took_effect(sep, "j10")
            out["r5c-separate-action--its-own-approval"] = packet([ap, approval("ap-0043")], [r17, sep], e8 + es, c8 + cs)
        out[f"r5b-first-outcome-unknown--spent-at-{tag}"] = packet([ap], [r17, retry], e9, c9)
        out[f"r5b-nothing-ran--queue-says-not-executed--spent-at-{tag}"] = packet([ap], [r17, retry], e9, not_executed(r17) + c9)
    return out


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def render() -> dict:
    files = {"keys.json": dumps(keyset())}
    for name, p in sorted(build().items()):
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
