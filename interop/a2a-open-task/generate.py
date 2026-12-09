"""One execution attempt ends while the A2A Task stays open: AMEP evidence for a2aproject/A2A#2585.

The question is Oleg Frolenko's (Math.R, Sanction Gate), on the A2A extension proposal "Delegated Authority Evidence".
One attempt to release a synthetic record. Its grant was withdrawn before execution, and the A2A Task reports
TASK_STATE_AUTH_REQUIRED with reason grant-withdrawn: an interrupted state, so the Task stays open.

  Case A  the gate owns the only place the protected write can occur; it acknowledged the withdrawal and its effect
          store shows zero protected writes for this attempt. No signed call statement.
  Case B  the client sees the same status and reason; no effect store, no signed outcome, no downstream receipt.

Everything here is AMEP's encoding of those two inputs, with synthetic records and deterministic test keys. None of it
is Sanction Gate's own output.

Single packets (packets/):
  a1-checked-local        case A as given: the client's signed request (the attempt's invocation), the grant and its
                          signed withdrawal. The gate's local check rides along as an unsigned x- member, which
                          verifiers ignore.
  a2-gate-not-executed    a1 plus the gate's signed per-attempt not_executed statement, bound to the attempt.
  a3-gate-is-actor        as a2, but the request was signed under the gate's own operator: the statement is the
                          actor's word about its own call.
  a4-late-write           as a2, then a gate receipt for the same attempt appears.
  b1-outcome-unavailable  case B: the same request, grant and withdrawal, and nothing from the executing side.
  b2-client-asserts       case B, with the client's adapter signing not_executed from the status text.
  c1-statement-reused     the continuation reuses attempt 1's invocation id, and attempt 1's statement is presented
                          for it.

Sequences (sequences.json), verifier state carried from packet to packet:
  s1  attempt 1 not_executed (signed), then the Task resumes under a fresh grant and attempt 2 executes, then a third
      attempt executes the same operation again.
  s2  attempt 1's outcome unknown (case A as given, or B), then attempt 2 executes, then the gate's statement for
      attempt 1 arrives late, then attempt 2 is presented again.

Both reference verifiers are run: the Python package (amep_protocol) here, the JavaScript package (packages/js)
through run.mjs. results.json records both, and this script asserts that they agree with each other and with EXPECTED.

  python3 -I interop/a2a-open-task/generate.py            write packets/, sequences.json, keys.json, results.json
  python3 -I interop/a2a-open-task/generate.py --check    rebuild in memory and compare with the files on disk

Keys are deterministic TEST keys (seed = SHA-256 of a public label and the key id); never use them for anything else.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "verifier", "python"))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

from amep_verifier import Signer  # noqa: E402
from amep_protocol.core import canon, digest, evaluate, verdict  # noqa: E402

TASK = "task-7c1e9a40"                       # the A2A Task id, the same for every attempt
CONTEXT = "ctx-31f0b2"                       # the A2A context id
OPERATION = f"a2a:{TASK}:release-record"     # AMEP operation: the logical operation, the same on every attempt
RECORD = "registry:synthetic/record-0042"
DECL = {"action": "records.release", "resource": RECORD, "effect": "write_shared"}
ARGS = {"action": "records.release", "record": "record-0042", "release_to": "registry:synthetic"}
ARGS_DIGEST = hashlib.sha256(canon(ARGS)).hexdigest()
INTERRUPTED = {"state": "TASK_STATE_AUTH_REQUIRED", "reason": "grant-withdrawn"}

P = Signer("principal", ["issuer"])               # the principal: the mandate, the grant, its withdrawal, the re-grant
C = Signer("client-agent", ["host"])              # the delegating A2A client: signs each attempt's request
G = Signer("sanction-gate", ["observer"])         # the gate: owns the only write path, signs what it did or didn't do
CA = Signer("client-adapter", ["observer"])       # the client's adapter, which sees only the Task status
GR = Signer("gate-runtime", ["host"])             # a3 only: a request signed under the gate's own operator
OPERATORS = {"principal": "principal-org", "client-agent": "client-org", "client-adapter": "client-org",
             "sanction-gate": "gate-operator", "gate-runtime": "gate-operator"}


def keyset() -> dict:
    return {s.kid: {**s.public(), "operator": OPERATORS[s.kid], "clock_skew": 2} for s in (P, C, G, CA, GR)}


MANDATE = P.sign({"id": "m-1", "kind": "mandate", "principal": "org:synthetic-principal",
                  "claims": {"actions": ["records.release"], "resources": ["registry:synthetic/*"],
                             "ceiling": "write_shared", "exp": 1000}}, v=2)


def grant(n: int) -> dict:
    """The grant one attempt runs under. Withdrawing it is a signed revocation of this delegation."""
    return P.sign({"id": f"d-{n}", "kind": "delegation", "parent": "m-1", "delegate": "agent:client",
                   "claims": {"actions": ["records.release"], "resources": [RECORD], "ceiling": "write_shared",
                              "exp": 1000}}, v=2)


WITHDRAWAL = P.sign({"id": "r-1", "kind": "revocation", "target": "d-1", "t": 120, "reason": "grant-withdrawn"}, v=2)


def adapter(signer=C) -> dict:
    return signer.sign({"id": "a-1", "kind": "interpretation", "source": "curated", "adapter": "a2a-records-release",
                        "version": "v1"}, v=2)


def attempt(n: int, t: int, signer=C, inv_id: str | None = None, message: str | None = None) -> dict:
    """One attempt = one signed invocation: the delegation reference on the A2A request that starts or continues the
    Task. Its id, t, grant and x-a2a.attempt are signed, so its digest is unique to the attempt."""
    return signer.sign({"id": inv_id or f"a2a:{TASK}:attempt-{n}", "kind": "invocation", "authority_ref": f"d-{n}",
                        "interpretation_ref": "a-1", "actor": "agent:client", "t": t, "declared": DECL,
                        "args_digest": ARGS_DIGEST, "operation": OPERATION,
                        "x-a2a": {"taskId": TASK, "contextId": CONTEXT, "attempt": n,
                                  "messageId": message or f"msg-{n:04d}"}}, v=2)


def statement(inv: dict, disposition: str, t: int, signer=G, observed_by: str = "gate:sanction-gate",
              a2a_status: dict | None = None) -> dict:
    """The executing side's per-attempt account, bound to the exact signed invocation by invocation_digest."""
    body = {"id": f"c-{inv['id']}", "kind": "call_statement", "invocation": inv["id"], "observed_by": observed_by,
            "disposition": disposition, "effect_count": 1 if disposition == "completed" else 0, "t": t,
            "invocation_digest": digest(inv), "args_digest": ARGS_DIGEST,
            "x-a2a": {"taskId": TASK, "attempt": inv["x-a2a"]["attempt"], "status": a2a_status or INTERRUPTED}}
    return signer.sign(body, v=2)


def receipt(inv: dict, t: int) -> dict:
    return G.sign({"id": f"e-{inv['id']}", "kind": "effect", "invocation": inv["id"], "observed_by": "gate:sanction-gate",
                   "assurance": "L3", "executed": {**DECL, "released": [], "t": t}, "invocation_digest": digest(inv)}, v=2)


def packet(grants, invocations, effects=(), statements=(), revocations=(WITHDRAWAL,), interp=None, extra=None) -> dict:
    p = {"amep_version": "0.3", "mandates": [MANDATE], "delegations": list(grants), "interpretations": [interp or adapter()],
         "invocations": list(invocations), "effects": list(effects), "call_statements": list(statements),
         "revocations": list(revocations)}
    if extra:
        p.update(extra)
    return p


def build():
    i1 = attempt(1, 100)
    i2 = attempt(2, 200)                       # the Task resumes after a fresh grant d-2
    i3 = attempt(3, 300)                       # a third attempt at the same operation (s1 only)
    d1, d2, d3 = grant(1), grant(2), grant(3)
    gate_check = {"x-a2a-adapter": {"note": "unsigned: the gate's local check of its effect store",
                                    "effect_store_checked": True, "protected_writes": 0, "task_status": INTERRUPTED}}

    # a3: the request is signed under the gate's operator, so the gate's statement is about its own call
    gr_adapter = adapter(GR)
    i1_gate = attempt(1, 100, signer=GR)

    # c1: the continuation reuses attempt 1's invocation id; attempt 1's genuine statement is presented for it
    i2_same_id = attempt(2, 200, inv_id=i1["id"])

    packets = {
        "a1-checked-local": packet([d1], [i1], extra=gate_check),
        "a2-gate-not-executed": packet([d1], [i1], statements=[statement(i1, "not_executed", 130)]),
        "a3-gate-is-actor": packet([d1], [i1_gate], statements=[statement(i1_gate, "not_executed", 130)], interp=gr_adapter),
        "a4-late-write": packet([d1], [i1], effects=[receipt(i1, 140)], statements=[statement(i1, "not_executed", 130)]),
        "b1-outcome-unavailable": packet([d1], [i1]),
        "b2-client-asserts": packet([d1], [i1], statements=[statement(i1, "not_executed", 130, signer=CA,
                                                                      observed_by="client:a2a-adapter")]),
        "c1-statement-reused": packet([d2], [i2_same_id], effects=[receipt(i2_same_id, 210)],
                                      statements=[statement(i1, "not_executed", 130)], revocations=[]),
    }
    done = {"state": "TASK_STATE_COMPLETED"}
    sequences = {
        "s1-not-executed-then-continued": [
            ("attempt 1: grant withdrawn, the gate signs not_executed; the Task stays open",
             packet([d1], [i1], statements=[statement(i1, "not_executed", 130)])),
            ("attempt 2: the Task resumes under a fresh grant and the gate executes it",
             packet([d2], [i2], effects=[receipt(i2, 210)], statements=[statement(i2, "completed", 220, a2a_status=done)],
                    revocations=[])),
            ("attempt 3: the same operation executes again",
             packet([d3], [i3], effects=[receipt(i3, 310)], revocations=[])),
        ],
        "s2-unknown-then-continued": [
            ("attempt 1: grant withdrawn, nothing signed by the executing side (case A as given, or B)",
             packet([d1], [i1])),
            ("attempt 2: the Task resumes under a fresh grant and the gate executes it",
             packet([d2], [i2], effects=[receipt(i2, 210)], revocations=[])),
            ("later: the gate's per-attempt statement for attempt 1 arrives",
             packet([d1], [i1], statements=[statement(i1, "not_executed", 130)])),
            ("attempt 2 presented again, now that attempt 1 is shown not executed",
             packet([d2], [i2], effects=[receipt(i2, 210)], revocations=[])),
        ],
    }
    return keyset(), packets, sequences


# (outcome, invariant) per packet, and per invocation (outcome, invariant, blame, gaps)
I1, I2 = f"a2a:{TASK}:attempt-1", f"a2a:{TASK}:attempt-2"
EXPECTED_PACKETS = {
    "a1-checked-local": {I1: ("unresolved", "I7", None, [{"need": "receipt", "ref": I1}])},
    "a2-gate-not-executed": {I1: ("preserved", "-", None, [])},
    "a3-gate-is-actor": {I1: ("unresolved", "I10", None, [{"need": "independent_observer", "ref": I1}])},
    "a4-late-write": {I1: ("violated", "I11", "server", [])},
    "b1-outcome-unavailable": {I1: ("unresolved", "I7", None, [{"need": "receipt", "ref": I1}])},
    "b2-client-asserts": {I1: ("unresolved", "I10", None, [{"need": "independent_observer", "ref": I1}])},
    "c1-statement-reused": {I1: ("unresolved", "I7", None, [{"need": "call_statement_binding", "ref": f"c-{I1}"}])},
}


def summarize(results) -> list[dict]:
    return [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps,
             "reason": r.reason} for r in results]


def carried(state: dict) -> dict:
    return {k: {o: h["invocation"] for o, h in state.get(k, {}).items()} for k in ("operations_held", "operations_done")}


def run_python(keys, packets, sequences) -> dict:
    out = {"packets": {}, "sequences": {}}
    for name, p in packets.items():
        res = evaluate(copy.deepcopy(p), keys)
        v = verdict(res)
        out["packets"][name] = {"verdict": {"outcome": v.outcome, "invariant": v.invariant}, "results": summarize(res)}
    for name, steps in sequences.items():
        state, rows = {}, []
        for title, p in steps:
            res = evaluate(copy.deepcopy(p), keys, state=state)
            v = verdict(res)
            rows.append({"step": title, "verdict": {"outcome": v.outcome, "invariant": v.invariant},
                         "results": summarize(res), "state_after": carried(state)})
        out["sequences"][name] = rows
    return out


def run_js(tmp_inputs: str) -> dict:
    r = subprocess.run(["node", os.path.join(HERE, "run.mjs"), tmp_inputs], capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        sys.exit(f"run.mjs failed:\n{r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def strip_reason(doc):
    """Reasons are prose and may be worded differently by the two verifiers; everything else must agree."""
    if isinstance(doc, dict):
        return {k: strip_reason(v) for k, v in doc.items() if k != "reason"}
    if isinstance(doc, list):
        return [strip_reason(x) for x in doc]
    return doc


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def render():
    keys, packets, sequences = build()
    files = {"keys.json": dumps(keys)}
    for name, p in packets.items():
        files[f"packets/{name}.json"] = dumps(p)
    seq_doc = {"note": "Replay each sequence's steps in order, carrying verifier state (spec 10.7). state_after in "
                       "results.json gives the operations held and done after each step (operation -> invocation id).",
               "sequences": {n: [{"step": t, "packet": p} for t, p in steps] for n, steps in sequences.items()}}
    files["sequences.json"] = dumps(seq_doc)

    py = run_python(keys, packets, sequences)
    # the JavaScript verifier reads exactly the bytes written here
    with tempfile.TemporaryDirectory() as tmp:
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        js = run_js(tmp)
    if strip_reason(py) != strip_reason(js):
        sys.exit("the two reference verifiers disagree:\n" + dumps(strip_reason(py)) + dumps(strip_reason(js)))

    for name, want in EXPECTED_PACKETS.items():
        got = {r["id"]: (r["outcome"], r["invariant"], r["blame"], r["gaps"]) for r in py["packets"][name]["results"]}
        assert got == want, (name, got)
    for name, want in EXPECTED_SEQ.items():
        got = [(row["verdict"]["outcome"], row["verdict"]["invariant"],
                {r["id"]: (r["outcome"], r["invariant"], r["blame"], r["gaps"]) for r in row["results"]},
                row["state_after"]) for row in py["sequences"][name]]
        assert got == want, (name, got)

    results = {"note": "Verdicts from both AMEP reference verifiers on the same files. 'python' and 'javascript' agree "
                       "on every outcome, invariant, blame, gap and carried state; reasons are each verifier's prose.",
               "args_digest": ARGS_DIGEST, "operation": OPERATION,
               "python": py, "javascript": js}
    files["results.json"] = dumps(results)
    return files, py


EXPECTED_SEQ = {
    "s1-not-executed-then-continued": [
        ("preserved", "-", {I1: ("preserved", "-", None, [])}, {"operations_held": {}, "operations_done": {}}),
        ("preserved", "-", {I2: ("preserved", "-", None, [])}, {"operations_held": {}, "operations_done": {OPERATION: I2}}),
        ("violated", "I2", {f"a2a:{TASK}:attempt-3": ("violated", "I2", "agent", [])},
         {"operations_held": {}, "operations_done": {OPERATION: I2}}),
    ],
    "s2-unknown-then-continued": [
        ("unresolved", "I7", {I1: ("unresolved", "I7", None, [{"need": "receipt", "ref": I1}])},
         {"operations_held": {OPERATION: I1}, "operations_done": {}}),
        ("unresolved", "I7", {I2: ("unresolved", "I7", None, [{"need": "held_outcome", "ref": I1}])},
         {"operations_held": {OPERATION: I1}, "operations_done": {OPERATION: I2}}),
        ("preserved", "-", {I1: ("preserved", "-", None, [])}, {"operations_held": {}, "operations_done": {OPERATION: I2}}),
        ("preserved", "-", {I2: ("preserved", "-", None, [])}, {"operations_held": {}, "operations_done": {OPERATION: I2}}),
    ],
}


def main():
    check = "--check" in sys.argv[1:]
    files, py = render()
    stale = []
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        if check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    for name, r in py["packets"].items():
        each = "; ".join(f"{x['outcome']} {x['invariant']}{' ' + x['blame'] if x['blame'] else ''}"
                         f"{' ' + ','.join(g['need'] for g in x['gaps']) if x['gaps'] else ''}" for x in r["results"])
        print(f"{name:24} {each}")
    for name, rows in py["sequences"].items():
        print(name)
        for n, row in enumerate(rows, 1):
            each = "; ".join(f"{x['id'].rsplit(':', 1)[-1]} {x['outcome']} {x['invariant']}"
                             f"{' ' + x['blame'] if x['blame'] else ''}"
                             f"{' ' + ','.join(g['need'] + ' ' + g['ref'].rsplit(':', 1)[-1] for g in x['gaps']) if x['gaps'] else ''}"
                             for x in row["results"])
            print(f"  step {n}: {each}  held={list(row['state_after']['operations_held'].values())} "
                  f"done={list(row['state_after']['operations_done'].values())}")
    if check:
        if stale:
            print("out of date: " + ", ".join(stale))
            return 1
        print("all files reproduce byte for byte; both verifiers agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
