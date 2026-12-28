"""Shared by the property checks of suite v0.3.50 (checkpoint_quorum_check, clock_boundary_check, spelling_check,
sequence_order_check): read the suites, evaluate a batch of packets in both reference verifiers, and compare results.

A batch is a list of cases {name, keys, packet | packet_text, state}. Python evaluates them in process; JavaScript through
tools/js_results.mjs, on a temporary copy laid out as a suite (one directory per key set).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_protocol.core import evaluate, evaluate_text  # noqa: E402

SUITES = ["vectors", "interop/approval-path-attacks", "interop/w3c-agent-identity/delegation-continuity"]


def suite_vectors():
    """(suite, name, vector, keys) for every single-packet vector of the three suites."""
    for d in SUITES:
        keys = json.load(open(os.path.join(ROOT, d, "keys.json"), encoding="utf-8"))
        for sub in ("positive", "must-reject", "from-the-model"):
            path = os.path.join(ROOT, d, sub)
            if not os.path.isdir(path):
                continue
            for f in sorted(x for x in os.listdir(path) if x.endswith(".json")):
                yield d, f"{d}/{sub}/{f}", json.load(open(os.path.join(path, f), encoding="utf-8")), keys


def py_results(case):
    st = json.loads(json.dumps(case["state"])) if case.get("state") else None
    res = evaluate_text(case["packet_text"], case["keys"], state=st) if "packet_text" in case else evaluate(case["packet"], case["keys"], state=st)
    return [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame, "gaps": r.gaps} for r in res]


def js_results(cases):
    """JavaScript results for each case, in order. Cases that share a key set share one directory."""
    tmp = tempfile.mkdtemp(prefix="amep-variants-")
    try:
        dirs, files = {}, []
        for n, c in enumerate(cases):
            kd = json.dumps(c["keys"], sort_keys=True)
            if kd not in dirs:
                d = os.path.join(tmp, f"k{len(dirs)}")
                os.makedirs(os.path.join(d, "must-reject"))
                json.dump(c["keys"], open(os.path.join(d, "keys.json"), "w", encoding="utf-8"))
                dirs[kd] = d
            fn = os.path.join(dirs[kd], "must-reject", f"{n:06d}.json")
            body = {"name": c["name"], **({"packet_text": c["packet_text"]} if "packet_text" in c else {"packet": c["packet"]}),
                    **({"state": c["state"]} if c.get("state") else {})}
            with open(fn, "w", encoding="utf-8") as fh:
                fh.write(c["raw"] if "raw" in c else json.dumps(body))
            files.append(fn)
        out = json.loads(subprocess.run(["node", os.path.join(ROOT, "tools", "js_results.mjs"), *dirs.values()], cwd=ROOT,
                                        capture_output=True, text=True, encoding="utf-8", check=True).stdout)
        return [[{k: r.get(k) for k in ("id", "outcome", "invariant", "blame", "gaps")} for r in out.get(f, [])] for f in files]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def both(cases):
    """[(python results, javascript results)] for each case."""
    js = js_results(cases)
    return [(py_results(c), j) for c, j in zip(cases, js)]


def verdict_of(rs):
    """outcome, invariant and blame of each result, and the need of its gaps: what the checks compare."""
    return [(r["id"], r["outcome"], r["invariant"], r["blame"], sorted(g["need"] for g in r["gaps"] or [])) for r in rs]
