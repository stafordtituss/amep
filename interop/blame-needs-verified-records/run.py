"""Runs both package CLIs on the packets of this folder and compares the result for the call each vector blames with
expected.json (committed before any core change).

  python3 -I interop/blame-needs-verified-records/run.py      (from the repository root) writes results.json

Each packet is a core vector with one change (see expected.json): `sig`, one hex digit of a record's signature altered;
`bind`, a record bound to another call and signed again. The key set is the core suite's, vectors/keys.json.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
KEYS = os.path.join(ROOT, "vectors", "keys.json")
expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))


def norm(r):
    return {"outcome": r.get("outcome"), "invariant": r.get("invariant"), "blame": r.get("blame"),
            "gaps": [{k: g[k] for k in ("need", "ref", "cause") if k in g} for g in (r.get("gaps") or [])]}


def results(cmd):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    return json.loads(p.stdout)["results"]


def the_call(rs, c):
    # the call the vector blames: the one whose result the change was made against (i-2 for the lineage and quarantine rows)
    want = "i-2" if any(x in c["id"] for x in ("integrity--", "packet-order--", "quarantined-content")) else "i-1"
    return next((r for r in rs if r.get("id", r.get("invocation")) == want), None)


rows, ok = [], 0
for c in expected["cases"]:
    pkt = os.path.join(HERE, "packets", c["id"] + ".json")
    py = the_call(results([sys.executable, "-I", "-c", "import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); sys.argv[0] = 'amep-protocol';"
                            " runpy.run_module('amep_protocol.cli', run_name='__main__')", os.path.join(ROOT, "packages/python/src"),
                            "verify", pkt, "--keys", KEYS, "--json"]), c)
    js = the_call(results(["node", "packages/js/bin/amep-protocol.mjs", "verify", pkt, "--keys", KEYS, "--json"]), c)
    pr, jr = norm(py or {}), norm(js or {})
    match = pr == c["amep"] and jr == c["amep"]
    ok += match
    rows.append({"id": c["id"], "rule": c["rule"], "expected": c["amep"], "python": pr, "js": jr, "match": match})
    print(("MATCH " if match else "DIFF  ") + c["id"], pr["outcome"], pr["invariant"], pr["blame"], pr["gaps"])
json.dump({"suite": expected["suite"], "matched": f"{ok}/{len(rows)}", "cases": rows},
          open(os.path.join(HERE, "results.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
open(os.path.join(HERE, "results.json"), "a", encoding="utf-8").write("\n")
print(f"{ok}/{len(rows)} match expected.json in both packages")
