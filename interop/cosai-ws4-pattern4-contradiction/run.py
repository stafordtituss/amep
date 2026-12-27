"""Runs AMEP's verifiers on the contradiction packets (giskard09, CoSAI WS4 #410) and compares them with expected.json (committed before any run).

  python3 -I interop/cosai-ws4-pattern4-contradiction/run.py      (from the repository root) writes results.json

Each packet is verified three ways: the Python package's CLI, the JavaScript package's CLI, and the TypeScript reference
verifier's single-packet mode. A case matches when outcome, invariant, blame and gaps all equal the expected reading.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
KEYS = os.path.join(HERE, "keys.json")
expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))


def norm(r):
    gaps = [{k: g[k] for k in ("need", "ref", "cause") if k in g} for g in (r.get("gaps") or [])]
    return {"outcome": r.get("outcome"), "invariant": r.get("invariant"), "blame": r.get("blame"), "gaps": gaps,
            "reason": r.get("reason")}


def deciding(results, v):
    return next((r for r in results if r.get("outcome") == v.get("outcome") and r.get("invariant") == v.get("invariant")), v)


def run(cmd, env=None):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", env=env)
    return p


def py(pkt):
    # python3 -I ignores PYTHONPATH, so the package path is put on sys.path explicitly
    p = run([sys.executable, "-I", "-c", "import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); sys.argv[0] = 'amep-protocol';"
             " runpy.run_module('amep_protocol.cli', run_name='__main__')",
             os.path.join(ROOT, "packages/python/src"), "verify", pkt, "--keys", KEYS, "--json"])
    d = json.loads(p.stdout)
    return norm(deciding(d["results"], d["verdict"])), p.returncode


def js(pkt):
    p = run(["node", "packages/js/bin/amep-protocol.mjs", "verify", pkt, "--keys", KEYS, "--json"])
    d = json.loads(p.stdout)
    return norm(deciding(d["results"], d["verdict"])), p.returncode


def ts(pkt):
    p = run(["node", "verifier/typescript/amep_verifier.mjs", "--packet", pkt, KEYS])
    return p.stdout.strip(), p.returncode


rows, ok = [], 0
for c in expected["cases"]:
    pkt = os.path.join("interop", "cosai-ws4-pattern4-contradiction", "packets", c["id"] + ".json")
    want = c["amep"]
    (pr, pexit), (jr, jexit), (tout, texit) = py(pkt), js(pkt), ts(pkt)
    same = lambda r: {k: r[k] for k in ("outcome", "invariant", "blame", "gaps")} == want
    match = same(pr) and same(jr) and want["outcome"] in tout and want["invariant"] in tout
    ok += match
    rows.append({"id": c["id"], "expected": want, "python": pr, "js": jr,
                 "typescript": {"output": tout, "exit": texit}, "exit_codes": {"python": pexit, "js": jexit},
                 "match": match})
    print(("MATCH " if match else "DIFF  ") + c["id"], pr["outcome"], pr["invariant"], pr["blame"], pr["gaps"])

# The whole conformance suite on the same tree, so a reader can see the verifiers these readings came from agree on it.
suite = {}
for name, cmd in [("python3 -I verifier/python/amep_verifier.py", [sys.executable, "-I", "verifier/python/amep_verifier.py"]),
                  ("node packages/js/bin/amep-protocol.mjs check-suite vectors", ["node", "packages/js/bin/amep-protocol.mjs", "check-suite", "vectors"]),
                  ("node verifier/typescript/amep_verifier.mjs", ["node", "verifier/typescript/amep_verifier.mjs"])]:
    p = run(cmd)
    suite[name] = {"exit": p.returncode, "last_line": (p.stdout.strip().splitlines() or [""])[-1]}
    print(name, "->", suite[name])

json.dump({"suite": expected["suite"], "matched": f"{ok}/{len(rows)}",
           "single_packet_commands": {
               "python": "python3 -I -c (puts packages/python/src on sys.path) -m amep_protocol.cli verify P --keys keys.json --json; "
                         "PYTHONPATH with python3 -I is ignored, so the path is set explicitly",
               "js": "node packages/js/bin/amep-protocol.mjs verify P --keys keys.json --json",
               "typescript": "node verifier/typescript/amep_verifier.mjs --packet P keys.json"},
           "conformance_suite": suite, "cases": rows},
          open(os.path.join(HERE, "results.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
open(os.path.join(HERE, "results.json"), "a", encoding="utf-8").write("\n")
print(f"{ok}/{len(rows)} match expected.json on all three verifiers")
