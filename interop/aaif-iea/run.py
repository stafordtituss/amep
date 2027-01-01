"""Build and run the AMEP packets for IEA-01 to IEA-03.

Each packet is copied byte for byte from an existing AMEP packet named in expected.json ("source"),
then run on the Python and JS command-line verifiers. Results go to results.json.

    python3 -I interop/aaif-iea/run.py           # build, run, write results.json
    python3 -I interop/aaif-iea/run.py --check   # fail if packets or results are out of date
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(HERE, "packets")
CHECK = "--check" in sys.argv


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def dump(obj):
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def source_packet(src):
    """A suite vector wraps the packet; an interop packet is the packet itself."""
    doc = load(os.path.join(ROOT, src))
    if src.startswith("vectors/"):
        return doc["packet"], os.path.join(ROOT, "vectors", "keys.json")
    keys = os.path.join(ROOT, os.path.dirname(os.path.dirname(src)), "keys.json")
    return doc, keys


def run_py(packet, keys):
    code = ("import sys,runpy; sys.path.insert(0,%r); sys.argv=%r; runpy.run_module('amep_protocol.cli',run_name='__main__')"
            % (os.path.join(ROOT, "packages", "python", "src"), ["amep", "verify", packet, "--keys", keys, "--json"]))
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, encoding="utf-8")
    return json.loads(out.stdout)


def run_js(packet, keys):
    out = subprocess.run(["node", os.path.join(ROOT, "packages", "js", "bin", "amep-protocol.mjs"), "verify", packet,
                          "--keys", keys, "--json"], capture_output=True, text=True, encoding="utf-8")
    return json.loads(out.stdout)


def deciding(result):
    """Outcome, invariant, blame and gaps of the packet verdict, read from results[] (the Python CLI's
    top-level verdict carries no blame or gaps)."""
    v = result["verdict"]
    for r in result.get("results") or []:
        if r["outcome"] == v["outcome"] and r["invariant"] == v["invariant"]:
            return {"outcome": r["outcome"], "invariant": r["invariant"], "blame": r.get("blame"),
                    "gaps": [{"need": g.get("need"), "ref": g.get("ref")} for g in (r.get("gaps") or [])]}
    return {"outcome": v["outcome"], "invariant": v["invariant"], "blame": v.get("blame"), "gaps": []}


expected = load(os.path.join(HERE, "expected.json"))["packets"]
os.makedirs(OUT, exist_ok=True)
results, stale, mismatches = {}, [], 0
for case_id, case in expected.items():
    if case_id.startswith("_"):
        continue
    packet, keys = source_packet(case["source"])
    ppath = os.path.join(OUT, case_id + ".json")
    if CHECK:
        if not os.path.exists(ppath) or open(ppath, encoding="utf-8").read() != dump(packet):
            stale.append(ppath)
    else:
        with open(ppath, "w", encoding="utf-8") as f:
            f.write(dump(packet))
    py, js = deciding(run_py(ppath, keys)), deciding(run_js(ppath, keys))
    exp = case["expected"]
    exp_gaps = [{"need": g.get("need"), "ref": g.get("ref")} for g in exp.get("gaps", [])]
    want = {"outcome": exp["outcome"], "invariant": exp["invariant"], "blame": exp["blame"], "gaps": exp_gaps}
    match = py == want and js == want
    mismatches += not match
    results[case_id] = {"scenario": case["scenario"], "source": case["source"], "keys": os.path.relpath(keys, ROOT),
                        "expected": want, "python": py, "js": js, "match": match}

text = dump({"amep_commit": subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True,
                                           encoding="utf-8").stdout.strip()[:12] if not CHECK else None,
             "results": results, "mismatches": mismatches})
rpath = os.path.join(HERE, "results.json")
if CHECK:
    old = load(rpath)
    if old.get("results") != results or old.get("mismatches") != mismatches:
        stale.append(rpath)
else:
    with open(rpath, "w", encoding="utf-8") as f:
        f.write(text)

print(f"{len(results)} packets, {len(results) - mismatches} match expected on both CLIs")
if stale:
    print("out of date:", *stale, sep="\n  ")
sys.exit(1 if (stale or mismatches) else 0)
