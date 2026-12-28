"""Conformance levels (spec 15.1, v0.3.61): per-capability and per-level pass rates for any implementation's results.

Run from the repo root:
  python3 -I tools/conformance_levels.py --results FILE [--claim CLAIM ...] [--json]
      FILE holds one implementation's results on the core suite, as JSON: {"positive/<slug>": [outcome, invariant], ...}
      (or {"outcome": ..., "invariant": ...}, or true/false for pass/fail). Vector paths are those of vectors/capabilities.json;
      a bare slug is looked up in positive/ and must-reject/. Results are judged on outcome and deciding invariant, the way
      implementation reports have been compared (EVALUATION.md); check-suite --report-capabilities judges every pin.
  python3 -I tools/conformance_levels.py --from-tag TAG [--claim CLAIM ...] [--json] [--write-results FILE]
      runs this repository's own Python package as released at git tag TAG (for example v0.3.5, suite v0.3.12) on the current
      suite, unchanged, and reports the same. Needs git; the tag's sources are extracted to a temporary directory.
A claim is a level and capabilities beyond it, joined by "+", for example core-0.3.12+approval_order/1. It holds only at 100%.
"""
import argparse
import json
import os
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
VEC = os.path.join(ROOT, "vectors")
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_protocol import capabilities as C  # noqa: E402


def expected():
    index = json.load(open(os.path.join(VEC, "capabilities.json"), encoding="utf-8"))
    exp = {p: json.load(open(os.path.join(VEC, p + ".json"), encoding="utf-8"))["expect"] for p in index["vectors"]}
    return index, exp


def judge(results: dict, index: dict, exp: dict) -> dict:
    by_slug = {p.split("/", 1)[1]: p for p in index["vectors"]}
    passed = {}
    for k, v in results.items():
        p = k if k in index["vectors"] else by_slug.get(k[:-5] if k.endswith(".json") else k)
        if p is None:
            continue
        if isinstance(v, bool):
            passed[p] = v
        else:
            got = (v.get("outcome"), v.get("invariant")) if isinstance(v, dict) else tuple(v[:2])
            passed[p] = got == (exp[p]["outcome"], exp[p]["invariant"])
    return passed


def run_tag(tag: str, index: dict) -> dict:
    """The package at TAG, run on every vector of the current suite. Our own code, at one of our own tags."""
    with tempfile.TemporaryDirectory() as tmp:
        arc = subprocess.run(["git", "-C", ROOT, "archive", "--format=tar", tag, "packages/python/src"], check=True, capture_output=True).stdout
        path = os.path.join(tmp, "src.tar")
        with open(path, "wb") as f:
            f.write(arc)
        with tarfile.open(path) as t:
            t.extractall(tmp, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
        code = ("import copy, json, sys\n"
                f"sys.path.insert(0, {os.path.join(tmp, 'packages', 'python', 'src')!r})\n"
                "from amep_protocol import core\n"
                "vec, names = sys.argv[1], json.load(sys.stdin)\n"
                "keys = json.load(open(vec + '/keys.json', encoding='utf-8'))\n"
                "out = {}\n"
                "for p in names:\n"
                "    d = json.load(open(vec + '/' + p + '.json', encoding='utf-8'))\n"
                "    st = copy.deepcopy(d['state']) if d.get('state') is not None else {}\n"
                "    try:\n"
                "        rs = core.evaluate_text(d['packet_text'], keys, state=st) if 'packet_text' in d else core.evaluate(d['packet'], keys, state=st)\n"
                "        r = core.verdict(rs); out[p] = [r.outcome, r.invariant]\n"
                "    except Exception as e:\n"
                "        out[p] = ['error', type(e).__name__]\n"
                "json.dump(out, sys.stdout)\n")
        r = subprocess.run([sys.executable, "-I", "-c", code, VEC], input=json.dumps(sorted(index["vectors"])),
                           capture_output=True, text=True, encoding="utf-8", check=True)
        return json.loads(r.stdout)


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = a.add_mutually_exclusive_group(required=True)
    g.add_argument("--results")
    g.add_argument("--from-tag")
    a.add_argument("--claim", action="append", default=[])
    a.add_argument("--json", action="store_true")
    a.add_argument("--write-results")
    o = a.parse_args(argv)
    index, exp = expected()
    raw = json.load(open(o.results, encoding="utf-8")) if o.results else run_tag(o.from_tag, index)
    if o.write_results:
        with open(o.write_results, "w", encoding="utf-8") as f:
            json.dump(raw, f, indent=0, sort_keys=True)
    rep = C.report(judge(raw, index, exp), index, o.claim)
    print(json.dumps(rep, indent=1) if o.json else C.format_report(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
