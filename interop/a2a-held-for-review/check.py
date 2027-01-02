"""Checks the "held for review" cases (a2aproject/A2A#2585).

1. The generator reproduces keys.json and packets/ byte for byte, twice.
2. The Python and JavaScript reference verifiers both give, for every packet, the verdict and per-call results
   committed in expected.json before the generator existed.

Run from the repo root:  python3 -I interop/a2a-held-for-review/check.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
import generate  # noqa: E402
from amep_protocol.core import evaluate_text, verdict  # noqa: E402


def python_results(keys: dict) -> dict:
    out = {}
    for f in sorted(os.listdir(os.path.join(HERE, "packets"))):
        if not f.endswith(".json"):
            continue
        with open(os.path.join(HERE, "packets", f), encoding="utf-8") as fh:
            res = evaluate_text(fh.read(), keys)   # parsed strictly (spec 12.1)
        v = verdict(res)
        out[f[:-5]] = {
            "verdict": {"outcome": v.outcome, "invariant": v.invariant},
            "results": [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame,
                         "gaps": [{"need": g.get("need"), "ref": g.get("ref")} for g in (r.gaps or [])]}
                        for r in res],
        }
    return out


def js_results() -> dict:
    r = subprocess.run(["node", os.path.join(HERE, "run.mjs"), HERE], capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        sys.exit(f"run.mjs failed: {r.stderr.strip()}")
    return json.loads(r.stdout)


def as_expected(got: dict) -> dict:
    """The verifier output in expected.json's shape: results keyed by call id."""
    return {"verdict": got["verdict"],
            "results": {r["id"]: {k: r[k] for k in ("outcome", "invariant", "blame", "gaps")} for r in got["results"]}}


def main() -> int:
    bad = 0
    first, second = generate.render(), generate.render()
    if first != second:
        bad += 1
        print("FAIL  two generator runs differ")
    for rel, text in first.items():
        path = os.path.join(HERE, rel)
        on_disk = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if on_disk != text:
            bad += 1
            print(f"FAIL  {rel} doesn't match the generator")
    print(f"ok    {len(first)} generated files reproduce" if not bad else "")

    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))["cases"]
    keys = json.loads(first["keys.json"])
    py, js = python_results(keys), js_results()
    for name in sorted(set(expected) | set(py) | set(js)):
        want = expected.get(name)
        want = {"verdict": want["verdict"], "results": want["results"]} if want else None
        for label, got in (("python", py.get(name)), ("js", js.get(name))):
            got = as_expected(got) if got else None
            if got != want:
                bad += 1
                print(f"FAIL  {name} [{label}]\n      expected {json.dumps(want, sort_keys=True)}\n"
                      f"      got      {json.dumps(got, sort_keys=True)}")
        if want and as_expected(py[name]) == want == as_expected(js[name]):
            print(f"ok    {name}: {want['verdict']['outcome']} {want['verdict']['invariant']} (both verifiers)")
    print("all checks passed" if not bad else f"{bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
