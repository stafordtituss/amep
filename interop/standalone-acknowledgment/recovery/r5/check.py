"""Checks r5, a retry under a new operation id (DigiTrans Draft 002).

1. The generator reproduces keys.json and packets/ byte for byte, twice.
2. The Python and JavaScript reference verifiers both give, for every case, the verdict and per-call results
   (including any `ignored` records, none unless a case lists them) committed in expected.json before the generator existed. Each sequence is evaluated in order by one verifier that
   carries its state from step to step (spec 10.2.1).

Run from the repo root:  python3 -I interop/standalone-acknowledgment/recovery/r5/check.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
import generate  # noqa: E402
from amep_protocol.core import evaluate_text, verdict  # noqa: E402


def one(name: str, keys: dict, state: dict) -> dict:
    with open(os.path.join(HERE, "packets", name + ".json"), encoding="utf-8") as fh:
        res = evaluate_text(fh.read(), keys, state=state)   # parsed strictly (spec 12.1)
    v = verdict(res)
    return {"verdict": {"outcome": v.outcome, "invariant": v.invariant},
            "results": [{"id": r.invocation, "outcome": r.outcome, "invariant": r.invariant, "blame": r.blame,
                         "gaps": [{"need": g.get("need"), "ref": g.get("ref")} for g in (r.gaps or [])],
                         "ignored": [{"ref": i.get("ref"), "cause": i.get("cause")} for i in (r.ignored or [])]} for r in res]}


def python_results(keys: dict, expected: dict) -> dict:
    out = {name: one(name, keys, {}) for name in expected["cases"]}
    for seq in expected["sequences"].values():
        state: dict = {}
        for step in seq["steps"]:
            out[step["packet"]] = one(step["packet"], keys, state)
    return out


def js_results() -> dict:
    r = subprocess.run(["node", os.path.join(HERE, "run.mjs"), HERE], capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        sys.exit(f"run.mjs failed: {r.stderr.strip()}")
    return json.loads(r.stdout)


FIELDS = ("outcome", "invariant", "blame", "gaps", "ignored")


def as_expected(got: dict) -> dict:
    return {"verdict": got["verdict"],
            "results": {r["id"]: {k: r[k] for k in FIELDS} for r in got["results"]}}


def with_ignored(want: dict) -> dict:
    """A case lists `ignored` only where it expects records to be ignored; otherwise it expects none (spec 5.10.1)."""
    return {"verdict": want["verdict"],
            "results": {i: {**{k: r[k] for k in FIELDS if k in r}, "ignored": r.get("ignored", [])} for i, r in want["results"].items()}}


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
    if not bad:
        print(f"ok    {len(first)} generated files reproduce")

    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    want_all = {n: with_ignored(c) for n, c in expected["cases"].items()}
    for seq in expected["sequences"].values():
        for step in seq["steps"]:
            want_all[step["packet"]] = with_ignored(step)
    keys = json.loads(first["keys.json"])
    py, js = python_results(keys, expected), js_results()
    for name in sorted(set(want_all) | set(py) | set(js)):
        want = want_all.get(name)
        ok = True
        for label, got in (("python", py.get(name)), ("js", js.get(name))):
            got = as_expected(got) if got else None
            if got != want:
                ok, bad = False, bad + 1
                print(f"FAIL  {name} [{label}]\n      expected {json.dumps(want, sort_keys=True)}\n"
                      f"      got      {json.dumps(got, sort_keys=True)}")
        if ok:
            print(f"ok    {name}: {want['verdict']['outcome']} {want['verdict']['invariant']} (both verifiers)")
    print("all checks passed" if not bad else f"{bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
