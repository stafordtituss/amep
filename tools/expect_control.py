"""Negative control for the suite runners (spec 15.2): a wrong pin in a vector's `expect` must fail.

A vector passes only if the verdict meets every member its `expect` pins. A runner that doesn't read one of them passes
every vector, right or wrong, and nothing in the suite would show it. For each member below, take a vector that pins it,
check that each runner passes it as it stands, then give that one member a wrong value and check that each runner refuses it.

  python -I tools/expect_control.py        (from the repository root; needs node)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORE, HOPS = "vectors", os.path.join("interop", "w3c-agent-identity", "delegation-continuity")
# member -> (suite, wrong value). The vector is the first in the suite whose `expect` pins the member and isn't already that.
WRONG = {"need": (HOPS, "ordering"), "gaps": (CORE, []), "blame": (CORE, "nobody"), "blame_ref": (CORE, "nothing"),
         "within_window": (CORE, "wrong"), "basis": (CORE, ["wrong"]), "with_notice": (CORE, "wrong"),
         "reliance": (CORE, "wrong"),
         "key_end": (CORE, {"key": "wrong", "reason": "retired", "at": 0})}
RUNNERS = {
    "verifier/python": [sys.executable, "-I", "verifier/python/amep_verifier.py", "--check"],
    "verifier/typescript": ["node", "verifier/typescript/amep_verifier.mjs"],
    "packages/python": [sys.executable, "-I", "packages/python/src/amep_protocol/cli.py", "check-suite"],
    "packages/js": ["node", "packages/js/bin/amep-protocol.mjs", "check-suite"],
}


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def pinned(suite, member, wrong):
    for sub in ("must-reject", "positive"):
        for name in sorted(os.listdir(os.path.join(ROOT, suite, sub))):
            v = load(os.path.join(ROOT, suite, sub, name))
            if member in v["expect"] and v["expect"][member] != wrong:
                return sub, name, v
    raise SystemExit(f"no vector in {suite} pins {member}")


def write(folder, suite, sub, name, vector):
    for s in ("positive", "must-reject"):
        os.makedirs(os.path.join(folder, s))
    for path, value in ((os.path.join(folder, "keys.json"), load(os.path.join(ROOT, suite, "keys.json"))),
                        (os.path.join(folder, sub, name), vector)):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(value, f)


def run(job):
    runner, folder, line = job
    p = subprocess.run(RUNNERS[runner] + [folder], cwd=ROOT, capture_output=True, encoding="utf-8")
    # a crash is not a refusal: the runner must have reached its count line, with the one vector failed or passed
    return p.returncode, line in p.stdout


def main() -> int:
    bad = 0
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(4) as pool:
        jobs = []
        for member, (suite, wrong) in WRONG.items():
            sub, name, v = pinned(suite, member, wrong)
            right, control = os.path.join(tmp, member, "right"), os.path.join(tmp, member, "wrong")
            write(right, suite, sub, name, v)
            write(control, suite, sub, name, {**v, "expect": {**v["expect"], member: wrong}})
            jobs += [((member, name, r, "passes"), (r, right, "1/1 vectors")) for r in RUNNERS]
            jobs += [((member, name, r, "refused"), (r, control, "0/1 vectors")) for r in RUNNERS]
        for (member, name, runner, want), (code, counted) in zip([j[0] for j in jobs], pool.map(run, [j[1] for j in jobs])):
            if not counted or (code == 0) != (want == "passes"):
                bad += 1
                print(f"FAIL {runner}: {name} with {'its own' if want == 'passes' else 'a wrong'} {member} should be {want} (exit {code})")
    print(f"{len(WRONG)} pinned members, {len(RUNNERS)} runners: " + (f"{bad} checks failed" if bad else "each passes the vector and refuses it with a wrong pin"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
