"""Run both reference verifiers over the 10 AuthZEN London packets and compare them with expected.json.

  python3 -I interop/authzen-london/check.py

1. The packets on disk are the ones generate.py builds (from expected.json and the test keys).
2. Python (packages/python, as verifier/python/amep_verifier.py runs it) and JavaScript (packages/js, through run.mjs)
   each give every packet's verdict: outcome, invariant, gaps (need, cause, data_through, as_of, action_t and the
   clock members) and status_basis. Both must equal expected.json exactly, and so each other.
3. Both verifiers' own CLIs check the folder as a suite (python amep_verifier.py --check, node amep_verifier.mjs).
4. The 09:59:00 and no-cutoff packets are byte for byte the same in runs A and B; the other three differ.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))

import generate  # noqa: E402
from amep_protocol.core import evaluate, verdict  # noqa: E402

REL = os.path.relpath(HERE, ROOT)


def clock(hms):
    return hms[11:19] if hms else "no cutoff"


def main() -> int:
    bad = 0
    if subprocess.run([sys.executable, "-I", os.path.join(HERE, "generate.py"), "--check"]).returncode:
        bad += 1
    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    keys = json.load(open(os.path.join(HERE, "keys.json"), encoding="utf-8"))
    js = json.loads(subprocess.run(["node", os.path.join(HERE, "run.mjs")], capture_output=True, text=True,
                                   encoding="utf-8", check=True).stdout)
    packets = {}
    for row in expected["cases"]:
        p = generate.path(row)
        text = open(os.path.join(HERE, p), encoding="utf-8").read()
        packets[row["case"]] = json.dumps(json.loads(text)["packet"], sort_keys=True)
        v = verdict(evaluate(json.loads(text)["packet"], keys))
        py = {"outcome": v.outcome, "invariant": v.invariant, "gaps": v.gaps or [], "status_basis": v.status_basis}
        want = {"outcome": row["expect"]["outcome"], "invariant": row["expect"]["invariant"],
                "gaps": row["expect"].get("gaps", []), "status_basis": row["expect"].get("status_basis")}
        ok, agree = py == want, py == js.get(p)
        bad += not (ok and agree)
        gap = py["gaps"][0] if py["gaps"] else {}
        detail = (f"need {gap['need']}, cause {gap.get('cause')}" + (f", action_t {clock(gap.get('action_t'))}" if "action_t" in gap else "")
                  if gap else f"status_basis {py['status_basis']['coverage']}" if py["status_basis"] else "")
        print(f"{'ok  ' if ok and agree else 'FAIL'} run {row['run']}  records through {clock(row['data_through']):9}  "
              f"{py['outcome']} ({py['invariant']})  {detail}"
              + ("" if agree else f"\n     js:       {json.dumps(js.get(p))}") + ("" if ok else f"\n     expected: {json.dumps(want)}"))
    for cut in ("095900", "no-cutoff"):
        if packets[f"a-{cut}"] != packets[f"b-{cut}"]:
            print(f"FAIL run A and run B packets differ for {cut}"); bad += 1
    for cut in ("100655", "100700", "100705"):
        if packets[f"a-{cut}"] == packets[f"b-{cut}"]:
            print(f"FAIL run A and run B packets are the same for {cut}"); bad += 1
    for cmd in ([sys.executable, "-I", "verifier/python/amep_verifier.py", "--check", REL],
                ["node", "verifier/typescript/amep_verifier.mjs", REL]):
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
        print("     " + r.stdout.strip().replace("\n", "\n     "))
        bad += r.returncode != 0
    print("all 10 packets: both verifiers agree with each other and with expected.json, and the 09:59:00 and no-cutoff "
          "packets are the same in both runs" if not bad else f"{bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
