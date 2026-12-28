"""Differential type check of claim members (spec 5.3), across both reference verifiers.

For every claim member whose form the claims table fixes, put each value of the wrong JSON type in a delegation, sign
it, and run both verifiers. Every such packet must come out unresolved (I7), and the two verifiers must agree. The
vectors pin one wrong form per member. This check covers every wrong JSON type, so a member added to the table without a
form check, or a check one verifier has and the other lacks, fails here.

  python -I tools/claim_type_check.py        (from the repository root; needs node)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [os.path.join(ROOT, "verifier", "python"), os.path.join(ROOT, "packages", "python", "src")]

import amep_verifier as G  # noqa: E402
from amep_protocol.core import evaluate_text, verdict  # noqa: E402

# one value of every JSON type that a member of each form must refuse
STRING_LIST = {"string": "fs.write", "number": 1, "boolean": True, "null": None, "object": {}, "list of numbers": [1],
               "list with null": ["fs.write", None]}
UNSIGNED = {"string": "1", "negative": -1, "fractional": 0.5, "boolean": True, "null": None, "object": {}, "list": [1]}
STRING = {"number": 7, "boolean": True, "null": None, "object": {}, "list": ["x"]}
CEILING = {"unknown class": "unbounded", "number": 1, "boolean": True, "null": None, "object": {}, "list": ["read"]}
FORMS = {"actions": STRING_LIST, "resources": STRING_LIST, "deny_actions": STRING_LIST, "deny_resources": STRING_LIST,
         "data": STRING_LIST, "ceiling": CEILING, "purpose": STRING, "depth": UNSIGNED, "budget": UNSIGNED}
# audiences is typed too (an array of strings), but it is an AMEP 0.3 member and these packets are v0.2.

JS = """
const { core, index, keys, packets } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
(async () => {
  const C = await import(core), { sigOk } = await import(index);
  const out = {};
  for (const [name, text] of Object.entries(packets)) {
    const v = C.verdict(C.evaluateText(text, keys, sigOk));
    out[name] = [v.outcome, v.invariant];
  }
  console.log(JSON.stringify(out));
})();
"""


def main() -> int:
    I, H, O = G.Signer("issuer-1", ["issuer", "approver"]), G.Signer("host-1", ["host"]), G.Signer("observer-1", ["observer"])
    keys = {s.kid: s.public() for s in (I, H, O)}
    base = G.base(I, H, O)
    packets = {"control": json.dumps(base)}
    for member, wrong in FORMS.items():
        for label, value in wrong.items():
            p = json.loads(packets["control"])
            d = p["delegations"][0]
            p["delegations"] = [I.sign({**d, "claims": {**d["claims"], member: value}})]
            packets[f"{member} as {label}"] = json.dumps(p)
    py = {}
    for name, text in packets.items():
        v = verdict(evaluate_text(text, keys))
        py[name] = [v.outcome, v.invariant]
    stdin = json.dumps({"core": "file://" + os.path.join(ROOT, "packages", "js", "src", "core.mjs"),
                        "index": "file://" + os.path.join(ROOT, "packages", "js", "src", "index.mjs"),
                        "keys": keys, "packets": packets})
    run = subprocess.run(["node", "--input-type=commonjs", "-e", JS], input=stdin, capture_output=True, text=True, encoding="utf-8")
    if run.returncode:
        print(run.stderr, file=sys.stderr)
        return 1
    js = json.loads(run.stdout)
    bad = []
    for name in packets:
        want = ["preserved", "-"] if name == "control" else ["unresolved", "I7"]
        if py[name] != want or js[name] != want:
            bad.append(f"  {name}: python {' '.join(py[name])}, javascript {' '.join(js[name])}, want {' '.join(want)}")
    if bad:
        print("claim members of the wrong form that a verifier doesn't refuse, or that split them:", *bad, sep="\n", file=sys.stderr)
        return 1
    print(f"claim type check: {len(packets) - 1} wrong forms over {len(FORMS)} members, each unresolved (I7) in both verifiers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
