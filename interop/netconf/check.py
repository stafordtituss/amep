"""Runs the NETCONF adapter on each recorded session, runs AMEP's Python verifier on the packet, and compares the result
for the case's subject with AMEP's committed reading (expected.json, copied from f3f90a97). Exits 1 on any mismatch.

  python3 -I interop/netconf/check.py            check every session
  python3 -I interop/netconf/check.py --write    also write packets/<case>.json and packets/keys.json
  python3 -I interop/netconf/check.py --expected PATH   read the expectations from another file

The packets are rebuilt with the deterministic TEST keys, so they are byte-for-byte reproducible; without --write,
check.py also reports any committed packet that differs from the rebuilt one.
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import adapter  # noqa: E402
from amep_protocol.core import evaluate, verdict  # noqa: E402  (adapter put packages/python/src on the path)


def compare(r, exp) -> list:
    """What differs between the verifier's result r for the subject and the reading's expectation."""
    if r is None:
        return ["the verifier gave no result for the subject"]
    bad = []
    if r.outcome != exp["outcome"]:
        bad.append(f"outcome {r.outcome} ({r.invariant}), reading says {exp['outcome']}")
    if "invariant" in exp and r.invariant != exp["invariant"]:
        bad.append(f"invariant {r.invariant}, reading says {exp['invariant']}")
    if "cause" in exp and f"restore refused ({exp['cause']})" not in (r.reason or ""):
        bad.append(f"no 'restore refused ({exp['cause']})' in the reason")
    if "deadline_source" in exp and f"the deadline being the {exp['deadline_source']}'s" not in (r.reason or ""):
        bad.append(f"the reason doesn't name the {exp['deadline_source']}'s deadline")
    if "review_required" in exp and bool(r.review_required) != exp["review_required"]:
        bad.append(f"review_required {r.review_required}, reading says {exp['review_required']}")
    return bad


def main(argv) -> int:
    write = "--write" in argv
    exp_path = argv[argv.index("--expected") + 1] if "--expected" in argv else os.path.join(HERE, "expected.json")
    with open(exp_path, encoding="utf-8") as f:
        expected = json.load(f)["cases"]
    out_dir = os.path.join(HERE, "packets")
    all_keys, failures, drift = {}, 0, []
    for case in sorted(expected, key=lambda c: int(re.sub(r"\D", "", c))):
        exp = expected[case]
        with open(os.path.join(HERE, "sessions", f"{case}.json"), encoding="utf-8") as f:
            session = json.load(f)
        signers = adapter.make_signers(session, test_keys=True)
        packet, index = adapter.adapt(session, signers)
        keys = adapter.public_keys(session, signers)
        all_keys.update(keys)
        results = evaluate(packet, keys)
        v = verdict(results)
        r = next((x for x in results if x.invocation == exp["subject"]), None)
        bad = compare(r, exp["expect"])
        failures += bool(bad)
        print(f"{case}  subject {exp['subject']}: {'MATCH' if not bad else 'MISMATCH'}")
        print(f"    reading (f3f90a97): {exp['reading']}")
        if r is not None:
            extra = (" review_required" if r.review_required else "") + (f" basis {r.basis}" if r.basis else "")
            print(f"    verifier: {r.outcome} ({r.invariant}){extra}: {r.reason}")
        for b in bad:
            print(f"    DIFFERS: {b}")
        print(f"    packet verdict: {v.outcome} ({v.invariant}); every result: "
              + ", ".join(f"{x.invocation} {x.outcome}" for x in results))
        text = json.dumps(packet, indent=1, ensure_ascii=False) + "\n"
        path = os.path.join(out_dir, f"{case}.json")
        if write:
            os.makedirs(out_dir, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        elif os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                if f.read() != text:
                    drift.append(path)
    if write:
        with open(os.path.join(out_dir, "keys.json"), "w", encoding="utf-8") as f:
            json.dump(all_keys, f, indent=1)
            f.write("\n")
    for p in drift:
        print(f"packet on disk differs from the rebuilt one: {os.path.relpath(p, HERE)} (run with --write)")
    print(f"\n{len(expected) - failures} of {len(expected)} match AMEP's committed readings"
          + ("" if not failures else f"; {failures} differ (expected.json is not changed to fit the verifier)"))
    return 1 if failures or drift else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
