#!/usr/bin/env python3
"""Cold runner for the VAID-profile conformance vectors (session 990).

Imports ONLY amep_protocol, vaid_amep_profile, and the standard library: no
generate_vectors, no vaid_mint, no vaid_pop. This is the entry point an
outside AMEP verifier (AER-1) runs against the published out/ directory, with
no VAID code in the process, to prove the vectors are decided by AMEP alone.

Run:  python3 run_cold.py
Exit status 0 only if every vector reproduces its expected verdict.
"""
import json
import pathlib
import sys

from amep_protocol.core import evaluate, verdict

import vaid_amep_profile as profile

OUT = pathlib.Path(__file__).parent / "out"


def check_amep_packets(keys):
    bad = []
    for sub in ("positive", "must-reject"):
        for path in sorted((OUT / sub).glob("*.json")):
            vec = json.load(open(path))
            expect = (vec["expect"]["outcome"], vec["expect"]["invariant"])
            r = verdict(evaluate(vec["packet"], keys))
            got = (r.outcome, r.invariant)
            print(f"  {'PASS' if got == expect else 'FAIL'}  {vec['name']}  "
                  f"(want {expect[0]}/{expect[1]}, got {got[0]}/{got[1]})")
            if got != expect:
                bad.append(vec["name"])
    return bad


def check_adapter_vectors():
    bad = []
    for path in sorted((OUT / "adapter").glob("*.json")):
        vec = json.load(open(path))
        expect = (vec["expect"]["outcome"], vec["expect"]["invariant"])
        v = profile.adapter_verdict(vec["vaid_chain"])
        got = (v[0], v[1]) if v else ("preserved", "-")
        print(f"  {'PASS' if got == expect else 'FAIL'}  {vec['name']}  "
              f"(want {expect[0]}/{expect[1]}, got {got[0]}/{got[1]})")
        if got != expect:
            bad.append(vec["name"])
    return bad


def main():
    keys = json.load(open(OUT / "keys.json"))

    print("AMEP-packet vectors:")
    pkt_bad = check_amep_packets(keys)

    print("adapter vectors:")
    ad_bad = check_adapter_vectors()

    total = len(list((OUT / "positive").glob("*.json"))) + \
        len(list((OUT / "must-reject").glob("*.json"))) + \
        len(list((OUT / "adapter").glob("*.json")))
    passed = total - len(pkt_bad) - len(ad_bad)
    print(f"\n{passed}/{total} vectors pass cold")
    return 0 if not (pkt_bad or ad_bad) else 1


if __name__ == "__main__":
    sys.exit(main())
