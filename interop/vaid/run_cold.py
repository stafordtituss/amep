#!/usr/bin/env python3
"""Cold runner for the VAID-profile conformance vectors (session 990; vaid
token format registered and N7/N8 moved to packet level, session 1007).

Imports ONLY amep_protocol, vaid_amep_profile, and the standard library: no
generate_vectors, no vaid_mint, no vaid_pop. This is the entry point an
outside AMEP verifier (AER-1) runs against the published out/ directory, with
no VAID code in the process, to prove the vectors are decided by AMEP plus
the profile's own packet-level check (both pure-Python, no VAID crypto) --
never by a VAID chain or signature the generator alone could fabricate.

Run:  python3 run_cold.py
Exit status 0 only if every vector reproduces its expected verdict.
"""
import json
import pathlib
import sys

import vaid_amep_profile as profile

OUT = pathlib.Path(__file__).parent / "out"


def check_amep_packets(keys):
    bad = []
    for sub in ("positive", "must-reject"):
        for path in sorted((OUT / sub).glob("*.json")):
            vec = json.load(open(path))
            expect = (vec["expect"]["outcome"], vec["expect"]["invariant"])
            got = profile.packet_verdict(vec["packet"], keys)
            print(f"  {'PASS' if got == expect else 'FAIL'}  {vec['name']}  "
                  f"(want {expect[0]}/{expect[1]}, got {got[0]}/{got[1]})")
            if got != expect:
                bad.append(vec["name"])
    return bad


def main():
    keys = json.load(open(OUT / "keys.json"))

    print("AMEP-packet vectors:")
    bad = check_amep_packets(keys)

    total = len(list((OUT / "positive").glob("*.json"))) + \
        len(list((OUT / "must-reject").glob("*.json")))
    print(f"\n{total - len(bad)}/{total} vectors pass cold")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
