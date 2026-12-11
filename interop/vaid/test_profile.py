"""Reference checks for the VAID profile vectors (session 985).

Run:  python3 -I test_profile.py
Asserts:
  1. every AMEP-packet vector reproduces its expected verdict under amep_protocol;
  2. every adapter vector reproduces its expected verdict under the profile adapter;
  3. the mutant checker that trusts a presenter-asserted status FAILS the suite,
     i.e. it gets at least one must-reject vector wrong (N3, N4, N5).

Exit status 0 only if all three hold.
"""
import sys

from amep_protocol.core import evaluate, verdict

import generate_vectors as g
import vaid_amep_profile as profile


def check_packets():
    bad = []
    for name, (eo, ei), packet in g.packet_vectors():
        r = verdict(evaluate(packet, g.KEYS))
        if (r.outcome, r.invariant) != (eo, ei):
            bad.append(f"{name}: got {r.outcome}/{r.invariant}, want {eo}/{ei}")
    return bad


def check_adapter():
    bad = []
    for name, (eo, ei), chain, _action in g.adapter_vectors():
        v = profile.adapter_verdict(chain)
        got = (v[0], v[1]) if v else ("preserved", "-")
        if got != (eo, ei):
            bad.append(f"{name}: got {got[0]}/{got[1]}, want {eo}/{ei}")
    return bad


def mutant_is_caught():
    """The mutant must disagree with the suite on >= 1 must-reject vector."""
    caught = []
    for name, (eo, ei), packet in g.packet_vectors():
        r = verdict(g.mutant_evaluate(packet, g.KEYS))
        if (r.outcome, r.invariant) != (eo, ei):
            caught.append(name.split()[0])
    return caught


if __name__ == "__main__":
    pkt_bad = check_packets()
    ad_bad = check_adapter()
    caught = mutant_is_caught()
    print(f"AMEP-packet vectors: {'OK' if not pkt_bad else 'FAIL'}")
    for b in pkt_bad:
        print("   ", b)
    print(f"adapter vectors:     {'OK' if not ad_bad else 'FAIL'}")
    for b in ad_bad:
        print("   ", b)
    print(f"mutant (trusts presenter status) caught by: {', '.join(caught) or 'NOTHING'}")
    ok = not pkt_bad and not ad_bad and bool(caught)
    print("\nPASS" if ok else "\nFAIL")
    sys.exit(0 if ok else 1)
