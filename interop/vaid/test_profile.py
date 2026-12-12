"""Reference checks for the VAID profile vectors (session 985; vaid token
format registered and N7/N8 moved to packet level, session 1007).

Run:  python3 -I test_profile.py
Asserts:
  1. every AMEP-packet vector reproduces its expected verdict under the
     profile-aware verdict (AMEP's Section 10, overridden by the profile's
     packet-level totality check where a vaid token fails it);
  2. the mutant checker that trusts a presenter-asserted status FAILS the
     suite, i.e. it gets at least one must-reject vector wrong (N3, N4, N5,
     N9) -- and no others, since the profile's own totality override (N7,
     N8) takes precedence over the mutant the same way it does over a
     correct verifier.

Exit status 0 only if both hold.
"""
import sys

from amep_protocol.core import verdict

import generate_vectors as g
import vaid_amep_profile as profile


def check_packets():
    bad = []
    for name, (eo, ei), packet in g.packet_vectors():
        got = profile.packet_verdict(packet, g.KEYS)
        if got != (eo, ei):
            bad.append(f"{name}: got {got[0]}/{got[1]}, want {eo}/{ei}")
    return bad


def mutant_is_caught():
    """The mutant must disagree with the suite on >= 1 must-reject vector."""
    caught = []
    for name, (eo, ei), packet in g.packet_vectors():
        override = profile.profile_verdict(packet)
        if override is not None:
            got = override
        else:
            r = verdict(g.mutant_evaluate(packet, g.KEYS))
            got = (r.outcome, r.invariant)
        if got != (eo, ei):
            caught.append(name.split()[0])
    return caught


if __name__ == "__main__":
    pkt_bad = check_packets()
    caught = mutant_is_caught()
    print(f"AMEP-packet vectors: {'OK' if not pkt_bad else 'FAIL'}")
    for b in pkt_bad:
        print("   ", b)
    print(f"mutant (trusts presenter status) caught by: {', '.join(caught) or 'NOTHING'}")
    ok = not pkt_bad and bool(caught)
    print("\nPASS" if ok else "\nFAIL")
    sys.exit(0 if ok else 1)
