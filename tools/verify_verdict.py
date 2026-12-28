"""Check a signed AMEP verdict or SVR (a DSSE envelope over an in-toto statement, spec 10.8) with the Python implementation.
Usage: python3 tools/verify_verdict.py ENVELOPE.json PUBLIC_KEYS.json [PACKET.json KEYSET.json]
       (PUBLIC_KEYS: {"keyid": "<64 hex>"})
Prints the verdict and exits 0 when a signature verifies, 1 otherwise. Given the packet and its key set too (v0.3.61, spec
10.8 and 16.1), it also names any capability the packet requires or engages that the verdict's verifier doesn't list, and
exits 1 if there is one: that verdict was reached without those rules."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "packages", "python", "src"))
from amep_protocol.core import parse_strict  # noqa: E402
from amep_protocol.verdicts import PREDICATE_TYPE, SVR_TYPE, capabilities_not_applied, verify_envelope  # noqa: E402

try:
    stmt = verify_envelope(json.load(open(sys.argv[1], encoding="utf-8")), json.load(open(sys.argv[2], encoding="utf-8")), (PREDICATE_TYPE, SVR_TYPE))
except ValueError as e:
    print(f"not verified: {e}")
    sys.exit(1)
pred, digest = stmt["predicate"], stmt["subject"][0]["digest"]["sha256"][:16]
if "verdict" in pred:
    print(f"verified: {pred['verdict']['outcome']} {pred['verdict']['invariant']} (packet sha256 {digest}...)")
else:
    print(f"verified SVR: properties {pred['properties']} (packet sha256 {digest}...)")
if len(sys.argv) == 5 and "verdict" in pred:
    packet = parse_strict(open(sys.argv[3], encoding="utf-8").read())
    missing = capabilities_not_applied(pred, packet, json.load(open(sys.argv[4], encoding="utf-8")))
    if missing:
        print(f"made without capabilities the packet uses: {', '.join(missing)}")
        sys.exit(1)
    print("its verifier lists every capability the packet requires or engages")
