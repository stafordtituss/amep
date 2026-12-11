"""Linkage check for the Sanction Gate receipt reference (mapping v1, MAPPING.md and RECEIPT_REFERENCE.md).

Reports the link between a signed AMEP withdrawal and the Sanction Gate receipt it references, separately from AMEP's own
verdict: verified, contradicted or unresolved. It checks the digest binding (step 2) and the identity binding (step 4).
The Sanction Gate signature (step 3) is checked under Sanction Gate's own profile, outside this script; its result is
passed in, and without it a link is at most unresolved.

Run:  python3 -I link_check.py            (checks every case in fixtures/, and compares with expected.json)
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "packages", "python", "src"))
from amep_protocol.core import canon  # noqa: E402  (RFC 8785 JCS)

MEMBER = "x-sg-withdrawal-receipt"


def jcs_sha256(obj) -> str:
    """SHA-256 over RFC 8785 JCS of the entire parsed object, proof included, UTF-8, no BOM or trailing newline."""
    return hashlib.sha256(canon(obj)).hexdigest()


def link(withdrawal: dict, mapping: dict, receipts: dict, gate_signature_ok: bool | None) -> dict:
    """withdrawal: the AMEP revocation (already verified under AMEP 5.10.2 and 5.12). mapping: AMEP approval id ->
    {sanction_id, proposal_hash}, established independently. receipts: uri -> parsed receipt (an offline copy).
    gate_signature_ok: the result of Sanction Gate's own signature check (None when not run)."""
    ref = withdrawal.get(MEMBER)
    if ref is None:
        return {"linkage": "absent", "why": "no reference: AMEP's native result stands unchanged"}
    if not (isinstance(ref, dict) and isinstance(ref.get("uri"), str) and isinstance(ref.get("sha256"), str)
            and len(ref["sha256"]) == 64 and all(c in "0123456789abcdef" for c in ref["sha256"])):
        return {"linkage": "unresolved", "why": "malformed reference"}
    wr = receipts.get(ref["uri"])
    if wr is None:
        return {"linkage": "unresolved", "why": "withdrawal receipt not available"}
    if jcs_sha256(wr) != ref["sha256"]:
        return {"linkage": "contradicted", "why": "digest of the receipt differs from the signed reference"}
    if wr.get("outcome") != "open" or wr.get("basis") != "withdrawn":
        return {"linkage": "contradicted", "why": "the receipt is not an open withdrawal"}
    issued = receipts.get(wr.get("supersedes"))
    if issued is None:
        return {"linkage": "unresolved", "why": "superseded issuance receipt not available"}
    want = mapping.get(withdrawal.get("target"))
    if want is None:
        return {"linkage": "unresolved", "why": "no established mapping for the AMEP approval named by target"}
    for k in ("sanction_id", "proposal_hash"):
        if not (wr.get(k) == issued.get(k) == want[k]):
            return {"linkage": "contradicted", "why": f"{k} differs between the withdrawal, the issuance and the mapping"}
    if gate_signature_ok is None:
        return {"linkage": "unresolved", "why": "Sanction Gate signature not checked"}
    if gate_signature_ok is False:
        return {"linkage": "contradicted", "why": "Sanction Gate signature does not verify"}
    return {"linkage": "verified", "why": "digest, identity and signature all bind"}


def main() -> int:
    cases = json.load(open(os.path.join(HERE, "fixtures", "cases.json")))
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    bad = 0
    for name, c in cases.items():
        got = link(c["withdrawal"], c["mapping"], c["receipts"], c.get("gate_signature_ok"))
        ok = got["linkage"] == expected[name]
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name:44} {got['linkage']:12} {got['why']}")
    print(f"{len(cases) - bad}/{len(cases)} cases as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
