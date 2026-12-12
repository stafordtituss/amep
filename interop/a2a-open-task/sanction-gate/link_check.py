"""Linkage check for the Sanction Gate receipt reference (mapping v1, MAPPING.md and RECEIPT_REFERENCE.md).

Reports the link between a signed AMEP withdrawal and the Sanction Gate receipt it references, separately from AMEP's own
verdict: verified, contradicted or unresolved. It checks the digest binding (step 2) and the identity binding (step 4).
The Sanction Gate signature (step 3) is checked under Sanction Gate's own profile, outside this script; its result is
passed in. Without it a link is never `verified`: it is `unresolved`, or `contradicted` when the evidence already
contradicts the reference on its own (a digest or identity mismatch is a fact whatever the signature says).

Standard library only, so it runs on a bare Python.
Run:  python3 -I link_check.py            (checks every case in fixtures/ against expected.json and expected-added.json)
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _num(x) -> str:
    """RFC 8785 3.2.2.3: ECMAScript Number serialization."""
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        if abs(x) > 2**53 - 1:
            raise ValueError("integer outside the I-JSON range")
        return str(x)
    if not math.isfinite(x):
        raise ValueError("NaN or Infinity")
    if x == 0:
        return "0"
    r = repr(abs(x)).lower()                     # shortest round-trip digits, as ECMAScript uses
    mant, _, e = r.partition("e")
    ip, _, fp = mant.partition(".")
    digits = (ip + fp).lstrip("0") or "0"
    exp = int(e or 0) + len(ip.lstrip("0") or "") - 1 if ip.strip("0") else int(e or 0) - (len(fp) - len(fp.lstrip("0"))) - 1
    digits = digits.rstrip("0") or "0"
    k, n = len(digits), exp + 1                  # value = 0.digits * 10^n
    sign = "-" if x < 0 else ""
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        m = digits[0] + ("." + digits[1:] if k > 1 else "")
        out = m + "e" + ("+" if n - 1 >= 0 else "-") + str(abs(n - 1))
    return sign + out


def canon(v) -> bytes:
    """RFC 8785 JCS: members sorted by UTF-16 code units, ECMAScript numbers, minimal string escapes."""
    def enc(v):
        if v is None:
            return "null"
        if v is True or v is False:
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return _num(v)
        if isinstance(v, str):
            return json.dumps(v, ensure_ascii=False)
        if isinstance(v, list):
            return "[" + ",".join(enc(x) for x in v) + "]"
        if isinstance(v, dict):
            return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + enc(v[k])
                                  for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
        raise TypeError(f"not JSON: {type(v).__name__}")
    return enc(v).encode("utf-8")

MEMBER = "x-sg-withdrawal-receipt"


def jcs_sha256(obj) -> str:
    """SHA-256 over RFC 8785 JCS of the entire parsed object, proof included, UTF-8, no BOM or trailing newline."""
    return hashlib.sha256(canon(obj)).hexdigest()


def _ids(r: dict):
    """The identifiers a receipt names, from Sanction Gate's native shape (`receiptId`, `proposalHash`,
    `sanctions[].sanctionRef`) or the snake-case projection (`receipt_id`, `proposal_hash`, `sanction_id`). They are
    read beside the received object, which is hashed as received and never rewritten. Returns None when the two
    shapes disagree within one receipt."""
    rid = {v for v in (r.get("receiptId"), r.get("receipt_id")) if v is not None}
    ph = {v for v in (r.get("proposalHash"), r.get("proposal_hash")) if v is not None}
    sids = {s.get("sanctionRef") for s in r.get("sanctions") or [] if isinstance(s, dict) and s.get("sanctionRef")}
    if r.get("sanction_id") is not None:
        if sids and r["sanction_id"] not in sids:
            return None
        sids.add(r["sanction_id"])
    if len(rid) > 1 or len(ph) > 1:
        return None
    return {"receipt": next(iter(rid), None), "proposal": next(iter(ph), None), "sanctions": sids}


def _same_proposal(a, b) -> bool:
    """`sha256:<hex>` (native) and bare `<hex>` (projection) name the same digest."""
    strip = lambda v: v[7:] if isinstance(v, str) and v.startswith("sha256:") else v  # noqa: E731
    return a is not None and strip(a) == strip(b)


def link(withdrawal: dict, mapping: dict, receipts: dict, signatures) -> dict:
    """withdrawal: the AMEP revocation (already verified under AMEP 5.10.2 and 5.12). mapping: AMEP approval id ->
    {sanction_id, proposal_hash}, established independently. receipts: uri or receipt id -> parsed receipt (an offline
    copy). signatures: Sanction Gate's own signature results, one per signed object, keyed by that object's whole-JCS
    SHA-256 (true, false, or absent when not run). A single boolean is accepted for compatibility: it applies to the
    withdrawal receipt only, so the issuance then counts as not checked."""
    if MEMBER not in withdrawal:
        return {"linkage": "absent", "why": "no reference: AMEP's native result stands unchanged"}
    ref = withdrawal[MEMBER]
    if ref is None:
        return {"linkage": "unresolved", "why": "the reference member is present but null"}
    if not (isinstance(ref, dict) and isinstance(ref.get("uri"), str) and isinstance(ref.get("sha256"), str)
            and len(ref["sha256"]) == 64 and all(c in "0123456789abcdef" for c in ref["sha256"])):
        return {"linkage": "unresolved", "why": "malformed reference"}
    wr = receipts.get(ref["uri"])
    if wr is None:
        return {"linkage": "unresolved", "why": "withdrawal receipt not available"}
    w_digest = jcs_sha256(wr)
    if w_digest != ref["sha256"]:
        return {"linkage": "contradicted", "why": "digest of the receipt differs from the signed reference"}
    # A withdrawal is an open receipt that supersedes an issuance. The basis literal is Sanction Gate's to choose
    # (the reference signs `withdrawal-acknowledged`), so it is not checked.
    if wr.get("outcome") != "open":
        return {"linkage": "contradicted", "why": "the receipt is not an open withdrawal"}
    sup = wr.get("supersedes")
    if not isinstance(sup, str) or not sup:
        return {"linkage": "unresolved", "why": "the withdrawal names no superseded issuance"}
    issued = receipts.get(sup)
    if issued is None:
        return {"linkage": "unresolved", "why": "superseded issuance receipt not available"}
    wi, ii = _ids(wr), _ids(issued)
    if wi is None or ii is None:
        return {"linkage": "contradicted", "why": "a receipt names two different identifiers for one thing"}
    if ii["receipt"] != sup:
        return {"linkage": "contradicted", "why": "the issuance resolved is not the receipt the withdrawal supersedes"}
    want = mapping.get(withdrawal.get("target"))
    if want is None:
        return {"linkage": "unresolved", "why": "no established mapping for the AMEP approval named by target"}
    if not (want["sanction_id"] in wi["sanctions"] and want["sanction_id"] in ii["sanctions"]):
        return {"linkage": "contradicted", "why": "sanction_id differs between the withdrawal, the issuance and the mapping"}
    if not (_same_proposal(wi["proposal"], want["proposal_hash"]) and _same_proposal(ii["proposal"], want["proposal_hash"])):
        return {"linkage": "contradicted", "why": "proposal_hash differs between the withdrawal, the issuance and the mapping"}
    if not isinstance(signatures, dict):
        signatures = {} if signatures is None else {w_digest: signatures}
    results = [signatures.get(w_digest), signatures.get(jcs_sha256(issued))]
    if False in results:
        which = "withdrawal" if results[0] is False else "superseded issuance"
        return {"linkage": "contradicted", "why": f"Sanction Gate signature on the {which} does not verify"}
    if None in results:
        which = "withdrawal" if results[0] is None else "superseded issuance"
        return {"linkage": "unresolved", "why": f"Sanction Gate signature on the {which} not checked"}
    return {"linkage": "verified", "why": "digest, identity and both signatures bind"}


def main() -> int:
    cases = json.load(open(os.path.join(HERE, "fixtures", "cases.json")))
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    expected.update(json.load(open(os.path.join(HERE, "expected-added.json"))))
    expected.update(json.load(open(os.path.join(HERE, "expected-sanction-gate.json"))))
    bad = 0
    for name, c in cases.items():
        got = link(c["withdrawal"], c["mapping"], c["receipts"], c["signatures"] if "signatures" in c else c.get("gate_signature_ok"))
        ok = got["linkage"] == expected[name]
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name:44} {got['linkage']:12} {got['why']}")
    print(f"{len(cases) - bad}/{len(cases)} cases as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
