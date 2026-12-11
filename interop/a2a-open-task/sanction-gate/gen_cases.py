"""Builds fixtures/cases.json for link_check.py. The receipts are SYNTHETIC stand-ins in Sanction Gate's shape, with a
placeholder proof: they test the digest and identity binding only. Real Sanction Gate receipts replace them in a later
run, with Sanction Gate's own signature check supplying gate_signature_ok."""
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from link_check import MEMBER, jcs_sha256  # noqa: E402

ISSUE = {"receipt_id": "sg-r-41", "sanction_id": "sanction-7", "proposal_hash": "a" * 64, "outcome": "granted", "basis": "approved",
         "proof": {"alg": "SYNTHETIC", "sig": "00"}}
WITHDRAW = {"receipt_id": "sg-r-42", "sanction_id": "sanction-7", "proposal_hash": "a" * 64, "outcome": "open", "basis": "withdrawn",
            "supersedes": "urn:sg:sg-r-41", "proof": {"alg": "SYNTHETIC", "sig": "01"}}
URI_W, URI_I = "https://example.org/receipts/withdrawal-42.json", "urn:sg:sg-r-41"
MAPPING = {"ap-1": {"sanction_id": "sanction-7", "proposal_hash": "a" * 64}}


def case(withdraw=WITHDRAW, issue=ISSUE, ref_digest=None, drop=(), mapping=MAPPING, sig=True, member=True):
    receipts = {URI_W: withdraw, URI_I: issue}
    for k in drop:
        receipts.pop(k)
    w = {"id": "r-1", "kind": "revocation", "target": "ap-1", "t": 120, "reason": "approval-withdrawn"}
    if member:
        w[MEMBER] = {"uri": URI_W, "sha256": ref_digest or jcs_sha256(withdraw)}
    return {"withdrawal": w, "mapping": mapping, "receipts": receipts, "gate_signature_ok": sig}


edited = copy.deepcopy(WITHDRAW); edited["proof"]["sig"] = "02"   # the receipt changed after the reference was signed
other = copy.deepcopy(WITHDRAW); other["proposal_hash"] = "b" * 64
cases = {
    "verified": case(),
    "no-reference-keeps-the-native-result": case(member=False),
    "receipt-edited-after-the-reference-was-signed": case(withdraw=edited, ref_digest=jcs_sha256(WITHDRAW)),
    "proposal-hash-differs-from-the-mapping": case(withdraw=other),
    "superseded-issuance-receipt-missing": case(drop=(URI_I,)),
    "withdrawal-receipt-missing": case(drop=(URI_W,)),
    "no-established-mapping-for-the-approval": case(mapping={}),
    "gate-signature-not-checked": case(sig=None),
    "gate-signature-fails": case(sig=False),
}
# Added after the first run, from Brennan Zambo's cold run on stafordtituss/amep#166 (branches the first nine never
# exercised). Their expected results are in expected-added.json, which was written after his run, not before.
granted = copy.deepcopy(WITHDRAW); granted["outcome"] = "granted"
issue_other = copy.deepcopy(ISSUE); issue_other["sanction_id"] = "sanction-8"
no_sup = copy.deepcopy(WITHDRAW); del no_sup["supersedes"]
upper = case(); upper["withdrawal"][MEMBER]["sha256"] = upper["withdrawal"][MEMBER]["sha256"].upper()
cases.update({
    "zambo-1-referenced-receipt-is-not-an-open-withdrawal": case(withdraw=granted),
    "zambo-2-malformed-reference-uppercase-hex": upper,
    "zambo-3-sanction-id-differs-in-the-issuance-only": case(issue=issue_other),
    "zambo-4-withdrawal-receipt-without-supersedes": case(withdraw=no_sup),
    "zambo-5-edited-receipt-signature-not-checked": case(withdraw=edited, ref_digest=jcs_sha256(WITHDRAW), sig=None),
})
os.makedirs(os.path.join(HERE, "fixtures"), exist_ok=True)
json.dump(cases, open(os.path.join(HERE, "fixtures", "cases.json"), "w"), indent=1, sort_keys=True)
print(f"wrote {len(cases)} cases")
