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

ISSUE = {"receipt_id": "urn:sg:sg-r-41", "sanction_id": "sanction-7", "proposal_hash": "a" * 64, "outcome": "granted", "basis": "approved",
         "proof": {"alg": "SYNTHETIC", "sig": "00"}}
WITHDRAW = {"receipt_id": "sg-r-42", "sanction_id": "sanction-7", "proposal_hash": "a" * 64, "outcome": "open", "basis": "withdrawn",
            "supersedes": "urn:sg:sg-r-41", "proof": {"alg": "SYNTHETIC", "sig": "01"}}
URI_W, URI_I = "https://example.org/receipts/withdrawal-42.json", "urn:sg:sg-r-41"
MAPPING = {"ap-1": {"sanction_id": "sanction-7", "proposal_hash": "a" * 64}}


def case(withdraw=WITHDRAW, issue=ISSUE, ref_digest=None, drop=(), mapping=MAPPING, sig=True, member=True, isig=True):
    receipts = {URI_W: withdraw, URI_I: issue}
    for k in drop:
        receipts.pop(k)
    w = {"id": "r-1", "kind": "revocation", "target": "ap-1", "t": 120, "reason": "approval-withdrawn"}
    if member:
        w[MEMBER] = {"uri": URI_W, "sha256": ref_digest or jcs_sha256(withdraw)}
    # Sanction Gate's signature results, one per signed object, keyed by its whole-JCS SHA-256. sig is the withdrawal's,
    # isig the issuance's; None means the check was not run.
    signatures = {}
    if sig is not None:
        signatures[jcs_sha256(withdraw)] = sig
        if isig is not None:
            signatures[jcs_sha256(issue)] = isig
    return {"withdrawal": w, "mapping": mapping, "receipts": receipts, "signatures": signatures}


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
# Added from Oleg Frolenko's run on real Sanction Gate receipts (stafordtituss/amep#166): per-object signatures, the
# issuance's own id, and an explicit null member. Expected results in expected-added.json, written after his run.
null_member = case(); null_member["withdrawal"][MEMBER] = None
issue_wrong_id = copy.deepcopy(ISSUE); issue_wrong_id["receipt_id"] = "urn:sg:sg-r-40"
cases.update({
    "frolenko-1-issuance-signature-invalid": case(isig=False),
    "frolenko-2-issuance-signature-not-checked": case(isig=None),
    "frolenko-3-reference-member-null": null_member,
    "frolenko-4-resolved-issuance-is-another-receipt": case(issue=issue_wrong_id),
})

# Real Sanction Gate receipts, signed with the TEST-gate key, from math-r-association/sanction-gate at 3e2333d
# (Apache-2.0). Oleg Frolenko pre-committed their expected results at aa56127, before any receipt was generated; they
# are in expected-sanction-gate.json as he wrote them. The signature results below are those Sanction Gate's own
# verifier reported in his run (a5.stdout.txt at 3e2333d): every unchanged receipt verifies, and the one-byte change
# to the withdrawal's proof does not.
NATIVE = os.path.join(HERE, "fixtures", "sanction-gate-3e2333d")
n_iss, n_wd, n_reiss = (json.load(open(os.path.join(NATIVE, f + ".json"))) for f in ("issuance", "withdrawal", "reissuance"))
n_corrupt = copy.deepcopy(n_wd)
n_corrupt["proof"]["sig"] = ("1" if n_corrupt["proof"]["sig"][0] == "0" else "0") + n_corrupt["proof"]["sig"][1:]
N_URI = "https://example.org/TEST/a5/withdrawal.json"
N_TARGET = n_iss["sanctions"][0]["sanctionRef"]
N_MAP = {N_TARGET: {"sanction_id": N_TARGET, "proposal_hash": n_iss["proposalHash"]}}
N_SIGS = {jcs_sha256(r): True for r in (n_iss, n_wd, n_reiss)}
N_SIGS[jcs_sha256(n_corrupt)] = False


def native(withdraw, receipts, with_member=True):
    w = {"id": "withdrawal-TEST-s1", "kind": "revocation", "target": N_TARGET, "t": 120, "reason": "sanction-withdrawn"}
    if with_member:
        w[MEMBER] = {"uri": N_URI, "sha256": jcs_sha256(n_wd if withdraw is n_corrupt else withdraw)}
    return {"withdrawal": w, "mapping": N_MAP, "receipts": receipts, "signatures": N_SIGS}


cases.update({
    "native_matching": native(n_wd, {N_URI: n_wd, n_iss["receiptId"]: n_iss}),
    "native_one_byte": native(n_corrupt, {N_URI: n_corrupt, n_iss["receiptId"]: n_iss}),
    "native_uri_unavailable": native(n_wd, {n_iss["receiptId"]: n_iss}),
    "native_no_reference": native(n_wd, {n_iss["receiptId"]: n_iss}, with_member=False),
    "native_issuance_missing": native(n_wd, {N_URI: n_wd}),
    "native_reissuance_as_withdrawal": native(n_reiss, {N_URI: n_reiss, n_iss["receiptId"]: n_iss}),
})
os.makedirs(os.path.join(HERE, "fixtures"), exist_ok=True)
json.dump(cases, open(os.path.join(HERE, "fixtures", "cases.json"), "w"), indent=1, sort_keys=True)
print(f"wrote {len(cases)} cases")
