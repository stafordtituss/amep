"""Import ARIA AP receipts (aria-ap-receipt/1) as AMEP records. A pure transformation: no network, no ARIA code.

For each receipt vector (the receipt text, and the client's kept evidence: the pinned receiver and its kept attempts),
the importer does two things.

1. It checks the receipt as ARIA AP's profile says (conformance/ap/profile.json, "receipt"; the order of
   conformance/ap/check.mjs, verifyReceipt): size and strict parse, type, members and outcome, the pinned receiver,
   the Ed25519 signature over the canonical JSON without proof.value, the binding to a kept attempt, and the
   transport status. It reports ARIA's result and reason, and whether they equal the vector's own `expect`.
   It is written from the profile, not imported from ARIA. Two limits: Ed25519 is checked with AMEP's encoding rules
   (canonical, non-small-order A and R, S < L) and OpenSSL, not ARIA's torsion-free test; and the receiver's credential
   document itself (its composite ML-DSA-65 + Ed25519 proof and its status) is not verified: the vectors carry the
   receiver's holder key as kept evidence, and the importer trusts that.

2. It maps a valid receipt to the AMEP record it corresponds to:
   - completed (operation)          -> call statement, disposition "completed", effect_count 1
   - rejected (operation or attempt) -> call statement, disposition "not_executed", effect_count 0
   - accepted (operation)           -> no statement: the outcome is unknown, so AMEP holds the operation (5.8.1)
   An invalid receipt maps to nothing: it is not evidence (AMEP I7).

   The AMEP records it emits are UNSIGNED. The receiver signed the ARIA receipt in ARIA's format; an AMEP verifier
   accepts only AMEP proofs (spec 12.2), and the importer cannot sign for the receiver. So a packet built from these
   records alone is `unresolved` (I7) in AMEP. What the importer establishes is the mapping and ARIA's own check.
   There is no AMEP effect receipt: an ARIA receipt does not say what was executed (MAPPING.md, gap G2).

Usage (from the repository root):
  python3 -I interop/aria-ap/import_aria.py interop/aria-ap/aria-inputs.json
  python3 -I interop/aria-ap/import_aria.py <aria-protocol checkout>/conformance/ap/vectors/receipts.json --out FILE
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "packages", "python", "src"))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402
from amep_protocol.core import ed25519_strict_ok  # noqa: E402

TYPE = "aria-ap-receipt/1"
MAX_BYTES = 4096                                   # profile.json receipt.maxBytes
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DIGEST = re.compile(r"^sha-256=:[A-Za-z0-9+/]{43}=:$")
RECEIVER_CODE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$")
# profile.json "reasons": the aria.* codes signed as attempt refusals, with their HTTP status
ATTEMPT_CODES = {"aria.audience_mismatch": 403, "aria.credential_expired": 403, "aria.credential_revoked": 403,
                 "aria.credential_superseded": 403, "aria.level_insufficient": 403, "aria.scope_missing": 403,
                 "aria.scope_denied": 403, "aria.intent_mismatch": 403, "aria.approval_required": 403,
                 "aria.approval_invalid": 403, "aria.delegation_unsupported": 403, "aria.idempotency_conflict": 409,
                 "aria.operation_in_progress": 409, "aria.status_unavailable": 503}
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class Malformed(Exception):
    pass


def strict_parse(text: str):
    """Objects, strings and integers only; no duplicate keys; keys ASCII letters (profile.json receipt.dataModel)."""
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out or not re.fullmatch(r"[A-Za-z]+", k):
                raise Malformed(k)
            out[k] = v
        return out

    def bad(_):
        raise Malformed("number outside the data model")
    try:
        v = json.loads(text, object_pairs_hook=pairs, parse_float=bad, parse_constant=bad)
    except (ValueError, Malformed):
        raise Malformed("parse")

    def walk(x):
        if isinstance(x, bool) or x is None or isinstance(x, list) or isinstance(x, float):
            raise Malformed("type")
        if isinstance(x, int) and abs(x) > 2 ** 53 - 1:
            raise Malformed("range")
        if isinstance(x, dict):
            for y in x.values():
                walk(y)
    walk(v)
    if not isinstance(v, dict):
        raise Malformed("not an object")
    return v


def canonical(o) -> bytes:
    """ARIA canonical JSON; for this data model (objects, strings, integers, ASCII keys) it is RFC 8785."""
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def exactly(o, required, optional=()):
    return isinstance(o, dict) and all(k in o for k in required) and all(k in required or k in optional for k in o)


def instant(v):
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", v):
        return False
    try:
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


def https_url(v):
    return isinstance(v, str) and re.fullmatch(r"https://[^\s?#@/]+(/[^\s?#@]*)?", v) is not None


def party(p):
    return exactly(p, ["did", "credential"]) and isinstance(p["did"], str) and p["did"].startswith("did:aria:") \
        and https_url(p["credential"])


def outcome_ok(o):
    if not exactly(o, ["state", "applies", "status", "code"], ["result"]):
        return False
    if not isinstance(o["code"], str) or not isinstance(o["status"], int):
        return False
    if "result" in o and not (exactly(o["result"], ["digest"]) and isinstance(o["result"]["digest"], str)
                              and DIGEST.match(o["result"]["digest"])):
        return False
    own = bool(RECEIVER_CODE.match(o["code"])) and not o["code"].startswith("aria.")
    s, a, st, c = o["state"], o["applies"], o["status"], o["code"]
    if s == "completed":
        return a == "operation" and c == "aria.completed" and st in (200, 201)
    if s == "accepted":
        return a == "operation" and c == "aria.accepted" and st == 202
    if s != "rejected":
        return False
    if a == "operation":
        return own and st == 422
    if a == "attempt":
        return ATTEMPT_CODES.get(c) == st or (own and st == 403)
    return False


def well_formed(r):
    return (exactly(r, ["type", "id", "request", "receiver", "issuedAt", "outcome", "proof"])
            and isinstance(r["id"], str) and r["id"].startswith("urn:uuid:") and UUID.match(r["id"][9:])
            and exactly(r["request"], ["id", "sender", "digest"]) and isinstance(r["request"]["id"], str)
            and UUID.match(r["request"]["id"]) and r["id"] != "urn:uuid:" + r["request"]["id"]
            and party(r["request"]["sender"]) and isinstance(r["request"]["digest"], str)
            and DIGEST.match(r["request"]["digest"]) and party(r["receiver"]) and instant(r["issuedAt"])
            and outcome_ok(r["outcome"]) and exactly(r["proof"], ["alg", "keyid", "value"])
            and r["proof"]["alg"] == "ed25519" and isinstance(r["proof"]["keyid"], str)
            and isinstance(r["proof"]["value"], str) and re.fullmatch(r"[A-Za-z0-9_-]{86}", r["proof"]["value"]) is not None)


def multibase_key(mb):
    """publicKeyMultibase as the ARIA vectors write it: 'z' then base58btc of the 32 key bytes."""
    if not isinstance(mb, str) or not mb.startswith("z"):
        return None
    n = 0
    for ch in mb[1:]:
        if ch not in B58:
            return None
        n = n * 58 + B58.index(ch)
    zeros = len(mb[1:]) - len(mb[1:].lstrip("1"))
    raw = b"\0" * zeros + (n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b"")
    return raw if len(raw) == 32 else None


def unb64url(s):
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    return raw if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == s else None   # canonical spelling only


def check(vector):
    """ARIA AP's receipt check. Returns (aria result, parsed receipt or None, the kept attempt it binds or None)."""
    text = vector["receipt"]
    if len(text.encode()) > MAX_BYTES:
        return {"result": "invalid", "reason": "malformed"}, None, None
    try:
        r = strict_parse(text)
    except Malformed:
        return {"result": "invalid", "reason": "malformed"}, None, None
    if isinstance(r.get("type"), str) and r["type"] != TYPE:
        return {"result": "invalid", "reason": "unsupported_type"}, None, None
    if not well_formed(r):
        return {"result": "invalid", "reason": "malformed"}, None, None
    pinned = vector["client"]["receiver"]
    if r["receiver"]["did"] != pinned["did"] or r["receiver"]["credential"] != pinned["url"] \
            or r["proof"]["keyid"] != pinned["holderKey"]["id"]:
        return {"result": "invalid", "reason": "receiver_mismatch"}, None, None
    key, sig = multibase_key(pinned["holderKey"].get("publicKeyMultibase")), unb64url(r["proof"]["value"])
    signed = canonical({**r, "proof": {"alg": r["proof"]["alg"], "keyid": r["proof"]["keyid"]}})
    try:
        if not key or not sig or not ed25519_strict_ok(key, sig):
            raise InvalidSignature()
        Ed25519PublicKey.from_public_bytes(key).verify(sig, signed)
    except InvalidSignature:
        return {"result": "invalid", "reason": "signature_invalid"}, None, None
    attempts = vector["client"].get("attempts", [])
    if not attempts:
        return {"result": "invalid", "reason": "binding_unverifiable"}, None, None
    a = next((a for a in attempts if a["requestDigest"] == r["request"]["digest"]), None)
    if not a or a["operation"] != r["request"]["id"] or canonical(a["sender"]) != canonical(r["request"]["sender"]) \
            or canonical(a["receiver"]) != canonical(r["receiver"]):
        return {"result": "invalid", "reason": "binding"}, None, None
    if vector["mode"] == "decision" and vector["transportStatus"] != r["outcome"]["status"]:
        return {"result": "invalid", "reason": "status_mismatch"}, None, None
    if vector["mode"] == "retrieval":
        if vector["transportStatus"] != 200:
            return {"result": "invalid", "reason": "status_mismatch"}, None, None
        if r["outcome"]["applies"] != "operation":
            return {"result": "invalid", "reason": "not_operation"}, None, None
    o = r["outcome"]
    return {"result": "valid", "state": o["state"], "applies": o["applies"], "status": o["status"], "code": o["code"],
            "attempt": a["request"]}, r, a


def to_amep(vector, r, attempt):
    """The AMEP record a valid ARIA receipt corresponds to (unsigned), and what the receipt leaves open."""
    o = r["outcome"]
    t = int(datetime.strptime(r["issuedAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    ref = {"type": r["type"], "id": r["id"],
           "digest": "sha-256=:" + base64.b64encode(hashlib.sha256(vector["receipt"].encode()).digest()).decode() + ":"}
    invocation = "aria-attempt:" + r["request"]["digest"]   # the kept attempt, named by ARIA's request digest
    held = {"operation": r["request"]["id"], "invocation": invocation}
    if o["state"] == "accepted":
        return {"call_statements": [], "holds": [held],
                "open": "outcome unknown: the operation stays held until a completed or rejected receipt arrives"}
    st = {"id": "aria:" + r["id"], "kind": "call_statement", "invocation": invocation, "observed_by": r["receiver"]["did"],
          "disposition": "completed" if o["state"] == "completed" else "not_executed",
          "effect_count": 1 if o["state"] == "completed" else 0, "t": t,
          "x-aria-receipt": ref, "x-aria-outcome": o,
          "x-aria-operation": r["request"]["id"], "x-aria-sender": r["request"]["sender"]["did"]}
    note = {"completed": "completed, but not what was executed: no AMEP effect receipt can be built (gap G2); "
                         "effect_count 1 is the importer's assumption for one ARIA operation",
            "rejected": "nothing executed for this " + o["applies"]
                        + (": the operation itself is untouched (ARIA: rejected/attempt never moves an operation)"
                           if o["applies"] == "attempt" else "")}[o["state"]]
    return {"call_statements": [st], "holds": [], "open": note}


def vectors_of(doc):
    if isinstance(doc.get("vectors"), list):                       # conformance/ap/vectors/receipts.json
        return doc["vectors"]
    return [v["vector"] for k, v in sorted(doc["vectors"].items()) if k.startswith("RCP")]   # aria-inputs.json


def main(argv):
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    src = argv[0]
    out_path = argv[argv.index("--out") + 1] if "--out" in argv else None
    raw = open(src, "rb").read()
    rows, agree = [], 0
    for v in vectors_of(json.loads(raw)):
        aria, r, a = check(v)
        same = aria == v["expect"]
        agree += same
        rows.append({"id": v["id"], "title": v.get("title"), "aria": aria, "agrees_with_vector": same,
                     "amep": to_amep(v, r, a) if r else {"call_statements": [], "holds": [],
                                                         "open": "not evidence (AMEP I7): " + aria["reason"]}})
        print(f"{'ok  ' if same else 'DIFF'} {v['id']:8} {aria['result']:8} "
              f"{aria.get('reason') or aria['state'] + '/' + aria['applies'] + ' ' + aria['code']}")
    print(f"ARIA AP receipt check agrees with the vectors' own expectation on {agree}/{len(rows)} receipts")
    if out_path:
        sha = hashlib.sha256(raw).hexdigest()
        known = json.load(open(os.path.join(HERE, "aria-inputs.json"), encoding="utf-8"))
        named = [f"aria-protocol@{known['commit']} {p}" for p, f in known["files"].items() if f["sha256"] == sha]
        doc = {"source": named[0] if named else os.path.basename(src), "source_sha256": sha,
               "agree": agree, "total": len(rows), "receipts": rows}
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    return 0 if agree == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
