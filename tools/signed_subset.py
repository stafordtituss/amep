"""List the suite vectors a signature-only verifier can be scored on, by what it has to check.

A verifier that checks signed records but doesn't decide mandates (an integrity or signature verifier, such as
proofbundle or prokura-verify) can't be scored on the whole suite. This lists where it can, in tiers:

- accept: positive vectors. Every signature in them verifies over its own signing input (spec 12.2), every key it
  names is in vectors/keys.json with a role that may sign that kind of record and a validity interval that holds
  the record's own time (12.4, 12.5), and every record of a signed kind carries a signature. A verifier in any
  tier must accept all of them.
- reject.signature: must-reject vectors decided by a signature that fails: it doesn't verify over its signing input,
  its encoding fails the checks of 12.2 (S not below the group order, a small-order key), or its kid is not in the
  key set. Checking these needs the signature bytes and the key set's public keys, nothing else.
- reject.missing_signature: must-reject vectors decided by a record of a signed kind that carries no signature at
  all. A signature verifier sees this without any AMEP rule: no positive vector has an unsigned record, so
  refusing one never rejects a positive.
- reject.key_set: every signature verifies, and the result is decided by the signing key's own entry in the key
  set: the key lacks every role that may sign the record's kind (the table in 12.5; a withdrawal of an approval may
  also be signed by an approver key, and a proof-set member answers to its group's roles, 12.5.2), or the key is
  revoked, or the record's own time (t, executed.t, or a grant's or approval's issued_at) is before its nbf, at or
  after its exp, or at or after its revoked_at (12.4). Checking these needs the key set's roles and intervals, and
  no other AMEP rule.

A vector is listed only where that check decides it: the verdict's deciding gap is the signature gap the check
explains. Everything else is out of scope for a signature-only verifier and must be reported as out of scope,
never as a pass or a fail: independent observation (I10), proof that a record existed before its key's end
(12.4.1), whose key an actor's signature is (5.8.4), a delegation its own delegate signed, one signer behind two
contents, proof versions, and every vector that needs carried verifier state.

The signature tier at commit f37b45ce is pinned to the 12 vectors Konrad Gruszka (B7N0DE, proofbundle 7.0.1)
selected on 23 December 2026, before he saw the author's list: --check fails if any of them leaves the tier.
Reason texts marked "kg" are his, from his comparison of 31 December 2026.

    python3 -I tools/signed_subset.py            # write interop/signed-subset/signed-subset.json
    python3 -I tools/signed_subset.py --check    # fail if it is out of date, or the pin no longer holds
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "packages", "python", "src"))
from amep_protocol import core  # noqa: E402
from amep_protocol.core import evaluate, evaluate_text  # noqa: E402
from amep_protocol.verdicts import verdict  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402

OUT = os.path.join(ROOT, "interop", "signed-subset", "signed-subset.json")

# Konrad Gruszka's signature-decided selection: fixed 23 December 2026 at f37b45ce, 704 must-reject vectors.
KG_SELECTION = {
    "commit": "f37b45ce03908ee0f1cc58284c5f44d80f8b54eb",
    "fixed": "2026-12-23",
    "by": "Konrad Gruszka (B7N0DE)",
    "vectors": [
        "a-board-s-revocation-with-one-signature-that-does-not-verify",
        "actor-signature-that-does-not-verify",
        "approval-withdrawal--a-verified-withdrawal-after-the-call--beside-one-that-does-not-verify",
        "approval-withdrawal--a-withdrawal-that-does-not-verify",
        "forged-mandate--attacker-key",
        "invocation-signed-by-unknown-key",
        "receipt-signature-with-s----l--malleated",
        "receipt-under-a-small-order--identity--public-key",
        "receipt-under-a-small-order--order-2--public-key",
        "rewrite-chain--a-forwarding-record-signed-by-a-key-the-key-set-doesn-t-hold",
        "tampered-effect-receipt",
        "version-1-signature-relabelled-as-version-2",
    ],
}

# Reason texts from Konrad Gruszka's comparison (31 December 2026), for the vectors it covers.
KG_REASONS = {
    "a-board-s-revocation-with-one-signature-that-does-not-verify": "One of the four signatures on the board's revocation was made by another member. It fails, and Section 12.5.2 then refuses the whole record.",
    "actor-signature-that-does-not-verify": "The actor's signature was changed and no longer verifies.",
    "approval-withdrawal--a-verified-withdrawal-after-the-call--beside-one-that-does-not-verify": "The second withdrawal is signed with the key id attacker, which the key set doesn't hold.",
    "approval-withdrawal--a-withdrawal-that-does-not-verify": "The only withdrawal is signed with the key id attacker, which the key set doesn't hold.",
    "forged-mandate--attacker-key": "The mandate is signed with the key id attacker, which the key set doesn't hold.",
    "invocation-signed-by-unknown-key": "The invocation is signed with the key id attacker, which the key set doesn't hold.",
    "receipt-signature-with-s----l--malleated": "S is not less than the group order, so Section 12.2 refuses the signature.",
    "receipt-under-a-small-order--identity--public-key": "The public key is the identity point, which Section 12.2 refuses.",
    "receipt-under-a-small-order--order-2--public-key": "The public key has order 2, which Section 12.2 refuses.",
    "rewrite-chain--a-forwarding-record-signed-by-a-key-the-key-set-doesn-t-hold": "The second forwarding record is signed with a key id that the key set doesn't hold.",
    "tampered-effect-receipt": "The receipt was changed after it was signed.",
    "version-1-signature-relabelled-as-version-2": "The signature covers the version 1 input but is labelled version 2.",
    "unsigned-call-statement": "The call statement has no signature.",
    "unsigned-intent": "The intent has no signature.",
    "unsigned-invocation": "The invocation has no signature.",
    "unsigned-revocation-on-the-chain": "The revocation has no signature.",
    "call-statement-signed-by-a-host-key": "The call statement is signed by a key with the role host, not observer.",
    "mandate-minted-by-host-key": "The mandate is signed by a key with the role host, not issuer.",
    "results-received--the-result-statement-is-signed-by-a-key-without-the-observer-role": "The result statement is signed by a key with the role host, not observer.",
    "rewrite-chain--a-forwarding-record-signed-by-a-key-without-the-forwarder-role": "The forwarding record is signed by a key with the role observer, not forwarder.",
    "grant-claims-issuance-after-its-key-s-end": "The grant says it was issued at 55, and its key ended at 50.",
    "grant-claims-issuance-after-its-key-s-revocation": "The grant says it was issued at 52, and its key was revoked at 50.",
    "grant-claims-issuance-before-its-key-s-start": "The grant says it was issued at 2, and its key starts at 3.",
    "mandate-signed-by-a-revoked-issuer-key": "The key that signed the mandate is marked as revoked.",
    "receipt-signed-at-the-observer-key-s-expiry": "The receipt's time is 11, and the key's interval excludes its end at 11.",
    "receipt-signed-before-the-observer-key-s-nbf": "The receipt's time is 3, and its key starts at 5.",
    "receipt-signed-by-a-revoked-observer-key": "The key that signed the receipt is marked as revoked.",
    "time--the-actor-s-receipt-signed-by-a-key-whose-compromise-is-recorded-before-it": "The receipt's time is 20, and its key was revoked at 18.",
}


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


keys = load(os.path.join(ROOT, "vectors", "keys.json"))
keymap = keys.get("keys", keys) if isinstance(keys, dict) else keys


def signatures(x, out):
    """Every signature in a packet, as (signed body, proof, how its key is checked)."""
    if isinstance(x, dict):
        if isinstance(x.get("proof"), dict):
            out.append(({m: v for m, v in x.items() if m != "proof"}, x["proof"], "record"))
        if isinstance(x.get("proofs"), list):  # a proof set (12.5.2): each member signs the record without `proofs`
            bare = {m: v for m, v in x.items() if m != "proofs"}
            out.extend((bare, p, "proof_set_member") for p in x["proofs"])
        if isinstance(x.get("cosignatures"), list):  # a witness cosignature signs the checkpoint without them (5.12.7)
            bare = {m: v for m, v in x.items() if m not in ("cosignatures", "proof")}
            out.extend((bare, p, "witness") for p in x["cosignatures"])
        if isinstance(x.get("actor_proof"), dict):  # the actor's own signature over its invocation (5.8.4)
            bare = {m: v for m, v in x.items() if m not in ("proof", "actor_proof")}
            out.append((dict(bare, kind="invocation.actor"), x["actor_proof"], "record"))
        for m, v in x.items():
            if m not in ("proof", "proofs", "cosignatures", "actor_proof"):
                signatures(v, out)
    elif isinstance(x, list):
        for v in x:
            signatures(v, out)


def signature_fails(body, proof):
    """Why a signature fails as a signature (12.2), or None: its kid isn't held, its encoding is refused, or it
    doesn't verify over the signing input its proof version names."""
    if not isinstance(proof, dict):
        return "malformed"
    k = keymap.get(proof.get("kid")) if isinstance(proof.get("kid"), str) else None
    if not isinstance(k, dict) or not isinstance(k.get("x"), str):
        return "unknown_key"
    try:
        pub, sig = bytes.fromhex(k["x"]), bytes.fromhex(proof["sig"])
    except (KeyError, TypeError, ValueError):
        return "encoding"
    if not core.ed25519_strict_ok(pub, sig):
        return "encoding"
    for b in (body, {m: v for m, v in body.items() if m != "cosignatures"}):
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, core.signing_input(dict(b, proof=proof)))
            return None
        except Exception:
            continue
    return "invalid"


def key_entry_refuses(body, proof, how, approval_ids):
    """Why the signing key's own key-set entry refuses a signature that verifies, or None (12.4, 12.5)."""
    k = keymap[proof["kid"]]
    roles = set(k.get("roles") or [])
    kind = body.get("kind")
    if how == "witness":
        allowed = {"witness"}
    elif how == "proof_set_member":
        group = keymap.get(body.get("signer")) if isinstance(body.get("signer"), str) else None
        roles, allowed = set((group or {}).get("roles") or []), core.signer_roles(kind)
    else:
        allowed = set(core.signer_roles(kind))
        if kind == "revocation" and body.get("target") in approval_ids:
            allowed.add("approver")  # a withdrawal of an approval (5.10.2)
    if not roles & allowed:
        return "role"
    if not core.key_status_ok(k, body):
        return "key_status"
    return None


def unsigned_records(x, out):
    if isinstance(x, dict):
        if isinstance(x.get("kind"), str) and x["kind"] in core.SIGNER_ROLES and "proof" not in x and "proofs" not in x:
            out.append(x["kind"])
        for m, v in x.items():
            if m not in ("proof", "proofs", "cosignatures", "actor_proof"):
                unsigned_records(v, out)
    elif isinstance(x, list):
        for v in x:
            unsigned_records(v, out)


def approval_ids(x, out):
    if isinstance(x, dict):
        if x.get("kind") == "approval" and isinstance(x.get("id"), str):
            out.add(x["id"])
        for v in x.values():
            approval_ids(v, out)
    elif isinstance(x, list):
        for v in x:
            approval_ids(v, out)
    return out


def facts(packet):
    sigs, missing = [], []
    signatures(packet, sigs)
    unsigned_records(packet, missing)
    aps = approval_ids(packet, set())
    failed = [c for b, p, _ in sigs for c in [signature_fails(b, p)] if c]
    refused = [c for b, p, how in sigs if signature_fails(b, p) is None for c in [key_entry_refuses(b, p, how, aps)] if c]
    return len(sigs), failed, refused, missing


def decided_by(gaps, causes):
    return any(isinstance(g.get("need"), str) and g["need"].endswith("signature") and g.get("cause") in causes for g in gaps)


accept, positives_out = [], []
reject = {"signature": [], "missing_signature": [], "key_set": []}
out_of_scope = 0
for sub in ("positive", "must-reject"):
    folder = os.path.join(ROOT, "vectors", sub)
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        v = load(os.path.join(folder, name))
        path, stem = f"vectors/{sub}/{name}", name[:-5]
        if "state" in v:  # needs carried verifier state, which a signature verifier doesn't keep
            if sub == "must-reject":
                out_of_scope += 1
            else:
                positives_out.append(path)
            continue
        packet = v["packet"] if "packet" in v else json.loads(v["packet_text"])
        n, failed, refused, missing = facts(packet)
        if sub == "positive":
            if failed or refused or missing:
                positives_out.append(path)  # would make a signature verifier reject a positive: never scored
            else:
                accept.append(path)
            continue
        r = verdict(evaluate_text(v["packet_text"], keys) if "packet_text" in v else evaluate(v["packet"], keys))
        gaps = [g for g in (r.gaps or []) if isinstance(g, dict)]
        entry = {"vector": path, "reason": KG_REASONS.get(stem, r.reason), "reason_by": "kg" if stem in KG_REASONS else "verifier"}
        if failed and decided_by(gaps, {"invalid", "unknown_key", "encoding", None}):
            reject["signature"].append(dict(entry, fails=sorted(set(failed))))
        elif not failed and missing and decided_by(gaps, {"missing"}):
            reject["missing_signature"].append(dict(entry, unsigned=sorted(set(missing))))
        elif not failed and not missing and refused and decided_by(gaps, {"role", "key_status"}):
            reject["key_set"].append(dict(entry, refused=sorted(set(refused))))
        else:
            out_of_scope += 1

in_tier = {e["vector"].split("/")[-1][:-5] for e in reject["signature"]}
pin_lost = [x for x in KG_SELECTION["vectors"] if x not in in_tier]
doc = {
    "about": "Suite vectors a signature-only verifier can be scored on, by what it has to check. Generated by "
             "tools/signed_subset.py from vectors/; keys in vectors/keys.json. A verifier in any tier must accept every "
             "vector in accept. Every vector not listed is out of scope for such a verifier: report it as out of scope, "
             "never as a pass or a fail.",
    "tiers": {
        "signature": "signature bytes and the key set's public keys: a signature that doesn't verify over its signing "
                     "input (12.2), fails the encoding checks of 12.2, or names a kid the key set doesn't hold",
        "missing_signature": "a record of a signed kind (12.5) that carries no signature",
        "key_set": "the signing key's own key-set entry: no role that may sign the record's kind (12.5), or revoked, or "
                   "the record's own time outside nbf, exp or revoked_at (12.4)",
    },
    "pinned_selection": dict(KG_SELECTION, still_in_signature_tier=not pin_lost),
    "accept": accept,
    "reject": reject,
    "positive_not_scored": positives_out,
    "must_reject_out_of_scope": out_of_scope,
}
text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
if pin_lost:
    print("pinned signature selection (Konrad Gruszka, 23 Dec 2026) no longer in the signature tier: " + ", ".join(pin_lost))
    sys.exit(1)
if "--check" in sys.argv:
    current = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
    if current != text:
        print(f"{os.path.relpath(OUT, ROOT)} is out of date; run tools/signed_subset.py")
        sys.exit(1)
else:
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
print(f"accept {len(accept)} positive ({len(positives_out)} not scored); reject: signature {len(reject['signature'])}, "
      f"missing_signature {len(reject['missing_signature'])}, key_set {len(reject['key_set'])}; "
      f"{out_of_scope} must-reject out of scope")
