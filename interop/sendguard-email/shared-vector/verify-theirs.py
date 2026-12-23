"""Checks the approval and the condition_status that SendGuard signs in Go with its own test key (#243), and prints
what AMEP's reference verifier (packages/python) reads.

  python3 -I verify-theirs.py --approval A.json --condition-status C.json --jwk KEY.json
  python3 -I verify-theirs.py --self-test      the same checks on this folder's own seed-signed objects

KEY.json is one JWK ({"kty": "OKP", "crv": "Ed25519", "kid": ..., "x": <base64url>}) or a JWKS ({"keys": [...]}),
in which case the key is picked by each object's proof.kid. Either signed object may be left out.

For each object it checks, in order:
  1. that the object without proof is exactly to-sign/<kind>.unsigned.json (member by member);
  2. that proof is {"kid", "alg": "Ed25519", "v": 2, "sig": 128 lowercase hex} and kid is in the JWK(S);
  3. the Ed25519 signature over "AMEP-v0.3" 0x00 kind 0x00 RFC 8785(object without proof), with AMEP's own
     signing_input and encoding checks.
The approval is then put into this vector's packets in place of ours: the grant names the new kid in approval.by, and
the host's invocation cites the new approval's digest, re-signed with this folder's test seeds. The readings are printed
beside expected.json's. condition_status is a record kind proposed in #243, which no reference verifier reads yet, so
for it only steps 1 to 3 run.
"""
import argparse
import base64
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import build as B  # noqa: E402
from amep_protocol.core import HEX128, digest, ed25519_strict_ok, signing_input, verify_sig  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402


def load(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


def jwk_hex(jwk):
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        raise SystemExit(f"not an Ed25519 OKP JWK: {jwk}")
    x = jwk["x"]
    raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    if len(raw) != 32:
        raise SystemExit(f"JWK x decodes to {len(raw)} bytes, not 32")
    return raw.hex()


def key_for(jwks, kid):
    keys = jwks["keys"] if "keys" in jwks else [jwks]
    hit = [k for k in keys if k.get("kid") == kid]
    return jwk_hex(hit[0]) if hit else None


def check(obj, name, jwks):
    ok = True
    want = load(os.path.join(HERE, "to-sign", f"{name}.unsigned.json"))
    body = {k: v for k, v in obj.items() if k != "proof"}
    for m in sorted(set(want) | set(body)):
        if want.get(m, "<absent>") != body.get(m, "<absent>"):
            ok = False
            print(f"  [1] member {m!r} differs: expected {json.dumps(want.get(m, '<absent>'))}, got {json.dumps(body.get(m, '<absent>'))}")
    print(f"  [1] unsigned object {'matches' if ok else 'DIFFERS FROM'} to-sign/{name}.unsigned.json")
    proof = obj.get("proof")
    shape = isinstance(proof, dict) and set(proof) == {"kid", "alg", "v", "sig"} and proof.get("alg") == "Ed25519" \
        and proof.get("v") == 2 and not isinstance(proof.get("v"), bool) and isinstance(proof.get("sig"), str) and bool(HEX128.match(proof["sig"]))
    print(f"  [2] proof shape {'ok' if shape else 'WRONG'}: {json.dumps(proof)}")
    if not shape:
        return None, False
    x = key_for(jwks, proof["kid"])
    if x is None:
        print(f"  [2] kid {proof['kid']!r} is not in the JWK(S)")
        return None, False
    si = signing_input(obj)
    print(f"  [3] signing input: {len(si)} bytes, starts {si[:40].hex()}")
    try:
        sig_ok = ed25519_strict_ok(bytes.fromhex(x), bytes.fromhex(proof["sig"]))
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(x)).verify(bytes.fromhex(proof["sig"]), si)
    except (InvalidSignature, ValueError):
        sig_ok = False
    print(f"  [3] Ed25519 signature {'VALID' if sig_ok else 'INVALID'} under {proof['kid']} (x {x})")
    return x, ok and sig_ok


def readings_with(ap, kid, x):
    keys = B.keyset()
    keys[kid] = {"kid": kid, "alg": "Ed25519", "x": x, "roles": ["approver"], "controller": "service:sendguard",
                 "operator": "op:sendguard", "clock_skew": B.CLOCK_SKEW}
    print(f"  reference verifier signature check (role approver): {'ok' if verify_sig(ap, keys, require_v2=True) else 'REFUSED'}")
    m = B.by("acme-issuer-test-1", {**{k: v for k, v in B.mandate().items() if k != "proof"}, "approval": {"by": [kid]}})
    packets = {}
    inv = B.invocation(ap)
    packets["preserved"] = B.packet(ap, inv, B.call_statement(inv), m=m)
    inv = B.invocation(ap, args_digest=digest(B.ARGS_EDITED))
    packets["tampered-edited-body"] = B.packet(ap, inv, B.call_statement(inv, args_digest=digest(B.ARGS_EDITED)), m=m)
    inv = B.invocation(ap)
    packets["tampered-transit-change"] = B.packet(ap, inv, B.call_statement(inv, args_digest=digest(B.ARGS_EDITED)), m=m)
    got = B.readings({k: copy.deepcopy(v) for k, v in packets.items()}, keys)
    exp = load(os.path.join(HERE, "expected.json"))["packets"]
    same = True
    for name, r in got.items():
        t = exp[name]["today"]
        match = r == t
        same &= match
        print(f"  {name}: {r['outcome']} {r['invariant']} {r.get('blame', '')}".rstrip()
              + f"   (expected today: {t['outcome']} {t['invariant']} {t.get('blame', '')}".rstrip() + ")"
              + ("" if match else "   MISMATCH")
              + f"   proposed: {exp[name]['proposed']['outcome']} {exp[name]['proposed']['invariant']}")
    return same


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--approval")
    ap.add_argument("--condition-status")
    ap.add_argument("--jwk")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        a.approval = os.path.join(HERE, "to-sign", "approval.signed-by-test-seed.json")
        a.condition_status = os.path.join(HERE, "to-sign", "condition_status.signed-by-test-seed.json")
        jwks = load(os.path.join(HERE, "jwks.json"))
    elif not a.jwk or not (a.approval or a.condition_status):
        ap.error("give --jwk and at least one of --approval, --condition-status (or --self-test)")
    else:
        jwks = load(a.jwk)
    good = True
    if a.approval:
        obj = load(a.approval)
        print(f"approval ({a.approval})")
        x, ok = check(obj, "approval", jwks)
        good &= ok
        if x:
            good &= readings_with(obj, obj["proof"]["kid"], x)
    if a.condition_status:
        obj = load(a.condition_status)
        print(f"condition_status ({a.condition_status})")
        x, ok = check(obj, "condition_status", jwks)
        good &= ok
        print("  reading: none yet. condition_status is proposed in #243 and not implemented in either reference verifier.")
    print("ALL CHECKS PASSED" if good else "SOME CHECKS FAILED")
    sys.exit(0 if good else 1)


if __name__ == "__main__":
    main()
