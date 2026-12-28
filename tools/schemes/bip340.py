"""BIP-340 (Schnorr signatures over secp256k1), VERIFICATION ONLY, in plain Python: the standard library only.

Written from the BIP's text (github.com/bitcoin/bips, bip-0340.mediawiki, "Verification"), step for step, with the BIP's
names, independently of the JavaScript version in packages/conformance/src/schemes/bip340.mjs. The two are cross-checked
on every CI run by tools/scheme_check.py: the BIP's own test vectors in both, and a set of mutated cases on which both
must agree.

Not constant-time, and it doesn't need to be: verification takes only public inputs (a public key, a message and a
signature), so there is no secret whose timing could leak. Never reuse this arithmetic to sign.
"""
import hashlib
import json

p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


# Affine points as (x, y); None is the point at infinity. Plain affine arithmetic, kept deliberately different from the
# JavaScript version's Jacobian coordinates, so the cross-check compares two independent computations.
def point_add(P1, P2):
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    if P1[0] == P2[0] and P1[1] != P2[1]:
        return None
    if P1 == P2:
        lam = (3 * P1[0] * P1[0] * pow(2 * P1[1], -1, p)) % p
    else:
        lam = ((P2[1] - P1[1]) * pow(P2[0] - P1[0], -1, p)) % p
    x3 = (lam * lam - P1[0] - P2[0]) % p
    return (x3, (lam * (P1[0] - x3) - P1[1]) % p)


def point_mul(P, k):
    R = None
    for i in range(256):
        if (k >> i) & 1:
            R = point_add(R, P)
        P = point_add(P, P)
    return R


def lift_x(x):
    """The point with x-coordinate x and an even y, or None."""
    if x >= p:
        return None
    c = (pow(x, 3, p) + 7) % p
    y = pow(c, (p + 1) // 4, p)
    if pow(y, 2, p) != c:
        return None
    return (x, y if y & 1 == 0 else p - y)


def verify(pk, m, sig):
    """BIP-340 Verify(pk, m, sig). pk: 32 bytes, m: any length, sig: 64 bytes. Returns True or False."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    P = lift_x(int.from_bytes(pk, "big"))
    if P is None:
        return False
    r = int.from_bytes(sig[0:32], "big")
    if r >= p:
        return False
    s = int.from_bytes(sig[32:64], "big")
    if s >= n:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[0:32] + P[0].to_bytes(32, "big") + m), "big") % n
    R = point_add(point_mul(G, s), point_mul((P[0], p - P[1]), e))
    if R is None or R[1] & 1 != 0 or R[0] != r:
        return False
    return True


def nostr_event_id(ev):
    """NIP-01: SHA-256 over the UTF-8 JSON array [0, pubkey, created_at, kind, tags, content], no whitespace."""
    ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                     separators=(",", ":"), ensure_ascii=False)
    # a lone surrogate can't be UTF-8: escape it as \udXXX, as JavaScript's JSON.stringify does, so both agree
    ser = "".join("\\u%04x" % ord(c) if 0xD800 <= ord(c) <= 0xDFFF else c for c in ser)
    return hashlib.sha256(ser.encode("utf-8")).hexdigest()


def _hex(s, length):
    return isinstance(s, str) and len(s) == length and all(c in "0123456789abcdef" for c in s)


def verify_nostr_event(ev):
    """{ok, id_ok, sig_ok}: the id is the NIP-01 hash, and the BIP-340 signature over the id verifies for pubkey."""
    well_formed = (isinstance(ev, dict) and _hex(ev.get("pubkey"), 64) and _hex(ev.get("id"), 64) and _hex(ev.get("sig"), 128)
                   and type(ev.get("created_at")) is int and type(ev.get("kind")) is int and isinstance(ev.get("content"), str)
                   and isinstance(ev.get("tags"), list) and all(isinstance(t, list) and all(isinstance(x, str) for x in t) for t in ev["tags"]))
    if not well_formed:
        return {"ok": False, "id_ok": False, "sig_ok": False}
    if nostr_event_id(ev) != ev["id"]:
        return {"ok": False, "id_ok": False, "sig_ok": False}
    ok = verify(bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["id"]), bytes.fromhex(ev["sig"]))
    return {"ok": ok, "id_ok": True, "sig_ok": ok}
