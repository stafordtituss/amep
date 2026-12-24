"""Print what a SCITT COSE receipt carries, with no dependencies: python3 -I decode.py receipt.cose

A minimal CBOR reader, enough for a COSE_Sign1 receipt. It does not check the signature or the
inclusion proof; it shows which members are present, so a reader can see what time evidence a
receipt does and doesn't carry.
"""
import sys


def item(b, i):
    ib = b[i]; major, info = ib >> 5, ib & 31; i += 1
    if info < 24: n = info
    elif info == 24: n = b[i]; i += 1
    elif info == 25: n = int.from_bytes(b[i:i + 2], "big"); i += 2
    elif info == 26: n = int.from_bytes(b[i:i + 4], "big"); i += 4
    elif info == 27: n = int.from_bytes(b[i:i + 8], "big"); i += 8
    else: raise ValueError(f"indefinite or reserved length at {i - 1}")
    if major == 0: return n, i
    if major == 1: return -1 - n, i
    if major == 2: return bytes(b[i:i + n]), i + n
    if major == 3: return b[i:i + n].decode(), i + n
    if major == 4:
        out = []
        for _ in range(n):
            v, i = item(b, i); out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = item(b, i); v, i = item(b, i); out[k] = v
        return out, i
    if major == 6:
        v, i = item(b, i); return ("tag", n, v), i
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info, ("simple", info)), i
    raise ValueError(major)


def decode(b):
    v, end = item(b, 0)
    if end != len(b): raise ValueError("trailing bytes")
    return v


def main(path):
    raw = open(path, "rb").read()
    tag, number, (protected, unprotected, payload, signature) = decode(raw)
    assert tag == "tag" and number == 18, "not a COSE_Sign1"
    p = decode(protected)
    print("bytes", len(raw))
    print("alg", p.get(1), "(-8 is EdDSA)")
    print("kid", p.get(4).hex() if isinstance(p.get(4), bytes) else p.get(4))
    print("cwt claims", p.get(15))
    print("verifiable data structure", p.get(395))
    print("protected labels", sorted(p))
    proofs = unprotected.get(396, {})
    for label, entries in proofs.items():
        for e in entries:
            index, path = decode(e)
            print("proof", label, "(-1 is inclusion): index", index, "path length", len(path))
    print("payload", "detached" if payload is None else f"{len(payload)} bytes")
    print("signature bytes", len(signature))
    claims = p.get(15) or {}
    print("signed time (CWT iat, label 6):", claims.get(6, "none"))


if __name__ == "__main__":
    main(sys.argv[1])
