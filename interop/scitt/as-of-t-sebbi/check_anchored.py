"""Check a sebbi.pro anchored receipt with code written separately from sebbi.pro's verifier.

    python3 -I check_anchored.py anchored-receipt.json [bitcoin_merkle_root_hex]

Standard library only. It checks, step by step:
1. the statement's SHA-256 is the entry id;
2. the chain block's audit_hash is the SHA-256 of {prev_hash, ts, event, result} with sorted keys,
   and its result names the entry id, MMR index and leaf;
3. the RFC 9162 inclusion path from that chain block to the root committed to Bitcoin;
4. the OpenTimestamps proof, replayed from that root to a Bitcoin attestation, whose digest must
   equal the block's merkle root (pass it as the second argument, read from a block explorer).

It does not recompute the MMR receipt's root or check its Ed25519 signature.
"""
import base64
import hashlib
import json
import sys

H = lambda b: hashlib.sha256(b).digest()
MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
BITCOIN, PENDING = "0588960d73d71901", "83dfe30d2ef90c8e"


def inclusion_root(index, size, leaf_hash, path):
    fn, sn, r = index, size - 1, leaf_hash
    for p in path:
        p = bytes.fromhex(p)
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = H(b"\x01" + p + r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1; sn >>= 1
        else:
            r = H(b"\x01" + r + p)
        fn >>= 1; sn >>= 1
    return r if sn == 0 else None


def ots_attestations(proof):
    assert proof.startswith(MAGIC), "not an OpenTimestamps proof"
    pos = [len(MAGIC)]

    def byte():
        c = proof[pos[0]]; pos[0] += 1; return c

    def varuint():
        v = s = 0
        while True:
            c = byte(); v |= (c & 0x7F) << s; s += 7
            if not c & 0x80:
                return v

    def varbytes():
        n = varuint(); x = proof[pos[0]:pos[0] + n]; pos[0] += n; return x

    version = varuint()
    assert byte() == 0x08, "file hash op is not SHA-256"
    start = proof[pos[0]:pos[0] + 32]; pos[0] += 32
    found = []

    def walk(msg):
        while True:
            tag = byte()
            if tag == 0xFF:
                walk(msg); continue
            if tag == 0x00:
                kind = proof[pos[0]:pos[0] + 8].hex(); pos[0] += 8
                found.append((kind, varbytes(), msg)); return
            if tag == 0xF0: msg = msg + varbytes()
            elif tag == 0xF1: msg = varbytes() + msg
            elif tag == 0x08: msg = H(msg)
            elif tag == 0x02: msg = hashlib.sha1(msg).digest()
            elif tag == 0x03: msg = hashlib.new("ripemd160", msg).digest()
            elif tag == 0xF2: msg = msg[::-1]
            elif tag == 0xF3: msg = msg.hex().encode()
            else: raise ValueError(f"unknown op {tag:#x}")

    walk(start)
    return version, start, found


def height_of(payload):
    v = s = 0
    for c in payload:
        v |= (c & 0x7F) << s; s += 7
        if not c & 0x80:
            return v


def main(path, merkle_root=None):
    d = json.load(open(path))
    ok = True

    def check(name, cond):
        nonlocal ok
        ok &= bool(cond)
        print(("PASS " if cond else "FAIL ") + name)

    stmt = base64.b64decode(d["statement_cose_base64"])
    check("statement SHA-256 is the entry id", H(stmt).hex() == d["entry_id"])

    cb = d["chain_block"]
    body = json.dumps({k: cb[k] for k in ("prev_hash", "ts", "event", "result")}, sort_keys=True).encode()
    check("chain block audit_hash recomputes", H(body).hex() == cb["audit_hash"])
    r = cb["result"]
    check("chain block names the entry, MMR index and leaf",
          r["entry_id"] == d["entry_id"] and r["mmr_index"] == d["receipt"]["mmr_index"]
          and r["leaf_sha256"] == d["receipt"]["leaf_hex"])

    fp = d["forever_proof"]; m = fp["merkle"]
    check("the proof's leaf is this chain block", fp["leaf"] == cb["audit_hash"])
    # The leaf is the audit hash as lowercase hex text, hashed with the RFC 9162 leaf prefix.
    root = inclusion_root(m["index"], m["tree_size"], H(b"\x00" + fp["leaf"].encode()), m["path"])
    check("RFC 9162 path reaches the anchored root", root is not None and root.hex() == m["root"])

    version, start, found = ots_attestations(base64.b64decode(fp["bitcoin"]["proof_ots_base64"]))
    check("OpenTimestamps proof starts from that root", start.hex() == m["root"])
    btc = [(height_of(p), msg) for kind, p, msg in found if kind == BITCOIN]
    check("OpenTimestamps proof reaches a Bitcoin attestation", bool(btc))
    for height, msg in btc:
        print(f"     Bitcoin block {height}, merkle root (display order) {msg[::-1].hex()}")
        if merkle_root:
            check(f"matches the merkle root given for block {height}", msg[::-1].hex() == merkle_root.lower())
    print("ALL PASS" if ok else "SOME CHECKS FAILED")
    return ok


if __name__ == "__main__":
    sys.exit(0 if main(*sys.argv[1:3]) else 1)
