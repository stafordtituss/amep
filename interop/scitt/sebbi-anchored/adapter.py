"""Map a sebbi.pro anchored receipt onto AMEP time evidence (spec 5.12.8), as README.md in this folder sets out.

    python3 -I adapter.py anchored-receipt.json [--merkle-root HEX] [--header HEX] [--keys scitt-keys.cbor] [--at T ...]

Standard library only. It verifies the file with check_anchored.py (in ../as-of-t-sebbi), then emits JSON:
- `anchor`: the proposed instrument. Its proof is one OpenTimestamps proof that starts from the SCITT entry id (the
  SHA-256 of the registered statement) and ends at the Bitcoin attestation. The adapter builds it by putting the chain
  block and RFC 9162 steps in front of sebbi.pro's own proof, then replays the whole path with check_anchored.py.
- `timestamp`: the nearest record the current spec has. It is unsigned (no signing key exists), its digest is the entry
  id rather than an AMEP record's digest, and it states t = B + 3600 with accuracy 3600, because the spec caps accuracy
  at 3600. That gives the same not-after bound, B + 7200, as t = B with accuracy 7200.
- `answers`: for each --at T, whether the entry is held at T by the rule of Section 5.12.8 with accuracy 7200.

--merkle-root is the block's merkle root as a block explorer shows it. --header is the 80-byte block header in hex;
with it the header time is read from the header instead of from the file. Without either, the result says the anchor
was not checked against the chain. If any check fails, nothing is emitted and the exit code is 1.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import struct
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "as-of-t-sebbi"))
import check_anchored as ca  # noqa: E402

ACCURACY = 7200          # Bitcoin header time, as in Tiago Pinto's rule
SPEC_MAX_ACCURACY = 3600  # spec 5.12.8


def varuint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def op(tag, data=None):
    return bytes([tag]) + (b"" if data is None else varuint(len(data)) + data)


def ots_from_entry(d):
    """One OpenTimestamps proof from the entry id to the Bitcoin attestation: entry id -> chain block audit hash ->
    RFC 9162 leaf -> anchored root -> sebbi.pro's own proof."""
    entry = bytes.fromhex(d["entry_id"])
    cb = d["chain_block"]
    body = json.dumps({k: cb[k] for k in ("prev_hash", "ts", "event", "result")}, sort_keys=True).encode()
    needle = d["entry_id"].encode()
    if body.count(needle) != 1:
        raise ValueError("the chain block must contain the entry id exactly once")
    i = body.index(needle)
    ops = op(0xF3) + op(0xF1, body[:i]) + op(0xF0, body[i + len(needle):]) + op(0x08)   # audit_hash
    ops += op(0xF3) + op(0xF1, b"\x00") + op(0x08)                                       # RFC 9162 leaf of its hex text
    m = d["forever_proof"]["merkle"]
    fn, sn = m["index"], m["tree_size"] - 1
    for p in m["path"]:                                                                   # same walk as ca.inclusion_root
        p = bytes.fromhex(p)
        if fn & 1 or fn == sn:
            ops += op(0xF1, b"\x01" + p) + op(0x08)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1; sn >>= 1
        else:
            ops += op(0xF0, p) + op(0xF1, b"\x01") + op(0x08)
        fn >>= 1; sn >>= 1
    orig = base64.b64decode(d["forever_proof"]["bitcoin"]["proof_ots_base64"])
    head = len(ca.MAGIC)
    if orig[head] != 0x01 or orig[head + 1] != 0x08:
        raise ValueError("unexpected OpenTimestamps header")
    return ca.MAGIC + b"\x01\x08" + entry + ops + orig[head + 2 + 32:]


def parse_header(hexstr):
    h = bytes.fromhex(hexstr)
    if len(h) != 80:
        raise ValueError("a Bitcoin block header is 80 bytes")
    block_hash = hashlib.sha256(hashlib.sha256(h).digest()).digest()[::-1].hex()
    return {"block_hash": block_hash, "merkle_root": h[36:68][::-1].hex(), "time": struct.unpack("<I", h[68:72])[0]}


def iso(s):
    return datetime.fromtimestamp(s, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def secs(t):
    return datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def adapt(path, merkle_root=None, header=None, keys=None, at=()):
    d = json.load(open(path))
    hdr = parse_header(header) if header else None
    if hdr and merkle_root and hdr["merkle_root"] != merkle_root.lower():
        raise ValueError("--merkle-root and --header disagree")
    root = hdr["merkle_root"] if hdr else merkle_root
    log = io.StringIO()
    with contextlib.redirect_stdout(log):
        ok = ca.main(path, root, keys)
    if not ok:
        raise ValueError("check_anchored.py: " + "; ".join(l[5:] for l in log.getvalue().splitlines() if l.startswith("FAIL")))
    proof = ots_from_entry(d)
    _, start, found = ca.ots_attestations(proof)
    btc = [(ca.height_of(p), msg[::-1].hex()) for kind, p, msg in found if kind == ca.BITCOIN]
    if start.hex() != d["entry_id"] or not btc:
        raise ValueError("the combined proof does not start from the entry id or reaches no Bitcoin attestation")
    height, mroot = btc[0]
    if root and mroot != root.lower():
        raise ValueError("the combined proof reaches a different merkle root")
    if hdr:
        if hdr["block_hash"] != d["anchor"]["bitcoin_block_hash"]:
            raise ValueError("the header given is not the block the file names")
        B, b_from = hdr["time"], "the block header given"
    else:
        B, b_from = secs(d["anchor"]["bitcoin_header_time"]), "the file (checked by sebbi.pro with two block explorers), not checked here"
    out = {
        "source": {"file": os.path.basename(path), "format": d.get("format"), "entry_id": d["entry_id"],
                   "checks": "all checks of check_anchored.py pass", "skipped": [l[5:] for l in log.getvalue().splitlines() if l.startswith("SKIP")]},
        "anchor": {
            "kind": "anchor", "status": "proposed: not in the spec (README, 'What the spec lacks')",
            "digest": d["entry_id"], "chain": "bitcoin", "height": height, "merkle_root": mroot,
            "t": iso(B), "accuracy": ACCURACY, "proof_ots_base64": base64.b64encode(proof).decode(),
            "checked_against_chain": bool(root), "t_from": b_from,
            "means": "the registered statement existed by t + accuracy: a not-after bound only",
        },
        "timestamp": {
            "kind": "timestamp", "digest": d["entry_id"], "t": iso(B + ACCURACY - SPEC_MAX_ACCURACY), "accuracy": SPEC_MAX_ACCURACY,
            "status": "spec 5.12.8 shape, not usable as is",
            "notes": [
                "t is B + 3600 and accuracy 3600, because the spec caps accuracy at 3600: t + accuracy is still B + 7200",
                "unsigned: the spec needs a key with role timestamp, and a Bitcoin anchor has none",
                "digest is the SCITT entry id: the spec counts a timestamp only for an AMEP record with that digest",
            ],
        },
        "service_clock": {"registration": d.get("registration", {}).get("service_clock"),
                          "note": "the service's own clock: shown, never a bound"},
        "answers": [],
    }
    for t in at:
        T = secs(t)
        held = B + ACCURACY <= T
        out["answers"].append({"T": t, "seconds_after_anchor": int(T - B), "held": held,
                               "answer": "held" if held else "not established",
                               "why": "B + 7200 s is at or before T" if held else
                               ("B is within 7200 s of T" if abs(T - B) < ACCURACY else "the anchor is after T; inclusion gives no not-before bound")})
    return out


def main(argv):
    args, opts, at = [], {}, []
    it = iter(argv)
    for a in it:
        if a == "--at":
            at.append(next(it))
        elif a in ("--merkle-root", "--header", "--keys"):
            opts[a[2:].replace("-", "_")] = next(it)
        else:
            args.append(a)
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        out = adapt(args[0], at=at, **opts)
    except KeyError as e:
        print(json.dumps({"error": f"no anchor: the file has no member {e}"}, indent=1))
        return 1
    except (ValueError, AssertionError, IndexError) as e:
        print(json.dumps({"error": str(e)}, indent=1))
        return 1
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
