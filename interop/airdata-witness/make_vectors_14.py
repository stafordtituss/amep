#!/usr/bin/env python3
"""Writes fixtures/vectors-1.4.json: the airdata/1.4 test vectors and the outcome each one must have.

Written before the node was changed for 1.4, from the published spec (https://sebbi.pro/x/airdata/spec, rule 22, and
https://sebbi.pro/x/airdata/key) and the three 1.4 gaps this node closes itself, so it does not import node.py: the
statement, the payload digest and the Merkle root are computed here on their own.

The statements are signed with a TEST key, not the service's. Its seed is SHA-256 of a fixed text, so anyone can
regenerate the same file byte for byte (Ed25519 signatures are deterministic). Never use it for anything else.

    python3 -I interop/airdata-witness/make_vectors_14.py          (needs the cryptography package)

Each vector is a list of steps run against one fresh data directory. A step is a job and what must happen to it:
"answer" with the given result fields (and fields that must be absent), or "refuse" with a refusal class. The
"redirect" vector has no job: it says what the node's HTTP opener must do with a 302.
"""
import hashlib
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "fixtures", "vectors-1.4.json")
SEED_TEXT = "AMEP airdata-witness 1.4 TEST KEY - not the service key, do not trust"
KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(SEED_TEXT.encode()).digest())
PUBLIC = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
ISSUED = 1798000000


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def blocks_for(segment: int, seed: str = "a") -> list:
    """A linked, full segment: ids segment x 256 + 1 .. + 256. Block 1 (segment 0) has prev_hash GENESIS."""
    first = segment * 256 + 1
    out = []
    prev = "GENESIS" if first == 1 else h(f"v14-{seed}-{first - 1}")
    for i in range(first, first + 256):
        audit = h(f"v14-{seed}-{i}")
        out.append([i, prev, audit])
        prev = audit
    return out


def payload_digest(blocks: list) -> str:
    """Rule 22: SHA-256 over one UTF-8 line per block, '<id> <prev_hash> <audit_hash>\\n', taken literally."""
    return hashlib.sha256("".join(f"{b[0]} {b[1]} {b[2]}\n" for b in blocks).encode("utf-8")).hexdigest()


def statement(job_id, p: dict, issued=ISSUED, anchor=None) -> str:
    """key.statement_format, filled in from the payload; prev_audit_hash null or absent is '-'."""
    prev = p.get("prev_audit_hash")
    # Rule 39 (published after this file was first written) fixes the anchor's form; the free-form
    # "test-anchor-<last_block>" these vectors first used is now statement_mismatch, so they use "none yet".
    anchor = anchor if anchor is not None else "none yet"
    return (f"airdata-job/1\n{job_id}\n{p['segment']}\n{p['first_block']}\n{p['last_block']}\n"
            f"{payload_digest(p['blocks'])}\n{prev if prev is not None else '-'}\n{issued}\n{anchor}\n")


def sign(text: str) -> str:
    return KEY.sign(text.encode("utf-8")).hex()


def mth(leaves: list) -> bytes:
    """RFC 6962 section 2.1 as written: split at the largest power of two below n."""
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def root(blocks: list) -> str:
    return mth([hashlib.sha256(b"\x00" + b[0].to_bytes(8, "big") + bytes.fromhex(b[2])).digest() for b in blocks]).hex()


def payload(segment: int, blocks=None, prev="from-blocks") -> dict:
    blocks = blocks if blocks is not None else blocks_for(segment)
    p = {"segment": segment, "first_block": segment * 256 + 1, "last_block": segment * 256 + 256, "blocks": blocks}
    if prev == "from-blocks":
        p["prev_audit_hash"] = None if segment == 0 else blocks[0][1]
    elif prev != "absent":
        p["prev_audit_hash"] = prev
    return p


def job(job_id: int, p: dict, *, signed_payload=None, stmt=None, sig=None, ref=None) -> dict:
    """A witness job. The statement is made from signed_payload (default: the payload itself)."""
    text = stmt if stmt is not None else statement(job_id, signed_payload or p)
    return {"job_id": job_id, "kind": "witness", "ref": ref if ref is not None else str(p["segment"]), "payload": p,
            "probation": False, "statement": text, "signature": sig if sig is not None else sign(text)}


def answer(j: dict, **extra) -> dict:
    b = j["payload"]["blocks"]
    want = {"root": root(b), "links_ok": True, "ids_ok": True, "blocks": len(b), "remembered_root": None}
    want.update(extra)
    return {"job": j, "expect": {"outcome": "answer", "result": want}}


def refuse(j: dict, cls: str) -> dict:
    return {"job": j, "expect": {"outcome": "refuse", "class": cls}}


def vectors() -> list:
    v = []

    def add(name, description, steps, **more):
        v.append({"name": name, "description": description, "steps": steps, **more})

    p5 = payload(5)
    add("valid_statement", "A full segment with prev_audit_hash and a statement signed over exactly this payload. "
        "Answered; the statement and signature are kept with the root and in statements.jsonl.",
        [answer(job(101, p5), edge_ok=True)], keeps_statement=True)

    good = job(102, p5)
    sig = bytearray(bytes.fromhex(good["signature"]))
    sig[10] ^= 0x01
    add("bad_signature", "The statement matches the payload, but one bit of the signature is flipped.",
        [refuse({**good, "signature": sig.hex()}, "bad_signature")])

    rewritten = [list(b) for b in p5["blocks"]]
    rewritten[40][2] = h("rewritten-40")
    rewritten[41][1] = rewritten[40][2]
    add("digest_mismatch", "A valid signature over the statement for the original payload, served with block 1321's "
        "audit_hash rewritten (links kept intact). The statement's payload_digest does not match what was served.",
        [refuse(job(103, payload(5, rewritten), signed_payload=p5), "statement_mismatch")])

    other = statement(999, p5)
    add("statement_names_another_job", "A valid signature over a statement for job 999, served as job 104.",
        [refuse(job(104, p5, stmt=other), "statement_mismatch")])

    extra = statement(105, p5) + "\n"
    add("statement_extra_newline", "A valid signature over the right statement with one more newline at the end.",
        [refuse(job(105, p5, stmt=extra), "statement_mismatch")])

    nonhex = [list(b) for b in p5["blocks"]]
    nonhex[10][1] = "not-a-hash"
    add("non_hex_prev_hash", "Block 1291's prev_hash is not 64 lowercase hex. The statement is signed over this "
        "payload taken literally, so only the hash check catches it (1.4 gap b).",
        [refuse(job(106, payload(5, nonhex)), "malformed")])

    p0 = payload(0)
    add("genesis_in_block_1", "Segment 0: block 1's prev_hash is GENESIS and prev_audit_hash is null. Answered, edge_ok "
        "true (rule 1: segment 0 has no previous block).",
        [answer(job(107, p0), edge_ok=True)])

    g2 = [list(b) for b in p0["blocks"]]
    g2[1][1] = "GENESIS"
    add("genesis_in_block_2", "Segment 0 with block 2's prev_hash also GENESIS. GENESIS is allowed only in block 1.",
        [refuse(job(108, payload(0, g2)), "malformed")])

    tn = [list(b) for b in p5["blocks"]]
    tn[3][2] = tn[3][2] + "\n"
    add("trailing_newline_audit_hash", "Block 1284's audit_hash is 64 hex plus a newline. A '$' check would pass it "
        "(1.4 gap c); this node must not.", [refuse(job(109, payload(5, tn)), "malformed")])

    add("trailing_newline_prev_audit_hash", "prev_audit_hash is 64 hex plus a newline.",
        [refuse(job(110, payload(5, prev=p5["prev_audit_hash"] + "\n")), "malformed")])

    sid = [list(b) for b in p5["blocks"]]
    sid[0][0] = str(sid[0][0])
    add("non_integer_block_id", "Block 1281's id is the string \"1281\".", [refuse(job(111, payload(5, sid)), "malformed")])

    shifted = blocks_for(5)[1:] + [[5 * 256 + 257, blocks_for(5)[-1][2], h("v14-a-1537")]]
    ps = {"segment": 5, "first_block": 5 * 256 + 2, "last_block": 5 * 256 + 257, "blocks": shifted,
          "prev_audit_hash": shifted[0][1]}
    add("wrong_segment_range", "Segment 5 served as blocks 1282..1537 instead of 1281..1536, consistently in "
        "first_block, last_block, the blocks and the signed statement.", [refuse(job(112, ps), "range")])

    add("ref_differs_from_segment", "ref is \"6\" while payload.segment is 5 (the statement names 5).",
        [refuse(job(113, p5, ref="6"), "range")])

    add("file_job", "A file job, whatever its path, on this witness-only node. Nothing is fetched.",
        [refuse({"job_id": 114, "kind": "file", "ref": "/airdata/file/abc", "payload": {"url": "/airdata/file/abc"},
                 "probation": False}, "file_job")])

    pa0 = payload(0, prev="absent")
    add("missing_prev_audit_hash_segment_0", "Segment 0 without the prev_audit_hash key: edge_ok is true (rule 1).",
        [answer(job(115, pa0), edge_ok=True)])

    pa5 = payload(5, prev="absent")
    add("missing_prev_audit_hash_segment_5", "Segment 5 without prev_audit_hash: answered, but edge_ok is not "
        "claimed (rule 26); the statement has '-' in that line.",
        [answer(job(116, pa5))], absent=["edge_ok"])

    p9 = payload(9)
    r9 = [list(b) for b in p9["blocks"]]
    r9[100][2] = h("other-history-2405")
    r9[101][1] = r9[100][2]
    add("equivocating_pair", "Two validly signed statements for segment 9 with different payload digests. The first is "
        "answered; the second is refused and an 'equivocation' evidence record holds both statements and signatures; "
        "from then on segment 9 is not witnessed, even when the first history comes back.",
        [answer(job(117, p9), edge_ok=True), refuse(job(118, payload(9, r9)), "equivocation"),
         refuse(job(119, p9), "segment_stopped")], equivocation_segment=9)

    add("redirect", "Not a job. An HTTP 302 from the server must not be followed: the node's opener raises HTTPError "
        "with code 302 and the redirect target is never requested.", [], redirect={"status": 302, "followed": False})
    return v


def main():
    doc = {
        "about": "airdata/1.4 witness node test vectors with expected outcomes. Statements are signed with a TEST key "
                 "(see make_vectors_14.py), not the service's key.",
        "protocol": "airdata/1.4",
        "test_public_key": PUBLIC,
        "test_key_seed": f"SHA-256 of the UTF-8 text {SEED_TEXT!r}",
        "statement_format": "airdata-job/1\\n<job_id>\\n<segment>\\n<first_block>\\n<last_block>\\n<payload_digest>\\n"
                            "<prev_audit_hash or ->\\n<issued, whole unix seconds>\\n<anchor>\\n",
        "refusal_classes": {
            "bad_signature": "the signature does not verify over the UTF-8 bytes of statement with the service key",
            "statement_mismatch": "the statement is not exactly the text rebuilt from this job and payload",
            "malformed": "a hash that is not 64 lowercase hex (GENESIS only as block 1's prev_hash), a non-integer id, "
                         "a trailing newline",
            "range": "not exactly 256 blocks from segment x 256 + 1, or ref differs from payload.segment",
            "file_job": "any file job; this node is witness-only",
            "equivocation": "a validly signed statement for a segment that already has one with another payload digest",
            "segment_stopped": "a job for a segment this node stopped witnessing after an equivocation",
        },
        "vectors": vectors(),
    }
    # One vector per line, so a diff shows which vector changed; everything else indented.
    vs = doc.pop("vectors")
    head = json.dumps(doc, indent=1)[:-2]
    body = ",\n".join("  " + json.dumps(x, separators=(",", ":")) for x in vs)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(head + ',\n "vectors": [\n' + body + "\n ]\n}\n")
    doc["vectors"] = vs
    print(f"wrote {OUT}: {len(doc['vectors'])} vectors, test key {PUBLIC}")


if __name__ == "__main__":
    main()
