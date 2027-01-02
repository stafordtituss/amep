#!/usr/bin/env python3
"""Writes fixtures/vectors-rule39-keyend.json: test vectors for two gaps, with the outcome each one must have.

Written before node.py was changed, from the published spec (https://sebbi.pro/x/airdata/spec, rules 37, 39, 41, 43
and 44), so it does not import node.py: every statement, tree, path, notice and expected result is worked out here on
its own. The RFC 6962 trees are built with the recursive definitions of RFC 6962 section 2.1 (MTH and PATH), and the
expected inclusion result comes from rebuilding the root by walking the same recursion backwards, which is a different
algorithm from the iterative one in RFC 6962 section 2.1.1 that the node is meant to use.

    python3 -I interop/airdata-witness/make_vectors_rule39_keyend.py          (needs the cryptography package)

Statements and end notices are signed with TEST keys, not the service's. Each seed is SHA-256 of a fixed text, so the
file regenerates byte for byte (Ed25519 signatures are deterministic). Never use either key for anything else.

Groups:
  anchor_forms      an anchor line and whether rule 39's grammar takes it (statement_fields on the whole statement)
  anchor_jobs       two whole witness jobs, one with a valid anchor line (answered) and one with the old free-form
                    line (refused, statement_mismatch)
  bundles           a statement, the audit_hash of its last_block and a saved /x/notary/bundle answer, with the
                    separate results verify_anchor must give: line_match, inclusion, ots (always not_checked), notes
  key_end_notices   one end notice and signature, the pinned keys, and what read_end must say
  key_end_sequences several notices in the order seen; the effective end per key, the keys still usable, and stop
  key_end_jobs      notices taken, then a witness job: refused with key_ended, or answered under another pinned key
  kept_statements   statements already kept, then a notice: each kept statement classified
"""
import base64
import hashlib
import json
import os
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "fixtures", "vectors-rule39-keyend.json")
SEED_TEXT = "AMEP airdata-witness rule 39 and key end TEST KEY A - not the service key, do not trust"
SEED_TEXT_B = "AMEP airdata-witness rule 39 and key end TEST KEY B - not the service key, do not trust"


def _key(seed_text):
    k = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed_text.encode()).digest())
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


KEY_A, PUB_A = _key(SEED_TEXT)
KEY_B, PUB_B = _key(SEED_TEXT_B)
ISSUED = 1798000000
END = ISSUED + 3600                 # the end every key-end case uses, unless it says otherwise
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def iso(unix: float) -> str:
    """The node's own received_at / seen_at form: RFC 3339 UTC with milliseconds and Z."""
    return datetime.fromtimestamp(unix, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sign(key, text: str) -> str:
    return key.sign(text.encode("utf-8")).hex()


def flip(sig_hex: str, byte: int = 10) -> str:
    b = bytearray(bytes.fromhex(sig_hex))
    b[byte] ^= 0x01
    return b.hex()


# ---------------------------------------------------------------- statements ----------------
def payload_digest(blocks: list) -> str:
    return hashlib.sha256("".join(f"{b[0]} {b[1]} {b[2]}\n" for b in blocks).encode("utf-8")).hexdigest()


def statement_text(job_id, segment, first, last, digest, prev, issued, anchor) -> str:
    return (f"airdata-job/1\n{job_id}\n{segment}\n{first}\n{last}\n{digest}\n{prev if prev is not None else '-'}\n"
            f"{issued}\n{anchor}\n")


def form_statement(anchor: str, last_block: int = 1536, job_id: int = 300, issued: int = ISSUED) -> str:
    """A statement whose lines other than the anchor are in their published form. Only the form is checked in these
    groups, so the digest is a stand-in and first_block / segment are worked out from last_block."""
    seg = (last_block - 1) // 256
    first = seg * 256 + 1
    prev = None if seg == 0 else h(f"prev-{first - 1}")
    return statement_text(job_id, seg, first, last_block, h(f"digest-{job_id}"), prev, issued, anchor)


def blocks_for(segment: int, seed: str) -> list:
    first = segment * 256 + 1
    prev = "GENESIS" if first == 1 else h(f"r39-{seed}-{first - 1}")
    out = []
    for i in range(first, first + 256):
        audit = h(f"r39-{seed}-{i}")
        out.append([i, prev, audit])
        prev = audit
    return out


def seg_leaf(b) -> bytes:
    return hashlib.sha256(b"\x00" + b[0].to_bytes(8, "big") + bytes.fromhex(b[2])).digest()


def job(job_id: int, segment: int, seed: str, anchor: str, key=None, issued=ISSUED) -> dict:
    blocks = blocks_for(segment, seed)
    p = {"segment": segment, "first_block": segment * 256 + 1, "last_block": segment * 256 + 256, "blocks": blocks,
         "prev_audit_hash": None if segment == 0 else blocks[0][1]}
    text = statement_text(job_id, segment, p["first_block"], p["last_block"], payload_digest(blocks),
                          p["prev_audit_hash"], issued, anchor)
    return {"job_id": job_id, "kind": "witness", "ref": str(segment), "payload": p, "probation": False,
            "statement": text, "signature": sign(key or KEY_A, text)}


def seg_root(blocks: list) -> str:
    return mth([seg_leaf(b) for b in blocks]).hex()


# ---------------------------------------------------------------- RFC 6962, section 2.1, recursive ----------------
def node_h(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def chain_leaf(audit_hex: str) -> bytes:
    """The notary tree's leaf: SHA-256(0x00 || the block's audit_hash as 32 bytes)."""
    return hashlib.sha256(b"\x00" + bytes.fromhex(audit_hex)).digest()


def split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: list) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return node_h(mth(leaves[:k]), mth(leaves[k:]))


def path(m: int, leaves: list) -> list:
    """PATH(m, D[n]) as RFC 6962 section 2.1.1 defines it, from the leaf up."""
    n = len(leaves)
    if n == 1:
        return []
    k = split(n)
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


def root_from_path(m: int, n: int, leaf: bytes, p: list):
    """The root PATH's recursion leads to for leaf index m in a tree of n leaves, or None when the path's length does
    not fit that tree. Walks the definition of PATH backwards: the last element is the sibling at the top split."""
    if not 0 <= m < n:
        return None
    if n == 1:
        return leaf if not p else None
    if not p:
        return None
    k = split(n)
    if m < k:
        sub = root_from_path(m, k, leaf, p[:-1])
        return None if sub is None else node_h(sub, p[-1])
    sub = root_from_path(m - k, n - k, leaf, p[:-1])
    return None if sub is None else node_h(p[-1], sub)


def expect_inclusion(index: int, size: int, audit_hex: str, p_hex, root_hex: str) -> str:
    try:
        p = [bytes.fromhex(x) for x in p_hex]
        ok = all(len(x) == 32 and x.hex() == s for x, s in zip(p, p_hex)) and len(p) == len(p_hex)
        ok = ok and all(isinstance(s, str) and s == s.lower() and len(s) == 64 for s in p_hex)
    except (TypeError, ValueError, AttributeError):
        return "fail"
    if not ok or not (isinstance(audit_hex, str) and len(audit_hex) == 64 and audit_hex == audit_hex.lower()):
        return "fail"
    got = root_from_path(index, size, chain_leaf(audit_hex), p)
    return "ok" if got is not None and got.hex() == root_hex else "fail"


def ots_proof(root_hex: str) -> str:
    """A stand-in OpenTimestamps detached proof: magic, version 1, SHA-256 op, the 32-byte digest, then one byte of
    made-up tail. It names the root; it is not a real attestation, and nothing here can check one."""
    return base64.b64encode(OTS_MAGIC + b"\x01" + b"\x08" + bytes.fromhex(root_hex) + b"\x00").decode()


# ---------------------------------------------------------------- anchor forms ----------------
def anchor_forms() -> list:
    R = h("notary-root-a")
    v = []

    def add(name, anchor, valid, why):
        v.append({"name": name, "anchor": anchor, "valid": valid, "description": why,
                  "statement": form_statement(anchor)})

    add("none_yet", "none yet", True, "No checkpoint yet.")
    add("new", f"notary-batch 7 1536 {R} new -", True, "A new checkpoint: height is '-'.")
    add("pending", f"notary-batch 7 1536 {R} pending -", True, "A pending checkpoint: height is '-'.")
    add("confirmed", f"notary-batch 7 1536 {R} confirmed 870123", True, "Confirmed at a Bitcoin height.")
    add("batch_zero", f"notary-batch 0 1536 {R} pending -", True, "0 is a decimal without a leading zero.")
    add("confirmed_height_1", f"notary-batch 7 1536 {R} confirmed 1", True, "The smallest height a confirmed line can name.")
    add("uppercase_root", f"notary-batch 7 1536 {R.upper()} pending -", False, "The root is uppercase hex.")
    add("short_root", f"notary-batch 7 1536 {R[:63]} pending -", False, "The root is 63 hex characters.")
    add("leading_zero_batch", f"notary-batch 07 1536 {R} pending -", False, "The batch has a leading zero.")
    add("leading_zero_chain_size", f"notary-batch 7 01536 {R} pending -", False, "chain_size has a leading zero.")
    add("leading_zero_height", f"notary-batch 7 1536 {R} confirmed 0870123", False, "The height has a leading zero.")
    add("confirmed_height_zero", f"notary-batch 7 1536 {R} confirmed 0", False, "A confirmed height is 1 or more.")
    add("confirmed_with_dash", f"notary-batch 7 1536 {R} confirmed -", False, "State and height disagree: confirmed needs a height.")
    add("pending_with_height", f"notary-batch 7 1536 {R} pending 870123", False, "State and height disagree: pending has '-'.")
    add("new_with_height", f"notary-batch 7 1536 {R} new 870123", False, "State and height disagree: new has '-'.")
    add("unknown_state", f"notary-batch 7 1536 {R} Confirmed 870123", False, "The state is not new, pending or confirmed.")
    add("extra_field", f"notary-batch 7 1536 {R} confirmed 870123 extra", False, "A seventh field.")
    add("missing_field", f"notary-batch 7 1536 {R} confirmed", False, "No height field.")
    add("missing_chain_size", f"notary-batch 7 {R} pending -", False, "No chain_size field.")
    add("double_space", f"notary-batch 7  1536 {R} pending -", False, "Two spaces between fields.")
    add("trailing_space", f"notary-batch 7 1536 {R} pending - ", False, "A space at the end of the line.")
    add("tab_separator", f"notary-batch\t7 1536 {R} pending -", False, "A tab instead of a space.")
    add("negative_batch", f"notary-batch -7 1536 {R} pending -", False, "A negative batch.")
    add("none_yet_capitalised", "None yet", False, "Only the literal 'none yet'.")
    add("none_yet_trailing_space", "none yet ", False, "Only the literal 'none yet'.")
    add("free_form", "test-anchor-1536", False, "The free-form line the 1.4 vectors used before rule 39 was published.")
    add("empty", "", False, "An empty anchor line.")
    return v


def anchor_jobs() -> tuple:
    R = h("notary-root-job")
    good = job(310, 5, "a", f"notary-batch 12 1600 {R} confirmed 870200")
    old = job(311, 5, "a", "test-anchor-1536")
    want = {"root": seg_root(good["payload"]["blocks"]), "links_ok": True, "ids_ok": True, "edge_ok": True,
            "blocks": 256, "remembered_root": None}
    vectors = [
        {"name": "valid_anchor_answered", "description": "A whole witness job whose anchor line is a confirmed "
         "notary-batch line. Answered.", "job": "anchor_good", "expect": {"outcome": "answer", "result": want}},
        {"name": "free_form_anchor_refused", "description": "The same segment with the free-form anchor line the 1.4 "
         "vectors used. The signature is valid; the anchor is not in rule 39's form, so statement_mismatch.",
         "job": "anchor_free_form", "expect": {"outcome": "refuse", "class": "statement_mismatch"}},
    ]
    return vectors, {"anchor_good": good, "anchor_free_form": old}


# ---------------------------------------------------------------- bundles ----------------
def chain(n: int, tag: str = "c") -> list:
    """audit_hashes of chain blocks 1..n (index i holds block i + 1)."""
    return [h(f"r39-chain-{tag}-{i}") for i in range(1, n + 1)]


def bundle(*, block, audit, batch, chain_size, root, state, height, index, tree_size, p, merkle_root=None,
           proof="default"):
    b = {"format": "sebbi-forever-proof/1", "block": block, "audit_hash": audit,
         "merkle": {"algorithm": "RFC 6962 SHA-256 (leaf 0x00, node 0x01)", "index": index, "tree_size": tree_size,
                    "path": p, "root": merkle_root if merkle_root is not None else root,
                    "informational_only": ["index", "tree_size"], "note": "index and tree_size are not covered by the root"},
         "batch": {"batch": batch, "chain_size": chain_size, "root": root, "state": state,
                   "bitcoin": {"height": height}},
         "bitcoin": {"state": state, "heights": [height] if height is not None else []}}
    if proof == "default":
        b["bitcoin"]["proof_ots_base64"] = ots_proof(root)
    elif proof is not None:
        b["bitcoin"]["proof_ots_base64"] = proof
    return b


def line(batch, size, root, state, height) -> str:
    return f"notary-batch {batch} {size} {root} {state} {height if height is not None else '-'}"


def expect_ots(bnd, target_root):
    raw = bnd.get("bitcoin", {}).get("proof_ots_base64")
    try:
        data = base64.b64decode(raw, validate=True) if isinstance(raw, str) else b""
    except ValueError:
        data = b""
    head = OTS_MAGIC + b"\x01\x08"
    digest_is_root = None
    if data.startswith(head) and len(data) >= len(head) + 32 and target_root is not None:
        digest_is_root = data[len(head):len(head) + 32].hex() == target_root
    return {"state": "not_checked", "proof_present": bool(data), "digest_is_root": digest_is_root}


def bundles() -> list:
    v = []

    def add(name, description, *, leaves, last_block, anchor, bnd, audit=None, line_match, against, notes=(),
            expect_override=None):
        audit = audit if audit is not None else leaves[last_block - 1]
        stmt = form_statement(anchor, last_block=last_block, job_id=400 + len(v))
        a_batch, a_size, a_root, a_index = against
        inc = expect_inclusion(a_index, a_size, audit, bnd["merkle"]["path"], a_root) if expect_override is None \
            else expect_override
        v.append({"name": name, "description": description, "statement": stmt, "audit_hash": audit, "bundle": bnd,
                  "expect": {"line_match": line_match, "inclusion": inc, "ots": expect_ots(bnd, a_root),
                             "checked_against": {"batch": a_batch, "chain_size": a_size, "root": a_root,
                                                 "index": a_index},
                             "notes": sorted(notes)}})

    def tree(leaves):
        L = [chain_leaf(a) for a in leaves]
        return L, mth(L).hex()

    # plain matches, one per tree size
    for n, lb, state, height in ((1, 1, "pending", None), (2, 2, "new", None), (5, 3, "confirmed", 870101),
                                  (7, 7, "confirmed", 870102), (8, 5, "confirmed", 870103)):
        lv = chain(n)
        L, R = tree(lv)
        p = [x.hex() for x in path(lb - 1, L)]
        b = bundle(block=lb, audit=lv[lb - 1], batch=30 + n, chain_size=n, root=R, state=state, height=height,
                   index=lb - 1, tree_size=n, p=p)
        add(f"match_size_{n}", f"Tree of {n} chain blocks, last_block {lb}: the bundle names the signed checkpoint and "
            "the path leads to its root.", leaves=lv, last_block=lb, anchor=line(30 + n, n, R, state, height), bnd=b,
            line_match="match", against=(30 + n, n, R, lb - 1))

    lv = chain(257)
    L, R = tree(lv)
    p = [x.hex() for x in path(255, L)]
    b = bundle(block=256, audit=lv[255], batch=50, chain_size=257, root=R, state="confirmed", height=870500,
               index=255, tree_size=257, p=p)
    add("match_size_257_state_moved_on", "Tree of 257, last_block 256 (segment 0). Signed while pending; the bundle "
        "now says confirmed. State and height are as they stood at issue, so this is still a match, with a note.",
        leaves=lv, last_block=256, anchor=line(50, 257, R, "pending", None), bnd=b, line_match="match",
        against=(50, 257, R, 255), notes=["state_changed_since_issue"])

    lv = chain(8)
    L, R = tree(lv)
    other = h("some-other-root")
    p = [x.hex() for x in path(4, L)]
    b = bundle(block=5, audit=lv[4], batch=60, chain_size=8, root=R, state="confirmed", height=870600, index=4,
               tree_size=8, p=p)
    add("mismatch_root", "The statement names another root for the same batch and size. line_match is mismatch, "
        "and the path, checked against the SIGNED root, fails.", leaves=lv, last_block=5,
        anchor=line(60, 8, other, "confirmed", 870600), bnd=b, line_match="mismatch", against=(60, 8, other, 4))

    p = [x.hex() for x in path(0, L)]
    b = bundle(block=1, audit=lv[0], batch=61, chain_size=8, root=R, state="confirmed", height=870601, index=0,
               tree_size=8, p=p)
    add("mismatch_chain_size_path_still_fits", "The statement says chain_size 7 over the size-8 root. For index 0 a "
        "size-8 path has the same shape as a size-7 one, so inclusion against the signed line passes while the line "
        "itself does not match: the two results are kept apart for exactly this.", leaves=lv, last_block=1,
        anchor=line(61, 7, R, "confirmed", 870601), bnd=b, line_match="mismatch", against=(61, 7, R, 0),
        notes=["informational_tree_size_differs"])

    lv7 = chain(7, "s7")
    L7, R7 = tree(lv7)
    p = [x.hex() for x in path(6, L7)]
    b = bundle(block=7, audit=lv7[6], batch=62, chain_size=7, root=R7, state="confirmed", height=870602, index=6,
               tree_size=7, p=p)
    add("mismatch_chain_size_path_does_not_fit", "The statement says chain_size 8 over a size-7 tree, last_block 7. "
        "Index 6 needs three path elements in a tree of 8 and the bundle has two: mismatch, and inclusion fails.",
        leaves=lv7, last_block=7, anchor=line(62, 8, R7, "confirmed", 870602), bnd=b, line_match="mismatch",
        against=(62, 8, R7, 6), notes=["informational_tree_size_differs"])

    lv5 = lv[:5]
    L5, R5 = tree(lv5)
    p = [x.hex() for x in path(3, L)]
    b = bundle(block=4, audit=lv[3], batch=71, chain_size=8, root=R, state="confirmed", height=870700, index=3,
               tree_size=8, p=p)
    add("answered_by_later", "Signed under pending batch 70 (5 blocks); a later checkpoint, batch 71 over 8 blocks, "
        "reached Bitcoin first and the bundle names it. Inclusion is checked against batch 71's root and size, with "
        "the index from the signed last_block.", leaves=lv, last_block=4, anchor=line(70, 5, R5, "pending", None),
        bnd=b, line_match="answered_by_later", against=(71, 8, R, 3))

    b = bundle(block=4, audit=lv[3], batch=71, chain_size=4, root=mth(L[:4]).hex(), state="confirmed", height=870701,
               index=3, tree_size=4, p=[x.hex() for x in path(3, L[:4])])
    add("other_batch_smaller_chain", "The bundle names another batch whose chain_size (4) is not larger than the "
        "signed one (5): not a later checkpoint, so mismatch. Inclusion is checked against the signed line.",
        leaves=lv, last_block=4, anchor=line(70, 5, R5, "pending", None), bnd=b, line_match="mismatch",
        against=(70, 5, R5, 3), notes=["informational_tree_size_differs"])

    b = bundle(block=4, audit=lv[3], batch=69, chain_size=8, root=R, state="confirmed", height=870702, index=3,
               tree_size=8, p=[x.hex() for x in path(3, L)])
    add("other_batch_lower_number", "The bundle names batch 69, numbered before the signed batch 70, with a larger "
        "chain. A checkpoint numbered earlier cannot be the later one: mismatch, checked against the signed line.",
        leaves=lv, last_block=4, anchor=line(70, 5, R5, "pending", None), bnd=b, line_match="mismatch",
        against=(70, 5, R5, 3), notes=["informational_tree_size_differs"])

    p = [x.hex() for x in path(4, L)]
    p[1] = h("not-a-sibling")
    b = bundle(block=5, audit=lv[4], batch=80, chain_size=8, root=R, state="confirmed", height=870800, index=4,
               tree_size=8, p=p)
    add("wrong_path", "The line matches; one path element is replaced. Inclusion fails.", leaves=lv, last_block=5,
        anchor=line(80, 8, R, "confirmed", 870800), bnd=b, line_match="match", against=(80, 8, R, 4))

    p = [x.hex() for x in path(4, L)] + [h("one-too-many")]
    b = bundle(block=5, audit=lv[4], batch=81, chain_size=8, root=R, state="confirmed", height=870801, index=4,
               tree_size=8, p=p)
    add("path_too_long", "The line matches; the path has one element too many. Inclusion fails.", leaves=lv,
        last_block=5, anchor=line(81, 8, R, "confirmed", 870801), bnd=b, line_match="match", against=(81, 8, R, 4))

    b = bundle(block=5, audit=lv[4], batch=82, chain_size=8, root=R, state="confirmed", height=870802,
               index=4, tree_size=8, p=[x.hex() for x in path(4, L)])
    add("wrong_audit_hash", "The line and path are right, but the audit_hash given for last_block is not the one in "
        "the tree. Inclusion fails.", leaves=lv, last_block=5, anchor=line(82, 8, R, "confirmed", 870802), bnd=b,
        audit=h("not-block-5"), line_match="match", against=(82, 8, R, 4))

    b = bundle(block=5, audit=lv[4], batch=83, chain_size=8, root=R, state="confirmed", height=870803, index=0,
               tree_size=99, p=[x.hex() for x in path(4, L)])
    add("informational_fields_disagree", "merkle.index says 0 and merkle.tree_size says 99; both are marked "
        "informational_only. The proof is checked with index last_block - 1 = 4 and size 8 from the signed line, and "
        "passes; each disagreement is its own note.", leaves=lv, last_block=5,
        anchor=line(83, 8, R, "confirmed", 870803), bnd=b, line_match="match", against=(83, 8, R, 4),
        notes=["informational_index_differs", "informational_tree_size_differs"])

    A = h("r39-moved-audit-hash")
    moved = list(lv)
    moved[3] = A
    Lm, Rm = tree(moved)
    b = bundle(block=5, audit=A, batch=84, chain_size=8, root=Rm, state="confirmed", height=870804, index=3,
               tree_size=8, p=[x.hex() for x in path(3, Lm)])
    add("informational_index_would_mislead", "The statement's last_block is 5, but the audit_hash given for it sits "
        "at index 3 (block 4) in the checkpoint, and the bundle's informational index says 3 with a path for index 3. "
        "Trusting merkle.index would prove the hash at the wrong position. With the signed index 4 it fails.",
        leaves=moved, last_block=5, audit=A, anchor=line(84, 8, Rm, "confirmed", 870804), bnd=b, line_match="match",
        against=(84, 8, Rm, 4), notes=["informational_index_differs"])

    b = bundle(block=5, audit=lv[4], batch=85, chain_size=8, root=R, state="confirmed", height=870805, index=4,
               tree_size=8, p=[x.hex() for x in path(4, L)], merkle_root=h("merkle-root-field"))
    add("merkle_root_field_differs", "merkle.root differs from batch.root. The proof is checked against the signed "
        "root and passes; the disagreement is a note.", leaves=lv, last_block=5,
        anchor=line(85, 8, R, "confirmed", 870805), bnd=b, line_match="match", against=(85, 8, R, 4),
        notes=["merkle_root_differs_from_batch_root"])

    p = [x.hex() for x in path(4, L)]
    p[0] = p[0].upper()
    b = bundle(block=5, audit=lv[4], batch=86, chain_size=8, root=R, state="confirmed", height=870806, index=4,
               tree_size=8, p=p)
    add("path_uppercase_hex", "A path element is uppercase hex. The bundle is malformed there; inclusion fails.",
        leaves=lv, last_block=5, anchor=line(86, 8, R, "confirmed", 870806), bnd=b, line_match="match",
        against=(86, 8, R, 4), notes=["bundle_malformed"], expect_override="fail")

    b = bundle(block=5, audit=lv[4], batch=90, chain_size=8, root=R, state="confirmed", height=870900, index=4,
               tree_size=8, p=[x.hex() for x in path(4, L)])
    add("none_yet_later_checkpoint", "Signed with 'none yet'. The bundle names batch 90; the statement made no claim "
        "to match, and inclusion is checked against the bundle's own checkpoint.", leaves=lv, last_block=5,
        anchor="none yet", bnd=b, line_match="none_yet", against=(90, 8, R, 4),
        notes=["statement_named_no_checkpoint"])

    b = bundle(block=5, audit=lv[4], batch=91, chain_size=8, root=R, state="pending", height=None, index=4,
               tree_size=8, p=[x.hex() for x in path(4, L)], proof=None)
    add("ots_absent", "A pending checkpoint with no OpenTimestamps proof yet. Line and inclusion check; OTS is "
        "not_checked and no proof is present.", leaves=lv, last_block=5, anchor=line(91, 8, R, "pending", None),
        bnd=b, line_match="match", against=(91, 8, R, 4))

    b = bundle(block=5, audit=lv[4], batch=92, chain_size=8, root=R, state="confirmed", height=870902, index=4,
               tree_size=8, p=[x.hex() for x in path(4, L)], proof=ots_proof(h("another-digest")))
    add("ots_names_another_digest", "The proof's header names another digest. Still not_checked, never ok; "
        "digest_is_root is false.", leaves=lv, last_block=5, anchor=line(92, 8, R, "confirmed", 870902), bnd=b,
        line_match="match", against=(92, 8, R, 4))
    return v


# ---------------------------------------------------------------- key end notices ----------------
def notice(key_hex, end, reason, written) -> str:
    return f"airdata-key-end/1\n{key_hex}\n{end}\n{reason}\n{written}\n"


def signed_notice(key, text):
    return {"notice": text, "signature": sign(key, text)}


def key_end_notices() -> list:
    v = []

    def add(name, description, text, signature, pinned, valid, problem=None, fields=None):
        exp = {"valid": valid, "problem": problem}
        if fields:
            exp.update(dict(zip(("key", "end", "reason", "written"), fields)))
        v.append({"name": name, "description": description, "notice": text, "signature": signature,
                  "pinned_keys": pinned, "expect": exp})

    t = notice(PUB_A, END, "theft", END + 60)
    add("valid_theft", "A notice for pinned key A, ended for theft, signed by A.", t, sign(KEY_A, t), [PUB_A], True,
        fields=(PUB_A, END, "theft", END + 60))
    t = notice(PUB_A, END, "retired", END)
    add("valid_retired", "A notice for pinned key A, retired, signed by A.", t, sign(KEY_A, t), [PUB_A], True,
        fields=(PUB_A, END, "retired", END))
    t = notice(PUB_A, END, "theft", END + 60)
    add("bad_signature", "One bit of the signature flipped.", t, flip(sign(KEY_A, t)), [PUB_A], False, "bad_signature")
    add("signed_by_another_key", "A notice for key A signed by key B. A notice is valid only under the key it ends.",
        t, sign(KEY_B, t), [PUB_A, PUB_B], False, "bad_signature")
    add("signature_uppercase", "The signature is uppercase hex.", t, sign(KEY_A, t).upper(), [PUB_A], False,
        "bad_signature")
    t = notice(PUB_B, END, "theft", END + 60)
    add("not_pinned", "A valid notice for key B, which this node does not pin. Nothing is ended.", t, sign(KEY_B, t),
        [PUB_A], False, "not_pinned")

    def bad(name, description, text):
        add(name, description, text, sign(KEY_A, text), [PUB_A], False, "format")

    bad("wrong_header", "First line airdata-key-end/2.", notice(PUB_A, END, "theft", END).replace("/1\n", "/2\n", 1))
    bad("uppercase_key", "The key line is uppercase hex.", notice(PUB_A.upper(), END, "theft", END))
    bad("leading_zero_end", "The end has a leading zero.", notice(PUB_A, f"0{END}", "theft", END))
    bad("signed_end", "The end has a plus sign.", notice(PUB_A, f"+{END}", "theft", END))
    bad("fractional_end", "The end has a fraction.", notice(PUB_A, f"{END}.5", "theft", END))
    bad("unknown_reason", "The reason is 'stolen', not theft or retired.", notice(PUB_A, END, "stolen", END))
    bad("empty_written", "The written line is empty.", notice(PUB_A, END, "theft", ""))
    bad("no_trailing_newline", "The last line has no newline.", notice(PUB_A, END, "theft", END)[:-1])
    bad("extra_line", "A sixth line after written.", notice(PUB_A, END, "theft", END) + "note\n")
    bad("missing_line", "No written line.", f"airdata-key-end/1\n{PUB_A}\n{END}\ntheft\n")
    bad("crlf", "Lines end in CR LF.", notice(PUB_A, END, "theft", END).replace("\n", "\r\n"))
    bad("trailing_blank_line", "An empty line after the last one.", notice(PUB_A, END, "theft", END) + "\n")
    return v


def key_end_sequences() -> list:
    v = []

    def add(name, description, pinned, notices, effective, usable, stop, stored):
        v.append({"name": name, "description": description, "pinned_keys": pinned, "notices": notices,
                  "expect": {"effective": effective, "usable_keys": usable, "stop": stop, "stored": stored}})

    def n(key, pub, end, reason, seen):
        return {**signed_notice(key, notice(pub, end, reason, end + 5)), "seen_at": iso(seen)}

    add("single_theft_stops", "One valid theft notice for the only pinned key: the key is ended and the node stops.",
        [PUB_A], [n(KEY_A, PUB_A, END, "theft", END + 100)],
        {PUB_A: {"end": END, "reason": "theft", "first_seen_at": iso(END + 100)}}, [], True, 1)
    add("other_pinned_key_keeps_running", "Key A ended; key B is also pinned and not ended, so the node does not stop.",
        [PUB_A, PUB_B], [n(KEY_A, PUB_A, END, "retired", END + 100)],
        {PUB_A: {"end": END, "reason": "retired", "first_seen_at": iso(END + 100)}}, [PUB_B], False, 1)
    add("earliest_end_wins", "A retired notice ending at END + 1000 is seen first, then a theft notice ending at END. "
        "The earliest end stands.", [PUB_A],
        [n(KEY_A, PUB_A, END + 1000, "retired", END + 1100), n(KEY_A, PUB_A, END, "theft", END + 1200)],
        {PUB_A: {"end": END, "reason": "theft", "first_seen_at": iso(END + 1100)}}, [], True, 2)
    add("later_end_cannot_move_it", "A theft notice ending at END, then a retired notice ending at END + 5000. The "
        "second cannot withdraw or move the first: the end stays END.", [PUB_A],
        [n(KEY_A, PUB_A, END, "theft", END + 100), n(KEY_A, PUB_A, END + 5000, "retired", END + 200)],
        {PUB_A: {"end": END, "reason": "theft", "first_seen_at": iso(END + 100)}}, [], True, 2)
    add("theft_is_kept_with_an_earlier_retirement", "A theft notice ending at END, then a retired notice with an "
        "earlier end, END - 1000. The end moves to END - 1000, and the key stays marked as stolen: once a theft is "
        "declared, issued times under the key are no longer trusted.", [PUB_A],
        [n(KEY_A, PUB_A, END, "theft", END + 100), n(KEY_A, PUB_A, END - 1000, "retired", END + 200)],
        {PUB_A: {"end": END - 1000, "reason": "theft", "first_seen_at": iso(END + 100)}}, [], True, 2)
    same = n(KEY_A, PUB_A, END, "theft", END + 100)
    add("same_notice_twice", "The same notice served in two work replies is stored once.", [PUB_A],
        [same, {**same, "seen_at": iso(END + 160)}],
        {PUB_A: {"end": END, "reason": "theft", "first_seen_at": iso(END + 100)}}, [], True, 1)
    bad = n(KEY_A, PUB_A, END, "theft", END + 100)
    bad["signature"] = flip(bad["signature"])
    add("invalid_notice_ends_nothing", "A notice with a bad signature is not stored and ends nothing.", [PUB_A], [bad],
        {}, [PUB_A], False, 0)
    add("unpinned_notice_ends_nothing", "A valid notice for unpinned key B ends nothing.", [PUB_A],
        [n(KEY_B, PUB_B, END, "theft", END + 100)], {}, [PUB_A], False, 0)
    return v


def key_end_jobs() -> tuple:
    jA = job(320, 7, "k", "none yet", KEY_A, issued=ISSUED)          # issued an hour before END
    jB = job(321, 7, "k", "none yet", KEY_B, issued=ISSUED)
    answer = {"root": seg_root(jA["payload"]["blocks"]), "links_ok": True, "ids_ok": True, "edge_ok": True,
              "blocks": 256, "remembered_root": None}

    def n(reason, end=END, seen=END + 100):
        return {**signed_notice(KEY_A, notice(PUB_A, end, reason, end + 5)), "seen_at": iso(seen)}

    vectors = [
        {"name": "job_after_theft_end", "description": "Key A ended for theft at END. A job signed with A whose "
         "statement claims issued = END - 3600, before the end, is refused with key_ended.",
         "pinned_keys": [PUB_A], "notices": [n("theft")], "job": "keyend_A", "service_key": PUB_A,
         "expect": {"outcome": "refuse", "class": "key_ended"}},
        {"name": "job_after_retired_end", "description": "Key A retired at END. No more work under it, whatever "
         "issued time the job claims.", "pinned_keys": [PUB_A], "notices": [n("retired")], "job": "keyend_A",
         "service_key": PUB_A, "expect": {"outcome": "refuse", "class": "key_ended"}},
        {"name": "job_under_a_future_end", "description": "A notice whose end is still in the future when seen "
         "(END, seen at END - 1800). Work under the key stops at once anyway.", "pinned_keys": [PUB_A],
         "notices": [n("retired", END, END - 1800)], "job": "keyend_A", "service_key": PUB_A,
         "expect": {"outcome": "refuse", "class": "key_ended"}},
        {"name": "job_under_other_pinned_key", "description": "Keys A and B pinned, A ended. A job signed with B is "
         "answered.", "pinned_keys": [PUB_A, PUB_B], "notices": [n("theft")], "job": "keyend_B",
         "service_key": PUB_B, "expect": {"outcome": "answer", "result": answer}},
        {"name": "job_with_no_notice", "description": "The same job under A with no notice taken: answered.",
         "pinned_keys": [PUB_A], "notices": [], "job": "keyend_A", "service_key": PUB_A,
         "expect": {"outcome": "answer", "result": answer}},
    ]
    return vectors, {"keyend_A": jA, "keyend_B": jB}


# ---------------------------------------------------------------- kept statements ----------------
def kept(job_id, received, issued, key=KEY_A, pub=PUB_A, bad_sig=False):
    text = form_statement("none yet", last_block=1792, job_id=job_id, issued=issued)
    sig = sign(key, text)
    return {"type": "statement", "job_id": job_id, "segment": 6, "first_block": 1537, "last_block": 1792,
            "payload_digest": h(f"digest-{job_id}"), "prev_audit_hash": h("prev-1536"), "issued": str(issued),
            "anchor": "none yet", "statement": text, "signature": flip(sig) if bad_sig else sig,
            "service_key": pub, "blocks_sha256": h(f"blocks-{job_id}"),
            "received_at": received if isinstance(received, str) else iso(received)}


def kept_statements() -> list:
    # File order matters: the node's record is append-only, so a received_at later than one written after it means
    # the record's own time cannot be relied on.
    records = [
        kept(201, END - 3000, ISSUED),              # placed_before_end
        kept(202, END - 100, ISSUED + 100),         # later than the next record's time: unplaceable
        kept(203, END - 2000, ISSUED + 200),        # placed_before_end
        kept(207, END - 1500, ISSUED + 300, bad_sig=True),   # does not verify: unplaceable
        kept(206, "yesterday", ISSUED + 400),       # no usable time: unplaceable
        kept(204, END + 100, END + 50),             # received after the end: after_end
        kept(205, END + 200, ISSUED + 500),         # claims an issued time before the end, received after: after_end
        kept(208, END + 250, ISSUED + 600, KEY_B, PUB_B),    # another key: not classified
    ]
    seen_late = iso(END + 300)

    def nt(reason, end=END):
        return signed_notice(KEY_A, notice(PUB_A, end, reason, end + 5))

    v = [
        {"name": "theft_classification", "description": "Key A ended for theft at END, notice seen at END + 300. "
         "Each statement already kept under A is placed_before_end only when the node's own record of receiving it is "
         "dated before the end, predates the notice, and is not later than any record written after it; after_end "
         "when received at or after the end, whatever issued time it claims; otherwise unplaceable. Unplaceable is "
         "neither counted nor refuted. Key B's statement is not classified.",
         "pinned_keys": [PUB_A, PUB_B], "statements": records, "notice": {**nt("theft"), "seen_at": seen_late},
         "expect": {"key": PUB_A, "reason": "theft", "end": END,
                    "counts": {"placed_before_end": 2, "after_end": 2, "unplaceable": 3},
                    "by_job": {"201": "placed_before_end", "202": "unplaceable", "203": "placed_before_end",
                               "207": "unplaceable", "206": "unplaceable", "204": "after_end", "205": "after_end"}}},
        {"name": "retired_classification", "description": "The same statements with key A retired at END: a statement "
         "counts when its issued time is not after the end (rule 41); one that does not verify is unplaceable.",
         "pinned_keys": [PUB_A, PUB_B], "statements": records, "notice": {**nt("retired"), "seen_at": seen_late},
         "expect": {"key": PUB_A, "reason": "retired", "end": END,
                    "counts": {"counted": 5, "after_end": 1, "unplaceable": 1},
                    "by_job": {"201": "counted", "202": "counted", "203": "counted", "207": "unplaceable",
                               "206": "counted", "204": "after_end", "205": "counted"}}},
        {"name": "theft_notice_seen_before_end", "description": "Key A ended for theft at END, but the notice was seen "
         "at END - 1000. A record received at END - 500 is before the end but written after the node already held "
         "the notice, so it does not predate the notice: unplaceable.",
         "pinned_keys": [PUB_A], "statements": [kept(211, END - 2000, ISSUED), kept(212, END - 500, ISSUED + 100)],
         "notice": {**nt("theft"), "seen_at": iso(END - 1000)},
         "expect": {"key": PUB_A, "reason": "theft", "end": END,
                    "counts": {"placed_before_end": 1, "after_end": 0, "unplaceable": 1},
                    "by_job": {"211": "placed_before_end", "212": "unplaceable"}}},
    ]
    return v


def main():
    aj, jobs1 = anchor_jobs()
    kj, jobs2 = key_end_jobs()
    doc = {
        "about": "Rule 39 anchor line and rule 43 key end notice vectors for the airdata/1.4 witness node, with "
                 "expected results, written before node.py was changed. Signed with TEST keys (see "
                 "make_vectors_rule39_keyend.py), not the service's key.",
        "protocol": "airdata/1.4",
        "test_public_key_a": PUB_A,
        "test_key_seed_a": f"SHA-256 of the UTF-8 text {SEED_TEXT!r}",
        "test_public_key_b": PUB_B,
        "test_key_seed_b": f"SHA-256 of the UTF-8 text {SEED_TEXT_B!r}",
        "end": END,
        "anchor_grammar": "none yet | notary-batch <0|[1-9][0-9]*> <0|[1-9][0-9]*> <[0-9a-f]{64}> "
                          "((new|pending) -|confirmed [1-9][0-9]*), single spaces, nothing else",
        "notary_tree": "RFC 6962: leaf = SHA-256(0x00 || audit_hash as 32 bytes), node = SHA-256(0x01 || l || r); "
                       "index = last_block - 1 from the signed statement; size = chain_size from the signed line "
                       "(or from the bundle's batch when answered_by_later or none_yet), never merkle.index or "
                       "merkle.tree_size",
        "key_end_format": "airdata-key-end/1\\n<public key hex>\\n<end, unix seconds>\\n<theft or retired>\\n"
                          "<written, unix seconds>\\n, Ed25519-signed by that same key, signature 128 lowercase hex",
        "refusal_classes": {"key_ended": "the job is signed with a pinned key that an end notice has ended (rule 43)"},
        "jobs": {**jobs1, **jobs2},
        "groups": {
            "anchor_forms": anchor_forms(),
            "anchor_jobs": aj,
            "bundles": bundles(),
            "key_end_notices": key_end_notices(),
            "key_end_sequences": key_end_sequences(),
            "key_end_jobs": kj,
            "kept_statements": kept_statements(),
        },
    }
    jobs = doc.pop("jobs")
    groups = doc.pop("groups")
    head = json.dumps(doc, indent=1)[:-2]
    parts = [head + ',\n "jobs": {\n' + ",\n".join(f"  {json.dumps(k)}: {json.dumps(j, separators=(',', ':'))}"
                                                     for k, j in jobs.items()) + "\n },\n \"groups\": {\n"]
    gl = []
    for g, vs in groups.items():
        gl.append(f"  {json.dumps(g)}: [\n" + ",\n".join("   " + json.dumps(x, separators=(",", ":")) for x in vs)
                  + "\n  ]")
    parts.append(",\n".join(gl) + "\n }\n}\n")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("".join(parts))
    counts = {g: len(vs) for g, vs in groups.items()}
    print(f"wrote {OUT}: {sum(counts.values())} vectors {counts}, test keys {PUB_A} {PUB_B}")


if __name__ == "__main__":
    main()
