#!/usr/bin/env python3
"""An independent AIRDATA witness node, written from the published AIRDATA spec (spec-snapshot.json) alone.

AIRDATA is Justin Dobson's witness network at sebbi.pro. A witness node is handed segments of the sebbi.pro chain,
256 blocks as [id, prev_hash, audit_hash], and answers with the segment's RFC 6962 Merkle root, whether the blocks
link up inside the segment (links_ok), whether the first block links to the segment before (edge_ok), whether the ids
run unbroken (ids_ok), and the first root it ever returned for the same segment (remembered_root). This node was
written without reading the published node (https://sebbi.pro/airdata/node.py), so that the two can be compared.
It implements protocol airdata/1.3 (spec version 1.3.0).

Standard library only. Signing witnessed roots as AMEP `witnessing` records needs the `cryptography` package and is
skipped if it is missing.

    python3 -I node.py --dry-run SEGMENT.json [--data-dir DIR] [--sign]   compute locally, no network
    python3 -I node.py --check-audit BLOCK.json                           recompute a block's audit_hash, no network
    python3 -I node.py --join [--name N] [--region R] [--per-min K]       join as a witness-only node (network)
    python3 -I node.py --run [--max-jobs N] [--sign]                      take and answer witness jobs (network)
    python3 -I node.py --leave                                            leave the network for good (network)

The node only ever talks to https://sebbi.pro, only on the documented endpoints, never follows a redirect, and
never executes anything it receives: a job is data, and the only thing done with it is hashing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "0.2.0"
SPEC_VERSION = "1.3.0"           # the version of the AIRDATA spec this node was written against
PROTOCOL = "airdata/1.3"         # spec: protocol; sent in every request, checked in every response
ORIGIN = "https://sebbi.pro"
HOST = "sebbi.pro"
ENDPOINTS = {"join": "/x/airdata/join", "work": "/x/airdata/work", "leave": "/x/airdata/leave"}
JOB_TTL_SECONDS = 300            # spec: job_ttl_seconds
SEGMENT_SIZE = 256               # rule 2: only full segments, first_block = segment x 256 + 1
ONLINE_WINDOW_SECONDS = 45.0     # spec: online_window_seconds; rule 14: or 1.5 x the node's own gap if slower
FILE_SIZE_CAP = 50 * 1000 * 1000 # rule 17: "50 MB is a rule: refuse anything larger"; read as 50,000,000 bytes
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MIN_WAIT_SECONDS = 1.0
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
MAX_ID = 2 ** 64 - 1


# ---------------------------------------------------------------- hashing (spec: jobs.witness) ----------------
def leaf_hash(block_id: int, audit_hash: str) -> bytes:
    """leaf = SHA-256(0x00 || id as 8-byte big-endian || audit_hash as its 32 decoded bytes)."""
    return hashlib.sha256(b"\x00" + block_id.to_bytes(8, "big") + bytes.fromhex(audit_hash)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """node = SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def mth_from_leaf_hashes(leaves: list) -> bytes:
    """RFC 6962 Merkle Tree Hash over leaf hashes, computed bottom-up.

    RFC 6962 splits n leaves at the largest power of two below n. Pairing level by level, and carrying an unpaired
    last node up unchanged, gives the same tree; the tests compare this against the recursive definition."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = list(leaves)
    while len(level) > 1:
        nxt = [node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def mth(leaf_inputs: list) -> bytes:
    """RFC 6962 MTH over raw leaf inputs (bytes), for the published RFC 6962 test vectors."""
    return mth_from_leaf_hashes([hashlib.sha256(b"\x00" + d).digest() for d in leaf_inputs])


class Malformed(ValueError):
    """A job this node will not answer, because it does not follow the spec's encoding."""


def check_blocks(blocks) -> list:
    """Each block must be [id, prev_hash, audit_hash]: an integer id that fits 8 bytes, and two lowercase 64-hex
    strings (spec: encoding). Returns the blocks as tuples, or raises Malformed."""
    if not isinstance(blocks, list):
        raise Malformed("blocks is not a list")
    out = []
    for n, b in enumerate(blocks):
        if not (isinstance(b, list) and len(b) == 3):
            raise Malformed(f"block {n} is not [id, prev_hash, audit_hash]")
        bid, prev, audit = b
        if isinstance(bid, bool) or not isinstance(bid, int) or not 0 <= bid <= MAX_ID:
            raise Malformed(f"block {n}: id is not an integer from 0 to 2^64-1")
        for name, h in (("prev_hash", prev), ("audit_hash", audit)):
            if not (isinstance(h, str) and HEX64.match(h)):
                raise Malformed(f"block {n}: {name} is not 64 lowercase hex characters")
        out.append((bid, prev, audit))
    return out


def segment_root(blocks: list) -> str:
    return mth_from_leaf_hashes([leaf_hash(bid, audit) for bid, _, audit in blocks]).hex()


def links_ok(blocks: list) -> bool:
    """Rule 1: the links INSIDE the segment. Every block's prev_hash equals the previous block's audit_hash; the first
    block's link to the segment before is edge_ok, not links_ok."""
    return all(blocks[i][1] == blocks[i - 1][2] for i in range(1, len(blocks)))


def edge_ok(blocks: list, prev_audit_hash) -> bool:
    """Rule 1: the first block's prev_hash equals payload.prev_audit_hash, the audit_hash of block first_block - 1.
    True when prev_audit_hash is null (segment 0). With no blocks there is no first link, so it holds only when
    prev_audit_hash is null."""
    if prev_audit_hash is None:
        return True
    return bool(blocks) and blocks[0][1] == prev_audit_hash


def ids_ok(blocks: list, first_block, last_block, full_size: int | None = SEGMENT_SIZE) -> bool:
    """Rule 3: exactly first_block, first_block + 1, ..., last_block, in order, no repeats. Rule 2: only full segments
    of 256 blocks are issued, and any other count is itself something to report, so it is false too.
    full_size=None drops the count rule (for local windows that are not real segments)."""
    for v in (first_block, last_block):
        if isinstance(v, bool) or not isinstance(v, int):
            return False
    if full_size is not None and len(blocks) != full_size:
        return False
    return [b[0] for b in blocks] == list(range(first_block, last_block + 1))


def check_prev_audit_hash(payload: dict):
    """Rule 4 applied to prev_audit_hash: null, or 64 lowercase hex characters. Returns it, or raises Malformed."""
    p = payload.get("prev_audit_hash")
    if p is None or (isinstance(p, str) and HEX64.match(p)):
        return p
    raise Malformed("prev_audit_hash is neither null nor 64 lowercase hex characters")


def witness(payload: dict, full_size: int | None = SEGMENT_SIZE) -> dict:
    """The answer to a witness job, without remembered_root (which needs the store). edge_ok is in the answer only
    when the job carries prev_audit_hash (rule 1: it is optional, and checked if sent), so a job without it gets
    exactly the 1.2 answer."""
    if not isinstance(payload, dict):
        raise Malformed("payload is not an object")
    seg = payload.get("segment")
    if isinstance(seg, bool) or not isinstance(seg, (int, str)):
        raise Malformed("segment is not an integer or a string")
    blocks = check_blocks(payload.get("blocks"))
    out = {"root": segment_root(blocks), "links_ok": links_ok(blocks),
           "ids_ok": ids_ok(blocks, payload.get("first_block"), payload.get("last_block"), full_size)}
    if "prev_audit_hash" in payload:
        out["edge_ok"] = edge_ok(blocks, check_prev_audit_hash(payload))
    out["blocks"] = len(blocks)
    return out


def range_notes(payload: dict) -> list:
    """Local observations about the range that rule 2 fixes but that do not change an answer: a first_block that is
    not segment x 256 + 1, and a null prev_audit_hash on a segment other than 0. Each becomes an evidence record."""
    notes = []
    seg, first = payload.get("segment"), payload.get("first_block")
    if isinstance(seg, int) and not isinstance(seg, bool) and isinstance(first, int) and not isinstance(first, bool):
        if first != seg * SEGMENT_SIZE + 1:
            notes.append(f"first_block {first} is not segment x {SEGMENT_SIZE} + 1 = {seg * SEGMENT_SIZE + 1}")
        if "prev_audit_hash" in payload and payload.get("prev_audit_hash") is None and seg != 0:
            notes.append(f"prev_audit_hash is null on segment {seg}, which is not segment 0; edge_ok is true by rule 1")
    return notes


# ---------------------------------------------------------------- audit_hash (rule 21), local checks only ----------------
def audit_hash_bytes(prev_hash, ts, event, result) -> bytes:
    """Rule 21: the exact bytes an audit_hash is taken over. Python json.dumps of {prev_hash, ts, event, result} with
    sort_keys=True, the DEFAULT separators ", " and ": ", ensure_ascii true, and floats as Python's shortest
    round-trip repr (which is what json.dumps writes), encoded as UTF-8 (all ASCII, given ensure_ascii)."""
    return json.dumps({"prev_hash": prev_hash, "ts": ts, "event": event, "result": result},
                      sort_keys=True, separators=(", ", ": "), ensure_ascii=True).encode("utf-8")


def audit_hash(prev_hash, ts, event, result) -> str:
    return hashlib.sha256(audit_hash_bytes(prev_hash, ts, event, result)).hexdigest()


def check_audit(block: dict) -> dict:
    """Recompute a block's audit_hash from its contents. Witness jobs carry no contents (rule 19), so this is only
    ever a local check on blocks the user has from elsewhere, such as an anchored receipt; it is never reported."""
    for k in ("prev_hash", "ts", "event", "result", "audit_hash"):
        if k not in block:
            raise Malformed(f"block contents lack {k}")
    got = audit_hash(block["prev_hash"], block["ts"], block["event"], block["result"])
    return {"audit_hash": block["audit_hash"], "recomputed": got, "match": got == block["audit_hash"]}


# ---------------------------------------------------------------- file jobs (spec: jobs.file) ----------------
def _bad_raw(s: str) -> bool:
    """In the path as sent: a backslash, "@", "#", a space or a control character."""
    return any(c in s for c in "\\@#") or any(ord(c) < 0x21 or ord(c) == 0x7f for c in s)


def _bad_decoded(s: str) -> bool:
    """In the percent-decoded path: a backslash, "@" or a control character."""
    return any(c in s for c in "\\@") or any(ord(c) < 0x20 or ord(c) == 0x7f for c in s)


def file_url_allowed(url) -> str | None:
    """The https://sebbi.pro URL a file job's payload.url names, or None if the node must refuse it.

    Rule 17: payload.url is a path only, one leading slash, then the path, then an optional query; never a full URL.
    Refused: a second leading slash, "@", a backslash, control characters, and "." or ".." segments, also
    percent-encoded. This node also refuses a fragment and a space, and applies the "@", backslash and control
    character rule to the percent-decoded path too, since any of them could change what is fetched."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        return None
    if not url.startswith("/") or url.startswith("//") or _bad_raw(url):
        return None
    path = url.split("?", 1)[0]
    decoded = urllib.parse.unquote(path)
    if decoded.startswith("//") or _bad_decoded(decoded):
        return None
    if any(s in (".", "..") for s in decoded.split("/")):
        return None
    full = ORIGIN + url
    u = urllib.parse.urlsplit(full)
    return full if (u.scheme, u.netloc, u.username, u.port) == ("https", HOST, None, None) else None


def file_size_allowed(n) -> bool:
    """Rule 17: 50 MB is a rule; refuse anything larger. A missing or unreadable size is refused too."""
    return isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= FILE_SIZE_CAP


def refuse_file_job(job: dict, witness_only: bool = True, echo_ok: bool = True) -> str:
    """This node never fetches files. In witness-only mode no file job should arrive; one that does is refused
    (rule 5), and the reason says whether its address would have been allowed at all. If the join did not echo
    witness_only: true, the reason says that as well (rule 20: refuse file jobs anyway and report it)."""
    p = job.get("payload") if isinstance(job.get("payload"), dict) else {}
    where = "path allowed by rule 17" if file_url_allowed(p.get("url")) else "path refused by rule 17"
    mode = "file job on a witness-only node" if witness_only else "file job on a node that fetches no files"
    reason = f"{mode} ({where})"
    if not echo_ok:
        reason += "; join did not echo witness_only: true"
    return reason


# ---------------------------------------------------------------- local store ----------------
def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def blocks_digest(blocks: list) -> str:
    return hashlib.sha256(json.dumps([list(b) for b in blocks], separators=(",", ":")).encode()).hexdigest()


class Store:
    """Append-only JSON-lines files in the data directory.

    roots.jsonl      every root this node ever computed, one line per job, with whether it was returned
    evidence.jsonl   a record for every discrepancy this node saw (a changed root, the service expecting another)
    feedback.jsonl   the service's verdict on each answer ("last")
    witnessings.jsonl  the AMEP witnessing records this node signed
    segments/        each distinct segment content seen, by the SHA-256 of its blocks, so a change can be shown block by block
    """

    def __init__(self, data_dir: str):
        self.dir = data_dir
        os.makedirs(os.path.join(data_dir, "segments"), mode=0o700, exist_ok=True)

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def append(self, name: str, rec: dict):
        with open(self.path(name), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def read(self, name: str) -> list:
        try:
            with open(self.path(name), encoding="utf-8") as f:
                return [json.loads(line) for line in f if line.strip()]
        except FileNotFoundError:
            return []

    def roots_for(self, segment) -> list:
        return [r for r in self.read("roots.jsonl") if r.get("segment") == segment]

    def remembered_root(self, segment):
        """Spec: the FIRST root this node ever returned for this segment, or null if it never has."""
        for r in self.roots_for(segment):
            if r.get("returned"):
                return r["root"]
        return None

    def save_segment(self, blocks: list) -> str:
        d = blocks_digest(blocks)
        p = os.path.join(self.dir, "segments", d + ".json")
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as f:
                json.dump([list(b) for b in blocks], f, separators=(",", ":"))
        return d

    def load_segment(self, d: str):
        try:
            with open(os.path.join(self.dir, "segments", d + ".json"), encoding="utf-8") as f:
                return [tuple(b) for b in json.load(f)]
        except (FileNotFoundError, ValueError):
            return None


def block_changes(old, new) -> list:
    """Block ids whose prev_hash or audit_hash differ, and ids present on one side only."""
    if old is None:
        return []
    a, b = {x[0]: x for x in old}, {x[0]: x for x in new}
    return sorted(i for i in set(a) | set(b) if a.get(i) != b.get(i))


def record_witness(store: Store, payload: dict, answer: dict, *, returned: bool, job_id=None, mode="run") -> dict:
    """Store a computed answer, compare it with every earlier root of the same segment, and write an evidence record
    before anything is reported if the root, the block range or the content changed. Returns what to report."""
    seg = payload["segment"]
    blocks = check_blocks(payload["blocks"])
    earlier = store.roots_for(seg)
    remembered = store.remembered_root(seg)
    d = store.save_segment(blocks)
    rec = {"type": "root", "segment": seg, "first_block": payload.get("first_block"), "last_block": payload.get("last_block"),
           "root": answer["root"], "links_ok": answer["links_ok"], "ids_ok": answer["ids_ok"],
           "edge_ok": answer.get("edge_ok"), "prev_audit_hash": payload.get("prev_audit_hash"), "blocks": answer["blocks"],
           "blocks_sha256": d, "job_id": job_id, "returned": returned, "mode": mode, "computed_at": now_iso(),
           "first_prev_hash": blocks[0][1] if blocks else None, "last_audit_hash": blocks[-1][2] if blocks else None}
    rec["cross_segment_link"] = cross_segment_link(store, rec)
    # Rule 8: a segment number always covers the same range; the same number with another range is evidence.
    other_ranges = sorted({(r.get("first_block"), r.get("last_block")) for r in earlier
                           if (r.get("first_block"), r.get("last_block")) != (rec["first_block"], rec["last_block"])},
                          key=repr)
    if other_ranges:
        store.append("evidence.jsonl", {"type": "segment_range_changed", "segment": seg, "observed_at": rec["computed_at"],
                                        "job_id": job_id, "range_now": [rec["first_block"], rec["last_block"]],
                                        "earlier_ranges": [list(x) for x in other_ranges]})
    for note in range_notes(payload):
        store.append("evidence.jsonl", {"type": "range_note", "segment": seg, "observed_at": rec["computed_at"],
                                        "job_id": job_id, "mode": mode, "note": note})
    if rec["cross_segment_link"] is not None and rec["edge_ok"] is not None and rec["cross_segment_link"] != rec["edge_ok"]:
        store.append("evidence.jsonl", {"type": "edge_disagrees_with_memory", "segment": seg, "observed_at": rec["computed_at"],
                                        "job_id": job_id, "edge_ok": rec["edge_ok"], "cross_segment_link": rec["cross_segment_link"],
                                        "note": "edge_ok (against prev_audit_hash) and this node's own copy of the block before disagree"})
    changed = [r for r in earlier if r.get("root") != answer["root"]]
    if changed:
        first = changed[0]
        old = store.load_segment(first.get("blocks_sha256", ""))
        ev = {"type": "root_changed", "segment": seg, "observed_at": rec["computed_at"], "job_id": job_id,
              "root_now": answer["root"], "blocks_sha256_now": d,
              "remembered_root": remembered,
              "earlier_roots": sorted({r["root"] for r in changed}),
              "first_earlier": {k: first.get(k) for k in ("root", "computed_at", "job_id", "returned", "blocks_sha256",
                                                          "first_block", "last_block")},
              "changed_block_ids": block_changes(old, blocks),
              "range_changed": (first.get("first_block"), first.get("last_block")) != (rec["first_block"], rec["last_block"]),
              "note": "This node computed a different root for this segment earlier. Both versions of the blocks are kept under segments/."}
        store.append("evidence.jsonl", ev)
    store.append("roots.jsonl", rec)
    return {"remembered_root": remembered, "changed": bool(changed), "record": rec}


def cross_segment_link(store: Store, rec: dict):
    """True or False if this node holds the block just before this segment from an earlier job, else None.
    Local only: the spec's links_ok covers links inside the segment."""
    if not isinstance(rec.get("first_block"), int) or rec.get("first_prev_hash") is None:
        return None
    for r in reversed(store.read("roots.jsonl")):
        if r.get("last_block") == rec["first_block"] - 1 and r.get("ids_ok") and r.get("last_audit_hash"):
            return r["last_audit_hash"] == rec["first_prev_hash"]
    return None


# ---------------------------------------------------------------- AMEP witnessing (spec/amep-v0.2.md 5.12.11) ----------------
def jcs(v) -> str:
    """RFC 8785 for the values this node signs: strings, integers, booleans, null, lists and objects. Floats are refused,
    so the canonical form never depends on number formatting."""
    if v is None or isinstance(v, bool):
        return json.dumps(v)
    if isinstance(v, int):
        if abs(v) > 2 ** 53 - 1:
            raise ValueError("integer outside the I-JSON range")
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda s: s.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in keys) + "}"
    raise ValueError(f"cannot canonicalize {type(v).__name__}")


def amep_digest(obj: dict) -> str:
    return hashlib.sha256(jcs(obj).encode("utf-8")).hexdigest()


def amep_signing_input(obj: dict) -> bytes:
    """AMEP 0.3 version-2 proof input (spec 12.2): "AMEP-v0.3" 0x00 kind 0x00 canon(object without proof)."""
    body = {k: v for k, v in obj.items() if k != "proof"}
    return b"AMEP-v0.3\x00" + str(obj.get("kind", "")).encode("utf-8") + b"\x00" + jcs(body).encode("utf-8")


def segment_checkpoint(seg, first_block, last_block, size: int, root: str) -> dict:
    """What the witness saw, as an AMEP-shaped checkpoint. It is unsigned (the witness is not the log), and has no
    proof and no cosignatures, so its digest is the same under either reading of 5.12.11."""
    return {"kind": "checkpoint", "log": "sebbi.pro/airdata", "segment": seg, "first_block": first_block,
            "last_block": last_block, "size": size, "root": root}


def have_crypto() -> bool:
    try:
        import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401
        return True
    except ImportError:
        return False


class WitnessKey:
    """An Ed25519 key kept as PKCS#8 PEM in the data directory (mode 0600), made on first use."""

    def __init__(self, data_dir: str, kid: str):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.kid = kid
        p = os.path.join(data_dir, "witness-key.pem")
        if os.path.exists(p):
            with open(p, "rb") as f:
                self.key = serialization.load_pem_private_key(f.read(), password=None)
        else:
            self.key = Ed25519PrivateKey.generate()
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))

    def public(self) -> dict:
        from cryptography.hazmat.primitives import serialization
        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"kid": self.kid, "alg": "Ed25519", "x": raw.hex(), "roles": ["witness"]}

    def witnessing(self, checkpoint: dict, t: str) -> dict:
        body = {"kind": "witnessing", "checkpoint": amep_digest(checkpoint), "t": t}
        proof = {"kid": self.kid, "alg": "Ed25519", "v": 2}
        sig = self.key.sign(amep_signing_input(body))
        return {**body, "proof": {**proof, "sig": sig.hex()}}


def verify_witnessing(w: dict, public_hex: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(bytes.fromhex(w["proof"]["sig"]),
                                                                            amep_signing_input(w))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


# ---------------------------------------------------------------- network (sebbi.pro only) ----------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused (to {newurl})", headers, fp)


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def protocol_parts(p):
    """(major, minor) from "airdata/M.m", or None."""
    m = re.fullmatch(r"airdata/(\d{1,4})\.(\d{1,4})", p) if isinstance(p, str) else None
    return (int(m.group(1)), int(m.group(2))) if m else None


def protocol_status(resp) -> tuple:
    """Versioning: every join, work and segment response carries protocol. A newer minor only adds checks, so the
    node can still answer; a different major alters answers, so it must not. Returns (status, message), status one of
    ok, newer_minor, older_minor, missing, major."""
    got = resp.get("protocol") if isinstance(resp, dict) else None
    mine, theirs = protocol_parts(PROTOCOL), protocol_parts(got)
    if got is None:
        return "missing", f"the response carries no protocol; this node implements {PROTOCOL}"
    if theirs is None or theirs[0] != mine[0]:
        return "major", f"the service speaks {got!r}, this node implements {PROTOCOL}; answers may differ, so it stops"
    if theirs[1] > mine[1]:
        return "newer_minor", f"the service speaks {got}, newer than {PROTOCOL}; new checks are not sent, answers are the same"
    if theirs[1] < mine[1]:
        return "older_minor", f"the service speaks {got}, older than {PROTOCOL}"
    return "ok", got


def request_body(body: dict) -> dict:
    """Versioning: a node should send the protocol it implements as protocol in its requests."""
    return {**body, "protocol": PROTOCOL}


def post(endpoint: str, body: dict, timeout: float = 30.0) -> dict:
    """POST JSON to one of the documented endpoints on https://sebbi.pro and return the JSON answer."""
    if endpoint not in ENDPOINTS:
        raise ValueError(f"not a documented endpoint: {endpoint}")
    url = ORIGIN + ENDPOINTS[endpoint]
    u = urllib.parse.urlsplit(url)
    assert (u.scheme, u.netloc) == ("https", HOST)
    req = urllib.request.Request(url, data=json.dumps(request_body(body)).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": f"airdata-witness-independent/{VERSION}"})
    with _OPENER.open(req, timeout=timeout) as r:
        raw = r.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("response too large")
    out = json.loads(raw.decode("utf-8"))
    if not isinstance(out, dict):
        raise ValueError("response is not a JSON object")
    return out


def load_identity(data_dir: str) -> dict:
    with open(os.path.join(data_dir, "identity.json"), encoding="utf-8") as f:
        return json.load(f)


def save_identity(data_dir: str, ident: dict):
    p = os.path.join(data_dir, "identity.json")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(ident, f, indent=1)


def _positive(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0


def own_window(resp: dict, gap: float) -> float:
    """Rule 14: the node counts as online if it called within its own window: 45 s, or one and a half of its own gap
    if it is slower. The join response gives the window; the spec's example does not name the field, so this reads
    online_window_seconds (the spec's own name for it) and falls back to computing it from the gap."""
    v = resp.get("online_window_seconds") if isinstance(resp, dict) else None
    if _positive(v):
        return float(v)
    return max(ONLINE_WINDOW_SECONDS, 1.5 * gap)


def pace(wait_seconds, window: float, previous: float) -> tuple:
    """Rule 14: wait wait_seconds between calls (at least 1 s). Returns (wait, warning or None): the warning says when
    waiting as told would leave the node's own window, in which case the node still waits as told."""
    wait = float(wait_seconds) if _positive(wait_seconds) else previous
    wait = max(MIN_WAIT_SECONDS, wait)
    warn = None
    if wait >= window:
        warn = f"wait_seconds {wait:g} is not below this node's online window {window:g} s; waiting as told"
    return wait, warn


def witness_only_echo(resp: dict) -> bool:
    """Rule 20: the service always echoes witness_only as asked; this node always asks for true."""
    return resp.get("witness_only") is True


def note_echo(store: Store, resp: dict, where: str):
    store.append("evidence.jsonl", {"type": "witness_only_not_echoed", "observed_at": now_iso(), "where": where,
                                    "witness_only": resp.get("witness_only", "(absent)"),
                                    "note": "this node asked for witness_only: true; it refuses file jobs anyway (rule 20)"})


def do_join(args) -> int:
    os.makedirs(args.data_dir, mode=0o700, exist_ok=True)
    if os.path.exists(os.path.join(args.data_dir, "identity.json")):
        print("already joined: identity.json exists in the data directory", file=sys.stderr)
        return 1
    if not 1 <= args.per_min <= 15:
        print("--per-min must be from 1 to 15", file=sys.stderr)
        return 2
    req = {"name": args.name, "kind": "python", "region": args.region, "per_min": args.per_min, "witness_only": True}
    resp = post("join", req)
    if resp.get("joined") is not True or not resp.get("node_id") or not resp.get("node_token"):
        print("join refused: " + json.dumps({k: v for k, v in resp.items() if k != "node_token"}), file=sys.stderr)
        return 1
    # The token is shown once (rule 16), so the identity is saved before anything else can go wrong.
    gap = float(resp["gap_seconds"]) if _positive(resp.get("gap_seconds")) else 60.0 / args.per_min
    save_identity(args.data_dir, {**resp, "joined_at": now_iso(), "request": request_body(req),
                                  "own_window_seconds": own_window(resp, gap)})
    status, msg = protocol_status(resp)
    if status != "ok":
        print(f"warning: {msg}", file=sys.stderr)
    if not witness_only_echo(resp):
        note_echo(Store(args.data_dir), resp, "join")
        print("warning: the join did not echo witness_only: true; file jobs will still be refused, and each refusal "
              "says so (rule 20)", file=sys.stderr)
    shown = {k: v for k, v in resp.items() if k != "node_token"}
    print(json.dumps({**shown, "node_token": "(saved to identity.json, mode 0600)",
                      "own_window_seconds": own_window(resp, gap)}, indent=1))
    return 0


def do_leave(args) -> int:
    """Rule 15: leave ends the identity for good; joining again creates a new node."""
    ident = load_identity(args.data_dir)
    resp = post("leave", {"node_id": ident["node_id"], "node_token": ident["node_token"]})
    print(json.dumps(resp, indent=1))
    status, msg = protocol_status(resp)
    if status != "ok":
        print(f"warning: {msg}", file=sys.stderr)
    return 0


def handle_job(store: Store, job, key, witness_only: bool = True, echo_ok: bool = True):
    """Returns (job_id, result or None, ms, note, refusal reason or None). Never runs anything from the job.
    Rules 4 and 5: a file job, a job of an unknown kind and a malformed witness job are refused with a reason."""
    if not isinstance(job, dict):
        return None, None, 0, "no job", None
    job_id, kind = job.get("job_id"), job.get("kind")
    if kind == "file":
        reason = refuse_file_job(job, witness_only, echo_ok)
        return job_id, None, 0, "refused: " + reason, reason
    if kind != "witness":
        reason = f"unknown job kind {str(kind)[:40]!r}"
        return job_id, None, 0, "refused: " + reason, reason
    t0 = time.monotonic()
    payload = job.get("payload")
    try:
        answer = witness(payload)
    except Malformed as e:
        store.append("evidence.jsonl", {"type": "malformed_job", "job_id": job_id, "observed_at": now_iso(), "reason": str(e)})
        reason = f"malformed witness job: {e}"
        return job_id, None, 0, "refused: " + reason, reason
    seen = record_witness(store, payload, answer, returned=True, job_id=job_id, mode="run")
    result = {**answer, "remembered_root": seen["remembered_root"]}
    ms = int(round((time.monotonic() - t0) * 1000))       # rule 9: computing the answer, not the round trip
    if key is not None:
        cp = segment_checkpoint(payload["segment"], payload.get("first_block"), payload.get("last_block"), answer["blocks"], answer["root"])
        store.append("witnessings.jsonl", {"checkpoint": cp, "witnessing": key.witnessing(cp, now_iso()), "job_id": job_id})
    note = "ROOT CHANGED, evidence written" if seen["changed"] else "ok"
    if job.get("probation"):
        note += " (probation: this answer does not count as a confirmation)"
    return job_id, result, ms, note, None


def note_feedback(store: Store, last, answered: dict):
    """Keep the service's verdict on the last answer; a different expected root is evidence too (rule 11)."""
    if not isinstance(last, dict):
        return
    rec = {"type": "feedback", "received_at": now_iso(), **{k: last.get(k) for k in ("accepted", "verified", "expected", "confirmations")},
           "job_id": answered.get("job_id"), "segment": answered.get("segment"), "our_root": answered.get("root")}
    store.append("feedback.jsonl", rec)
    exp = last.get("expected")
    if isinstance(exp, str) and answered.get("root") and exp != answered["root"]:
        store.append("evidence.jsonl", {**rec, "type": "service_expected_other_root"})


def work_body(creds: dict, pending, final: bool) -> dict:
    """One work request: the credentials, then either the last result or a refusal, and no_next on the last call."""
    body = dict(creds)
    if pending is not None:
        if pending.get("refuse") is not None:
            body["refuse"] = pending["refuse"]
        else:
            body.update({"job_id": pending["job_id"], "ms": pending["ms"], "result": pending["result"]})
    if final:
        body["no_next"] = True     # rule 15: hand the last one in without taking another job
    return body


def do_run(args, key) -> int:
    ident = load_identity(args.data_dir)
    store = Store(args.data_dir)
    creds = {"node_id": ident["node_id"], "node_token": ident["node_token"]}
    echo_ok = witness_only_echo(ident)
    gap = float(ident["gap_seconds"]) if _positive(ident.get("gap_seconds")) else 60.0 / max(1, int(ident.get("per_min") or 6))
    window = float(ident["own_window_seconds"]) if _positive(ident.get("own_window_seconds")) else own_window(ident, gap)
    wait, warned = gap, set()
    pending, answered, done, final = None, {}, 0, False
    # rule 32: the public key (64 lowercase hex) goes out once, in the first work call; the private key never does
    publish = {"witness_key": key.public()["x"]} if (key is not None and getattr(args, "publish_key", False)) else {}
    if args.max_jobs is not None and args.max_jobs <= 0:
        return 0
    while True:
        try:
            resp = post("work", {**work_body(creds, pending, final), **publish})
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"{now_iso()} work call failed: {e}", file=sys.stderr)
            if final:
                return 1
            time.sleep(max(MIN_WAIT_SECONDS, min(max(wait, 10.0), window / 2)))
            continue
        if publish:
            print(f"{now_iso()} published witness_key {publish['witness_key']} (rule 32)")
            store.append("evidence.jsonl", {"type": "witness_key_published", "observed_at": now_iso(),
                                            "witness_key": publish["witness_key"], "response_key": resp.get("witness_key")})
            publish = {}
        status, msg = protocol_status(resp)
        if status != "ok" and status not in warned:
            warned.add(status)
            print(f"{now_iso()} warning: {msg}", file=sys.stderr)
        if "witness_only" in resp and not witness_only_echo(resp) and echo_ok:
            echo_ok = False
            note_echo(store, resp, "work")
        if pending is not None and pending.get("refuse") is None:
            note_feedback(store, resp.get("last"), answered)
            print(f"{now_iso()} last: {json.dumps(resp.get('last'))}")
        elif pending is not None:
            print(f"{now_iso()} refused job {pending['refuse']['job_id']}: {pending['refuse']['reason']}")
        pending = None
        if final:
            if isinstance(resp.get("job"), dict):
                store.append("evidence.jsonl", {"type": "job_after_no_next", "observed_at": now_iso(),
                                                "job_id": resp["job"].get("job_id"),
                                                "note": "the service handed out a job after no_next: true; it will expire"})
            print("stopped; the last answer was handed in with no_next: true")
            return 0
        if status == "major":
            print("stopping: protocol major version differs", file=sys.stderr)
            return 3
        if _positive(resp.get("online_window_seconds")):
            window = float(resp["online_window_seconds"])
        wait, warn = pace(resp.get("wait_seconds"), window, wait)
        if warn and warn not in warned:
            warned.add(warn)
            print(f"{now_iso()} warning: {warn}", file=sys.stderr)
        gate = resp.get("gate") if isinstance(resp.get("gate"), dict) else {}
        decision = gate.get("decision")
        job = resp.get("job")
        job_id, result, ms, note, refusal = handle_job(store, job, key, True, echo_ok)
        if decision == "BLOCK" and job is None:
            note = "gate BLOCK: no jobs are issued (rule 13); waiting"
        print(f"{now_iso()} gate={decision} trust={resp.get('trust')} job={job_id} {note}")
        if result is not None:
            done += 1
            pending = {"job_id": job_id, "result": result, "ms": ms}
            answered = {"job_id": job_id, "segment": job["payload"]["segment"], "root": result["root"]}
            if args.max_jobs is not None and done >= args.max_jobs:
                final = True
        elif refusal is not None and job_id is not None:
            pending = {"refuse": {"job_id": job_id, "reason": refusal}}
        try:
            time.sleep(wait)
        except KeyboardInterrupt:
            if pending is None:
                print("stopped")
                return 0
            final = True


# ---------------------------------------------------------------- dry run ----------------
SERVICE_FIELDS = ("root", "links_ok", "ids_ok", "edge_ok")


def read_segment_file(path: str) -> tuple:
    """A segment file is a witness job's payload, a whole job, a work response that holds a job, or the answer of
    GET /x/airdata/segment?seg=N&blocks=1 (a payload with the service's own root, links_ok, ids_ok and edge_ok).
    Returns (payload, the service's values or None, the protocol the file carries or None)."""
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    proto = d.get("protocol") if isinstance(d, dict) else None
    service = None
    if isinstance(d, dict) and isinstance(d.get("payload"), dict) and any(k in d for k in SERVICE_FIELDS):
        service = {k: d[k] for k in SERVICE_FIELDS if k in d}
    if isinstance(d, dict) and isinstance(d.get("job"), dict):
        d = d["job"]
    if isinstance(d, dict) and isinstance(d.get("payload"), dict):
        d = d["payload"]
    return d, service, proto


def load_segment_file(path: str) -> dict:
    return read_segment_file(path)[0]


def compare_with_service(answer: dict, service: dict) -> dict:
    """Each of root, links_ok, ids_ok and edge_ok the service gave, next to this node's, and whether all match."""
    rows = {k: {"service": service[k], "node": answer.get(k), "match": service[k] == answer.get(k)} for k in service}
    return {"fields": rows, "all_match": bool(rows) and all(r["match"] for r in rows.values())}


def do_dry_run(args, key) -> int:
    payload, service, proto = read_segment_file(args.dry_run)
    store = Store(args.data_dir)
    try:
        answer = witness(payload)
    except Malformed as e:
        print(f"malformed segment: {e}", file=sys.stderr)
        return 1
    seen = record_witness(store, payload, answer, returned=False, mode="dry-run")
    out = {"result": {**answer, "remembered_root": seen["remembered_root"]},
           "root_changed_since_an_earlier_computation": seen["changed"],
           "cross_segment_link": seen["record"]["cross_segment_link"], "range_notes": range_notes(payload),
           "data_dir": os.path.abspath(args.data_dir)}
    if proto is not None:
        out["protocol"] = {"file": proto, "node": PROTOCOL, "status": protocol_status({"protocol": proto})[0]}
    if service is not None:
        out["service_comparison"] = compare_with_service(answer, service)
    if key is not None:
        cp = segment_checkpoint(payload["segment"], payload.get("first_block"), payload.get("last_block"), answer["blocks"], answer["root"])
        w = key.witnessing(cp, now_iso())
        store.append("witnessings.jsonl", {"checkpoint": cp, "witnessing": w, "job_id": None})
        out.update({"checkpoint": cp, "witnessing": w, "witness_key": key.public(),
                    "witnessing_verifies": verify_witnessing(w, key.public()["x"])})
    print(json.dumps(out, indent=1))
    if service is not None and not out["service_comparison"]["all_match"]:
        return 4
    return 0


def do_check_audit(args) -> int:
    """Rule 21, as a local check: recompute the audit_hash of each block (an object with prev_hash, ts, event, result
    and audit_hash, or a list of them) in a file. No network; nothing is reported."""
    with open(args.check_audit, encoding="utf-8") as f:
        d = json.load(f)
    items = d if isinstance(d, list) else [d]
    try:
        out = [check_audit(b) for b in items]
    except (Malformed, TypeError, AttributeError) as e:
        print(f"cannot check: {e}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=1))
    return 0 if all(r["match"] for r in out) else 4


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Independent AIRDATA witness node (sebbi.pro), protocol airdata/1.3, "
                                             "standard library only.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", metavar="SEGMENT.json", help="compute from a local segment file; no network")
    mode.add_argument("--check-audit", metavar="BLOCK.json", help="recompute audit_hash from block contents (rule 21); no network")
    mode.add_argument("--join", action="store_true", help="join the network as a witness-only node")
    mode.add_argument("--run", action="store_true", help="take and answer witness jobs")
    mode.add_argument("--leave", action="store_true", help="leave the network; this ends the node's identity for good")
    ap.add_argument("--max-jobs", type=int, default=None, metavar="N",
                    help="stop after answering N jobs, handing the last in with no_next: true")
    ap.add_argument("--witness-only", action="store_true", default=True,
                    help="join as witness-only and refuse every file job (the default, and the only mode)")
    ap.add_argument("--data-dir", default=os.path.join(os.path.expanduser("~"), ".airdata-witness"))
    ap.add_argument("--name", default="amep-independent-witness")
    ap.add_argument("--region", default="")
    ap.add_argument("--per-min", type=int, default=6)
    ap.add_argument("--sign", action="store_true", help="sign each witnessed root as an AMEP witnessing record")
    ap.add_argument("--kid", default="airdata-witness")
    ap.add_argument("--publish-key", action="store_true",
                    help="send this node's Ed25519 public key as witness_key in the first work call (rule 32); "
                         "only the public key leaves the machine")
    args = ap.parse_args(argv)
    if args.check_audit:
        return do_check_audit(args)
    os.makedirs(args.data_dir, mode=0o700, exist_ok=True)
    key = None
    if args.sign or args.publish_key:
        if have_crypto():
            key = WitnessKey(args.data_dir, args.kid)
        else:
            print("the cryptography package is not installed; witnessed roots will not be signed", file=sys.stderr)
    if args.dry_run:
        return do_dry_run(args, key)
    if args.join:
        return do_join(args)
    if args.leave:
        return do_leave(args)
    return do_run(args, key)


if __name__ == "__main__":
    sys.exit(main())
