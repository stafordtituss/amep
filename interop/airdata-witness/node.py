#!/usr/bin/env python3
"""An independent AIRDATA witness node, written from the published AIRDATA spec (spec-snapshot.json) alone.

AIRDATA is Justin Dobson's witness network at sebbi.pro. A witness node is handed segments of the sebbi.pro chain,
256 blocks as [id, prev_hash, audit_hash], and answers with the segment's RFC 6962 Merkle root, whether the blocks
link up inside the segment (links_ok), whether the first block links to the segment before (edge_ok), whether the ids
run unbroken (ids_ok), and the first root it ever returned for the same segment (remembered_root). This node was
written without reading the published node (https://sebbi.pro/airdata/node.py), so that the two can be compared.
It implements protocol airdata/1.4 (spec version 1.5.0).

From 1.4 every witness job carries a statement signed by the service with Ed25519 (rule 22). This node verifies the
signature with the service key pinned below, rebuilds the statement from the job and refuses the job unless the two
are the same bytes, keeps every statement it accepts in statements.jsonl and with its root, and stops witnessing a
segment once it holds two validly signed statements for it with different payload digests (an "equivocation"
evidence record holds both). It also requires prev_hash to be 64 lowercase hex ("GENESIS" only in block 1), and its
format checks reject a trailing newline.

Standard library, plus the `cryptography` package for Ed25519. Without it the node computes dry runs but will not
take live jobs, since it could not verify their statements.

    python3 -I node.py --dry-run SEGMENT.json [--data-dir DIR] [--sign]   compute locally, no network
    python3 -I node.py --check-audit BLOCK.json                           recompute a block's audit_hash, no network
    python3 -I node.py --join [--name N] [--region R] [--per-min K]       join as a witness-only node (network)
    python3 -I node.py --run [--max-jobs N] [--sign]                      take and answer witness jobs (network)
    python3 -I node.py --leave                                            leave the network for good (network)
    python3 -I node.py --verify-statements [--data-dir DIR] [--service-key HEX]   re-check the stored record, no network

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

VERSION = "0.3.0"
SPEC_VERSION = "1.5.0"           # the version of the AIRDATA spec this node was written against
PROTOCOL = "airdata/1.4"         # spec: protocol; sent in every request, checked in every response
# GET /x/airdata/key, public_key_hex, fetched 23 Dec 2026; the same key Justin Dobson gave by email on 22 Dec.
SERVICE_PUBLIC_KEY = "cfa906f76a06185b9a7cdb5f98a70a14c5234b7d61b74ec6733a9a524d88bf57"
STATEMENT_HEADER = "airdata-job/1"
ORIGIN = "https://sebbi.pro"
HOST = "sebbi.pro"
ENDPOINTS = {"join": "/x/airdata/join", "work": "/x/airdata/work", "leave": "/x/airdata/leave"}
JOB_TTL_SECONDS = 300            # spec: job_ttl_seconds
SEGMENT_SIZE = 256               # rule 2: only full segments, first_block = segment x 256 + 1
ONLINE_WINDOW_SECONDS = 45.0     # spec: online_window_seconds; rule 14: or 1.5 x the node's own gap if slower
FILE_SIZE_CAP = 52_428_800      # rule 30: 50 x 1024 x 1024 bytes; anything larger is refused
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MIN_WAIT_SECONDS = 1.0
MAX_WAIT_SECONDS = 3600.0        # 1.4: wait_seconds is clamped to 1..3600
HEX64 = re.compile(r"[0-9a-f]{64}")      # always used with fullmatch, so a trailing newline never passes (1.4 gap c)
SIG128 = re.compile(r"[0-9a-f]{128}")
DECIMAL = re.compile(r"0|[1-9][0-9]{0,19}")
GENESIS = "GENESIS"
MAX_ID = 2 ** 64 - 1

# What this node sends as refuse.reason, by class. Only these fixed texts (and an exception's type name) leave the
# machine; the detail of each refusal stays in the local evidence file.
REFUSAL = {
    "bad_signature": "statement signature does not verify with the service key",
    "statement_mismatch": "statement does not match this job",
    "malformed": "malformed witness job",
    "range": "segment range or ref is not as rules 2 and 8 fix it",
    "file_job": "file job on a witness-only node",
    "equivocation": "equivocation: another signed statement for this segment has another payload digest",
    "segment_stopped": "segment no longer witnessed after an equivocation",
}
UNKNOWN_KIND = "unknown job kind"


def is_hex64(v) -> bool:
    return isinstance(v, str) and HEX64.fullmatch(v) is not None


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


class RangeRefused(ValueError):
    """A witness job whose segment, range or ref is not what rules 2 and 8 fix."""


class StatementRefused(ValueError):
    """A witness job whose signed statement does not verify or does not match the job. cls is a REFUSAL key."""

    def __init__(self, cls: str, detail: str):
        super().__init__(detail)
        self.cls = cls


def check_blocks(blocks) -> list:
    """Each block must be [id, prev_hash, audit_hash]: an integer id that fits 8 bytes, and two lowercase 64-hex
    strings (spec: encoding). prev_hash may be "GENESIS" in block 1 only, the chain's first block (1.4 gap b: without
    this check two different payloads could share one payload_digest). Returns the blocks as tuples, or raises
    Malformed."""
    if not isinstance(blocks, list):
        raise Malformed("blocks is not a list")
    out = []
    for n, b in enumerate(blocks):
        if not (isinstance(b, list) and len(b) == 3):
            raise Malformed(f"block {n} is not [id, prev_hash, audit_hash]")
        bid, prev, audit = b
        if isinstance(bid, bool) or not isinstance(bid, int) or not 0 <= bid <= MAX_ID:
            raise Malformed(f"block {n}: id is not an integer from 0 to 2^64-1")
        if not (is_hex64(prev) or (prev == GENESIS and bid == 1)):
            raise Malformed(f"block {n}: prev_hash is not 64 lowercase hex characters (GENESIS only in block 1)")
        if not is_hex64(audit):
            raise Malformed(f"block {n}: audit_hash is not 64 lowercase hex characters")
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
    True when prev_audit_hash is null, which witness() lets through only for segment 0. With no blocks there is no
    first link, so it holds only when prev_audit_hash is null."""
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
    if p is None or is_hex64(p):
        return p
    raise Malformed("prev_audit_hash is neither null nor 64 lowercase hex characters")


def witness(payload: dict, full_size: int | None = SEGMENT_SIZE) -> dict:
    """The answer to a witness job, without remembered_root (which needs the store). edge_ok is checked against
    prev_audit_hash when the job carries one. When it is null or missing, edge_ok is true for segment 0 (rule 1: no
    previous block) and not sent at all for any other segment (1.4, rule 26: unknown is never ok)."""
    if not isinstance(payload, dict):
        raise Malformed("payload is not an object")
    seg = payload.get("segment")
    if isinstance(seg, bool) or not isinstance(seg, (int, str)):
        raise Malformed("segment is not an integer or a string")
    blocks = check_blocks(payload.get("blocks"))
    out = {"root": segment_root(blocks), "links_ok": links_ok(blocks),
           "ids_ok": ids_ok(blocks, payload.get("first_block"), payload.get("last_block"), full_size)}
    prev = check_prev_audit_hash(payload)
    if prev is not None:
        out["edge_ok"] = edge_ok(blocks, prev)
    elif seg == 0 and not isinstance(seg, bool):
        out["edge_ok"] = True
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
            notes.append(f"prev_audit_hash is null on segment {seg}, which is not segment 0; edge_ok is not claimed (rule 26)")
    return notes


def check_job_types(job: dict):
    """1.4, rule 4: the job_id, payload.segment, first_block and last_block are integers. Raises Malformed."""
    jid = job.get("job_id")
    if isinstance(jid, bool) or not isinstance(jid, int) or jid < 0:
        raise Malformed("job_id is not a non-negative integer")
    p = job.get("payload")
    if not isinstance(p, dict):
        raise Malformed("payload is not an object")
    seg = p.get("segment")
    if isinstance(seg, bool) or not isinstance(seg, int) or seg < 0:
        raise Malformed("payload.segment is not a non-negative integer")
    for k in ("first_block", "last_block"):
        if isinstance(p.get(k), bool) or not isinstance(p.get(k), int):
            raise Malformed(f"payload.{k} is not an integer")


def check_job_range(job: dict):
    """1.4, rules 2 and 8, after check_job_types: ref is payload.segment as text, and the payload is exactly 256 blocks
    from segment x 256 + 1 (first_block, last_block and the count). Segment 0 has no prev_audit_hash. Raises
    RangeRefused; nothing falls back."""
    p = job["payload"]
    seg = p["segment"]
    ref = job.get("ref")
    if not isinstance(ref, str) or ref != str(seg):
        raise RangeRefused(f"ref {str(ref)[:40]!r} is not payload.segment {seg} as text")
    first = seg * SEGMENT_SIZE + 1
    if (p["first_block"], p["last_block"]) != (first, first + SEGMENT_SIZE - 1):
        raise RangeRefused(f"range {p['first_block']}..{p['last_block']} is not {first}..{first + SEGMENT_SIZE - 1}")
    if not isinstance(p.get("blocks"), list) or len(p["blocks"]) != SEGMENT_SIZE:
        raise RangeRefused(f"the payload does not hold exactly {SEGMENT_SIZE} blocks")
    if seg == 0 and p.get("prev_audit_hash") is not None:
        raise RangeRefused("segment 0 carries a prev_audit_hash")


# ---------------------------------------------------------------- signed statements (rule 22, GET /x/airdata/key) ----------------
def payload_digest(blocks) -> str:
    """Rule 22: SHA-256 over one UTF-8 line per block, '<id> <prev_hash> <audit_hash>\\n', in order. The blocks must
    already have passed check_blocks, so every field is an integer or a fixed-form hash and the lines cannot run into
    each other."""
    return hashlib.sha256("".join(f"{b[0]} {b[1]} {b[2]}\n" for b in blocks).encode("utf-8")).hexdigest()


def build_statement(job_id: int, payload: dict, issued: str, anchor: str) -> str:
    """key.statement_format, filled in from the job: every line but issued and anchor comes from what was served.
    A null or missing prev_audit_hash is '-'."""
    prev = payload.get("prev_audit_hash")
    return "".join(f"{x}\n" for x in (STATEMENT_HEADER, job_id, payload["segment"], payload["first_block"],
                                       payload["last_block"], payload_digest(check_blocks(payload["blocks"])),
                                       prev if prev is not None else "-", issued, anchor))


def statement_fields(text) -> dict:
    """The nine lines of a statement, each checked for form, or raises StatementRefused (statement_mismatch). The
    anchor's form is not published, so any non-empty line without control characters is taken."""
    if not isinstance(text, str) or len(text) > 4096 or not text.endswith("\n"):
        raise StatementRefused("statement_mismatch", "statement is not a string ending in a newline")
    lines = text[:-1].split("\n")
    if len(lines) != 9 or lines[0] != STATEMENT_HEADER:
        raise StatementRefused("statement_mismatch", "statement is not nine lines starting airdata-job/1")
    names = ("job_id", "segment", "first_block", "last_block", "payload_digest", "prev_audit_hash", "issued", "anchor")
    f = dict(zip(names, lines[1:]))
    ok = all(DECIMAL.fullmatch(f[k]) for k in ("job_id", "segment", "first_block", "last_block", "issued"))
    ok = ok and is_hex64(f["payload_digest"]) and (f["prev_audit_hash"] == "-" or is_hex64(f["prev_audit_hash"]))
    ok = ok and f["anchor"] != "" and not any(ord(c) < 0x20 or ord(c) == 0x7f for c in f["anchor"])
    if not ok:
        raise StatementRefused("statement_mismatch", "a statement line is not in its published form")
    return f


def verify_statement_signature(text, signature, key_hex: str) -> bool:
    """Ed25519 over the UTF-8 bytes of statement (GET /x/airdata/key: verify). The signature must be 128 lowercase
    hex. False on anything else, and False if no Ed25519 implementation is available (unknown is never ok)."""
    if not (isinstance(text, str) and isinstance(signature, str) and SIG128.fullmatch(signature) and is_hex64(key_hex)):
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(bytes.fromhex(signature), text.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def check_statement(job: dict, key_hex: str) -> dict:
    """Rule 22 and 1.4 gap a: the signature verifies, and the statement is byte for byte the one rebuilt from this
    job and payload (taking only issued and anchor from the statement). Returns its fields, or raises
    StatementRefused with the class bad_signature or statement_mismatch."""
    text, sig = job.get("statement"), job.get("signature")
    if not verify_statement_signature(text, sig, key_hex):
        raise StatementRefused("bad_signature", "missing statement or signature, or the signature does not verify")
    f = statement_fields(text)
    if build_statement(job["job_id"], job["payload"], f["issued"], f["anchor"]) != text:
        raise StatementRefused("statement_mismatch", "the signed statement is not the one rebuilt from this job")
    return f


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


class StoreUnreadable(RuntimeError):
    """A store file that exists but cannot be read in full. The node stops rather than answer without its memory."""


class Store:
    """Append-only JSON-lines files in the data directory.

    roots.jsonl      every root this node ever computed, one line per job, with whether it was returned and, from 1.4,
                     the service's signed statement for that job; rewritten atomically on every append
    statements.jsonl every validly signed statement this node accepted as matching its job, also when the job was
                     then refused for an equivocation; rewritten atomically on every append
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

    def append_atomic(self, name: str, rec: dict):
        """Append one line by writing the whole file anew beside it and renaming it into place, so the file is always
        either the old one or the old one plus the complete new line. An unreadable file is never extended."""
        self.read(name)
        p = self.path(name)
        try:
            with open(p, "rb") as f:
                old = f.read()
        except FileNotFoundError:
            old = b""
        if old and not old.endswith(b"\n"):
            old += b"\n"
        line = (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        tmp = os.path.join(self.dir, f".{name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(old + line)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        dfd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def read(self, name: str) -> list:
        """Every line as a JSON object. A missing file is empty; a file with any line that is not a JSON object (a
        torn write, a hand edit, bad UTF-8) raises StoreUnreadable."""
        try:
            with open(self.path(name), encoding="utf-8") as f:
                out = [json.loads(line) for line in f if line.strip()]
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as e:
            raise StoreUnreadable(f"{name} is unreadable ({type(e).__name__})") from e
        if not all(isinstance(r, dict) for r in out):
            raise StoreUnreadable(f"{name} holds a line that is not a JSON object")
        return out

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


def record_witness(store: Store, payload: dict, answer: dict, *, returned: bool, job_id=None, mode="run",
                   signed: dict | None = None) -> dict:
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
    if signed is not None:
        rec.update(signed)              # 1.4: the service's statement and signature are kept with each root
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
    store.append_atomic("roots.jsonl", rec)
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
    """Rule 14: wait wait_seconds between calls, clamped to 1..3600 s (1.4); a missing or unusable value keeps the
    previous wait. Returns (wait, warning or None): the warning says when waiting as told would leave the node's own
    window, in which case the node still waits as told."""
    wait = float(wait_seconds) if _positive(wait_seconds) else previous
    wait = min(MAX_WAIT_SECONDS, max(MIN_WAIT_SECONDS, wait))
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


def stopped_segments(store: Store) -> set:
    """Segments this node no longer witnesses: those with an equivocation evidence record."""
    return {e.get("segment") for e in store.read("evidence.jsonl") if e.get("type") == "equivocation"}


def keep_statement(store: Store, job: dict, f: dict, key_hex: str, blocks_sha256: str) -> dict:
    """Append a validly signed, matching statement to statements.jsonl and return the record."""
    p = job["payload"]
    rec = {"type": "statement", "job_id": job["job_id"], "segment": p["segment"], "first_block": p["first_block"],
           "last_block": p["last_block"], "payload_digest": f["payload_digest"], "prev_audit_hash": f["prev_audit_hash"],
           "issued": f["issued"], "anchor": f["anchor"], "statement": job["statement"], "signature": job["signature"],
           "service_key": key_hex, "blocks_sha256": blocks_sha256, "received_at": now_iso()}
    store.append_atomic("statements.jsonl", rec)
    return rec


def find_equivocation(store: Store, rec: dict):
    """The earliest kept statement for the same segment, under the same key, that verifies and names another payload
    digest, or None. Each earlier statement is verified again here rather than trusted from the file."""
    for old in store.read("statements.jsonl"):
        if (old.get("segment") == rec["segment"] and old.get("service_key") == rec["service_key"]
                and old.get("payload_digest") != rec["payload_digest"]
                and verify_statement_signature(old.get("statement"), old.get("signature"), rec["service_key"])):
            try:
                if statement_fields(old["statement"])["payload_digest"] == old.get("payload_digest"):
                    return old
            except StatementRefused:
                continue
    return None


def _statement_view(r: dict) -> dict:
    return {k: r.get(k) for k in ("job_id", "segment", "payload_digest", "statement", "signature", "received_at")}


def _refusal(cls: str, e: Exception | None = None) -> str:
    """The reason sent to the service: a fixed text, and for an exception only its type name (1.4)."""
    return REFUSAL[cls] + (f" ({type(e).__name__})" if e is not None else "")


def handle_job(store: Store, job, key, witness_only: bool = True, echo_ok: bool = True,
               service_key: str = SERVICE_PUBLIC_KEY):
    """Returns (job_id, result or None, ms, note, refusal reason or None). Never runs anything from the job.

    A file job and a job of an unknown kind are refused (rule 20: witness-only is enforced here, whatever the service
    sends). A witness job is answered only if, in this order: its blocks and hashes are well formed (rule 4, 1.4 gaps
    b and c); its segment, range and ref are exactly as rules 2 and 8 fix them; its statement's Ed25519 signature
    verifies with service_key (1.4 gap a); the statement is exactly the one rebuilt from the job; its segment has not
    been stopped; and no kept statement for the same segment names another payload digest. The details of every
    refusal go to the local evidence file; only a fixed reason is sent."""
    if not isinstance(job, dict):
        return None, None, 0, "no job", None
    job_id, kind = job.get("job_id"), job.get("kind")
    if kind == "file":
        reason = refuse_file_job(job, True, echo_ok)
        return job_id, None, 0, "refused: " + reason, reason
    if kind != "witness":
        return job_id, None, 0, "refused: " + UNKNOWN_KIND, UNKNOWN_KIND
    t0 = time.monotonic()
    payload = job.get("payload")
    try:
        check_job_types(job)
        answer = witness(payload)
        check_job_range(job)
    except (Malformed, RangeRefused) as e:
        cls = "malformed" if isinstance(e, Malformed) else "range"
        store.append("evidence.jsonl", {"type": "malformed_job" if cls == "malformed" else "range_refused",
                                        "job_id": job_id, "observed_at": now_iso(), "reason": str(e),
                                        "statement": job.get("statement"), "signature": job.get("signature")})
        reason = _refusal(cls, e)
        return job_id, None, 0, "refused: " + reason, reason
    blocks = check_blocks(payload["blocks"])
    try:
        f = check_statement(job, service_key)
    except StatementRefused as e:
        ev = {"type": "statement_refused" if e.cls == "bad_signature" else "statement_mismatch", "job_id": job_id,
              "segment": payload["segment"], "observed_at": now_iso(), "reason": str(e),
              "statement": job.get("statement"), "signature": job.get("signature"), "service_key": service_key,
              "signature_valid": verify_statement_signature(job.get("statement"), job.get("signature"), service_key),
              "payload_digest_served": payload_digest(blocks), "blocks_sha256": store.save_segment(blocks)}
        try:
            ev["statement_fields"] = statement_fields(job.get("statement"))
        except StatementRefused:
            ev["statement_fields"] = None
        store.append("evidence.jsonl", ev)
        reason = _refusal(e.cls)
        return job_id, None, 0, "refused: " + reason, reason
    rec = keep_statement(store, job, f, service_key, store.save_segment(blocks))
    seg = payload["segment"]
    if seg in stopped_segments(store):
        reason = _refusal("segment_stopped")
        return job_id, None, 0, "refused: " + reason, reason
    old = find_equivocation(store, rec)
    if old is not None:
        store.append("evidence.jsonl", {
            "type": "equivocation", "segment": seg, "observed_at": now_iso(), "service_key": service_key,
            "statements": [_statement_view(old), _statement_view(rec)],
            "note": "Two statements for one segment, both signed with the service key, with different payload digests: "
                    "the service served two histories for this segment (rule 22). Each statement and signature can be "
                    "checked by anyone with the key; this node no longer witnesses the segment."})
        reason = _refusal("equivocation")
        return job_id, None, 0, "EQUIVOCATION, evidence written; refused: " + reason, reason
    signed = {"statement": job["statement"], "signature": job["signature"], "service_key": service_key}
    seen = record_witness(store, payload, answer, returned=True, job_id=job_id, mode="run", signed=signed)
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
    """Take and answer jobs until --max-jobs or Ctrl-C. Stops (exit 5) on an unreadable store file, before any
    network call when that is so at the start, and needs the cryptography package to verify statements (exit 2)."""
    if not have_crypto():
        print("the cryptography package is not installed: this node cannot verify the service's signed statements, "
              "so it does not take jobs", file=sys.stderr)
        return 2
    store = Store(args.data_dir)
    try:
        for name in ("roots.jsonl", "statements.jsonl", "evidence.jsonl"):
            store.read(name)
        return _run_loop(args, key, store)
    except StoreUnreadable as e:
        print(f"{now_iso()} stopping: {e}; nothing more is sent until it is fixed by hand", file=sys.stderr)
        return 5


def _run_loop(args, key, store: Store) -> int:
    ident = load_identity(args.data_dir)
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


# ---------------------------------------------------------------- offline audit of the stored record ----------------
def verify_statements(data_dir: str, key_hex: str = SERVICE_PUBLIC_KEY) -> dict:
    """Re-check, from the data directory alone, every kept statement and every root that carries one: the signature
    verifies with key_hex; the statement is well formed; the stored blocks (segments/<blocks_sha256>.json) hash to
    their file name, give the statement's payload digest, and for a root give that root and the statement's range.
    Also lists every equivocation found among the valid statements and re-verifies each equivocation evidence record.
    Roots from before 1.4 carry no statement; they are counted, not failed. Needs no network and no node state."""
    store = Store(data_dir)
    problems, valid = [], []
    out = {"data_dir": os.path.abspath(data_dir), "service_key": key_hex, "statements": {"checked": 0, "valid": 0},
           "roots": {"checked": 0, "with_statement": 0, "without_statement": 0}, "equivocations": [], "problems": problems}
    try:
        statements, roots, evidence = (store.read(n) for n in ("statements.jsonl", "roots.jsonl", "evidence.jsonl"))
    except StoreUnreadable as e:
        problems.append(str(e))
        out["ok"] = False
        return out

    def blocks_of(rec, where):
        d = rec.get("blocks_sha256")
        b = store.load_segment(d) if isinstance(d, str) and is_hex64(d) else None
        if b is None:
            problems.append(f"{where}: the blocks it names are not in segments/")
            return None
        try:
            b = check_blocks([list(x) for x in b])
        except Malformed:
            problems.append(f"{where}: the stored blocks are malformed")
            return None
        if blocks_digest(b) != d:
            problems.append(f"{where}: segments/{d}.json does not hash to its name")
            return None
        return b

    def check_signed(rec, where):
        if not verify_statement_signature(rec.get("statement"), rec.get("signature"), key_hex):
            problems.append(f"{where}: the signature does not verify with {key_hex}")
            return None
        try:
            f = statement_fields(rec["statement"])
        except StatementRefused:
            problems.append(f"{where}: the statement is not in its published form")
            return None
        b = blocks_of(rec, where)
        if b is None:
            return None
        if payload_digest(b) != f["payload_digest"]:
            problems.append(f"{where}: the stored blocks do not give the statement's payload digest")
            return None
        named = (int(f["segment"]), int(f["first_block"]), int(f["last_block"]))
        if named != (rec.get("segment"), rec.get("first_block"), rec.get("last_block")):
            problems.append(f"{where}: the record's segment or range differs from its statement's")
            return None
        return f, b

    for n, rec in enumerate(statements, 1):
        out["statements"]["checked"] += 1
        got = check_signed(rec, f"statements.jsonl line {n} (job {rec.get('job_id')})")
        if got is None:
            continue
        f, _ = got
        if str(rec.get("job_id")) != f["job_id"] or rec.get("payload_digest") != f["payload_digest"]:
            problems.append(f"statements.jsonl line {n}: the record's job_id or payload_digest differs from its statement's")
            continue
        out["statements"]["valid"] += 1
        valid.append(rec)
    for n, rec in enumerate(roots, 1):
        out["roots"]["checked"] += 1
        if "statement" not in rec:
            out["roots"]["without_statement"] += 1
            continue
        out["roots"]["with_statement"] += 1
        where = f"roots.jsonl line {n} (segment {rec.get('segment')}, job {rec.get('job_id')})"
        got = check_signed(rec, where)
        if got is None:
            continue
        f, b = got
        if str(rec.get("job_id")) != f["job_id"]:
            problems.append(f"{where}: the root's job_id differs from its statement's")
        if segment_root(b) != rec.get("root"):
            problems.append(f"{where}: the stored blocks do not give the recorded root")
    by_seg = {}
    for rec in valid:
        by_seg.setdefault(rec["segment"], {}).setdefault(rec["payload_digest"], rec)
    for seg, digests in sorted(by_seg.items(), key=lambda x: repr(x[0])):
        if len(digests) > 1:
            out["equivocations"].append({"segment": seg, "payload_digests": sorted(digests),
                                         "statements": [_statement_view(r) for r in digests.values()]})
    for n, ev in enumerate(evidence, 1):
        if ev.get("type") != "equivocation":
            continue
        sts = ev.get("statements") if isinstance(ev.get("statements"), list) else []
        digs = set()
        for s_ in sts:
            ok = verify_statement_signature(s_.get("statement"), s_.get("signature"), key_hex)
            try:
                f = statement_fields(s_.get("statement")) if ok else None
            except StatementRefused:
                f = None
            if f is None or f["segment"] != str(ev.get("segment")):
                problems.append(f"evidence.jsonl line {n}: an equivocation statement does not verify for segment {ev.get('segment')}")
            else:
                digs.add(f["payload_digest"])
        if len(sts) != 2 or len(digs) != 2:
            problems.append(f"evidence.jsonl line {n}: the equivocation record does not hold two different signed digests")
    out["ok"] = not problems
    return out


def do_verify_statements(args) -> int:
    if not have_crypto():
        print("the cryptography package is needed to verify Ed25519 signatures", file=sys.stderr)
        return 2
    if not is_hex64(args.service_key):
        print("--service-key must be 64 lowercase hex characters", file=sys.stderr)
        return 2
    r = verify_statements(args.data_dir, args.service_key)
    print(json.dumps(r, indent=1))
    return 0 if r["ok"] else 4


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Independent AIRDATA witness node (sebbi.pro), protocol airdata/1.4. "
                                             "Needs the cryptography package to take jobs.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", metavar="SEGMENT.json", help="compute from a local segment file; no network")
    mode.add_argument("--check-audit", metavar="BLOCK.json", help="recompute audit_hash from block contents (rule 21); no network")
    mode.add_argument("--join", action="store_true", help="join the network as a witness-only node")
    mode.add_argument("--run", action="store_true", help="take and answer witness jobs")
    mode.add_argument("--leave", action="store_true", help="leave the network; this ends the node's identity for good")
    mode.add_argument("--verify-statements", action="store_true",
                      help="re-check every stored statement and root from the data directory; no network")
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
    ap.add_argument("--service-key", default=SERVICE_PUBLIC_KEY, metavar="HEX",
                    help="the service's Ed25519 public key for --verify-statements (default: the pinned key)")
    ap.add_argument("--publish-key", action="store_true",
                    help="send this node's Ed25519 public key as witness_key in the first work call (rule 32); "
                         "only the public key leaves the machine")
    args = ap.parse_args(argv)
    if args.check_audit:
        return do_check_audit(args)
    if args.verify_statements:
        return do_verify_statements(args)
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
