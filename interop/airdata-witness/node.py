#!/usr/bin/env python3
"""An independent AIRDATA witness node, written from the published AIRDATA spec (spec-snapshot.json) alone.

AIRDATA is Justin Dobson's witness network at sebbi.pro. A witness node is handed segments of the sebbi.pro chain,
256 blocks as [id, prev_hash, audit_hash], and answers with the segment's RFC 6962 Merkle root, whether the blocks
link up (links_ok), whether the ids run unbroken (ids_ok), and the first root it ever returned for the same segment
(remembered_root). This node was written without reading the published node (https://sebbi.pro/airdata/node.py),
so that the two can be compared.

Standard library only. Signing witnessed roots as AMEP `witnessing` records needs the `cryptography` package and is
skipped if it is missing.

    python3 -I node.py --dry-run SEGMENT.json [--data-dir DIR] [--sign]   compute locally, no network
    python3 -I node.py --join [--name N] [--region R] [--per-min K]       join as a witness-only node (network)
    python3 -I node.py --run [--max-jobs N] [--sign]                      take and answer witness jobs (network)
    python3 -I node.py --leave                                            leave the network (network)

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

VERSION = "0.1.0"
SPEC_VERSION = "1.2.0"           # the version of the AIRDATA spec this node was written against
ORIGIN = "https://sebbi.pro"
HOST = "sebbi.pro"
ENDPOINTS = {"join": "/x/airdata/join", "work": "/x/airdata/work", "leave": "/x/airdata/leave"}
JOB_TTL_SECONDS = 300            # spec: job_ttl_seconds
FILE_SIZE_CAP = 50 * 1000 * 1000 # spec: "the published node refuses more than 50 MB"; this node fetches no files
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
    """Every block's prev_hash equals the previous block's audit_hash. The first block's prev_hash points into the
    segment before, which the job doesn't carry, so it is not checked here (see cross_segment_link)."""
    return all(blocks[i][1] == blocks[i - 1][2] for i in range(1, len(blocks)))


def ids_ok(blocks: list, first_block, last_block) -> bool:
    """The ids run unbroken from first_block to last_block: exactly first_block, first_block+1, ..., last_block."""
    for v in (first_block, last_block):
        if isinstance(v, bool) or not isinstance(v, int):
            return False
    return [b[0] for b in blocks] == list(range(first_block, last_block + 1))


def witness(payload: dict) -> dict:
    """The answer to a witness job, without remembered_root (which needs the store)."""
    if not isinstance(payload, dict):
        raise Malformed("payload is not an object")
    seg = payload.get("segment")
    if isinstance(seg, bool) or not isinstance(seg, (int, str)):
        raise Malformed("segment is not an integer or a string")
    blocks = check_blocks(payload.get("blocks"))
    return {"root": segment_root(blocks), "links_ok": links_ok(blocks),
            "ids_ok": ids_ok(blocks, payload.get("first_block"), payload.get("last_block")), "blocks": len(blocks)}


# ---------------------------------------------------------------- file jobs (spec: jobs.file) ----------------
def file_url_allowed(url) -> str | None:
    """The absolute https://sebbi.pro URL a file job's payload.url names, or None if it names anything else.

    The spec says payload.url "is a path on https://sebbi.pro" and to fetch "https://sebbi.pro + path". This accepts a
    path that starts with one "/", or an absolute URL whose scheme is https and whose host is exactly sebbi.pro with no
    port and no user info. Anything that could change the host once joined (a second "/", "@", a backslash, a
    control character or a "." / ".." segment) is refused."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        return None
    if any(c in url for c in "\\@") or any(ord(c) < 0x21 or ord(c) == 0x7f for c in url):
        return None
    if url.startswith("/"):
        path = url
    else:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.netloc != HOST:
            return None
        path = u.path + (("?" + u.query) if u.query else "")
        if u.fragment or not path.startswith("/"):
            return None
    if path.startswith("//"):
        return None
    segs = urllib.parse.unquote(path.split("?", 1)[0]).split("/")
    if any(s in (".", "..") for s in segs):
        return None
    full = ORIGIN + path
    u = urllib.parse.urlsplit(full)
    return full if (u.scheme, u.netloc) == ("https", HOST) else None


def refuse_file_job(job: dict, witness_only: bool = True) -> str:
    """This node never fetches files. In witness-only mode no file job should arrive; one that does is refused,
    and the reason says whether its address would have been allowed at all."""
    url = (job.get("payload") or {}).get("url") if isinstance(job.get("payload"), dict) else None
    where = "an allowed sebbi.pro path" if file_url_allowed(url) else "not a path on https://sebbi.pro"
    mode = "witness-only node" if witness_only else "node that fetches no files"
    return f"file job refused: {mode} ({where})"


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
           "root": answer["root"], "links_ok": answer["links_ok"], "ids_ok": answer["ids_ok"], "blocks": answer["blocks"],
           "blocks_sha256": d, "job_id": job_id, "returned": returned, "mode": mode, "computed_at": now_iso(),
           "first_prev_hash": blocks[0][1] if blocks else None, "last_audit_hash": blocks[-1][2] if blocks else None}
    rec["cross_segment_link"] = cross_segment_link(store, rec)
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


def post(endpoint: str, body: dict, timeout: float = 30.0) -> dict:
    """POST JSON to one of the documented endpoints on https://sebbi.pro and return the JSON answer."""
    if endpoint not in ENDPOINTS:
        raise ValueError(f"not a documented endpoint: {endpoint}")
    url = ORIGIN + ENDPOINTS[endpoint]
    u = urllib.parse.urlsplit(url)
    assert (u.scheme, u.netloc) == ("https", HOST)
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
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
    if resp.get("witness_only") is False:
        print("warning: the service did not confirm witness_only; file jobs will still be refused", file=sys.stderr)
    save_identity(args.data_dir, {**resp, "joined_at": now_iso(), "request": req})
    shown = {k: v for k, v in resp.items() if k != "node_token"}
    print(json.dumps({**shown, "node_token": "(saved to identity.json, mode 0600)"}, indent=1))
    return 0


def do_leave(args) -> int:
    ident = load_identity(args.data_dir)
    print(json.dumps(post("leave", {"node_id": ident["node_id"], "node_token": ident["node_token"]}), indent=1))
    return 0


def handle_job(store: Store, job, key, witness_only: bool = True):
    """Returns (job_id, result or None, ms, note). Never runs anything from the job."""
    if not isinstance(job, dict):
        return None, None, 0, "no job"
    job_id, kind = job.get("job_id"), job.get("kind")
    if kind == "file":
        return job_id, None, 0, refuse_file_job(job, witness_only)
    if kind != "witness":
        return job_id, None, 0, f"unknown job kind refused: {kind!r}"
    t0 = time.monotonic()
    try:
        payload = job.get("payload")
        answer = witness(payload)
    except Malformed as e:
        store.append("evidence.jsonl", {"type": "malformed_job", "job_id": job_id, "observed_at": now_iso(), "reason": str(e)})
        return job_id, None, 0, f"malformed witness job refused: {e}"
    seen = record_witness(store, payload, answer, returned=True, job_id=job_id, mode="run")
    result = {**answer, "remembered_root": seen["remembered_root"]}
    if key is not None:
        cp = segment_checkpoint(payload["segment"], payload.get("first_block"), payload.get("last_block"), answer["blocks"], answer["root"])
        store.append("witnessings.jsonl", {"checkpoint": cp, "witnessing": key.witnessing(cp, now_iso()), "job_id": job_id})
    ms = int(round((time.monotonic() - t0) * 1000))
    note = "ROOT CHANGED, evidence written" if seen["changed"] else "ok"
    if job.get("probation"):
        note += " (probation: this answer does not count as a confirmation)"
    return job_id, result, ms, note


def note_feedback(store: Store, last, answered: dict):
    """Keep the service's verdict on the last answer; a different expected root is evidence too."""
    if not isinstance(last, dict):
        return
    rec = {"type": "feedback", "received_at": now_iso(), **{k: last.get(k) for k in ("accepted", "verified", "expected", "confirmations")},
           "job_id": answered.get("job_id"), "segment": answered.get("segment"), "our_root": answered.get("root")}
    store.append("feedback.jsonl", rec)
    exp = last.get("expected")
    if isinstance(exp, str) and answered.get("root") and exp != answered["root"]:
        store.append("evidence.jsonl", {**rec, "type": "service_expected_other_root"})


def do_run(args, key) -> int:
    ident = load_identity(args.data_dir)
    store = Store(args.data_dir)
    creds = {"node_id": ident["node_id"], "node_token": ident["node_token"]}
    pending = None          # (job_id, result, ms) to hand in on the next call
    answered = {}
    wait = float(ident.get("gap_seconds") or 60.0 / max(1, int(ident.get("per_min") or 6)))
    done = 0
    if args.max_jobs is not None and args.max_jobs <= 0:
        return 0
    while True:
        body = dict(creds)
        if pending is not None:
            body.update({"job_id": pending[0], "ms": pending[1]["ms"], "result": pending[1]["result"]})
        try:
            resp = post("work", body)
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"{now_iso()} work call failed: {e}", file=sys.stderr)
            time.sleep(max(wait, 10.0))
            continue
        if pending is not None:
            note_feedback(store, resp.get("last"), answered)
            print(f"{now_iso()} last: {json.dumps(resp.get('last'))}")
            pending = None
            if args.max_jobs is not None and done >= args.max_jobs:
                print("max jobs reached; the job just handed out will expire unanswered")
                return 0
        gate = resp.get("gate") if isinstance(resp.get("gate"), dict) else {}
        try:
            wait = max(MIN_WAIT_SECONDS, float(resp.get("wait_seconds", wait)))
        except (TypeError, ValueError):
            pass
        job = resp.get("job")
        job_id, result, ms, note = handle_job(store, job, key)
        print(f"{now_iso()} gate={gate.get('decision')} trust={resp.get('trust')} job={job_id} {note}")
        if result is not None:
            done += 1
            pending = (job_id, {"result": result, "ms": ms})
            answered = {"job_id": job_id, "segment": job["payload"]["segment"], "root": result["root"]}
        time.sleep(wait)


# ---------------------------------------------------------------- dry run ----------------
def load_segment_file(path: str) -> dict:
    """A segment file is a witness job's payload, a whole job, or a work response that holds a job."""
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    if isinstance(d, dict) and isinstance(d.get("job"), dict):
        d = d["job"]
    if isinstance(d, dict) and isinstance(d.get("payload"), dict):
        d = d["payload"]
    return d


def do_dry_run(args, key) -> int:
    payload = load_segment_file(args.dry_run)
    store = Store(args.data_dir)
    try:
        answer = witness(payload)
    except Malformed as e:
        print(f"malformed segment: {e}", file=sys.stderr)
        return 1
    seen = record_witness(store, payload, answer, returned=False, mode="dry-run")
    out = {"result": {**answer, "remembered_root": seen["remembered_root"]},
           "root_changed_since_an_earlier_computation": seen["changed"],
           "cross_segment_link": seen["record"]["cross_segment_link"], "data_dir": os.path.abspath(args.data_dir)}
    if key is not None:
        cp = segment_checkpoint(payload["segment"], payload.get("first_block"), payload.get("last_block"), answer["blocks"], answer["root"])
        w = key.witnessing(cp, now_iso())
        store.append("witnessings.jsonl", {"checkpoint": cp, "witnessing": w, "job_id": None})
        out.update({"checkpoint": cp, "witnessing": w, "witness_key": key.public(),
                    "witnessing_verifies": verify_witnessing(w, key.public()["x"])})
    print(json.dumps(out, indent=1))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Independent AIRDATA witness node (sebbi.pro), standard library only.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", metavar="SEGMENT.json", help="compute from a local segment file; no network")
    mode.add_argument("--join", action="store_true", help="join the network as a witness-only node")
    mode.add_argument("--run", action="store_true", help="take and answer witness jobs")
    mode.add_argument("--leave", action="store_true", help="leave the network")
    ap.add_argument("--max-jobs", type=int, default=None, metavar="N", help="stop after answering N jobs")
    ap.add_argument("--witness-only", action="store_true", default=True,
                    help="join as witness-only and refuse every file job (the default, and the only mode)")
    ap.add_argument("--data-dir", default=os.path.join(os.path.expanduser("~"), ".airdata-witness"))
    ap.add_argument("--name", default="amep-independent-witness")
    ap.add_argument("--region", default="")
    ap.add_argument("--per-min", type=int, default=6)
    ap.add_argument("--sign", action="store_true", help="sign each witnessed root as an AMEP witnessing record")
    ap.add_argument("--kid", default="airdata-witness")
    args = ap.parse_args(argv)
    os.makedirs(args.data_dir, mode=0o700, exist_ok=True)
    key = None
    if args.sign:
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
