# An independent AIRDATA witness node

AIRDATA is Justin Dobson's witness network at [sebbi.pro](https://sebbi.pro/airdata). Nodes are handed segments of the sebbi.pro chain and answer with the segment's Merkle root and two consistency checks, and a node also says which root it gave the first time it saw the same segment, so a later rewrite of the chain shows up as a disagreement with the node's own memory. The service counts a segment as confirmed once two nodes that are not on probation return its root.

This folder holds a second witness node, `node.py`, written from the published spec alone. Its author did not fetch, read or look at the published node (`https://sebbi.pro/airdata/node.py`) at any point. The point is the same as for AMEP's own reference verifiers: two implementations written apart from one text find the places where the text can be read two ways, and one implementation can't. The list of those places below is the main result, and it goes back to sebbi.pro.

Thanks to Justin Dobson for AIRDATA, for publishing the spec as data, and for answering questions about it by email.

## What it was written from

- `spec-snapshot.json`: a byte-for-byte copy of `https://sebbi.pro/x/airdata/spec` (AIRDATA spec version 1.2.0), fetched on 20 December 2026 at 17:57:22 UTC with a plain HTTPS GET. SHA-256 of the file: `ef6c65b2a3a60a2cdfe1b8bd86d5ce8ca1f02fe0583735f2911b8263382cfcb0`.
- An email from Justin Dobson of the same day, describing the protocol before the spec was updated. Where the two differ, the node follows the spec. The differences are listed below.
- For signing: AMEP's own `witnessing` record (spec/amep-v0.2.md, Section 5.12.11) and proof input (Section 12.2).

## What the node does

For a witness job it checks every block is `[id, prev_hash, audit_hash]` with an integer id and two lowercase 64-character hex hashes, then computes:

- `root`: the RFC 6962 Merkle tree hash over the blocks in order, with leaf = SHA-256(0x00, id as 8 bytes big-endian, audit_hash as 32 bytes) and node = SHA-256(0x01, left, right). It is computed bottom-up; the tests check it against the RFC's recursive definition for 0 to 39, 127, 255, 256, 257 and 300 leaves, and against the published RFC 6962 vectors for 0 to 8 leaves.
- `links_ok`: every block's `prev_hash` equals the previous block's `audit_hash`.
- `ids_ok`: the ids are exactly `first_block, first_block + 1, ..., last_block`.
- `remembered_root`: the first root this node ever returned for this segment, or null.
- `blocks`: the number of blocks.

It keeps everything in an append-only store in the data directory (JSON lines): every root it computed (`roots.jsonl`), the service's verdict on each answer (`feedback.jsonl`), every signed witnessing (`witnessings.jsonl`), and each distinct segment content it has seen, filed by the SHA-256 of its blocks (`segments/`). When a recomputed root differs from any root it computed before for the same segment, it writes a record to `evidence.jsonl` first, naming the earlier roots, whether the block range changed, and which block ids differ. It writes one too when the service says it expected a root other than the one this node gave, and when a job is malformed.

With `--sign` and the `cryptography` package installed, each witnessed root is also signed as an AMEP `witnessing` record: `checkpoint` is the digest of a small description of what was seen (`{"kind": "checkpoint", "log": "sebbi.pro/airdata", "segment", "first_block", "last_block", "size", "root"}`), `t` is the time in RFC 3339 with milliseconds, and the proof is a version 2 Ed25519 proof over AMEP's domain-separated input. That description is not a real log checkpoint, since the witness is not the log, so it carries no `proof` and no `cosignatures` and its digest is the same whichever of those a reader strips. (Section 5.12.11 says the digest is taken without both; the reference verifiers drop only `cosignatures`. That is AMEP's gap, not AIRDATA's, and is tracked separately.) Without `cryptography`, signing is skipped with a notice. The key is made on first use and kept as `witness-key.pem`, mode 0600.

What it will not do:

- It talks only to `https://sebbi.pro`, only on `/x/airdata/join`, `/x/airdata/work` and `/x/airdata/leave`, through no proxy, and it refuses redirects.
- It never executes, imports or evaluates anything it receives. A job is hashed and nothing else.
- It joins as `witness_only: true` and refuses every file job, and any job of an unknown kind. It fetches no files at all. `file_url_allowed` still implements the spec's address rule, so the refusal message can say whether the address would have been allowed, and so the rule is tested.

## Running it

Standard library only; Python 3.9 or later. Signing uses `cryptography` if it is there.

```
python3 -I interop/airdata-witness/test_node.py -v
python3 -I interop/airdata-witness/node.py --dry-run interop/airdata-witness/fixtures/window-76147-76148.json --data-dir /tmp/airdata-dry --sign
```

`--dry-run FILE` computes the answer from a local file (a job's payload, a whole job, or a work response holding a job) and stores it as computed but not returned, so it never becomes a `remembered_root`. No network.

On the live network (not yet run; joining creates an identity on sebbi.pro):

```
python3 -I interop/airdata-witness/node.py --join --name my-node --per-min 6       # saves identity.json, mode 0600
python3 -I interop/airdata-witness/node.py --run --max-jobs 20 --sign
python3 -I interop/airdata-witness/node.py --leave
```

`--data-dir` defaults to `~/.airdata-witness`. `--witness-only` is accepted and is the only mode.

## A check against real chain data

`fixtures/window-76147-76148.json` holds the ids and hashes of chain blocks 76147 and 76148, taken from sebbi.pro's anchored receipt for SCITT entry `0e84311f...` (blocks `floor.blocks[0]` and `chain_block`). It is not a real AIRDATA segment, which has 256 blocks, so its segment is named `window-76147-76148`.

- `links_ok` is true: block 76148's `prev_hash` is `737a4df9...929e65c`, block 76147's `audit_hash`.
- `ids_ok` is true.
- The root of the two blocks is `66af0b994e9b4c042bb69182b37640aa1db5690dd4161d60f1a2dc5554dd4627`. It was also worked out by hand, from the two leaf hashes, and agrees.
- Both blocks' `audit_hash` can be recomputed from the block contents in the receipt, as the receipt describes: SHA-256 of the JSON of `{prev_hash, ts, event, result}` with sorted keys. It matches only with Python's default separators (`", "` and `": "`), not with compact JSON (point 21 below).

## Where the spec was ambiguous, and what this node assumes

These are the places where the node had to guess. Each would be settled by one line in the spec.

1. **The first block's link.** `links_ok` compares each block with the one before. The first block's `prev_hash` points into the segment before, which the job doesn't carry. Assumed: it is not checked, and an empty or one-block segment is `links_ok: true`. The node checks it locally when it has witnessed the block before, and records that, but doesn't report it.
2. **Segments that are not 256 blocks.** The spec says a segment has 256 blocks. Assumed: any count is answered, and `result.blocks` is the count received.
3. **`ids_ok` in odd cases.** Assumed: true only when the ids are exactly the run from `first_block` to `last_block`, in order, with no repeats. Out of order, a duplicate, a missing `first_block` or `last_block`, or `first_block` greater than `last_block` with blocks present, gives false.
4. **Malformed blocks.** The encoding says lowercase hex and integer ids, but not what a node does with anything else (uppercase hex, the wrong length, a boolean or negative id, an id that doesn't fit 8 bytes). Assumed: the node does not answer the job and writes a local record.
5. **How to refuse a job.** The work request has no field for a refusal. Assumed: a refused job (a file job, an unknown kind, a malformed one) gets no result; the next call is a plain `{node_id, node_token}`, and the job expires after 300 s. Does an expired job count against trust? Is there a refusal the service would rather get?
6. **Which root is "returned".** `remembered_root` is "the FIRST root this node ever returned". Assumed: a root counts as returned from the moment the node hands it in, even if that call then fails, and a root computed in a dry run never counts.
7. **"Raised as evidence only if this node really confirmed that root earlier".** Is that a rule the service applies, or one the node must apply, sending `remembered_root` only when its earlier answer was verified? Assumed: the service applies it, and the node always sends the first root it returned. The node keeps the service's verdict on each answer, so it could do either.
8. **What identifies a segment.** A job carries `ref` (a string, `"311"`) and `payload.segment` (an integer, `311`). Assumed: `payload.segment` is the key for `remembered_root`. If the same segment number ever comes with another block range, is it the same segment? Assumed: yes, and the change of range goes into the evidence record.
9. **`ms`.** Assumed: whole milliseconds the node spent computing the answer, not the round trip.
10. **`blocks` in the result.** Not defined in `fields`. Assumed: the number of blocks hashed.
11. **`last`.** Assumed: `expected` is the service's own root for the segment, `verified` means this node's root and `links_ok` matched it, and `accepted` means the answer was taken in time. A different `expected` is written to the node's evidence file.
12. **Probation.** Assumed: a job with `probation: true` is answered the same way; only its weight differs.
13. **The gate.** What does a node do on `CHALLENGE` or `BLOCK`? Is there a job with a `BLOCK`? Assumed: the node answers any job it is handed, and otherwise just waits.
14. **Pacing.** The join response has `gap_seconds`, every work response `wait_seconds`, the join has `per_min`, and the spec has `online_window_seconds: 45`. Assumed: wait `wait_seconds` between calls (at least 1 s), starting from `gap_seconds`. Does a node that waits longer than 45 s, because it was told to, count as offline?
15. **Stopping.** Every result handed in takes the next job, so a node that stops always leaves one job to expire. Is there a way to hand in a last result without taking a job? And does `leave` end the node's identity for good, or only its session? The node never calls `leave` unless asked with `--leave`.
16. **The token.** It is "shown once". There is no rotation or recovery. Assumed: the node keeps it in `identity.json` with mode 0600 and never prints it.
17. **File addresses.** `payload.url` "is a path on https://sebbi.pro". Is it a path (`/a/b`) or a whole URL? Assumed: either, as long as an absolute URL is `https`, host exactly `sebbi.pro`, no port and no user info. Refused: a second leading slash, `@`, a backslash, control characters, and `.` or `..` segments, also percent-encoded. A query string is allowed. Is the 50 MB cap a rule, or only what the published node does?
18. **Versions.** No request or response carries a protocol version, and the spec moved from the emailed version to 1.2.0 in a day. How does a node know it is out of date?
19. **What the root covers.** The leaf binds the id and `audit_hash` only, not `prev_hash`; `links_ok` is the only check on `prev_hash`. A job also doesn't carry block contents, so a witness can't check that an `audit_hash` matches its block. This is not a misreading, but it decides what a confirmation means: a segment that the service rewrote consistently, with new audit hashes, before any node first saw it would still be confirmed. `remembered_root` catches a change only after a node has seen the segment once. Is that the intended scope?
20. **`witness_only` echo.** The join response repeats `witness_only`. If it comes back false for a node that asked for true, what then? Assumed: the node warns and refuses file jobs anyway.
21. **Recomputing an `audit_hash`.** Not in the witness spec, but in the anchored receipt: "SHA-256 of JSON {prev_hash, ts, event, result} with keys sorted" matches only with Python's default separators, and the float `ts` has to be printed the way Python prints it. A checker in another language needs that spelled out.

## Where the spec differs from the email

The email was written before spec version 1.2.0 went live. The node follows the spec.

1. **Join response.** The email lists `keep_this`; the spec's example has no `keep_this` and echoes `witness_only`.
2. **Result.** The spec adds `ids_ok` to the result; the email's result was `{root, links_ok, remembered_root, blocks}`.
3. **`remembered_root`.** The email says the root returned "the last time" the node witnessed the segment; the spec says the FIRST root it ever returned, raised as evidence only if the node really confirmed it. With a node that changes its answer, these differ.
4. **Confirmations.** The email says two non-probation nodes "with matching answers", which reads as matching each other; the spec says two different non-probation nodes that "return the service's own root and links_ok", which is matching the service.
5. **Work response.** The email has `last` in every response next to `gate`, `trust`, `wait_seconds` and `job`; the spec's first response has no `last`, the response to a result has `last` and `job`, and the job has a `probation` member the email didn't mention. `gate` is an object, `{"decision": ...}`.
6. **More endpoints.** The spec adds `POST /x/airdata/leave` and `GET /x/airdata/attest?block=N` (with a sebbi.pro API key). This node can call `leave`, only when asked, and never calls `attest`.
7. **File jobs.** The spec says what a file job returns (`{digest}`, the SHA-256 of the bytes), that the cap is optional ("may cap"), that the published node's cap is 50 MB, and that witness-only nodes are never sent file jobs.
8. **Smaller additions.** `kind` may be `browser` or `python`; `confirmations_required` is 2; `online_window_seconds` is 45; `job_ttl_seconds` is 300, as in the email.

## Files

- `node.py`: the node.
- `test_node.py`: 23 tests, standard library only, no network.
- `spec-snapshot.json`: the spec as fetched.
- `fixtures/window-76147-76148.json`: the two real blocks.
