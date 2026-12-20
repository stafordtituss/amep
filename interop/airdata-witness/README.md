# An independent AIRDATA witness node

AIRDATA is Justin Dobson's witness network at [sebbi.pro](https://sebbi.pro/airdata). Nodes are handed segments of the sebbi.pro chain and answer with the segment's Merkle root and three consistency checks, and a node also says which root it gave the first time it saw the same segment, so a later rewrite of the chain shows up as a disagreement with the node's own memory. The service counts a segment as confirmed once two nodes that are not on probation return its root.

This folder holds a second witness node, `node.py`, written from the published spec alone. Its author did not fetch, read or look at the published node (`https://sebbi.pro/airdata/node.py`) at any point. The point is the same as for AMEP's own reference verifiers: two implementations written apart from one text find the places where the text can be read two ways, and one implementation can't.

That worked. The first version of this node, written against spec 1.2.0, listed 21 places where the spec could be read more than one way. Spec 1.3.0 answers them as numbered rules, rule N for question N below, and adds `edge_ok`, a way to refuse a job, a way to stop without taking another job, protocol versions, and an endpoint for checking a node offline. The node now implements protocol `airdata/1.3`, and it gives the service's own answers on three live segments.

Thanks to Justin Dobson for AIRDATA, for publishing the spec as data, for answering questions about it by email, and for 1.3, which answers all 21 questions in the spec itself.

## What it was written from

- `spec-snapshot.json`: a byte-for-byte copy of `https://sebbi.pro/x/airdata/spec` (AIRDATA spec version 1.3.0, protocol `airdata/1.3`), fetched on 20 December 2026 at 19:09:49 UTC (the response's `Date`) with a plain HTTPS GET, following no redirects. 9589 bytes, SHA-256 `2adba7b278ec35108aea41200e3fe85f3a3c1376b3756243391de6b7a1f3fb3f`. It replaces the 1.2.0 snapshot (fetched the same day at 17:57:22 UTC, SHA-256 `ef6c65b2a3a60a2cdfe1b8bd86d5ce8ca1f02fe0583735f2911b8263382cfcb0`), which stays in this folder's git history.
- An email from Justin Dobson of the same day, describing the protocol before the spec went to 1.2.0. Where the two differ, the node follows the spec. The differences are listed at the end.
- For signing: AMEP's own `witnessing` record (spec/amep-v0.2.md, Section 5.12.11) and proof input (Section 12.2).

## What the node does

For a witness job it checks every block is `[id, prev_hash, audit_hash]` with an integer id and two lowercase 64-character hex hashes, and that `prev_audit_hash` is null or the same kind of hash, then computes:

- `root`: the RFC 6962 Merkle tree hash over the blocks in order, with leaf = SHA-256(0x00, id as 8 bytes big-endian, audit_hash as 32 bytes) and node = SHA-256(0x01, left, right). It is computed bottom-up; the tests check it against the RFC's recursive definition for 0 to 39, 127, 255, 256, 257 and 300 leaves, and against the published RFC 6962 vectors for 0 to 8 leaves.
- `links_ok`: every block's `prev_hash` equals the previous block's `audit_hash`, inside the segment.
- `edge_ok`: the first block's `prev_hash` equals `payload.prev_audit_hash`, and true when that is null (segment 0). It is sent only when the job carries `prev_audit_hash`, since rule 1 makes it optional and checks it if sent.
- `ids_ok`: exactly 256 blocks, with ids exactly `first_block, first_block + 1, ..., last_block`.
- `remembered_root`: the first root this node ever returned for this segment, or null.
- `blocks`: the number of blocks hashed.

Every request carries `protocol: "airdata/1.3"`, and every response's `protocol` is checked: a newer minor version is logged and the node keeps answering (a minor change only adds checks), a different major version stops it (a major change alters answers), and a missing one is logged.

A job it won't answer (a file job, a job of an unknown kind, a malformed witness job) is refused with `refuse: {job_id, reason}` on the next work call, which by rule 5 does not count against trust. With `--max-jobs N`, or on Ctrl-C, the last answer (or refusal) goes in with `no_next: true`, so no job is left to expire. It waits `wait_seconds` between calls (at least 1 s), and warns if that would reach its own online window, which it takes from the join response's `online_window_seconds` or else works out as 45 s or 1.5 times its gap, whichever is longer.

It keeps everything in an append-only store in the data directory (JSON lines): every root it computed (`roots.jsonl`), the service's verdict on each answer (`feedback.jsonl`), every signed witnessing (`witnessings.jsonl`), and each distinct segment content it has seen, filed by the SHA-256 of its blocks (`segments/`). It writes a record to `evidence.jsonl` before reporting anything when:

- a recomputed root differs from any root it computed before for the same segment (naming the earlier roots, whether the block range changed, and which block ids differ);
- the same segment number comes with another block range (rule 8);
- `first_block` is not segment x 256 + 1, or `prev_audit_hash` is null on a segment other than 0;
- `edge_ok` disagrees with its own copy of the block before;
- the service says it expected another root (rule 11);
- a job is malformed (rule 4);
- the join does not echo `witness_only: true` (rule 20), or the service hands out a job after `no_next: true`.

With `--sign` and the `cryptography` package installed, each witnessed root is also signed as an AMEP `witnessing` record: `checkpoint` is the digest of a small description of what was seen (`{"kind": "checkpoint", "log": "sebbi.pro/airdata", "segment", "first_block", "last_block", "size", "root"}`), `t` is the time in RFC 3339 with milliseconds, and the proof is a version 2 Ed25519 proof over AMEP's domain-separated input. That description is not a real log checkpoint, since the witness is not the log, so it carries no `proof` and no `cosignatures` and its digest is the same whichever of those a reader strips. (Section 5.12.11 says the digest is taken without both; the reference verifiers drop only `cosignatures`. That is AMEP's gap, not AIRDATA's, and is tracked separately.) Without `cryptography`, signing is skipped with a notice. The key is made on first use and kept as `witness-key.pem`, mode 0600.

What it will not do:

- It talks only to `https://sebbi.pro`, only on `/x/airdata/join`, `/x/airdata/work` and `/x/airdata/leave`, through no proxy, and it refuses redirects. It does not call `/x/airdata/segment` itself; the offline check below used files.
- It never executes, imports or evaluates anything it receives. A job is hashed and nothing else.
- It joins as `witness_only: true` and refuses every file job, and any job of an unknown kind. It fetches no files at all. `file_url_allowed` and `file_size_allowed` still implement rule 17, so the refusal can say whether the path would have been allowed, and so the rule is tested.

## Running it

Standard library only; Python 3.9 or later. Signing uses `cryptography` if it is there.

```
python3 -I interop/airdata-witness/test_node.py -v
python3 -I interop/airdata-witness/node.py --dry-run interop/airdata-witness/fixtures/segment-297.json --data-dir /tmp/airdata-dry --sign
python3 -I interop/airdata-witness/node.py --check-audit BLOCK.json
```

`--dry-run FILE` computes the answer from a local file (a job's payload, a whole job, a work response holding a job, or the answer of `GET /x/airdata/segment?seg=N&blocks=1`) and stores it as computed but not returned, so it never becomes a `remembered_root` (rule 6). If the file holds the service's own `root`, `links_ok`, `ids_ok` and `edge_ok`, it prints each next to the node's and exits 4 if any differ. `--check-audit FILE` recomputes `audit_hash` from block contents (`{prev_hash, ts, event, result, audit_hash}`, or a list of them) with rule 21's exact bytes. Witness jobs carry no contents, so this is only ever a local check and nothing from it is reported. No network for either.

On the live network (joining creates an identity on sebbi.pro, and `leave` ends it for good):

```
python3 -I interop/airdata-witness/node.py --join --name my-node --per-min 6 --data-dir ~/airdata-node    # saves identity.json, mode 0600
python3 -I interop/airdata-witness/node.py --run --max-jobs 20 --sign --data-dir ~/airdata-node
python3 -I interop/airdata-witness/node.py --leave --data-dir ~/airdata-node
```

`--data-dir` defaults to `~/.airdata-witness`. The node token is shown once and can't be recovered (rule 16), so keep the data directory somewhere durable. `--witness-only` is accepted and is the only mode.

## How it was checked against the service

Spec 1.3 adds `GET /x/airdata/segment?seg=N&blocks=1`, which returns a full segment's payload together with the service's own `root`, `links_ok`, `ids_ok` and `edge_ok`, so a node can be checked before it joins. Segments 1, 100 and 297 were taken from it on 20 December 2026 (protocol `airdata/1.3`), and the node was run on each in `--dry-run`:

| Segment | Blocks | Service root | Node | links_ok | ids_ok | edge_ok |
|---|---|---|---|---|---|---|
| 1 | 257 to 512 | `b118e9053ba3d736fb688368a247ab41aec23aa23475e69a7f7f00c858523c37` | same | true, same | true, same | true, same |
| 100 | 25601 to 25856 | `40d72f434ab094299aeafa7e18b36970c9e661dc4c7f9b5dd2b1cd76efe7183b` | same | true, same | true, same | true, same |
| 297 | 76033 to 76288 | `29c6becf1536e403ef93c7e040e6bde5b2207fb666c07fb22ba834d23bb4145e` | same | true, same | true, same | true, same |

All twelve values match, and no evidence record was written. The payloads are in `fixtures/segment-1.json`, `segment-100.json` and `segment-297.json` (payloads only; the service's values are in `test_node.py`), and `LiveSegments` checks the node still gives the service's four values for each, and that changing one hash changes the answer.

`fixtures/window-76147-76148.json` holds chain blocks 76147 and 76148, taken earlier from sebbi.pro's anchored receipt for SCITT entry `0e84311f...` (blocks `floor.blocks[0]` and `chain_block`). Both blocks sit unchanged inside live segment 297, which the tests check. On its own the window's root is `66af0b994e9b4c042bb69182b37640aa1db5690dd4161d60f1a2dc5554dd4627`, also worked out by hand from the two leaf hashes, and both blocks' `audit_hash` can be recomputed from the receipt's block contents with rule 21's bytes. Two blocks is not a full segment, so under rule 2 its `ids_ok` is now false.

## The 21 questions, and the rules that answer them

The 1.2.0 version of this README asked these. 1.3.0 answers question N with rule N. "Still open" is what this node still had to choose.

1. **The first block's link.** Answered by rule 1: `links_ok` is inside the segment only; the job carries `prev_audit_hash`, and the node sends `edge_ok`. Still open: a null `prev_audit_hash` on a segment other than 0 gives `edge_ok: true` by the letter of the rule; the node answers that way and writes a local record.
2. **Segments that are not 256 blocks.** Answered by rule 2: only full segments are issued, and any other count makes `ids_ok` false. Still open: does a `first_block` other than segment x 256 + 1 (with 256 blocks running unbroken) also make `ids_ok` false? The rule only says so for the count. The node keeps `ids_ok` to the count and the run, and writes a local record.
3. **`ids_ok` in odd cases.** Answered by rule 3, as this node already assumed.
4. **Malformed blocks.** Answered by rule 4: refuse the job and keep a local record. The node does both. It applies the same check to `prev_audit_hash`, which rule 4 doesn't mention.
5. **How to refuse a job.** Answered by rule 5: `refuse: {job_id, reason}`, and neither a refusal nor an expired job counts against trust. Still open: can `refuse` and `no_next` go in the same request? The node sends both when its last job was a refusal.
6. **Which root is "returned".** Answered by rule 6, as assumed: once handed in, even if the call fails; never offline.
7. **Who decides whether `remembered_root` is evidence.** Answered by rule 7: the node always sends the first root; the service decides.
8. **What identifies a segment.** Answered by rule 8: `payload.segment`; a number always covers the same range, and another range is itself evidence. The node writes it to `evidence.jsonl`.
9. **`ms`.** Answered by rule 9, as assumed.
10. **`blocks` in the result.** Answered by rule 10, as assumed.
11. **`last`.** Answered by rule 11: `verified` now also covers `ids_ok` and `edge_ok` where sent, and a different `expected` may be treated as evidence, which the node does.
12. **Probation.** Answered by rule 12, as assumed.
13. **The gate.** Answered by rule 13: `BLOCK` issues no jobs. The node waits and says so; it never leaves on its own.
14. **Pacing.** Answered by rule 14: wait `wait_seconds`; the online window is 45 s, or 1.5 times the node's own gap if slower, and the join response gives it. Still open: the spec's join example doesn't show the field. The node reads `online_window_seconds` and otherwise works the window out.
15. **Stopping.** Answered by rule 15: `no_next: true`, and `leave` ends the identity for good. The node uses `no_next` when it stops and never calls `leave` unless asked.
16. **The token.** Answered by rule 16: never rotated; lost means join again. As assumed, it stays in `identity.json`, mode 0600, and is never printed.
17. **File addresses.** Answered by rule 17: a path only, never a full URL, and 50 MB is a rule. The node now refuses full URLs. Still open: is 50 MB 50,000,000 bytes or 50 MiB? The node uses 50,000,000, the stricter reading. And rule 17 says to refuse `.` and `..` "also percent-encoded"; the node also refuses a percent-encoded `@`, backslash or control character, a `#`, and a space.
18. **Versions.** Answered by rule 18 and `versioning`: every response carries `protocol`, a node sends its own, minor for new checks, major for changed answers. The node follows that.
19. **What the root covers.** Answered by rule 19: a confirmation means the segment is the one the service committed to and hasn't changed since this node first saw it. The trust-on-first-witness window is closed separately, by each hour's checkpoint in Bitcoin (`https://sebbi.pro/x/notary/bundle?block=N`). This node doesn't check that bundle.
20. **`witness_only` echo.** Answered by rule 20: refuse file jobs anyway and report it. Still open: report it to whom? The node writes a local record and adds the fact to every file-job refusal reason, so the service sees it too.
21. **Recomputing an `audit_hash`.** Answered by rule 21, exactly as found from the receipt: default separators, `ensure_ascii`, Python's shortest float repr. The node uses it only in `--check-audit`.

So nothing is open in the sense the 1.2.0 list was. What's left are the six smaller choices above (in 1, 2, 5, 14, 17 and 20), each one a line in the spec.

## Where the spec differs from the email

The email was written before spec version 1.2.0 went live. The node follows the spec.

1. **Join response.** The email lists `keep_this`; the spec's example has no `keep_this` and echoes `witness_only`.
2. **Result.** The spec adds `ids_ok` (and, from 1.3.0, `edge_ok`) to the result; the email's result was `{root, links_ok, remembered_root, blocks}`.
3. **`remembered_root`.** The email says the root returned "the last time" the node witnessed the segment; the spec says the FIRST root it ever returned, raised as evidence only if the node really confirmed it. With a node that changes its answer, these differ.
4. **Confirmations.** The email says two non-probation nodes "with matching answers", which reads as matching each other; the spec says two different non-probation nodes that "return the service's own root and links_ok", which is matching the service.
5. **Work response.** The email has `last` in every response next to `gate`, `trust`, `wait_seconds` and `job`; the spec's first response has no `last`, the response to a result has `last` and `job`, and the job has a `probation` member the email didn't mention. `gate` is an object, `{"decision": ...}`.
6. **More endpoints.** The spec adds `POST /x/airdata/leave`, `GET /x/airdata/attest?block=N` (with a sebbi.pro API key) and, from 1.3.0, `GET /x/airdata/segment?seg=N&blocks=1`. This node can call `leave`, only when asked, and never calls `attest` or `segment`.
7. **File jobs.** The spec says what a file job returns (`{digest}`, the SHA-256 of the bytes), that the published node's cap is 50 MB (a rule from 1.3.0), and that witness-only nodes are never sent file jobs.
8. **Smaller additions.** `kind` may be `browser` or `python`; `confirmations_required` is 2; `online_window_seconds` is 45; `job_ttl_seconds` is 300, as in the email.

## Files

- `node.py`: the node.
- `test_node.py`: 41 tests, standard library only, no network.
- `spec-snapshot.json`: the 1.3.0 spec as fetched.
- `fixtures/segment-1.json`, `segment-100.json`, `segment-297.json`: three live segment payloads.
- `fixtures/window-76147-76148.json`: the two blocks from the anchored receipt.
