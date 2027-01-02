# An independent AIRDATA witness node

AIRDATA is Justin Dobson's witness network at [sebbi.pro](https://sebbi.pro/airdata). Nodes are handed segments of the sebbi.pro chain and answer with the segment's Merkle root and three consistency checks, and a node also says which root it gave the first time it saw the same segment, so a later rewrite of the chain shows up as a disagreement with the node's own memory. The service counts a segment as confirmed once two nodes that are not on probation return its root.

This folder holds a second witness node, `node.py`, written from the published spec alone. Its author did not fetch, read or look at the published node (`https://sebbi.pro/airdata/node.py`) at any point. The point is the same as for AMEP's own reference verifiers: two implementations written apart from one text find the places where the text can be read two ways, and one implementation can't.

That worked. The first version of this node, written against spec 1.2.0, listed 21 places where the spec could be read more than one way. Spec 1.3.0 answers them as numbered rules, rule N for question N below, and adds `edge_ok`, a way to refuse a job, a way to stop without taking another job, protocol versions, and an endpoint for checking a node offline. With 1.3 the node gave the service's own answers on three live segments.

Protocol `airdata/1.4` (spec 1.5.0) signs every witness job: the service's Ed25519 statement names the job, the segment, the block range, a digest of the exact payload, `prev_audit_hash`, the issue time and the hourly Bitcoin checkpoint. The node now implements `airdata/1.4`, and it closes the three gaps Tiago Pinto found in the published 1.4 node itself: it verifies the signature rather than only the statement text, it requires every `prev_hash` to be a hash (`GENESIS` only in block 1) so two payloads can't share one digest, and its format checks reject a trailing newline. It also keeps every statement, records an equivocation when two validly signed statements for one segment carry different digests, and can re-check its whole record offline (`--verify-statements`). See "Protocol 1.4" below.

It also follows two later rules while staying on `airdata/1.4`: rule 39, the exact form of a statement's anchor line and how to check it against a saved notary bundle, and rule 43, key end notices. See "Rule 39 and rule 43" below.

Thanks to Justin Dobson for AIRDATA, for publishing the spec as data, for answering questions about it by email, and for 1.3, which answers all 21 questions in the spec itself.

## What it was written from

- `spec-snapshot.json`: a byte-for-byte copy of `https://sebbi.pro/x/airdata/spec` (AIRDATA spec version 1.5.0, protocol `airdata/1.4`), fetched on 23 December 2026 at 18:23:52 UTC (the response's `Date`) with a plain HTTPS GET, following no redirects. 15089 bytes, SHA-256 `7e8aade437af1ef276000eb7924fbd531866afc15b2d049046651d249ec823d5`. Earlier snapshots (1.2.0 and 1.3.0, SHA-256 `2adba7b278ec35108aea41200e3fe85f3a3c1376b3756243391de6b7a1f3fb3f`) stay in this folder's git history.
- `key-snapshot.json`: a byte-for-byte copy of `https://sebbi.pro/x/airdata/key`, fetched the same way at 18:23:53 UTC, 793 bytes, SHA-256 `d6597ed9900ae303f40183d3f2bc06d9eeff1d06ce457ee215bf6d71827a3c9e`. Its `public_key_hex`, `cfa906f76a06185b9a7cdb5f98a70a14c5234b7d61b74ec6733a9a524d88bf57`, is the key Justin Dobson gave by email on 22 December, and it is pinned in `node.py` as `SERVICE_PUBLIC_KEY`.
- An email from Justin Dobson of the same day, describing the protocol before the spec went to 1.2.0. Where the two differ, the node follows the spec. The differences are listed at the end.
- For signing: AMEP's own `witnessing` record (spec/amep-v0.2.md, Section 5.12.11) and proof input (Section 12.2).

## What the node does

For a witness job it checks every block is `[id, prev_hash, audit_hash]` with an integer id and two lowercase 64-character hex hashes, and that `prev_audit_hash` is null or the same kind of hash, then computes:

- `root`: the RFC 6962 Merkle tree hash over the blocks in order, with leaf = SHA-256(0x00, id as 8 bytes big-endian, audit_hash as 32 bytes) and node = SHA-256(0x01, left, right). It is computed bottom-up; the tests check it against the RFC's recursive definition for 0 to 39, 127, 255, 256, 257 and 300 leaves, and against the published RFC 6962 vectors for 0 to 8 leaves.
- `links_ok`: every block's `prev_hash` equals the previous block's `audit_hash`, inside the segment.
- `edge_ok`: the first block's `prev_hash` equals `payload.prev_audit_hash`. For segment 0, which has no block before it, it is true. On any other segment it is not sent when `prev_audit_hash` is null or missing (rule 26).
- `ids_ok`: exactly 256 blocks, with ids exactly `first_block, first_block + 1, ..., last_block`.
- `remembered_root`: the first root this node ever returned for this segment, or null.
- `blocks`: the number of blocks hashed.

Every request carries `protocol: "airdata/1.4"`, and every response's `protocol` is checked: a newer minor version is logged and the node keeps answering (a minor change only adds checks), a different major version stops it (a major change alters answers), and a missing one is logged.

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

## Protocol 1.4

Before answering a witness job the node checks, in this order, and refuses the job (rule 5) at the first failure:

- the job is well formed: integer `job_id`, `segment`, `first_block` and `last_block`; each block an integer id and two 64-character lowercase hex hashes, with `GENESIS` allowed only as block 1's `prev_hash`; `prev_audit_hash` null, missing, or such a hash. Every format check is a full match, so a trailing newline never passes;
- `ref` is `payload.segment` as text, and the payload is exactly 256 blocks from segment x 256 + 1 (segment 0 carries no `prev_audit_hash`);
- the statement's Ed25519 signature verifies, over the statement's UTF-8 bytes, with the pinned service key, and the signature is 128 lowercase hex;
- the statement is byte for byte the text the node rebuilds from the job (`key.statement_format`, with `payload_digest` = SHA-256 over `'<id> <prev_hash> <audit_hash>\n'` per block and `-` for a null or missing `prev_audit_hash`), taking only `issued` and `anchor` from the statement itself;
- the segment hasn't been stopped, and no statement it keeps for the same segment names another payload digest.

Each accepted statement goes into `statements.jsonl` and is kept with its root in `roots.jsonl`. If a new, validly signed statement names a segment that already has one with another payload digest, the node writes an `equivocation` record to `evidence.jsonl` holding both statements and signatures, refuses the job, and refuses every later job for that segment. A valid signature over a statement that doesn't match its payload is kept as a `statement_mismatch` record, with the blocks as served. Refusals send only a fixed reason (plus an exception's type name); the detail stays in the local evidence file.

`edge_ok` is true for segment 0 and is not sent at all when `prev_audit_hash` is null or missing on any other segment (rule 26). File jobs are refused whatever the service sends (rule 20). `roots.jsonl` and `statements.jsonl` are rewritten atomically on every append; if either, or `evidence.jsonl`, can't be read in full, `--run` stops (exit 5) before sending anything. `wait_seconds` is clamped to 1 to 3600 s. Redirects are refused, as before. `--run` needs `cryptography`, since without it no statement can be verified.

`python3 -I node.py --verify-statements --data-dir DIR [--service-key HEX]` re-checks the record offline, so anyone given the data directory can audit it: every kept statement and every root that carries one must verify with the key, be well formed, and match the stored blocks (`segments/`, which must hash to their names), and each root must be the root of those blocks. It lists every equivocation among the valid statements and re-verifies each equivocation record. Roots from before 1.4 carry no statement and are counted, not failed. Exit 0 when the record is consistent, 4 when not.

The vectors in `fixtures/vectors-1.4.json` were written before the node was changed, by `make_vectors_14.py`, which computes the statements, digests and roots without `node.py` and signs with a test key derived from a fixed text (not the service key), so the file regenerates byte for byte. Each vector names its outcome: a valid statement; a bad signature; a digest mismatch; a statement for another job; an extra newline after the statement; a non-hex `prev_hash`; `GENESIS` in block 1 (answered) and in block 2 (refused); trailing newlines in an `audit_hash` and in `prev_audit_hash`; a non-integer id; a wrong segment range; `ref` differing from `payload.segment`; a file job; a missing `prev_audit_hash` on segment 0 (edge_ok true) and on segment 5 (no edge_ok); an equivocating pair followed by the first history again; and a redirect. `test_v14.py` runs them all.

The form of `<anchor>` wasn't published when this section was written; rule 39 now fixes it (next section). Because of that, `make_vectors_14.py` now signs its statements with the anchor `none yet` instead of the free-form `test-anchor-<last_block>` it first used, and `vectors-1.4.json` was regenerated. Only the anchor lines and signatures changed; every expected outcome is the same.

## Rule 39 and rule 43

The protocol stays `airdata/1.4`. The vectors came first: `make_vectors_rule39_keyend.py` wrote `fixtures/vectors-rule39-keyend.json` (85 vectors) in its own commit before `node.py` changed. It doesn't import `node.py`. It builds the RFC 6962 trees and paths from the RFC's recursive definitions and works out the expected inclusion result by walking that recursion backwards, a different algorithm from the iterative one the node uses. It signs with two test keys from fixed seed texts, so the file regenerates byte for byte. `test_rule39_keyend.py` runs every vector.

**The anchor line (rule 39).** `statement_fields` now takes only `none yet` or `notary-batch <batch> <chain_size> <root> <state> <height>`, with single spaces, decimals without a leading zero, a 64 lowercase hex root, `-` for `new` and `pending`, and a height of 1 or more for `confirmed`. Anything else is `statement_mismatch`. That includes uppercase hex, a leading zero, `confirmed -`, `pending 870123`, an extra or missing field, and the old free-form line. While working the node checks only the form, as the rule says.

`verify_anchor(fields, bundle, audit_hash)` checks the line afterwards, offline, against a saved `/x/notary/bundle?block=<last_block>` answer, and `--verify-anchor STATEMENT BUNDLE.json [--audit-hash HEX]` runs it from the command line. It gives separate results and never merges them into one pass. `line_match` is `match`, `answered_by_later`, `mismatch` or `none_yet`. `inclusion` is `ok` or `fail`, checked with RFC 6962 section 2.1.1 from the leaf SHA-256(0x00 || audit_hash). `ots` is always `not_checked`, and each disagreement is a separate note.

The first novel fix: the inclusion proof uses index = `last_block - 1` from the signed statement and tree size = `chain_size` from the signed anchor line. The bundle's own `merkle.index` and `merkle.tree_size` are only compared, and each difference is a note. The bundle marks those two fields informational, "not covered by the root", and the notary leaf carries no block id. So a checker that trusts `merkle.index` can be shown an audit_hash proven at another block's position and still pass. The vector `informational_index_would_mislead` is exactly that case, and here it fails. When the bundle names a later checkpoint (a higher batch number and a larger `chain_size`), the check runs against that checkpoint's root and size, still with the signed index, and is marked `answered_by_later`. `mismatch_chain_size_path_still_fits` shows why the results stay separate: a wrong `chain_size` in the line can still pass inclusion, because for some indexes a path has the same shape in both tree sizes.

**Key end notices (rule 43).** `read_end` takes a notice only if it is exactly the five lines `airdata-key-end/1`, key, end, `theft` or `retired`, and written, each ending in a newline, with the same number forms as the anchor line. The key must be pinned, and the notice must be signed by that same key. A valid notice goes into `key_ends.jsonl` (append-only, fsync'd) before the node acts on it. Nothing is ever removed, and the earliest end stands. After that, a job under the key is refused with `key_ended` whatever issued time it claims, and the node reports anomaly `key_ended` (rule 31) on its next call. When no pinned key is left, it hands in what's pending with `no_next: true` and stops (exit 6), and it won't start again on that data directory. Notices come from the `end_notices` in every work reply. `--end-notice FILE` takes them from a saved file (a saved `/x/airdata/key` answer, say) without a network call. The node doesn't fetch `/x/airdata/key` itself, so it still calls only join, work and leave.

The second novel fix: every statement already kept under a key ended for theft is classified, and `--verify-statements` and `--end-notice` report the counts. Under theft the `issued` line proves nothing, since whoever holds the key writes it, so the node goes by its own record. A statement is `placed_before_end` only when all three of these hold: the node's own record of receiving it (`received_at` in `statements.jsonl`) is dated before the end, it's dated before the node first held a notice for the key, and it's no later than any record written after it in the file. So the record's date has to agree with its place in the append-only file. Received at or after the end is `after_end`. Anything else, including a record that doesn't verify, is `unplaceable`, and that is neither counted nor refuted. Under a retired key a statement counts when its `issued` isn't after the end (rule 41).

Some things still can't be checked offline. The OpenTimestamps proof ends in a Bitcoin block header and the node has no header source, so `ots` says whether a proof is present and whether its header names the root, and stays `not_checked`. It's never reported as ok. Rule 44's sealed statement fingerprints (`/x/airdata152/placed`) could place an `unplaceable` statement, but the node doesn't fetch them. And a notice the service never serves can't be heard, as rule 43 itself says.

## Running it

Python 3.9 or later. `cryptography` is needed to take jobs (Ed25519) and for `--sign`; dry runs and the tests that don't verify signatures run without it.

```
python3 -I -m unittest discover -s interop/airdata-witness -v
python3 -I interop/airdata-witness/node.py --dry-run interop/airdata-witness/fixtures/segment-297.json --data-dir /tmp/airdata-dry --sign
python3 -I interop/airdata-witness/node.py --check-audit BLOCK.json
```

`--dry-run FILE` computes the answer from a local file (a job's payload, a whole job, a work response holding a job, or the answer of `GET /x/airdata/segment?seg=N&blocks=1`) and stores it as computed but not returned, so it never becomes a `remembered_root` (rule 6). If the file holds the service's own `root`, `links_ok`, `ids_ok` and `edge_ok`, it prints each next to the node's and exits 4 if any differ. `--check-audit FILE` recomputes `audit_hash` from block contents (`{prev_hash, ts, event, result, audit_hash}`, or a list of them) with rule 21's exact bytes. Witness jobs carry no contents, so this is only ever a local check and nothing from it is reported. No network for either.

On the live network (joining creates an identity on sebbi.pro, and `leave` ends it for good):

```
python3 -I interop/airdata-witness/node.py --join --name my-node --per-min 6 --data-dir ~/airdata-node    # saves identity.json, mode 0600
python3 -I interop/airdata-witness/node.py --run --max-jobs 20 --sign --data-dir ~/airdata-node
python3 -I interop/airdata-witness/node.py --verify-statements --data-dir ~/airdata-node                 # offline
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

1. **The first block's link.** Answered by rule 1: `links_ok` is inside the segment only; the job carries `prev_audit_hash`, and the node sends `edge_ok`. From 1.4 (rule 26), a null `prev_audit_hash` on a segment other than 0 means `edge_ok` is not sent; the node writes a local record.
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
17. **File addresses.** Answered by rule 17: a path only, never a full URL, and 50 MB is a rule. The node now refuses full URLs. Rule 30 later settled the cap at 52,428,800 bytes (50 MiB), which the node uses. And rule 17 says to refuse `.` and `..` "also percent-encoded"; the node also refuses a percent-encoded `@`, backslash or control character, a `#`, and a space.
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
- `test_node.py`: 41 tests, no network (one needs `cryptography`).
- `test_v14.py`: 20 tests for protocol 1.4: every vector, the equivocation record, `--verify-statements` and the housekeeping. The redirect test uses a server on 127.0.0.1 that it starts itself.
- `make_vectors_14.py`, `fixtures/vectors-1.4.json`: the 1.4 vectors and their expected outcomes.
- `test_rule39_keyend.py`: 16 tests running every rule 39 and rule 43 vector, the two new command-line modes, and the run loop stopping on an end notice (the network is a stand-in).
- `make_vectors_rule39_keyend.py`, `fixtures/vectors-rule39-keyend.json`: the rule 39 and rule 43 vectors and their expected results.
- `spec-snapshot.json`, `key-snapshot.json`: the 1.5.0 spec and the service key page as fetched.
- `fixtures/segment-1.json`, `segment-100.json`, `segment-297.json`: three live segment payloads.
- `fixtures/window-76147-76148.json`: the two blocks from the anchored receipt.
