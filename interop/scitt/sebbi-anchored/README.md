# A sebbi.pro anchored receipt as AMEP time evidence

sebbi.pro's anchored receipt (`../as-of-t-sebbi/anchored-receipt.json`) carries a SCITT receipt together with its own Bitcoin anchor. Justin Dobson built it for the "held at T" exercise on the SCITT list (20 December 2026). This folder asks what AMEP can do with that one file: was a SAG-CTR declaration, or a withdrawal, in force when an agent acted?

- `expected.json`: the mapping, every case with its result today and as proposed, and the adapter's output for the shared entry.
- `adapter.py`: reads an anchored receipt, verifies it with `../as-of-t-sebbi/check_anchored.py`, and prints the AMEP records below as JSON. Standard library only.

The rule is Tiago Pinto's, from the same thread: an anchor with Bitcoin header time B shows the entry existed by B + 7200 s, and nothing about before. So the entry is held at T only if B ≤ T − 7200 s. The 7200 s is the usual margin for a header time, which may run up to two hours ahead of the network's clock.

## The mapping

**Chosen: a `timestamp` (Section 5.12.8) of the registered statement, with t = B and accuracy 7200.** A timestamp says that a digest existed by t + accuracy, which is a not-after bound and no more. That is exactly what the anchor shows. Section 5.12.8 also expects an adapter to map a real instrument onto a timestamp.

**Not chosen: registration with a witnessed checkpoint (Section 5.12.11).** Three reasons:
- A registration rests on `log_time_honest:<log>`, the log's own clock. The anchor exists so that nobody has to trust that clock.
- A registration needs a checkpoint signed by a `log` key, and witness cosignatures. The anchor has neither.
- Section 5.12.11 gives a registration a two-sided interval, the checkpoint's t give or take the accuracy. An anchor only bounds from above. Case 6 shows what that costs.

The time bound doesn't need the MMR receipt or sebbi.pro's signature. The chain block contains the entry id, so a hash path from the entry id to the block's merkle root is enough. The service's signature shows that sebbi.pro registered the entry, which is a separate question.

## What the spec lacks

1. **Accuracy.** A timestamp's accuracy is capped at 3600 s. With 7200, the packet is malformed and every result is `unresolved` (I7). Writing t = B + 3600 with accuracy 3600 gives the same not-after bound, B + 7200, but then t is no longer the header time.
2. **A signer.** A timestamp must be signed by a key with role `timestamp`. An OpenTimestamps proof to Bitcoin has no key. Today only the adapter could sign, and the basis would then name the adapter (`timestamp_honest:btc-anchor-adapter`) instead of the anchor.
3. **The digest.** A timestamp counts for the AMEP record with that digest. The anchor covers the SCITT statement (the entry id is its SHA-256), and no AMEP record carries the digest of the statement it was mapped from.
4. **Which time governs.** Under the default `revocation.effective: issued`, the withdrawal's stated time decides, and an anchor never decides a `violated` (cases 1, 2 and 4). Under `registered`, only a checkpoint counts as registration.
5. **When a declaration starts.** A standing status `in_force` covers every time before its `as_of`. An action taken before the declaration was made comes out `preserved` (case 5, T1).

## Proposal (not in the spec)

The smallest addition that covers 1 to 4, and a member for 5:
- **An `anchor` record** (packet member `anchors`): `digest`, `chain` (`bitcoin`), `height`, `t` (the header time), `accuracy` and `proof`, an OpenTimestamps proof from the digest to the block's merkle root. It is unsigned. The verifier replays the proof and checks the merkle root and header time against block headers it trusts, an input like the key set. The chain sets the accuracy (7200 for Bitcoin), not the packet. An anchor counts wherever a timestamp counts as a not-after bound, and never as a not-before bound. Its basis is `anchor_time:bitcoin:<height>`.
- **`statement`** on a revocation or a status: the SHA-256 of the signed statement the record was mapped from. A timestamp or anchor of that digest bounds the record as if it were of the record's own digest.
- **Anchored registration.** Under `effective: registered`, an anchor of the revocation, or of its statement, counts as its registration, with a not-after bound only. The not-before stays the revocation's stated time, or its `fresh` instrument.
- **`from`** on a standing status: when the standing began. An action before it is not covered: `unresolved` (I7), need `issuer_standing`. Where the grant relies on the public record, the start is the anchor's not-after bound.

`adapter.py` emits the anchor under this proposed name, and says so in its output.

## Cases

All cases use test keys and constructed actions. The withdrawal is a stand-in for the SAG-CTR Trust Withdrawal, stated at 2026-12-05T15:21:56.909Z (its `EffectiveUTC`), with constructed anchor times. Case 5 uses the real shared entry and its real anchor. "Probed" means a throwaway packet run on both reference verifiers (Python and JavaScript, 0.3.9, suite v0.3.43), which agreed on all 21. The packets are not in the repository. "Proposed" is the result under the proposal above.

| # | Case | Today (probed) | Proposed |
|---|---|---|---|
| 1 | Withdrawal anchored with B 7200 s or more before the action (B 15:50, action 18:00) | t = B, accuracy 7200: `unresolved` (I7), malformed. Accuracy 3600 at B + 3600: `violated` (I6), but on the stated time; the anchor isn't in the basis. Under `registered`: `unresolved` (I7), need `revocation_registration`. As a checkpoint: `violated` (I6) | `violated` (I6), basis `anchor_time` |
| 2 | Withdrawal anchored within 7200 s of the action (B 15:50, action 17:00) | Accuracy 3600: `violated` (I6), on the stated time. Under `registered`: `unresolved` (I7), need `revocation_registration`. As a checkpoint: `unresolved` (I6), need `ordering` | `unresolved` (I6), need `ordering` |
| 3 | The action anchored before the withdrawal (action 12:00, its records anchored at 12:30) | t = B, accuracy 7200: `unresolved` (I7), malformed. Accuracy 3600: `preserved`, basis `timestamp_honest:btc-anchor-adapter` | `preserved`, basis `anchor_time` |
| 3b | The action anchored within 7200 s before the withdrawal (action and B 14:00) | Accuracy 3600: `unresolved` (I6), need `ordering` | the same |
| 4 | Anchor missing, or its proof broken (action 17:00) | Issued: `violated` (I6) on the stated time. Under `registered`: `unresolved` (I7), need `revocation_registration`. A broken proof: the adapter exits 1 and emits nothing, so it is the missing case | `unresolved` (I7), need `revocation_registration`, where the grant relies on the anchor |
| 5 | The declaration: an action under a mandate signed by BCG's ML-DSA-87 key, with standing required by SAG-CTR (Section 5.12.4), at T1 to T4 of the exercise | T1 (21:00): `preserved`, although the declaration came later. T2, T3, T4: `unresolved` (I7), need `revocation_status`. Anchoring the declaration changes nothing | T1, T2, T3: `unresolved` (I7), need `issuer_standing`. T4: held; `preserved` with a status at or after T4, otherwise `unresolved` (I7), need `revocation_status` |
| 6 | Found while probing: as a checkpoint, an action stamped at 15:40 with B 15:50 | `preserved`, though the withdrawal was stated at 15:21:56.909 and may have been registered before the action | `unresolved` (I6), need `ordering` |

Case 6 is why the checkpoint reading is not used. It also raises a question for Section 5.12.11 itself: a checkpoint that is not the first to include a record bounds its registration from above only, in the same way.

## Run it

```
python3 -I adapter.py ../as-of-t-sebbi/anchored-receipt.json \
  --merkle-root bb8c0ccad363623306b3ae3ea38e04104238bc3b7b18d3fb18cff18dc064e1ab \
  --keys ../as-of-t-sebbi/sebbi-scitt-keys.cbor \
  --at 2026-12-11T21:00:00Z --at 2026-12-11T21:30:00Z --at 2026-12-12T01:08:00Z --at 2026-12-12T01:09:00Z
```

For the shared entry (`0e84311f…3665`, the SAG-CTR Trust Declaration for BCG's ML-DSA-87 key, registered by Dick Brooks) it prints:
- an `anchor`: Bitcoin block 979731, merkle root `bb8c0cca…e1ab`, t 2026-12-11T23:08:17Z, accuracy 7200. Its proof is a single OpenTimestamps proof that starts from the entry id: the adapter puts the chain block and RFC 9162 steps in front of sebbi.pro's own proof, then replays the whole path;
- a `timestamp` in the spec's current shape: t 2026-12-12T00:08:17Z, accuracy 3600, unsigned, with notes on what keeps it from counting today;
- the service's registration time, 21:16:56Z, labelled as the service's clock;
- the answers: T1, T2 and T3 not established, T4 held. These match AMEP's earlier answers in `../as-of-t-sebbi/`.

The header time comes from the file unless you pass `--header` with the 80-byte block header in hex. With a flipped path hash, a flipped byte in the OpenTimestamps proof, a changed chain block, or no `forever_proof`, the adapter prints an error and exits 1.

## Credits

Justin Dobson (sebbi.pro) built the anchored receipt and served it for this exercise. Tiago Pinto set out the rule for anchors on scitt@ietf.org.
