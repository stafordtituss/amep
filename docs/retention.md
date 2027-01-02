# Retention: what to keep so a verdict can be checked again later

*Non-normative profile.* A verdict can be checked again only while its evidence exists. A check run later on evidence that is gone is held, not a pass (spec 10.9). This page says what a relying party keeps so that a verdict given today can be re-verified years from now, how big that is, and what can go. It adds no rule. Every statement cites [the specification](../spec/amep-v0.2.md); where it says nothing, the point is under [open questions](#open-questions).

[`tools/retention_check.py`](../tools/retention_check.py) checks a folder against a verdict record: is everything the record needs there, and does re-running the verifier give the same record?

```
python3 -I tools/retention_check.py VERDICT.json FOLDER [--signer-keys KEYS.json]
python3 -I tools/retention_check.py --selftest
```

## What to keep

| Keep | Why | How it is found again | Section |
|---|---|---|---|
| **The packet, as the exact bytes evaluated** | `packet.sha256` is over the bytes before parsing, so a re-serialised copy, even one that parses to the same JSON, doesn't match. It also covers packets that are not well formed. | SHA-256 of the file's bytes | 10.8 |
| **The key set as of the verdict** | `keyset.sha256` is over the JCS form of the key set the verifier received. Today's key set may record a compromise found since, and then gives a different verdict ([key-lifecycle.md](key-lifecycle.md#reading-a-packet-years-later-as-of-t)). | SHA-256 of the file's JCS form, so whitespace and member order don't matter | 10.8, 12.4 |
| **The carried state, where one was used** | The record doesn't cover verifier state; a verifier that relies on it SHOULD publish it alongside, signed. Signed carried state travels in the packet, except `state_heads`. | Not named by the record (see [open question 1](#open-questions)) | 10.7, 10.8 |
| **The mandate, where the statement names one** | The statement's `mandate` names it by `uri` and by the digest of the stored bytes. | SHA-256 of the file's bytes | 10.8 |
| **Other verifier inputs** | A protected-resource list and revocation status sources are inputs to evaluation, and the record doesn't name them. | Not named (see [open question 2](#open-questions)) | 10.1 |
| **The verdict record, and its envelope** | The record is one verifier's reading, not evidence; the envelope shows who said so. Keep the signer's public key, or the envelope can't be checked. | — | 10.8 |
| **The verifier build** | The record's `verifier` (`name`, `version`) is optional and informative. A different build that changed a rule gives a different record, and knowing the build is how that is explained. | `verifier` member | 10.8 |

Everything a packet relies on for order and time travels in it: revocations and statuses, checkpoints with their cosignatures, inclusion proofs, timestamps, beacons and witnessings (5.12.6 to 5.12.11). Their keys, and the logs' witness quorums, are in the key set. So for a packet, the key set as of the verdict and the packet bytes are all that two parties need to get the same record (10.8), with the state and other inputs above where they were used.

## Sizes

Measured on the benchmark's workloads ([`tools/bench/`](../tools/bench/), table in [EVALUATION.md](../EVALUATION.md#8-performance-and-sizes-ameps-own-measurement-not-independent)). JSON as written by `json.dumps`, version-2 Ed25519 proofs.

| Item | Size |
|---|---|
| A packet, per call with one receipt | about 1.04 KB (4.27 MB for 4,096 calls) |
| The suite's packets | median 2.3 KB, largest 10.2 KB |
| A packet with a delegation chain | 2.4 KB at 1 hop, plus about 0.5 KB per hop (18.7 KB at 32) |
| A key-set entry (JCS) | about 120 B bare (`kid`, `alg`, `x`, `roles`); 170 to 220 B with operator, skew and interval; a retirement manifest adds about 70 B per listed digest. The core suite's 158 keys average 198 B |
| A verdict record (statement, JCS) | about 0.55 KB, plus about 75 B per result |
| Carried state | about 115 B per operation done (116 KB after 1,000 operations) |

A worked figure: a deployment that records 10,000 calls a day, each with one receipt, in packets of 100 calls, keeps about 10.4 MB of packets and 0.8 MB of verdict records a day, or about 4.1 GB a year, before compression. With one packet per call, the records grow to about 6 MB a day. JSON of this kind compresses well, and the digests are over the uncompressed bytes, so compress the store, not the files the digests name.

A packet can hold at most 4,096 calls: an array of more than 4,096 elements makes it malformed (12.1). Packets near that bound are slow to re-verify (about 29 s in Python and 52 s in JavaScript at 4,096 calls), so a store that must be re-checked in bulk is cheaper in smaller packets. Splitting is constrained, though: calls the evidence doesn't order must be judged in one packet (10.7, v0.3.54).

## What can go

- **Reasons.** They are free text, differ between implementations and are not part of the record (10.8).
- **SVRs.** An SVR names its verifier and the time of verification, so it isn't deterministic, and the verdict record carries the detail (10.8). Keep the record; an SVR can be issued again from it.
- **Later key-set versions, for question 1.** Reproducing a verdict needs the key set it names, and no other. Later versions answer a different question, what we conclude now, and are worth keeping for that ([key-lifecycle.md](key-lifecycle.md#reading-a-packet-years-later-as-of-t)).
- **Re-serialised, normalised or parsed copies** of the packet. Only the exact bytes match `packet.sha256`.
- **Detached payloads, for re-verification.** A verifier needs only canonical actions, resource identifiers, data-class labels and digests (18), and a closure may give an effect's identity digest in place of its body (5.16). Payloads may still be needed for a dispute about what was said, which is outside this page.
- **State not used by any later packet's verdict.** State is the verifier's bookkeeping, not evidence (10.7). The state a packet was judged with must be kept with that packet's record; the state after the last packet of a stream is needed only if the stream may continue.

What can't go: the packet, the key set it was judged with, and the state it was judged with. Missing any of them, `retention_check.py` reports the check as held (exit 2), never as a pass.

## Retention promises in the evidence

Section 10.9 lets a grant require that receipts commit to keeping their evidence (`retention.for`, the longest period on the chain applies) and lets a receipt make that commitment (`retention.until`, `retention.by`). A commitment names a custodian and a date; it doesn't show the evidence still exists. A relying party's own store is a separate promise, made by whoever keeps it. A store that keeps verdicts for at least the longest `retention.for` of the grants they judged keeps its records as long as the receipts' custodians promised to keep theirs.

## The tool

`tools/retention_check.py VERDICT.json FOLDER`:
1. reads the record: a DSSE envelope (its signature checked first with `--signer-keys`, as 10.8 requires), an in-toto statement, or a bare predicate;
2. finds, anywhere under the folder, the packet by the SHA-256 of its bytes, the key set by the SHA-256 of its JCS form, and the mandate where the statement names one;
3. looks for carried state in a file named `<packet sha256>.state.json`. This name is a convention of this tool only; the specification gives the record no pointer to the state ([open question 1](#open-questions));
4. re-runs the Python reference verifier and compares the record it gives with the stored one, member by member, `verifier` and `mandate` excepted.

Exit 0: everything is present and the record reproduces. Exit 1: it doesn't (another verdict, or another build that changed a rule), with the differing members. Exit 2: something needed is missing, so the check is held. Exit 3: the record can't be read, or its envelope doesn't verify.

`--selftest` builds four bundles from [`interop/key-lifecycle/as-of/case-1.json`](../interop/key-lifecycle/as-of/case-1.json): complete (exit 0), today's key set in place of the one the record names (exit 2: the record's key set is missing, and the tool doesn't substitute another), no packet (exit 2), and a record whose verdict was edited (exit 1).

## Open questions

The specification is silent on these:

1. **The state a verdict used.** 10.7 asks a verifier to publish the state it relied on, and 10.8 says the record doesn't cover it, but the record has no member naming it (by digest, say). A later checker can't tell which state goes with which record, or that none was used.
2. **Other inputs.** A protected-resource list and revocation status sources are evaluation inputs (10.1) that the record doesn't name either.
3. **The build and its capabilities.** `verifier` holds a name and a version. Nothing defines how to name an exact build (a commit, a release digest) or the set of rules or capabilities it implemented, though a record made by an older build can differ from one made today for that reason alone.
4. **How long a relying party keeps.** 10.9 binds receipts' custodians, not relying parties.
5. **Crypto-shredding.** Section 18 recommends retention-bound keys. A packet whose fields a verifier needs can't be re-verified once they are shredded, and nothing says which fields can be.
6. **Where a key-set version is fetched from years later.** See [key-lifecycle.md, open question 1](key-lifecycle.md#open-questions).
