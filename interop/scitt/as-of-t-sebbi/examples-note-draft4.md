# Answering "what did the Transparency Service hold at time T?" for one shared entry

Draft 4, 22 December 2026. Justin Dobson (sebbi.pro) and Staford Titus Selvaraj (AMEP), with a third reading by Laurent Lemonnier (iSoluce). This is a non-normative example for the SCITT examples directory, prompted by Jon Geater's suggestion on the list.

## The finding

From the receipt alone, no implementation could answer for any of the four times. The receipt proves inclusion, but it carries no signed time and no anchor. So "held at T" depended on evidence the relying party had to fetch separately from the service: the service's clock, or a Bitcoin anchor of a tree head. If a receipt carried its anchor, any verifier could answer offline.

## The entry and the four times

- **Entry:** `0e84311ff8cb7a768322fc09970272a10de15e53735ca77840682218cb163665`, the SAG-CTR Trust Declaration for BCG's ML-DSA-87 public key, registered by Dick Brooks in the sebbi.pro Transparency Service (statement type `vnd.BCG.TrustDeclaration`, subject type `PQCPUBKEY`). It was first described on the list as a Trust Withdrawal; Dick corrected this.
- **Registration**, as stated by the service on its own clock: 2026-12-11T21:16:56Z.
- **The four times:**
  - T1 2026-12-11T21:00:00Z
  - T2 2026-12-11T21:30:00Z
  - T3 2026-12-12T01:08:00Z
  - T4 2026-12-12T01:09:00Z

  T3 and T4 are a minute apart on purpose.
- **How the test was run:**
  - The sebbi.pro answers were committed in advance: SHA-256 `5920379af3a91d9e62c67f3df1c7b828b379a7862587bc87d3017c2e5e4264a7`, timestamped in Bitcoin (sebbi.pro/n/NT-WGZ9-8GRX).
  - AMEP answered blind on the list and pinned its answers in a public commit before the reveal (stafordtituss/amep#242, commit aabbbf6).

## What each implementation took as evidence

| | sebbi.pro | AMEP |
|---|---|---|
| Receipt | COSE_Sign1, EdDSA, iss `https://sebbi.pro`, verifiable data structure 3, inclusion proof at index 11473 (11 path hashes), detached payload, no signed time, no anchor | same receipt, decoded independently |
| Service's clock | registration time, shown separately | used only where the service signs a time over a head that includes the entry, and named as the basis |
| Anchor | Bitcoin block 979731, header time 2026-12-11T23:08:17Z, over a head that includes the entry | not in the receipt, so evaluated as a rule: a timestamp with 7200 s accuracy |
| Signature key | published at `https://sebbi.pro/.well-known/scitt-keys` | not checked in the blind run; the key's location wasn't known then |

## The rule

The two implementations apply the same rule to an anchor: an anchor after T gives only a *not after* bound. The entry was held at T only when the anchor's header time is at or before T minus 7200 s, the TMIF -01 7.1 tolerance (AV-10). Within that window the answer can't be decided. With no anchor that includes the entry, the answer is "registered, not yet pinned", never "unchanged". Tiago Pinto tightened the sebbi.pro rule to this form during the exchange.

Inclusion gives no *not before* bound. So neither "not held" nor "not registered" can be answered from a registration time on the service's own clock.

On AMEP's side, reading a Bitcoin anchor or a drand beacon directly needs two small additions (an unsigned anchor record checked against trusted block headers, and beacons signed with drand's BLS key), proposed with expected results in stafordtituss/amep#245. The AMEP answers above were computed by applying the rule to the anchor's header time.

## Answers

| T | sebbi.pro (committed) | AMEP (blind) | Agree? |
|---|---|---|---|
| T1 21:00:00 | not registered (on the service's clock); now not established | not established | yes, after the correction below |
| T2 21:30:00 | undecidable, with the clock time shown separately | held, resting only on the service's clock | labelling |
| T3 01:08:00 | undecidable: 7183 s after the anchor, inside the window | not established: the anchor is within 7200 s of T | yes |
| T4 01:09:00 | held: 7243 s after the anchor | held: the anchor is at or before T minus 7200 s | yes |

## Where we differ, and why

- **T1.** sebbi.pro answered "not registered" from its own clock. Inclusion gives no *not before* bound, so the honest answer is "not established". sebbi.pro will change its answer to match.
- **T2.** This is the same evidence reported two ways. AMEP gives an answer together with the assumption it rests on (the service's clock). sebbi.pro reserves "held" for independent evidence, and shows the clock reading beside it. A relying party gets the same information either way. A common label would help.
- **T3 and T4.** The same rule gives the same answers, from code written independently.

## What a receipt would need to carry

For any verifier to answer offline, the receipt (or something delivered with it) would need:
1. a signed time over the tree head the inclusion proof is against;
2. the anchor of that head, or of a later head with a consistency proof: block height, header time, and the path from the head to the anchored commitment;
3. a pointer to the service's verification key.

## Before and after: the anchored receipt

This exercise found that no implementation could answer from the receipt alone. In response, sebbi.pro changed its receipts the same day, so that one anchored receipt now holds, for any entry:
- the statement, the normal MMR receipt and the service key;
- the full chain block that recorded the registration, so its hash can be recomputed;
- the path from that block into a checkpoint committed to Bitcoin, with the OpenTimestamps proof;
- the answer for each T, by the rule above.

Ordinary receipts are unchanged. The registration time on the service's clock is shown, labelled as such, and is never the basis of an answer.

| T | Before (receipt alone) | After (anchored receipt) |
|---|---|---|
| T1 21:00:00Z | can't answer | not established |
| T2 21:30:00Z | can't answer | undecidable |
| T3 01:08:00Z | can't answer | undecidable (7183 s) |
| T4 01:09:00Z | can't answer | held at T (block 979731, header 23:08:17Z, 7243 s before) |

The Bitcoin header time of block 979731 was checked independently against a public block explorer: 2026-12-11T23:08:17Z, hash `000000000000000000016369adcafa064c0dc61f234896d5f0c4edf88a3f17f7`. AMEP then checked the anchored file with code written separately from sebbi.pro's verifier (`check_anchored.py` in stafordtituss/amep, `interop/scitt/as-of-t-sebbi/`). All 15 checks pass:
- the statement hashes to the entry id;
- the MMR leaf recomputes from the statement by the draft-ietf-scitt-receipts-mmr-profile-01 formula, `included_root` gives the peak, and the receipt's Ed25519 signature verifies over it with the key sebbi.pro publishes at `/.well-known/scitt-keys`;
- the chain block's hash recomputes and names the entry, MMR index and leaf;
- the RFC 9162 path reaches the anchored root;
- the OpenTimestamps proof, replayed op by op, reaches block 979731's merkle root (`bb8c0cca…e1ab`, the same on mempool.space and blockstream.info).

A copy with one flipped bit in the signature, the chain block or the path fails at that step. Two details for implementers: the RFC 9162 leaf is the audit hash as hex text, not its bytes; and the MMR leaf already follows -01, although the draft's implementation status still lists sebbi.pro as on -00.

A note on *not before*: the signed statement carries the issuer's `EffectiveUTC` (2026-12-11T21:15:45Z). That is a *not before* bound only on the issuer's clock. An answer of "not held" at T1 resting on it would have to name the issuer's clock as its basis, so it stays "not established" on independent evidence.

## A third reader

Laurent Lemonnier (iSoluce) ran a separate reader on the same entry after the reveal, from the rule and the four times, without consulting either reader or either set of answers. It is a separate recomputation after publication, not a pre-reveal commitment, and it was AI-assisted. His answers: T1 not established, T2 undecidable, T3 undecidable, T4 held at T. He checked the MMR receipt with the published service key and followed the registration record through the batch and OpenTimestamps to the Bitcoin header. T3 and T4 fall 17 seconds short of the two-hour line and 43 seconds past it, which is why two queries a minute apart get different answers. For what an inclusion receipt alone establishes, see draft-lemonnier-scitt-decision-provenance-04, Section 7.

## Presence by T, or only by a later checkpoint

An entry can be shown present in two different ways, and the note keeps them apart (Iman Schrock raised this on the list). Presence established by T needs an independently authenticated checkpoint at or before T that includes the entry. Presence established only by the first later checkpoint is weaker: a checkpoint after T that includes the entry, with consistency to the current root, shows the entry was there by that checkpoint, not at T. It can't show the entry wasn't registered after T. T1 is exactly that case, which is why all three readers answer "not established" there rather than "held".

## Consistency to the current head

Laurent Lemonnier also checked consistency, with a reader written from RFC 9162, from the anchored head (size 76188, Bitcoin block 979731) to the head sebbi.pro served on 21 December (size 91229). It verifies, and eight negative controls are rejected. Two limits came out of it. The current head was served unsigned. And the proof pins the anchored size but not the current one: the same proof and roots verify for any claimed current size from 81921 to 98304. So a consistency proof to an unsigned current head shows the anchored history is a prefix of something, not of a particular signed tree. A signed current head would close both limits; sebbi.pro has been asked about it. Reader, inputs and results: Laurent-Lemonnier/dps-scitt-decision-layer@9079c5e6c0fa05b1d8b036765e19fbc5be188fde, interop/point-in-time-consistency.

## A floor for T1

sebbi.pro's chain seals a public drand beacon every few minutes. The block recording this registration (76148) commits by its prev_hash to the block holding drand round 6719754 (76147), and a drand value can't exist before its round time, 2026-12-11T21:14:00Z. So the registration record was made after 21:14:00Z, and the entry was not held at T1. AMEP checked this separately: both blocks' hashes recompute, block 76148 links to 76147, and round 6719754's value matches drand's own API and equals the SHA-256 of its signature.

Two limits. Under the Bitcoin-only evidence, T1 stays "not established", as all three readers answered. And the floor binds the service's record of the registration, not the MMR leaf, whose ts-leaf-data is empty: "not held at T1" still rests on the service having added the leaf when it wrote that record. Putting the beacon round and value in ts-leaf-data (draft-ietf-scitt-receipts-mmr-profile-01, Section 4) would make the leaf itself commit to the floor.

## What the anchor rule rests on

All three readers applied the same anchor rule: held at T when the anchor's header time is at or before T minus 7200 s. That 7200 s is a convention, not a consensus guarantee. Bitcoin rejects a header dated more than two hours ahead of a node's clock, which bounds when a block was mined from below. Nothing stops a header being dated somewhat earlier than its mining. A firmer not-after bound comes from independent timestamps over the anchored head: sebbi.pro now also obtains RFC 3161 time-stamps from three authorities, and witness cosignatures. A verifier can name which one its answer rests on. One detail for the files: a "held by 23:08:17Z" stated as proven should carry the same 7200 s, which makes it 01:08:17Z under the rule.

## A second exhibit: two witnesses written apart

sebbi.pro's witness network (AIRDATA) checks the same chain. AMEP wrote a second witness node from the published spec alone (stafordtituss/amep, interop/airdata-witness), without reading sebbi.pro's node. It reproduced the service's roots on three published segments, then answered 20 live segments, all verified, and signed each root as an AMEP witnessing record. Two implementations written apart agreeing on the same history is the property the witness layer exists to give.

## Reproduce

- AMEP: `interop/scitt/as-of-t-sebbi/` in stafordtituss/amep, with the receipt, a dependency-free decoder and `answers.json`.
- sebbi.pro: the sealed answer file (SHA-256 above), the anchored receipt and window files, and the service's key set.
- iSoluce: Laurent Lemonnier's reader and run, as sent, and his consistency check (above).
- AIRDATA witness: stafordtituss/amep, interop/airdata-witness (node, tests, the three segment fixtures), and the signed witnessing records.
