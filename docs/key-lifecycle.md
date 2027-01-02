# Key lifecycle: rotation, retirement, compromise and reading a packet years later

*Non-normative profile.* This page adds no rule. It says how to use the key-set members the specification already has, so that evidence signed today can still be judged after its keys have rotated, been retired or been stolen. Every statement below cites the section of [the specification](../spec/amep-v0.2.md) it rests on. Where the specification says nothing, the point is listed under [open questions](#open-questions) instead of being answered here.

The vectors in [`interop/key-lifecycle/`](../interop/key-lifecycle/) pin each case. Both reference verifiers agree on all 19 judgements (15 vectors under the current key set, and 2 packets under two versions of it):

```
python3 -I interop/key-lifecycle/generate.py --check
python3 -I verifier/python/amep_verifier.py --check interop/key-lifecycle
node verifier/typescript/amep_verifier.mjs interop/key-lifecycle
```

## What a key-set entry can say

| Member | Meaning | Section |
|---|---|---|
| `nbf`, `exp` | The interval in which the key signs. It includes `nbf` and excludes `exp`. | 12.4 |
| `revoked` | Present and not `false`: the key signs nothing, at any time. | 12.4 |
| `revoked_at` | The instant from which the key signs nothing. Treated like `exp`. | 12.4 (v0.3.22) |
| `suspect_from` | The earliest time a compromise may have begun. Refuses nothing by itself; it moves the deadline for proof of existence back to that time. | 12.4, 12.4.1 (v0.3.28) |
| `retirement.grants`, `retirement.records` | Digests of the grants, and of other records, that the operator states the key signed before it was retired. | 12.4.1 |
| `clock_skew` | The key's clock bound, used to compare its times with another operator's. | 5.12.2 |
| `operator`, `controller` | Who runs the key, and who holds it. A citation or a timestamp counts as proof of existence only from another operator. | 12.5, 12.4.1 |
| `accuracy` | For a `timestamp` key: the accuracy that applies when a timestamp states none. | 5.12.8 |

A record is placed in its key's interval by its own time: `t`, `executed.t` for a receipt, `issued_at` for a mandate, a delegation (v0.3.22) or an approval (v0.3.28). A malformed time places it outside (12.4). A signature outside the interval is refused with cause `key_status` (12.4, 10.5.1). AMEP treats a refused signature as missing evidence, so the result is `unresolved`, not `violated`.

## Rotation with overlap

Two keys of one operator, the outgoing one with `exp` and the incoming one with an earlier `nbf`, overlap for the time between. Nothing in the specification names an overlap: it follows from the two intervals (12.4).

The difference between the two keys in the overlap is that the outgoing key's interval **ends**. Any record signed by a key whose interval ends counts only if something shows it existed before the end (12.4.1; grants since v0.3.22, every record since v0.3.28). The claimed `issued_at` doesn't suffice, because whoever holds the key after the end could backdate it. A key whose interval has no end needs none of this (12.4.1).

So, in the overlap:
- **Sign new records with the incoming key.** Its `issued_at` places them, with no anchor needed (`rotation--new-key-in-the-overlap`).
- **Anchor what the outgoing key signed.** Any one of these is enough (12.4.1):
  - the key's retirement manifest lists the record's digest (`rotation--old-key-in-the-overlap-listed-in-its-retirement-manifest`);
  - a record of another operator commits to its digest before the end by more than the two clocks' bound, as a host's `authority_digest` does for a grant (`rotation--old-key-in-the-overlap-cited-by-the-host-before-the-end`);
  - a timestamp of its digest from an independent instrument, with `t + accuracy` before the end (`retirement--receipt-time-stamped-when-made`).
- **Without an anchor** the result is `unresolved` (I7), need `proof_of_existence` (`rotation--old-key-in-the-overlap-with-no-proof-of-existence`). It is never `violated` on timing alone (12.4.1).
- A record dated outside a key's interval is refused, cause `key_status`, on either side of the overlap (`rotation--old-key-after-its-end`, `rotation--new-key-before-its-start`).

The specification's own advice for rotation is in 12.4.1, "Cost": time-stamp records whose keys rotate, have hosts cite the approvals they rely on (`approval_digest`), and list in the retiring key's manifest the records it signed. A scheduled rotation (`exp`) needs these anchors as much as a revocation does (`retirement--receipt-with-no-anchor`).

## Retirement against compromise

These are different facts, and the key set can say which one happened:

| What happened | Key set | Records before the end | Records after it | Section |
|---|---|---|---|---|
| Retired on schedule, or early, with no compromise | `exp`, or `revoked_at` | count where anchored before the end; `unresolved` (`proof_of_existence`) otherwise | refused (`key_status`) | 12.4, 12.4.1 |
| Compromised, detected later | `revoked_at` at detection, `suspect_from` at the earliest possible start | count where anchored before `suspect_from` | in the suspect window: `unresolved`, never `preserved`, never `violated`; after `revoked_at`: refused | 12.4.1 ("Suspected compromise") |
| Compromised, nothing it signed is to be trusted | `revoked: true` | refused, anchored or not | refused | 12.4 |

With `suspect_from`, the deadline for every non-grant record is the earliest of `exp`, `revoked_at` and `suspect_from` (12.4.1, "Every record"). So:
- an honest receipt time-stamped when it was made, before `suspect_from`, keeps counting (`compromise--receipt-time-stamped-before-suspect-from`);
- a receipt dated inside the suspect window can't show it existed before `suspect_from`, even with a timestamp (`compromise--receipt-in-the-suspect-window`);
- a receipt dated before `suspect_from` but first anchored after it is exactly what a thief could have backdated (`compromise--backdated-receipt-time-stamped-late`);
- `revoked: true` refuses the anchored honest receipt too (`compromise--revoked-true-voids-honest-records-too`).

Section 17 says a key rotated after a suspected compromise SHOULD carry `suspect_from`. Section 12.4 also says a key set SHOULD mark a compromised key `revoked` rather than rely on its `exp`, because a record with no time of its own can be checked for revocation only. The two pieces of advice pull in different directions for a key whose records are anchored; see [open question 3](#open-questions).

**Don't delete.** A key set SHOULD keep retired and rotated keys with their intervals rather than delete them, so grants they signed can still be placed (12.4). A deleted key makes every record it signed `unknown_key` (10.5.1), which can't be told apart from an attacker's key.

## Key-set history and checkpoints

The key set is the verifier's trusted input (12.4.1, 12.5). A key substituted in the key set can't be detected from the packet; that is the key set's provenance (10.5.1). The specification therefore says nothing about how a key set is published, versioned or anchored, beyond the well-known location of 12.4. What it does give:
- a key set's identity: the SHA-256 of its JCS form, `keyset.sha256` in a verdict record (10.8);
- the rule that two parties with the same packet and key set get the same record (10.8);
- the advice to keep retired keys (12.4);
- transparency logs, for revocations (5.12.7) and as an informative profile for AMEP objects and checkpoints (12.6). They are not defined for key sets.

**A practice this page suggests, and the specification doesn't define:** keep every version of the key set, each named by its JCS SHA-256, and register each version's digest in a transparency log (for example as a SCITT signed statement, as 12.6 suggests for objects) when it is published. A verdict record's `keyset.sha256` then locates the exact version, and the log's inclusion shows when that version existed. [Open question 1](#open-questions) asks whether this should become a rule.

## Reading a packet years later (as of T)

There are two questions, and they need different key sets:

1. **What did the verifier conclude, and was it right on what it had?** Re-run with the key set the verdict record names (`keyset.sha256`). By 10.8, any conforming verifier gives the same record. [`tools/retention_check.py`](../tools/retention_check.py) does this, and won't substitute another key set (see [retention.md](retention.md)).
2. **What do we conclude now, knowing what we know since?** Re-run with the current key set. It may record a compromise found later, and the verdict may move.

[`interop/key-lifecycle/as-of/`](../interop/key-lifecycle/as-of/) pins both. A receipt dated 701 by `kl-obs-compromised`, time-stamped at 702:
- under [`history/keys-0950.json`](../interop/key-lifecycle/history/keys-0950.json), the key set held at 950 before the compromise was known, it is `preserved`;
- under the current `keys.json`, which records `suspect_from: 600` and `revoked_at: 1000`, it is `unresolved` (I7), need `proof_of_existence`.

Each verdict record names its key set by digest, so both answers are reproducible and the difference is explained by the two key sets. A receipt time-stamped at 502, before the suspect window, keeps `preserved` under both (case 2).

So a relying party that may need to re-verify later keeps the key set **as of the time of the verdict**, not only today's. Today's key set answers question 2 and can't answer question 1.

**Long-term algorithm strength.** Section 12.2 makes ML-DSA hybrid signatures OPTIONAL for archival profiles and says nothing else about evidence that must outlive its algorithm. Proof of existence (12.4.1) shows a record existed before a time; it doesn't renew the strength of the signature itself. See [open question 5](#open-questions).

## Open questions

The specification is silent on these, and this page doesn't answer them:

1. **Key-set provenance.** How a key-set version is published, signed or logged, and how a verifier obtains the version in force at a time T. The verdict record names a key set by digest (10.8) but nothing says where to get it.
2. **Which key set a later check uses.** 10.8 makes a record reproducible under its own key set. Nothing says whether a relying party re-checking years later should use that key set, the current one, or both, nor how a verifier reports which.
3. **`revoked` against `suspect_from`.** Section 12.4 advises marking a compromised key `revoked`; Sections 12.4.1 and 17 advise `revoked_at` with `suspect_from`, which keeps anchored honest records. Since v0.3.28 proof of existence covers records with no time of their own too (12.4.1, "Every record"), so the case 12.4's advice was written for may no longer need `revoked`. Which to use is not stated.
4. **Grants and `suspect_from`.** The grant rule of 12.4.1 names the end as `exp` or `revoked_at`; the every-record rule names the earliest of `exp`, `revoked_at` and `suspect_from`, and excludes grants ("which keeps the rule above and its gap"); 12.4 says `suspect_from` moves the deadline without naming record kinds. Whether `suspect_from` moves a grant's deadline is not stated clearly. The vectors here don't pin it.
5. **Evidence that outlives its algorithm.** No re-time-stamping or archive-renewal rule (such as RFC 4998 Evidence Record Syntax, or ETSI's long-term validation) exists for AMEP records.
6. **Can recording a compromise later make a verdict `violated`?** 12.4.1 says AMEP never reports `violated` on a key's timing alone, and the vectors here show `preserved` moving to `unresolved`. Whether a later-recorded compromise can, through another rule, move a result to `violated` is not stated.
7. **Overlap length.** Nothing says how long an overlap should be, or how far a key's `nbf` may precede its first use.
