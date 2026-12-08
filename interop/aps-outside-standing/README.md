# APS standing held from outside the chain, as AMEP evidence

This folder runs the Agent Passport System's `lifecycle-outside-the-chain-standing` family (Agent-Authority-Conformance/aps-conformance-suite, an LF Decentralized Trust lab) as AMEP evidence. The family covers three cases where standing is held from outside the chain a grant runs through:
- **LC-H-004:** a board whose suspension of an officer counts only with quorum;
- **LC-H-005:** a replacement grant from an external body under an order;
- **LC-H-006:** a disputed root held by a neutral forum.

Every vector is `candidate_against_proposed`: proposed text, not draft-03.

**Inputs.** `fixtures/lifecycle-outside-the-chain-standing/chain.json` and `vectors.json` at corpus commit `a282797`, vendored unchanged in `vendor/`. Their SHA-256s equal the family's own `CHECKSUMS.sha256`:
- `chain.json`: `0a1342910fdf9dd73064b5ae74a23b4277454ce405f03344e85d5ddb6b170879`;
- `vectors.json`: `064c8b06740c9373503bbf678f2dc559e84e35b5925bd394dc2a257273087cb0`.

No corpus code is run.

## The mapping

The family's verdicts are per chain, so the comparison is per chain. For every chain a vector names, the chain's leaf agent acts within its leaf grant at the fixture's `now`. AMEP's verdict on that action is compared with the family's verdict for that chain:

| Family verdict | AMEP |
|---|---|
| `valid` | `preserved` |
| `invalid` | `violated` (I6) |
| `suspended` | `violated` (I6). AMEP has no suspension separate from revocation, and at `now` the two give the same answer. |
| `not_established` | `unresolved` |

**The chains** are imported with their own APS keys, derived from the fixture's published labels and checked against its public keys. All ten records' `delegation_id`s and signatures recompute from draft-pidlisnyi-aps-04 §4.1.

**The records outside the chain** map mechanically onto objects AMEP already has, so AMEP decides and the adapter doesn't:

| Record | AMEP evidence |
|---|---|
| A board's suspension | One revocation of the targeted record per signer, each signed by that signer's key |
| The terminated root | A revocation signed by the employer's key. The fixture gives no time, so the adapter uses 10:30 (any time before the action gives the same verdict). |
| An order's `standing_ref` | The replacement mandate's `standing.status_ref` (spec §5.12.4). The registry answers `in_force` only if it lists the ordering body. |
| A forum's determination | A revocation, signed by the deciding forum's key, of each claim chain whose claimant it didn't choose |
| A deposit | Nothing: AMEP has no counterpart |

## Results

| Vector | Chain | APS | AMEP | |
|---|---|---|---|---|
| LC-H-004-a, quorum of 4 met | OFFICER | suspended | violated (I6) | match |
| LC-H-004-b, 3 of 7 | OFFICER | valid (suspension not established) | violated (I6) | **differs** |
| LC-H-004-c, bylaws require 5, 4 sign | OFFICER | valid | violated (I6) | **differs** |
| LC-H-004-d, bylaws require 5, 5 sign | OFFICER | suspended | violated (I6) | match |
| LC-H-004-e, one signer not seated | OFFICER | valid | violated (I6) | **differs** |
| LC-H-004-f, signed only by a non-participant | OFFICER | valid | violated (I6) | **differs** |
| LC-H-004-g, bylaws name 3, below the majority floor | OFFICER | valid | violated (I6) | **differs** |
| LC-H-004-h, one director | OFFICER | valid | violated (I6) | **differs** |
| LC-H-005-a to -f | TERMINATED | invalid, all six | violated (I6), all six | match |
| LC-H-005-a, order with standing | REINSTATED | valid | preserved | match |
| LC-H-005-c, ordering body not in the registry | REINSTATED | not_established | unresolved (I7) | match |
| LC-H-005-e, order with no standing reference | REINSTATED | not_established | preserved | **differs** |
| LC-H-006-a, held with a forum, undecided | both claims | not_established | preserved, both | **differs** |
| LC-H-006-b, forum chooses P | P / Q | valid / invalid | preserved / violated (I6) | match |
| LC-H-006-c, determination from another forum | P / Q | not_established | preserved / violated (I6) | **differs** |
| LC-H-006-d, hold not secured | both | not_established | preserved, both | **differs** |
| LC-H-006-e, no hold at all | both | not_established | preserved, both | **differs** |
| LC-H-006-f, determination names a non-party | both | not_established | violated (I6), both | **differs** |
| LC-H-006-g, bond, forum chooses Q | P / Q | invalid / valid | violated (I6) / preserved | match |
| LC-H-006-h, determination before the deposit | P / Q | not_established | preserved / violated (I6) | **differs** |

**14/33 per-chain verdicts as mapped:** LC-H-004 2/8, LC-H-005 8/9 and LC-H-006 4/16. AMEP's JavaScript and Python verifiers agree on all 33 packets.

## What the differences show

They have one cause. AMEP checks that a lifecycle record is signed by a key with role `issuer`, but not that the signer has standing over the record it ends or vouches for. The spec already states this limit (§12.5). It shows up in four ways:
- **Quorum (LC-H-004):** AMEP has no way to say that a revocation counts only when a quorum of a body's members signs it. Any one director's signature ends the officer's chain. AMEP behaves like the family's `well-formed-record-suffices` control, minus even the roster check.
- **Who may revoke (LC-H-004-f, LC-H-006-c):** any issuer key's revocation counts, from a non-participant or from a forum that wasn't named. `interop/aps-chain-selection`'s probe shows the same thing between two root principals.
- **Required standing (LC-H-005-e):** a relying party can't say that an issuer key's grants count only with a standing source. A mandate that names none is `preserved`, as §5.12.4 states.
- **A root held pending a forum (LC-H-006-a, -d, -e, -h):** AMEP has no state in which an issuer's grants wait on a named third party, so both claims pass. LC-H-006-f is different: a forum's signed answer naming a non-party is the forum's own inconsistency, and AMEP would still trust it under the proposed fix.

The gap write-up proposes one rule for all four. Under it, the expected result is 31/33 for this family. The two exceptions are LC-H-006-f, by design. `interop/aps-chain-selection`'s probe would come out `preserved`.

## Run it

```
node interop/aps-outside-standing/run.mjs
```

This writes `keys.json`, `packets/` and `results.json`, and runs the Python verifier on every packet.
