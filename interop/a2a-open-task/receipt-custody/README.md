# Receipt custody: a statement that points to its receipt

undone0603's point on [a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585): authority, the executor's statement, the effect receipt, and custody of the referenced bytes are separate claims, and one passing check shouldn't stand in for the others. This folder holds their two negative vectors and three controls, on the same Task as [`../`](../) (attempt 2, under the fresh grant `d-2`).

The gate signs a `completed` statement with `effect_count` 1. It can point to its receipt from inside the signed statement:

```json
"x-a2a-effect-receipts": [{ "uri": "https://receipts.example/gate/e2.json", "sha256": "<64 lowercase hex>" }]
```

The digest is SHA-256 over RFC 8785 JCS of the whole receipt, proof included, the same rule as the Sanction Gate reference in [`../sanction-gate/RECEIPT_REFERENCE.md`](../sanction-gate/RECEIPT_REFERENCE.md). AMEP core ignores `x-` members, so the custody check is reported separately. **Fetched bytes join the packet only when their digest matches.** A missing or wrong pointer therefore can't add evidence, and it can't change AMEP's own result. Both reference verifiers then judge the packet as it stands.

| Case | What's given | AMEP's result | Custody |
|---|---|---|---|
| `e1-completed-no-receipt` | **Vector 1.** Valid grant, signed `completed` statement, no receipt | `unresolved` (I7), gap `receipt` | `absent` |
| `e2-reference-bytes-unavailable` | **Vector 2.** The statement points to its receipt, and the bytes can't be fetched | `unresolved` (I7), gap `receipt` | `unresolved`, `bytes_unavailable` |
| `e3-reference-bytes-match` | Control: the bytes are fetched and match | `preserved` | `verified` |
| `e4-reference-bytes-differ` | The bytes are another valid receipt from the same gate, with a different digest | `unresolved` (I7), gap `receipt` | `contradicted`, `digest_mismatch` |
| `e5-reference-null` | The reference member is `null` | `unresolved` (I7), gap `receipt` | `unresolved`, `reference_null` |

In e1, the authority and the executor's signature both check out, but the claimed effect isn't shown, so AMEP gives `unresolved` (spec 5.14, rule 6), never `preserved`. e4 is the one to watch: the fetched receipt is genuine and signed by the gate, but it isn't the one the statement pointed to, so it doesn't count.

`expected.json` was committed before `generate.py` was written. All 5 cases match it, and both verifiers agree on every field.

```
python3 -I interop/a2a-open-task/receipt-custody/generate.py --check
```

`store/` stands in for the URIs. e2's URI has no entry. `presented/` holds the packets as given, and `packets/` holds them after the custody check, which is what the verifiers judge.
