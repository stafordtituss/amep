# Sanction Gate receipts linked to AMEP withdrawals

The shared mapping ([MAPPING.md](MAPPING.md)) and the receipt-reference profile ([RECEIPT_REFERENCE.md](RECEIPT_REFERENCE.md)) agreed with Oleg Frolenko (Association Math.R) on [a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585), with a linkage check that runs on its own.

```
python3 -I link_check.py
```

**Committed before the run.** `expected.json` was written first. Its SHA-256 is `9d0653caad58deeabaee4a2e848d3e50a01901618b006c308135f5db23c60110`, and the first run matched it on all 9 cases.

| Case | Linkage |
|---|---|
| verified | `verified` |
| no reference | `absent`: AMEP's native result stands |
| receipt edited after the reference was signed | `contradicted` |
| `proposal_hash` differs from the mapping | `contradicted` |
| superseded issuance receipt missing | `unresolved` |
| withdrawal receipt missing | `unresolved` |
| no established mapping for the approval | `unresolved` |
| Sanction Gate signature not checked | `unresolved` |
| Sanction Gate signature fails | `contradicted` |

**Limits.** The receipts in `fixtures/` are synthetic stand-ins in Sanction Gate's shape, with a placeholder proof. They test the digest and identity binding (steps 2 and 4). The Sanction Gate signature (step 3) is checked under Sanction Gate's own profile, and its result is passed in. A run with real Sanction Gate receipts and that check is the next step, and is welcome as a pull request.
