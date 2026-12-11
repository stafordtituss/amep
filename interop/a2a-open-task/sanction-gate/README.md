# Sanction Gate receipts linked to AMEP withdrawals

The shared mapping ([MAPPING.md](MAPPING.md)) and the receipt-reference profile ([RECEIPT_REFERENCE.md](RECEIPT_REFERENCE.md)) agreed with Oleg Frolenko (Association Math.R) on [a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585), with a linkage check that runs on its own.

```
python3 -I link_check.py
```

Standard library only: it runs on a bare Python, with its own RFC 8785 canonical form.

**Committed before the run.** `expected.json` was written first. Its SHA-256 is `9d0653caad58deeabaee4a2e848d3e50a01901618b006c308135f5db23c60110`, and the first run matched it on all 9 cases. The anchor is that published hash, not commit order: `expected.json` landed in the same commit as the code (879cd1a).

**Independent run.** Brennan Zambo (AER-1) ran it cold at 879cd1a and reimplemented the canonical form and the linkage logic from the two documents alone, with no AMEP code: 9 of 9 agree, with byte-identical digests ([#166](https://github.com/stafordtituss/amep/pull/166#issuecomment-7634903267)). His five extra mutants are now cases `zambo-1` to `zambo-5`. Their expected results (`expected-added.json`) were written after his run, so they are regression cases rather than pre-committed ones. His run also found that the check needed the `cryptography` package, through the AMEP package; it no longer does.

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
| *(zambo-1)* receipt is not an open withdrawal | `contradicted` |
| *(zambo-2)* malformed reference (uppercase hex) | `unresolved` |
| *(zambo-3)* `sanction_id` differs in the issuance only | `contradicted` |
| *(zambo-4)* withdrawal receipt without `supersedes` | `unresolved` |
| *(zambo-5)* edited receipt, signature not checked | `contradicted`: a digest mismatch stands on its own; only `verified` needs the signature |

**Limits.** The receipts in `fixtures/` are synthetic stand-ins in Sanction Gate's shape, with a placeholder proof. They test the digest and identity binding (steps 2 and 4). The Sanction Gate signature (step 3) is checked under Sanction Gate's own profile, and its result is passed in. A run with real Sanction Gate receipts and that check is the next step, and is welcome as a pull request.
