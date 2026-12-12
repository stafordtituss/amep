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
| *(frolenko-1)* the issuance's signature is invalid | `contradicted` |
| *(frolenko-2)* the issuance's signature not checked | `unresolved` |
| *(frolenko-3)* the reference member is `null` | `unresolved` |
| *(frolenko-4)* the resolved issuance is another receipt | `contradicted` |

**On real Sanction Gate receipts.** Oleg Frolenko ran the check at 92533fe against three receipts issued by the Sanction Gate reference and signed with its TEST-gate key, with his expected results committed first (sanction-gate `aa56127`, evidence at `3e2333d`). It found two bugs: a genuine withdrawal read as `contradicted` (a basis literal and snake-case field names), and a broken issuance signature could read as `verified` (one flag for two signed objects). Both are fixed. His three receipts are in `fixtures/sanction-gate-3e2333d/` (Apache-2.0), and his six native cases now give his pre-committed results (`expected-sanction-gate.json`):

| Native case | Linkage |
|---|---|
| `native_matching` | `verified` |
| `native_one_byte` | `contradicted` |
| `native_uri_unavailable` | `unresolved` |
| `native_no_reference` | `absent` |
| `native_issuance_missing` | `unresolved` |
| `native_reissuance_as_withdrawal` | `contradicted` |

The whole-JCS digests of all three receipts equal those Sanction Gate's own run printed. The signature results for these cases are the ones Sanction Gate's verifier reported in that run; this checker does not verify Sanction Gate signatures itself. His three compatibility controls use projections signed in his run, which aren't reproduced here; `frolenko-1` and `frolenko-2` cover the same branches on synthetic receipts.

**Limits.** Apart from `fixtures/sanction-gate-3e2333d/`, the receipts in `fixtures/` are synthetic stand-ins with a placeholder proof. They test the digest and identity binding (steps 2 and 4). The Sanction Gate signature (step 3) is checked under Sanction Gate's own profile, and its result is passed in. That run has now been done once, by Oleg Frolenko, on the reference's TEST receipts (above). Steps 1 (the AMEP withdrawal's own verification) and the steward's standing in precision 4 are outside this script.
