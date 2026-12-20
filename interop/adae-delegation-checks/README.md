# AMEP expected readings for ADAE delegation-chain v1

`amep_expected_readings_v1.json` gives AMEP's expected reading for each of the 29 vectors in `adae.delegation-chain.v1`, next to ADAE's own `delegation_chain_v1_checks.json`.

## Provenance

- AMEP: `spec/amep-v0.2.md`, suite v0.3.43, commit 2d2f391.
- ADAE: danielcarredano/ADAE at 9ee92b6. The SHA-256 of the two ADAE files read is in the JSON.
- The readings come from the AMEP spec only. Each names the section that decides it.

## Readings first

This file was committed before any AMEP verifier ran on packets built from these cases. The commit order is the record of that. Results of the later run go in a separate file and do not change this one. Where AMEP and ADAE differ, the difference is recorded. Neither side changes to match.

## Mapping

| AMEP | ADAE |
|---|---|
| preserved | valid true, every check proved |
| violated | valid false, first blocking check false |
| unresolved | valid false, first blocking check unproved |

AMEP reports one deciding invariant per call, not an outcome per check. Each case also names the ADAE check that the deciding AMEP rule corresponds to, and says whether the two agree.

The fixture mapping (envelopes to a mandate and delegations, max_hops to depth, spend and call ceilings to limits, keys to the verifier's key set) is in `fixture_mapping` in the JSON. Each case says whether its reading is direct, the closest AMEP can give, or not applicable.

## Counts

- By outcome: 14 violated, 7 unresolved, 8 preserved.
- Against ADAE: 13 agree, 3 agree on another check, 6 differ in outcome class (AMEP unresolved where ADAE reads false), 4 differ in decision (AMEP preserved where ADAE rejects), 3 not applicable.

## One observation on the fixture

ADAE re-signs a mutated envelope without refreshing the parent_digest of the envelope below it. In 22 of the 27 reject vectors the hop below the mutation therefore carries a stale parent digest too. The first blocking check is then fixed by evaluation order, though the rules say order is not prescribed. AMEP's readings don't depend on this, because AMEP links a hop to its parent by id.
