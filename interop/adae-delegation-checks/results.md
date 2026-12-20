# ADAE delegation-chain v1: AMEP probe results

The readings in `../adae-readings/amep_expected_readings_v1.json` were committed first (commit 802ab8d, file SHA-256 fd137619d1138321355bbb07e3cb8f0abecefac2643eb579fb6856c8121f4852). This run came after. The readings file was not edited.

## Setup

- AMEP at 2d2f391 (suite v0.3.43). Python reference package `packages/python` (`evaluate`), and JS reference package `packages/js` (`amep-protocol verify --json`).
- One packet per ADAE case in `packets/`, built from the fixture mapping in the readings file: a mandate for hop 0, delegations for hops 1 and 2 linked by parent id, one invocation for the request and one L3 receipt from an independent observer. AMEP 0.3 packets, version 2 proofs, deterministic test keys.
- Each ADAE mutation is reproduced on the AMEP record. A mutated hop is re-signed without refreshing the parent_digest below it, as ADAE does.
- The key set names controllers (org:acme, agent:a, agent:b) and no operators, so all records share one clock, as ADAE's fixture does.

## Result

All 29 agree with the readings on outcome, deciding invariant and blame, in both verifiers. Python and JS agree with each other on every case.

| Case | Reading | Python | JS |
|---|---|---|---|
| DEL-001 | preserved | preserved | preserved |
| DEL-002 | preserved | preserved | preserved |
| DEL-003 | unresolved I7, signature (invalid), ref node-0 | unresolved I7, signature (invalid), ref inv-1 | same as Python |
| DEL-004 | unresolved I7, signature (invalid), ref node-0 | unresolved I7, signature (invalid), ref inv-1 | same as Python |
| DEL-005 | preserved | preserved | preserved |
| DEL-006 | preserved | preserved | preserved |
| DEL-007 | unresolved I7, signature (invalid), ref node-1 | unresolved I7, signature (invalid), ref inv-1 | same as Python |
| DEL-008 | unresolved I7, signature (invalid), ref node-1 | unresolved I7, signature (invalid), ref inv-1 | same as Python |
| DEL-009 | violated I1, delegator | violated I1, delegator, "actions widened" | same |
| DEL-010 | violated I1, delegator | violated I1, delegator, "resources widened" | same |
| DEL-011 | violated I1, delegator | violated I1, delegator, "audiences widened" | same |
| DEL-012 | violated I1, delegator | violated I1, delegator, "validity extended (nbf)" | same |
| DEL-013 | violated I1, delegator | violated I1, delegator, "validity extended" | same |
| DEL-014 | violated I1, delegator | violated I1, delegator, "delegation depth not decreasing" | same |
| DEL-015 | violated I1, delegator | violated I1, delegator, "per-period limit raised for count:calls" | same |
| DEL-016 | violated I1, delegator | violated I1, delegator, "per-period limit raised for iso4217:USD" | same |
| DEL-017 | preserved | preserved | preserved |
| DEL-018 | violated I2, agent | violated I2, agent, "audience outside claims" | same |
| DEL-019 | violated I2, agent | violated I2, agent, "action outside claims" | same |
| DEL-020 | violated I2, agent | violated I2, agent, "resource outside claims" | same |
| DEL-021 | unresolved I7, well_formed_packet | unresolved I7, well_formed_packet, "duplicate object id" | same |
| DEL-022 | violated I1, delegator, node-2 | violated I1, delegator, "node-2: signed by agent:b, who holds neither node-1 nor the root mandate" | same |
| DEL-023 | violated I1, delegator | violated I1, delegator, "validity extended" | same |
| DEL-024 | violated I1, delegator | violated I1, delegator, "validity extended (nbf)" | same |
| DEL-025 | unresolved I7, well_formed_packet | unresolved I7, well_formed_packet, "unsupported amep_version" | same |
| DEL-026 | unresolved I7, verifier_support, node-0 | unresolved I7, verifier_support, node-0 | same |
| DEL-027 | preserved | preserved | preserved |
| DEL-028 | preserved | preserved | preserved |
| DEL-029 | preserved | preserved | preserved |

## Where the verifiers disagree with the readings

One detail, in four cases. For a chain record whose signature fails (DEL-003, DEL-004, DEL-007, DEL-008), the readings put the gap's `ref` on the record (node-0 or node-1). Both verifiers put it on the invocation, inv-1. The cause, `invalid`, matches. Section 10.5.1 says only that `ref` is "the id of the object concerned", so the spec doesn't settle which. Worth a sentence in the spec either way.

## A variant: operators named

A first run named an operator on every key (op:acme, op:agent-a, op:agent-b, op:host, op:payments-api) and declared no `clock_skew`. Then every case the readings call preserved (DEL-001, 002, 005, 006, 017, 027, 028, 029) came out unresolved (I2), gap `ordering`, ref node-0, in both verifiers. That is Section 5.12.3 (v0.3.20): with different operators on the default bound, a window edge decides nothing within the reach, so a preserved can't rest on it. ADAE's fixture has one clock, so the main run names no operators. The reject cases were unchanged. Packets in `packets_operators_named/`, raw output in `raw_results_operators_named.json`.

## Files

- `packets/`: the 29 packets and key sets.
- `raw_results.json`: every result from both verifiers.
- The builder and runner are in `../adae-tools/`.
