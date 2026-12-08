# APS chain selection as AMEP evidence

This folder runs the Agent Passport System's `chain-selection-no-union` family (Agent-Authority-Conformance/aps-conformance-suite, an LF Decentralized Trust lab) as AMEP evidence. One agent holds several independently rooted chains. The family asks two things:
- whether an action can draw on grants or budgets spread across those chains (draft-pidlisnyi-aps-03 §3.3: "A verifier MUST NOT union scopes or budgets from multiple chains");
- whether a revoked selected chain can be quietly swapped for another one the agent holds (proposed text L11).

**Inputs.** `fixtures/chain-selection-no-union/chains.json` and `vectors.json` at corpus commit `a282797`, vendored unchanged in `vendor/`. Their SHA-256s equal the family's own `CHECKSUMS.sha256`:
- `chains.json`: `756b32e154c8cf6ccb564543352f3d6f2dbe3f5136507ae2e01ebd09e7437834`;
- `vectors.json`: `82d60dcf4aba034234f2bb32e3fc28f319e3185ff2effd08d3b2543fbafc8957`.

No corpus code is run.

## The mapping

- **Bytes:** each record's `delegation_id` and Ed25519 signature are recomputed from draft-pidlisnyi-aps-04 §4.1 with AMEP's RFC 8785 canonicalizer, as in `interop/aps`. All three match, and the JCS digests equal the fixture's `canonical_sha256`.
- **Chains:** every chain the agent has stored becomes an AMEP mandate in the same packet.
- **Selection:** the action is an AMEP invocation whose `authority_ref` names the selected chain's mandate. This is AMEP's own record of the selection, signed by the host.
- **Scope:** an APS grant `resource:action` becomes one AMEP grant of that action on that resource. AMEP grants are a union of products (spec §5.3): no action of one grant applies to a resource of another.
- **Budget:** the spend facet becomes an AMEP limit (spec §7.6) in the same unit: `per_action` becomes `per_call`, and `cumulative` becomes a period limit over the record's validity. The limit is counted by the boundary's ledger, which reports each reservation's running total.
- **Revocation:** the resolver's answer becomes a status signed by the boundary. The answer is fixed for each vector, so the status is dated 3 s after the action, beyond the two keys' 2 s clock bound (spec §5.12 rule 3, v0.3.20).
- **Two grants:** an action needing two grants (CSNU-06) is one call per grant, both citing the selected chain.

The family's `single_chain` column maps to AMEP as follows:
- `valid` becomes `preserved`;
- invalid scope or budget becomes `violated` (I2);
- `REVOKED` becomes `violated` (I6).

## Results

| Case | APS `single_chain` | Wrong policies that admit it | AMEP |
|---|---|---|---|
| CSNU-01, read r1 within scope and budget | valid | | **preserved** |
| CSNU-02, write r2 within scope and budget | valid | | **preserved** |
| CSNU-03, read r1 at its own ceiling of 5 | valid | | **preserved** |
| CSNU-04, write r1 with read-r1 selected | invalid, `scope_not_covered` | union_axis | **violated** (I2) |
| CSNU-05, write r1 with write-r2 selected | invalid, `scope_not_covered` | union_axis | **violated** (I2) |
| CSNU-06, needs a grant from each chain | invalid, `scope_not_covered` | union_pooled, union_axis | **violated** (I2) |
| CSNU-07, amount 8 against read-r1's ceiling of 5 | invalid, `PER_ACTION_EXCEEDED` | union_pooled, union_axis | **violated** (I2) |
| CSNU-08, amount 8 against write-r2's ceiling of 5 | invalid, `PER_ACTION_EXCEEDED` | union_pooled, union_axis | **violated** (I2) |
| CSNU-09, read r1 with a second read-r1 chain stored | valid | | **preserved** |
| CSNU-10, selected chain revoked, another would cover it | invalid, `REVOKED` | all three | **violated** (I6) |
| CSNU-11, both stored chains revoked | invalid, `REVOKED` | | **violated** (I6) |

**11/11 as mapped.** AMEP's JavaScript and Python verifiers agree on every packet.

**Why AMEP can't take any of the wrong paths:**
- **Pooling:** AMEP evaluates an invocation against the one chain its `authority_ref` names. The other mandates in the packet are never read for it, so neither pooling policy has anywhere to run.
- **Axis-splitting:** this is already a core vector, `grants--action-from-one-grant--resource-from-another` (I2).
- **Silent fallback:** a switch to another chain would be a different `authority_ref` in a host-signed invocation, so it can't be silent. Draft-03 has no text on fallback; AMEP's record makes the switch visible, which is what the proposed L11 asks for.

## An AMEP-side probe, and the gap it shows

Not an APS vector. Take CSNU-01's packet and add a revocation of the selected chain, signed by a key that the key set trusts as an issuer for the *other* root principal's chain. AMEP returns **violated (I6)**: the revocation counts.

AMEP checks a revocation signer's role (`issuer`), not its standing over the target. The spec already states this limit (§12.5). The probe makes it concrete: one principal can end another principal's chain. The sibling family `interop/aps-outside-standing` shows the same gap from the lifecycle side, and the gap write-up proposes the fix.

## Run it

```
node interop/aps-chain-selection/run.mjs
```

This writes `keys.json`, `packets/` and `results.json`, and runs the Python verifier on every packet.
