# APS key rotation as AMEP evidence

This folder runs the Agent Passport System's `key-rotation-historical` family (Agent-Authority-Conformance/aps-conformance-suite, an LF Decentralized Trust lab) as AMEP evidence. It uses AMEP's issuance-time rules (spec §12.4 and §12.4.1, suite v0.3.22). The family found the gap those rules close (stafordtituss/amep#125).

**Inputs.** `fixtures/key-rotation-historical/delegations.json` and `vectors.json` at corpus commit `a282797`, vendored unchanged in `vendor/`:
- `delegations.json`: SHA-256 `2b33f66f36e31cf9788a664743653f52a7f704da8cb9cfae9d03f65bb3bf83b5`;
- `vectors.json`: SHA-256 `138738d5067b7bfd39e55d73cacfe040c2aeb9e7b17d2f02dd13e955b02947cb`.

No corpus code is run.

## The mapping

- **The grants:** each APS record becomes an AMEP mandate with the same `issued_at`, grants and window, signed with the same key. K1 and K2 are derived from the fixture's published labels (its `mint.py`), and checked against the fixture's public keys before use.
- **The key set:** K1's interval ends at the rotation boundary (`exp`), and K2's starts there (`nbf`).
- **The boundary evidence:** the fixture's evidence, which its test profile accepts as proof of signing time, is carried as K1's retirement manifest (§12.4.1). That's the key set's statement of which grants K1 signed before it retired.

## Results

| Case | APS expected | AMEP | Reading |
|---|---|---|---|
| KRH-01: before the rotation, signed with K1, evidence present | valid | **preserved** | match |
| KRH-02: after the rotation, signed with K2 | valid | **preserved** | match |
| KRH-03: after the rotation, signed with the retired K1 | invalid, SIGNATURE_INVALID | **unresolved** (I7, signature refused, cause `key_status`) | same finding, AMEP's outcome word: AMEP treats a signature it must refuse as missing evidence, never as a violation |
| KRH-04: before the rotation, signed with K2, not yet valid | invalid, SIGNATURE_INVALID | **unresolved** (I7, cause `key_status`) | as KRH-03 |
| KRH-05: before the rotation, signed with K1, no evidence | indeterminate, KEY_AMBIGUOUS | **unresolved** (I7, need `proof_of_existence`) | match |

**Before suite v0.3.22**, AMEP could give a result for only KRH-01 and KRH-02. Its grants had no issuance time, so a retired key, a not-yet-valid key and an unproven backdated claim were all outside what it checked.

## Run it

```
node interop/aps-key-rotation/run.mjs
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/aps-key-rotation/packets/KRH-05-indeterminate-boundary-no-evidence.json --keys interop/aps-key-rotation/keys.json --json
```

AMEP's JavaScript and Python verifiers agree on all five.
