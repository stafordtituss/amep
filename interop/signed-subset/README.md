# Signed subset: the suite for a signature-only verifier

Some verifiers check signed records but don't decide mandates, for example an integrity or signature verifier. They can't be scored on the whole suite. `signed-subset.json` lists where they can, by what the verifier has to check:

- `accept`: positive vectors. Every signature verifies over its own signing input, every key is in `vectors/keys.json` with a role that may sign that kind of record and an interval that holds the record's own time, and every record of a signed kind is signed. A verifier in any tier must accept all of them.
- `reject.signature`: must-reject vectors decided by a signature that fails: it doesn't verify, its encoding fails the checks of spec 12.2, or its key id isn't in the key set. This needs only the signature bytes and the public keys.
- `reject.missing_signature`: must-reject vectors decided by a record of a signed kind with no signature at all. No positive vector has an unsigned record, so refusing one never rejects a positive.
- `reject.key_set`: every signature verifies, and the signing key's own entry decides: it has no role that may sign that kind of record (12.5), or it is revoked, or the record's own time is outside its `nbf`, `exp` or `revoked_at` (12.4). This needs the key set's roles and intervals, and no other AMEP rule.

A vector is listed only where that check decides it. Everything else is out of scope for a signature-only verifier: independent observation (I10), proof that a record existed before its key ended (12.4.1), whose key an actor's signature is (5.8.4), a delegation its own delegate signed, one signer behind two contents, proof versions, and every vector that needs carried verifier state. Report those as out of scope, never as a pass or a fail.

At commit f37b45ce the signature tier is exactly the 12 vectors Konrad Gruszka (B7N0DE) selected on 23 December 2026, before he saw my own list of 67. My list mixed in vectors where every signature verifies and something else decides; his comparison of 31 December showed which 55 those were and why, and the tiers here follow it. `--check` fails if any of his 12 leaves the signature tier. Reason texts marked `kg` are his.

| Tier | at f37b45ce | at e01b57af |
|---|---|---|
| accept | 212 | 256 |
| reject.signature | 12 | 13 |
| reject.missing_signature | 4 | 4 |
| reject.key_set | 12 | 12 |
| must-reject out of scope | 676 | 818 |

    python3 -I tools/signed_subset.py --check

Asked for by Konrad Gruszka (proofbundle). It also fits prokura-verify (@taheri-h), which checks offline bundle integrity and Ed25519 signatures only.
