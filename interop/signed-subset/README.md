# Signed subset: the suite for a signature-only verifier

Some verifiers check signed records but don't decide mandates, for example an integrity or signature verifier. They can't be scored on the whole suite. `signed-subset.json` lists the vectors where they can:

- `accept`: positive vectors in which every object's proof verifies as a plain signature under `vectors/keys.json`. A signature verifier must accept all of them.
- `reject`: must-reject vectors whose deciding reason is a signature or key check: an invalid or missing signature, a proof that doesn't verify, a key outside its validity, an unverifiable revocation or withdrawal, or one signer signing two different states. Entries marked `may_need_key_roles` can also fail because the signer lacks the role, which comes from AMEP's key set.
- `positive_but_signed_over_another_input`: positive vectors that carry log checkpoints or witness records, which sign a different input than the object itself. They are listed so that a generic signature check failing on them isn't mistaken for a wrong vector.

Vectors that need carried verifier state are left out. Every other suite vector is out of scope for a signature-only verifier, and should be reported as out of scope, never as a pass.

    python3 -I tools/signed_subset.py --check

Asked for by Konrad Gruszka (proofbundle). It also fits prokura-verify (@taheri-h), which checks offline bundle integrity and Ed25519 signatures only.
