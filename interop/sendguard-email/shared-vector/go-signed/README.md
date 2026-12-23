# The shared vector, signed in Go by SendGuard

Sokos Lee (SendGuard) signed both objects in `../to-sign/`, as pinned at `a933ad2`, with a standalone Go helper using `crypto/ed25519` and two fresh test-only keys, one per role. He posted them on stafordtituss/amep#243. The three files here are the JSON blocks from that comment, unchanged:

| File | What |
|---|---|
| `approval.json` | the approval with `args_digest`, signed under `sendguard-approver-go-test-4ac48755af1b` |
| `condition_status.json` | the combined `recipient_not_suppressed` staple, signed under `sendguard-policy-go-test-d921dc19292e` |
| `jwks.json` | the two public keys, as a JWKS (RFC 8037 OKP, `x` base64url). **Test only.** |

Before signing with his own keys, Sokos reproduced both test-seed signatures in `../SIGNING.md` byte for byte in Go. His canonical bytes and version-2 signing inputs matched `../to-sign/records.json` exactly, including the timestamp strings and the order of `inputs`.

| Object | Canonical bytes | Signing input | Seed signature |
|---|---:|---:|---|
| `approval` | 304 | 323 | 64/64 bytes matched |
| `condition_status` | 476 | 503 | 64/64 bytes matched |

He then ran `../verify-theirs.py` (`ALL CHECKS PASSED`) and checked the three approval cases with the JavaScript reference package. Both implementations agree at `a933ad2`:

| Case | Current | Proposed |
|---|---|---|
| S01 · Matching arguments | `preserved` | `preserved` |
| S02 · Edited body sent under the original approval | `preserved` | `violated` (I8, agent) |
| S03 · Arguments changed in transit | `violated` (I2, transport) | `violated` (I2, transport) |

For `condition_status`, the pinned content, proof format and Ed25519 signature all check out. Neither reference verifier evaluates the condition itself yet.

## Checked here too

Each signature verifies under the key `jwks.json` gives for its `kid`, over `"AMEP-v0.3" 0x00 kind 0x00` followed by the RFC 8785 form of the object without `proof` (spec 12.2). The check used Python's `cryptography` and the reference package's `signing_input`. The objects without their proof are exactly `../to-sign/*.unsigned.json`. The byte counts are the same as Sokos's: 304 and 323 for the approval, 476 and 503 for the condition status.

```
python3 -I interop/sendguard-email/shared-vector/verify-theirs.py \
  --approval interop/sendguard-email/shared-vector/go-signed/approval.json \
  --condition-status interop/sendguard-email/shared-vector/go-signed/condition_status.json \
  --jwk interop/sendguard-email/shared-vector/go-signed/jwks.json
```

That gives `ALL CHECKS PASSED`, with today's readings `preserved`, `preserved` and `violated` (I2, transport), as in `../expected.json`.

These are shared test vectors with Sokos's permission (#243). Both keys are test keys, so a valid signature here doesn't identify anyone. What these files show is that an independent Go signer and AMEP's reference code build the same bytes.
