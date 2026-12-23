# Signing the two objects in Go with SendGuard's own test key

Sokos Lee offered on #243 to sign two objects from Go with a dedicated Ed25519 test key, separate from production keys, and post them back for cross-verification. This file pins both objects exactly and says what to sign, what to attach and how to publish the key. Our own signature of each, from a published test seed, is included so the canonicalization can be checked before your key is used: with our seed, your code should produce exactly our bytes.

The two objects, with every member fixed:

- `to-sign/approval.unsigned.json`: SendGuard's approval, carrying `args_digest` (proposed, case group S in `interop/dispatch-conditions`).
- `to-sign/condition_status.unsigned.json`: the combined `recipient_not_suppressed` staple from SendGuard's policy key, with its three `inputs`, `observed_at`, `as_of` to the millisecond and `rev` (proposed, case A30 in `interop/dispatch-conditions`).

They use the same ids, times and `args_digest` as the rest of this vector.

## 1. The signing input

AMEP's version-2 proofs (spec Section 12.2) sign a domain-separated input, so a signature made for one record kind can never be presented as another:

```
"AMEP-v0.3" || 0x00 || kind || 0x00 || RFC 8785(object without "proof")
```

- `"AMEP-v0.3"` is the 9 ASCII bytes `414d45502d76302e33`.
- `kind` is the object's `kind` member as UTF-8: `approval` or `condition_status`.
- The canonical form is RFC 8785 of the object exactly as in the `.unsigned.json` file, with no `proof` member at all. The rules this vector relies on are in the [README](README.md#the-rfc-8785-rules-this-vector-uses): sorted member names, no whitespace, minimal string escaping, integers only, times as the strings given, no trailing newline.

The signature is plain Ed25519 (RFC 8032, not Ed25519ph or Ed25519ctx) over those bytes, in Go `ed25519.Sign(priv, input)`.

## 2. The approval

Canonical form (304 bytes):

```
{"args_digest":"e3d83584a432677065e7f952c8fb6b93e2ec42b9606eb304007b683a75362d39","effect_digest":"5581484a45b83342ec7ab22490dc5ab77378d8916dce5e2dabe28835270911da","expiry":"2026-12-24T09:00:00.000Z","id":"appr_01JFM8Q302","issued_at":"2026-12-21T09:00:00.000Z","kind":"approval","presence":"chat_user"}
```

Canonical bytes in hex:

```
7b22617267735f646967657374223a2265336438333538346134333236373730363565376639353263386662366239336532656334326239363036656233303430303762363833613735333632643339222c226566666563745f646967657374223a2235353831343834613435623833333432656337616232323439306463356162373733373864383931366463653565326461626532383833353237303931316461222c22657870697279223a22323032362d31322d32345430393a30303a30302e3030305a222c226964223a22617070725f30314a464d3851333032222c226973737565645f6174223a22323032362d31322d32315430393a30303a30302e3030305a222c226b696e64223a22617070726f76616c222c2270726573656e6365223a22636861745f75736572227d
```

Signing input: the prefix `414d45502d76302e3300` `617070726f76616c` `00`, then the bytes above (323 bytes in all).

What the members mean:

- `args_digest`: SHA-256 of the RFC 8785 form of the arguments `{from, to, subject, body}`, from your fixture.
- `effect_digest`: SHA-256 of `{"action":"email.send","effect":"external_send","resource":"mailto:prospect@acme.example"}`, the executed effect without its time. It binds the recipient and the action, and `args_digest` binds the message.
- `presence`: `chat_user`, the human approved in a chat client (Slack).
- `issued_at` and `expiry`: the resolution time and 72 hours later, your token TTL.

With our test seed for `sendguard-approver-test-1` (seed `22bd962782aa0027c470b8f7efb1f7a3586e1f2b80bd2b78f93c83a6b6a450bc`), the signature is:

```
150ea9265b0e32fabd95ad4658923acd6cfaae8ec79f87d58cc03385526696ba58f956b1740a94b7bd8f1f111e22da10e617c7ded827602cc742c96ebcd7480b
```

The signed object is `to-sign/approval.signed-by-test-seed.json`.

## 3. The condition staple

Canonical form (476 bytes):

```
{"as_of":"2026-12-21T09:14:40.125Z","condition":"recipient_not_suppressed","holds":true,"id":"cs-recipient-1","inputs":[{"input":"workspace_optout","observed_at":"2026-12-21T09:14:40.000Z"},{"input":"blocklist","observed_at":"2026-12-21T09:14:39.750Z"},{"input":"esp_suppression","observed_at":"2026-12-21T09:14:39.500Z"}],"kind":"condition_status","observed_at":"2026-12-21T09:14:39.500Z","rev":41,"subject":"b5286c4c8443e5fe722dfc4b692133fd84ae608ad201bf83f0feb7e552f4aa2c"}
```

Canonical bytes in hex:

```
7b2261735f6f66223a22323032362d31322d32315430393a31343a34302e3132355a222c22636f6e646974696f6e223a22726563697069656e745f6e6f745f73757070726573736564222c22686f6c6473223a747275652c226964223a2263732d726563697069656e742d31222c22696e70757473223a5b7b22696e707574223a22776f726b73706163655f6f70746f7574222c226f627365727665645f6174223a22323032362d31322d32315430393a31343a34302e3030305a227d2c7b22696e707574223a22626c6f636b6c697374222c226f627365727665645f6174223a22323032362d31322d32315430393a31343a33392e3735305a227d2c7b22696e707574223a226573705f7375707072657373696f6e222c226f627365727665645f6174223a22323032362d31322d32315430393a31343a33392e3530305a227d5d2c226b696e64223a22636f6e646974696f6e5f737461747573222c226f627365727665645f6174223a22323032362d31322d32315430393a31343a33392e3530305a222c22726576223a34312c227375626a656374223a2262353238366334633834343365356665373232646663346236393231333366643834616536303861643230316266383366306665623765353532663461613263227d
```

Signing input: the prefix `414d45502d76302e3300` `636f6e646974696f6e5f737461747573` `00`, then the bytes above (503 bytes in all).

What the members mean:

- `subject`: SHA-256 of the UTF-8 string `mailto:prospect@acme.example`, the call's resource, so a suppression feed never publishes the address.
- `holds`: `true`, the recipient is not suppressed.
- `as_of`: when your policy key signed, to the millisecond. `rev` (41) orders statuses with the same `as_of` for one key, condition and subject, and must increase.
- `observed_at`: the observation time of the oldest required input, here the ESP lookup at 09:14:39.500. A condition's `max_age` is measured from it, so a fresh staple over a stale cached lookup reads stale.
- `inputs`: yes, include them on the combined staple. They show which sources the combined check read and how old each was. An input you couldn't read goes in as `{"input": "esp_suppression", "unavailable": true}`, and then `holds` must not be `true`.

The array order of `inputs` is signed, so keep the order given.

With our test seed for `sendguard-policy-test-1` (seed `070dcca70ff7a2b33a0272d5b4f85d624728f5b9b5de8ffe4e3715b846d5bcb5`), the signature is:

```
a793c929d799c7655ea11312bc8b3c2eaa0fcfd654039b04fbd8fabe051860ec20d88848850cd7b36ef593630d440798cfcc749c55062f5f6f44d38c833dfe03
```

The signed object is `to-sign/condition_status.signed-by-test-seed.json`.

## 4. The proof member to attach

Add one member, `proof`, to each object, with your test key's `kid`:

```json
"proof": {"kid": "<your kid>", "alg": "Ed25519", "v": 2, "sig": "<signature as 128 lowercase hex characters>"}
```

Exactly these four members. `v` is the integer 2, `alg` is the string `Ed25519` (not `EdDSA`), and `sig` is lowercase hex, not base64. Nothing else in the object changes. The `proof` member isn't part of what you sign, so its position in the file doesn't matter.

You can use one key for both objects, or two. In AMEP terms they're different roles, `approver` for the approval and `condition` (proposed) for the staple, and a production deployment would likely keep them apart.

## 5. Publishing your test public key

Post a JWK, or a JWKS with one entry per key:

```json
{"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "<your kid>", "alg": "EdDSA", "use": "sig", "x": "<32-byte public key, base64url, no padding>"}]}
```

That's RFC 8037. AMEP's key set (Section 12.4) carries the same key with `x` as lowercase hex, so `verify-theirs.py` converts it.

## 6. How your key is named in AMEP

In the key set (`keys.json`), each key gets its roles, who controls it and who operates it, and its clock skew:

```json
"<your kid>": {"kid": "<your kid>", "alg": "Ed25519", "x": "<hex>", "roles": ["approver"], "controller": "service:sendguard", "operator": "op:sendguard", "clock_skew": 2}
```

For the staple key, `"roles": ["condition"]` and no controller.

Standing for the approval comes from the grant, which names your key in `approval.by` (Section 5.10.1):

```json
"approval": {"by": ["<your kid>"]}
```

Standing for the staple comes from the condition, which names your key in `by`. The condition sits on a conditional approval (case group E in #243), or on the grant's `claims.conditions`:

```json
{"name": "recipient_not_suppressed", "by": ["<your kid>"], "max_age": 300, "subject": "resource"}
```

The approval you sign here is a plain approval, for the `args_digest` vector. With conditions it becomes kind `conditional_approval` with a `conditions` list, and otherwise the same members.

## 7. Checking what you post

```
python3 -I interop/sendguard-email/shared-vector/verify-theirs.py --approval approval.json --condition-status condition_status.json --jwk jwks.json
```

For each object it checks that the unsigned part is exactly the pinned one, that the proof has the right shape and a `kid` in your JWK(S), and that the Ed25519 signature verifies over the signing input. For the approval it then puts your approval into this vector's packets, names your `kid` in the grant's `approval.by`, re-signs the invocation that cites it with our test host key, and prints what the reference verifier reads beside `expected.json`. The staple is a proposed record kind that no reference verifier reads yet, so for it only the signature is checked. `--self-test` runs the same checks on our seed-signed copies.
