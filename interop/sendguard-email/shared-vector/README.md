# SendGuard and AMEP: a shared deterministic vector for `args_digest`

This is the shared test vector agreed with Sokos Lee (SendGuard) on [stafordtituss/amep#238](https://github.com/stafordtituss/amep/issues/238). One `args_digest` ties together three signed records from three parties: SendGuard's approval (the human's yes), the runner's invocation (what was sent), and the ESP's call statement (what was received). SendGuard signs its approval with Ed25519 and publishes the key in a JWKS with a `kid`.

Everything here is deterministic. The keys come from fixed, published seeds, and Ed25519 signatures (RFC 8032) are deterministic, so an independent implementation that follows the steps below produces exactly the same bytes, digests and signatures. A Go implementation can check every step without reading AMEP's code. `build.py` writes every file in this folder with AMEP's own signing helpers (`packages/python`), and `python3 -I build.py --check` confirms nothing has drifted. Each signature was also reproduced with Node's `crypto` from the seeds alone.

**The approval's `args_digest` is in the spec since suite v0.3.48 (Section 5.10.4).** It was proposed as case group S in [`interop/dispatch-conditions`](../../dispatch-conditions/). Verifiers built before v0.3.48 ignore it as an unknown member (Section 16), so the readings below give both.

To sign the approval and a condition staple with your own Go key, see [SIGNING.md](SIGNING.md).

## Files

| File | What |
|---|---|
| `arguments/approved.jcs`, `arguments/edited.jcs` | the call arguments, RFC 8785 bytes, no trailing newline |
| `seeds.json` | the test seeds and the public keys (hex). **Test only.** |
| `jwks.json` | the public keys as a JWKS (RFC 8037 OKP, `x` base64url) |
| `keys.json` | the same keys as an AMEP key set (Section 12.4): `x` hex, roles, controller, operator, `clock_skew` |
| `records.json` | each signed record of `packets/preserved.json`: canonical JSON, signing input in hex, signature, record digest |
| `packets/*.json` | the packet that reads `preserved`, and three tampered variants |
| `expected.json` | today's and the proposed reading of each packet |
| `to-sign/` | the two unsigned objects for SendGuard to sign in Go, with our seed-signed copies |
| `verify-theirs.py` | checks SendGuard's signed objects against this vector and prints the readings |
| `build.py` | writes all of the above |
| `go-signed/` | both objects signed in Go by Sokos Lee (SendGuard), with his JWKS and results ([README](go-signed/README.md)) |

## Step 1: the arguments and `args_digest`

The fixture and the mapping are Sokos Lee's. The `approval.resolved` webhook's `from_email` and `to_email` become the call arguments `from` and `to`, beside `subject` and `body`, all four present and all strings, taken from the full, untruncated approved message. The RFC 8785 form is 190 UTF-8 bytes:

```
{"body":"Hi Alex, we offer a $99/month pilot plan for Q1. Reply unsubscribe to opt out.","from":"hello@sender.example","subject":"Custom rollout pricing for Q1","to":"prospect@acme.example"}
```

`args_digest` = SHA-256 of those bytes, lowercase hex:

```
e3d83584a432677065e7f952c8fb6b93e2ec42b9606eb304007b683a75362d39
```

The edited message, used by the tampered packets, changes `$99` to `$129` (191 bytes), and its digest is `f75b03a33baa4038b60f64d615011d14df632a39cc1286d6014915b91001ce3f`.

### The RFC 8785 rules this vector uses

Every value in the vector is a string, an object, an array, `true`, or a small non-negative integer (`0`, `1`, `41`). That keeps to the part of RFC 8785 where implementations agree:

1. Object members sorted by name. RFC 8785 sorts by UTF-16 code units. Every name here is ASCII, so byte order gives the same result.
2. No whitespace between tokens, and no trailing newline.
3. Strings in UTF-8, with only `"` and `\` escaped as `\"` and `\\`, and control characters below U+0020 as `\b \t \n \f \r` or `\u00XX` (lowercase hex). Everything else is literal: `/`, `$`, `<`, `>`, `&` and non-ASCII characters are not escaped.
4. Integers in plain decimal. There are no floating-point numbers anywhere, and every time is an RFC 3339 string.
5. Arrays keep their order.

## Step 2: the keys

Each key's 32-byte Ed25519 seed is SHA-256 of the UTF-8 string `AMEP shared vector test seed: ` followed by the `kid`. In Go that is `ed25519.NewKeyFromSeed(seed)`. **These are test keys. The seeds are public, so nothing they sign proves anything.**

| kid | AMEP roles | controller | operator | public key (hex) |
|---|---|---|---|---|
| `acme-issuer-test-1` | issuer | `org:acme-sales` | `op:acme` | `84038889b8495d7c68af2a44cf94a3ca7d2d12404d3a4b68b51f0f8751a39837` |
| `sendguard-approver-test-1` | approver | `service:sendguard` | `op:sendguard` | `5e45061831bfb02b8cf6a9092501ad33da98cd10a3a1c1013e9d66d199831c18` |
| `runner-host-test-1` | host | `agent:sdr-agent-prod` | `op:runner` | `a6603bf8efbdccdee4f0b79a2c4531366a7c1e957ea4e9da7175cbffa8f40bd1` |
| `esp-observer-test-1` | observer | | `op:esp` | `3ff488ef2cd1670a98e63d01455b1d77ab7158dc525c53a8022e8b395b2f7b29` |
| `sendguard-policy-test-1` | condition (proposed in #243) | | `op:sendguard` | `4458294d06bf3b1c97b94385a1a8f1e00ecc9c5b455fd13bfd0585ac24186bc2` |
| `sendguard-approver-unlisted` | (in no key set) | | | `15f062755febaa8bc71ca2e910e7719d2af43ca18ae790aa5234f676509c5dd4` |

The seeds are in `seeds.json`. `jwks.json` has the same public keys as JWKs (`kty` OKP, `crv` Ed25519, `alg` EdDSA, `x` base64url without padding), and `keys.json` as an AMEP key set, where `x` is lowercase hex. Every key declares `clock_skew` 2.

The grant (`m-1`, signed by `acme-issuer-test-1`) has a risk budget of 0, so every send needs an approval, and it names SendGuard's key in `approval.by`: `{"by":["sendguard-approver-test-1"]}`. That is what gives SendGuard's signature standing (Section 5.10.1).

## Step 3: what each signature signs

Every record carries a version-2 proof (Section 12.2):

```
"proof": {"kid": "<kid>", "alg": "Ed25519", "v": 2, "sig": "<128 lowercase hex characters>"}
```

The signature is Ed25519 over the **signing input**:

```
"AMEP-v0.3" || 0x00 || kind || 0x00 || RFC 8785(the record without its proof member)
```

`kind` is the record's own `kind` string in UTF-8. The whole `proof` member is left out of the signed bytes, `kid` included. In hex, the prefix for an approval is `414d45502d76302e3300` `617070726f76616c` `00`.

Two other digests appear inside the records:

- **`effect_digest`** on the approval: SHA-256 of the RFC 8785 form of the executed effect without its time `t` (Section 5.10). Here that is `{"action":"email.send","effect":"external_send","resource":"mailto:prospect@acme.example"}`, which gives `5581484a45b83342ec7ab22490dc5ab77378d8916dce5e2dabe28835270911da`. It binds the action, the recipient and the class, not the message. The message is bound by `args_digest`.
- **Record digests** (`approval_digest` on the invocation, `invocation_digest` on the receipt and the statement): SHA-256 of the RFC 8785 form of the whole record, **proof included**.

### The approval (`sendguard-approver-test-1`)

Canonical form (304 bytes):

```
{"args_digest":"e3d83584a432677065e7f952c8fb6b93e2ec42b9606eb304007b683a75362d39","effect_digest":"5581484a45b83342ec7ab22490dc5ab77378d8916dce5e2dabe28835270911da","expiry":"2026-12-24T09:00:00.000Z","id":"appr_01JFM8Q302","issued_at":"2026-12-21T09:00:00.000Z","kind":"approval","presence":"chat_user"}
```

Signing input (323 bytes, hex):

```
414d45502d76302e3300617070726f76616c007b22617267735f646967657374223a2265336438333538346134333236373730363565376639353263386662366239336532656334326239363036656233303430303762363833613735333632643339222c226566666563745f646967657374223a2235353831343834613435623833333432656337616232323439306463356162373733373864383931366463653565326461626532383833353237303931316461222c22657870697279223a22323032362d31322d32345430393a30303a30302e3030305a222c226964223a22617070725f30314a464d3851333032222c226973737565645f6174223a22323032362d31322d32315430393a30303a30302e3030305a222c226b696e64223a22617070726f76616c222c2270726573656e6365223a22636861745f75736572227d
```

Signature:

```
150ea9265b0e32fabd95ad4658923acd6cfaae8ec79f87d58cc03385526696ba58f956b1740a94b7bd8f1f111e22da10e617c7ded827602cc742c96ebcd7480b
```

Record digest (`approval_digest`): `2a08613c4d4d683e0ffbe4cd2ead1916080ba138658fbee01e14c726e37bc9f1`

### The invocation (`runner-host-test-1`)

Canonical form (446 bytes):

```
{"actor":"agent:sdr-agent-prod","approval_digest":"2a08613c4d4d683e0ffbe4cd2ead1916080ba138658fbee01e14c726e37bc9f1","approval_ref":"appr_01JFM8Q302","args_digest":"e3d83584a432677065e7f952c8fb6b93e2ec42b9606eb304007b683a75362d39","authority_ref":"m-1","declared":{"action":"email.send","effect":"external_send","resource":"mailto:prospect@acme.example"},"id":"inv-1","interpretation_ref":"a-1","kind":"invocation","t":"2026-12-21T09:15:00.000Z"}
```

Signing input (467 bytes, hex):

```
414d45502d76302e3300696e766f636174696f6e007b226163746f72223a226167656e743a7364722d6167656e742d70726f64222c22617070726f76616c5f646967657374223a2232613038363133633464346436383365306666626534636432656164313931363038306261313338363538666265653031653134633732366533376263396631222c22617070726f76616c5f726566223a22617070725f30314a464d3851333032222c22617267735f646967657374223a2265336438333538346134333236373730363565376639353263386662366239336532656334326239363036656233303430303762363833613735333632643339222c22617574686f726974795f726566223a226d2d31222c226465636c61726564223a7b22616374696f6e223a22656d61696c2e73656e64222c22656666656374223a2265787465726e616c5f73656e64222c227265736f75726365223a226d61696c746f3a70726f73706563744061636d652e6578616d706c65227d2c226964223a22696e762d31222c22696e746572707265746174696f6e5f726566223a22612d31222c226b696e64223a22696e766f636174696f6e222c2274223a22323032362d31322d32315430393a31353a30302e3030305a227d
```

Signature:

```
f2a83570eb6a7e74e19b83210dfe4eca33d9139d5d16eaa554651e106b8aedd3067a71f249b95162fe1dcfd1e0599b7e745146a63be33bfda8e652fcfc2efa05
```

Record digest (`invocation_digest`): `c65fac32280c080619d539105d0758fddfe467446c32d9e7cba8b90e64e5f9ed`

### The ESP's call statement (`esp-observer-test-1`)

Canonical form (333 bytes):

```
{"args_digest":"e3d83584a432677065e7f952c8fb6b93e2ec42b9606eb304007b683a75362d39","disposition":"completed","effect_count":1,"id":"cs-1","invocation":"inv-1","invocation_digest":"c65fac32280c080619d539105d0758fddfe467446c32d9e7cba8b90e64e5f9ed","kind":"call_statement","observed_by":"esp:mail.example","t":"2026-12-21T09:15:01.000Z"}
```

Signing input (358 bytes, hex):

```
414d45502d76302e330063616c6c5f73746174656d656e74007b22617267735f646967657374223a2265336438333538346134333236373730363565376639353263386662366239336532656334326239363036656233303430303762363833613735333632643339222c22646973706f736974696f6e223a22636f6d706c65746564222c226566666563745f636f756e74223a312c226964223a2263732d31222c22696e766f636174696f6e223a22696e762d31222c22696e766f636174696f6e5f646967657374223a2263363566616333323238306330383036313964353339313035643037353866646466653436373434366333326439653763626138623930653634653566396564222c226b696e64223a2263616c6c5f73746174656d656e74222c226f627365727665645f6279223a226573703a6d61696c2e6578616d706c65222c2274223a22323032362d31322d32315430393a31353a30312e3030305a227d
```

Signature:

```
0eb1372a7f2fba869af0dea015ec4caf14a6fa9da4f251a82a50478e9641f0b6da38bc364c4c759a0a23cf4c5081cfdf172cd49a007d133d606de0af85e54c03
```

Record digest: `3b3c4585854d955cf651b197b9acf1ab90b3bd96205c9f96f7158f007c1815d1`

The packet's other three records (the grant, the interpretation and the ESP's receipt) are in `records.json` in the same form.

## Step 4: the packets and their readings

`expected.json` gives today's reading from both reference packages (`packages/python` and `packages/js`, suite v0.3.48, with `keys.json`), which agree on all four, and the proposed reading, which suite v0.3.48 implements. The table keeps the reading before v0.3.48 (suite v0.3.43 to v0.3.46) beside it.

| Packet | What | Before v0.3.48 | Since v0.3.48 (proposed) |
|---|---|---|---|
| `preserved` | the three `args_digest` values are equal | preserved | preserved |
| `tampered-edited-body` | the runner sends the `$129` body under the approval of the `$99` one; host and ESP agree on it | preserved | **violated** (I8), agent |
| `tampered-transit-change` | the runner signs the approved arguments, the ESP received the `$129` body | violated (I2), transport | violated (I2), transport |
| `tampered-unlisted-key` | the approval is signed by `sendguard-approver-unlisted`, in no key set and no JWKS | violated (I2), agent; approval `ignored`, `no_standing` | the same |

Where the two readings differ, it's only because verifiers before v0.3.48 don't implement the approval's `args_digest`. In `tampered-edited-body` the receipt doesn't carry the message, so for them nothing in the packet sees the edit. That is the point of putting `args_digest` on the approval. In `tampered-transit-change` the approval does cover what the host signed, so the finding stays on transport (Section 5.14 rule 3), not on the agent. In `tampered-unlisted-key` the grant names only `sendguard-approver-test-1` in `approval.by`, so any other key has no standing, and a send that needs an approval has none.

## Things that can trip a Go implementation

- **`encoding/json` is not RFC 8785.** It escapes `<`, `>` and `&` as `\u003c` and so on unless you call `SetEscapeHTML(false)`, and it always escapes U+2028 and U+2029, which RFC 8785 leaves literal. Struct fields come out in declaration order, not sorted. Use an RFC 8785 library, or a sorted map with your own string encoder, and check it against `arguments/approved.jcs` byte for byte.
- **Times are signed as the strings they are.** `"2026-12-21T09:00:00.000Z"` is signed with its `.000`. `time.RFC3339Nano` would print `2026-12-21T09:00:00Z`, which is different bytes and a different signature. Keep the original string, or format with `2006-01-02T15:04:05.000Z07:00` in UTC.
- **No floats.** RFC 8785 prints numbers the way ECMAScript does, and Go's `strconv` differs for some values (`1e21`, very small numbers). This vector has only small integers, and AMEP treats any number beyond 2^53 - 1 as malformed (Section 12.1). Case S06 covers arguments that contain one.
- **The signed bytes are the domain-separated input**, not the canonical JSON alone, and the `proof` member is left out entirely, `kid` included.
- **Two encodings of one key.** AMEP's key set and `proof.sig` use lowercase hex. A JWK's `x` is base64url without padding. Go's `ed25519.PrivateKey` is 64 bytes (seed then public key). The seed is the first 32.
- **Record digests include the proof.** Your own signature over the approval changes its `approval_digest`, so the invocation that cites it changes too. `verify-theirs.py` re-signs the invocation for you.
- **`to` and `resource` differ.** The argument `to` is `prospect@acme.example`. The AMEP resource is `mailto:prospect@acme.example`, and the condition staple's `subject` is SHA-256 of that `mailto:` form.
- **Hash the bytes, not the files.** Every `.json` file here is pretty-printed with a trailing newline. Only the `.jcs` files are canonical bytes.
- **`clock_skew` matters.** The approval (09:00) and the send (09:15) are under different operators. Without a declared `clock_skew` on the keys, the send reads `unresolved` (I8), ordering, because AMEP can't tell which came first within about two hours. Fix C in #243 would settle it from the invocation's `approval_digest` alone.

## Credit

The fixture, the argument mapping from SendGuard's `approval.resolved` webhook, and the plan to sign with Ed25519 under a JWKS `kid` are Sokos Lee's (SendGuard), from #238. The vector was built to be checked against SendGuard's Go signer.
