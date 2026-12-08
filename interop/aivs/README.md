# An AIVS proof bundle read as AMEP evidence

This is a worked example for the W3C Agentic Integrity Verification Specification Community Group (public-aivs), as offered on its list.

**What it does.** It takes the example bundle published with the AIVS v1.0 draft (github.com/swarmsync-ai/aivs-spec at `3feb32e`, `examples/`, MIT licence, vendored unchanged in `vendor/`). The bundle is checked two ways:
1. **AIVS:** is the session log intact? This layer recomputes the hash chain from the draft's section 3 alone.
2. **AMEP:** did what the agent did stay within what the user allowed?

No AIVS code is run.

**The short version:**
- **The two answer different questions, and they fit together.** AIVS shows the sequence of actions is intact. AMEP reads that sequence against a grant.
- **Where they meet, one gap matters.** The fields an authority check needs, which URL and which inputs, are outside the AIVS row hash.

## Layer 1: the AIVS chain

| Check | Result |
|---|---|
| The published bundle, recomputed from §3.1 and §3.4 | chain OK; chain hash `7a98cea3…` matches `manifest.json` |
| Row 1's URL changed in `inputs_json`, and row 2's extracted results emptied in `outputs_json` | **chain OK, same chain hash** |
| Row 1's `tool_name` changed | chain broken at row 1 |

The middle row is by design, as the draft says. The row hash covers seven fields (`id`, `session_id`, `action_type`, `tool_name`, `cost_cents`, `timestamp`, `prev_hash`), and the note after §4.3 keeps `inputs_json`, `outputs_json` and `error` out of it, "to allow output truncation and input redaction without breaking the chain".

The consequence is wider than the note suggests, and it contradicts three other statements in the draft:
- **§3.3** says "modification of any field is detectable". It isn't detectable for those three fields.
- **§4.4** says the stored `js_code` "provides cryptographic proof of exactly what code ran". But `js_code`, and the `code_hash` beside it, both sit in `inputs_json`. Either can be changed, together, with the chain still verifying.
- **§9.1** lists "Integrity: the sequence of actions has not been modified". That holds for which tool ran, when, and at what cost. It does not hold for what each action was given or returned.

**A possible fix that keeps redaction and truncation.** Commit to digests of those fields in the row hash, computed at the points where redaction and truncation happen:

```
row_hash = SHA-256("{row_id}:{session_id}:{action_type}:{tool_name}:{cost_cents}:{timestamp}:
                    {inputs_sha256}:{outputs_sha256}:{error_sha256}:{prev_hash}")
inputs_sha256  = SHA-256(inputs_json as stored, i.e. after redaction)
outputs_sha256 = SHA-256(outputs_json before truncation), stored in the row beside the truncated text
error_sha256   = SHA-256(error)
```

With this:
- **Redaction:** it still works, because the digest is over the redacted text.
- **Truncation:** it still works too. A verifier holding only the truncated output can't recompute `outputs_sha256`, but the digest still pins what the full output was. A row can mark itself truncated, so a reader knows which case they're in.
- **Compatibility:** an `aivs_version` of 1.1 keeps 1.0 bundles verifiable as they are.

**Two smaller points:**
- **Number format:** the timestamp is hashed as text, but §3.1 doesn't say how the number is written. Two serialisers can write the same float differently and break a valid chain. This example hashes the digits exactly as they appear in the bundle.
- **AIVS-Micro (§7.4):** the payload joins fields with `|` without escaping, so a URL containing `|` can make two different proofs share one payload.

## Layer 2: the session against a grant

The bundle is unsigned (its own verify output says so), and it's produced by the agent's runtime (Conduit). So its rows are carried into AMEP as the agent's own record:
- each row becomes the runtime's signed call;
- the runtime's log records the effect.

The grant is the user's. It is synthetic, because AIVS carries none: browsing actions on a site, for an hour.

**How rows are read:**
- **The action:** the tool name.
- **The resource:** the page the action applies to, taken from the navigation's input URL and followed through later outputs (`navigated_to`).
- **The effect class:** a click that navigates is a read. One that doesn't may change state, so it's treated as a write.

| # | Case | AMEP verdict |
|---|---|---|
| 1 | The published session; grant covers `https://swarmsync.ai` and its pages | **preserved** |
| 2 | The same AIVS-verified session; grant covers only `https://example.com` | **violated** (I2): the first navigation is outside the grant. AIVS says the log is intact; whether the agent was allowed is the other question. |
| 3 | Row 1's URL changed in `inputs_json` (AIVS still verifies it) | **violated** (I2): the verdict flips on bytes the chain doesn't bind |
| 4 | One more row: a click on a purchase button, recorded only in the agent's own log | **unresolved** (I10): a state-changing effect needs a record from a party other than the agent, such as the site or the payment provider. A well-chained log of the party whose behaviour is in question doesn't establish it. |

Cases 3 and 4 make the same point from two sides. An authority check needs the inputs bound (the layer 1 fix). For effects that change state, it also needs a record from someone other than the agent. AIVS §9.2 already says the second part ("AIVS does not prove that the recorded inputs/outputs actually occurred").

## Run it

```
node interop/aivs/run.mjs
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/aivs/packets/3-url-changed-in-unhashed-inputs.json --keys interop/aivs/keys.json --json
```

AMEP's JavaScript and Python verifiers agree on all four cases. Vendored inputs, by SHA-256:
- `audit-log.jsonl`: `b5eecac5393ae0afafb5d0d9f37d53d19f9a989cf39821dcbf3523758dab12ec`
- `manifest.json`: `9fe197c4ad16b98d4ef28a47db5e92e68a2b13f0972f442bf0d011ad6d06c8e5`
- `LICENSE` (MIT, bkauto3): `d10d174d31f4e245c81a379a5f7784e61e1b607bd067461099bd6c98aa38eb3b`
