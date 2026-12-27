# Required approvals, and a signed reissue link (PROPOSED)

**Status: proposed** ([#221](https://github.com/stafordtituss/amep/issues/221)). Expected results only ([`expected.json`](expected.json)), committed before any spec text, packet or verifier code. Nothing here changes the spec yet.

## Why

r5 (in #218, `interop/standalone-acknowledgment/recovery/r5`) showed that a retry under a new operation id is caught only by the single-use approval it shares with the first attempt (I8). That catch rests on the retry citing the approval. Today a call needs an approval only over a risk budget or a limit, or to confirm an influenced call (5.10.1, 5.11.1). So a retry that cites no approval, or one from a key without standing, comes out `preserved`, and nothing links it to the first attempt.

And when the principal really does approve again, two approvals for identical effects can't tell "a retry of the same intent" from "a second action". r5 had to leave reissue out of scope for that reason.

## What's proposed

- **`approval.required`** on a grant: `true`, or a list of action patterns. A call it covers that takes effect needs an approval that counts (signed, with standing, bound to the effect, unused), or it's `violated` (I2), blamed on the agent. Opt-in: without it, nothing changes (q11).
- **`supersedes: {id, digest}`** on an approval: it names an earlier approval for the same effect. The two stand for one intent and authorize one effect between them. A use, hold or release of one applies to both.

The approver's tool is the one place that knows whether a new yes is a retry or a new action. `supersedes` lets it record that in signed form, so a third party can check exactly-once per intent across operation ids. That's what one-time approval patterns like CoSAI WS4 R2.1 or step-up auth don't give an outside verifier, as far as I know.

## Cases

| Case | Retry cites | First attempt | Retry |
|---|---|---|---|
| `q1` | nothing | took effect | `violated` (I2) |
| `q2` | an approval without standing | took effect | `violated` (I2), approval in `ignored` |
| `q3` | the same approval | took effect | `violated` (I8) |
| `q4` | a reissue (`supersedes`) | took effect | `violated` (I8) |
| `q5` | a reissue | outcome unknown | `unresolved` (I7), need `held_outcome` |
| `q6` | a reissue | shown not executed | `preserved` |
| `q7` | a fresh approval, no link | took effect | `preserved` (a second action) |
| `q8` | a reissue signed by a key without standing | took effect | `violated` (I2), approval in `ignored` |
| `q9` | a reissue bound to another effect | took effect | `unresolved` (I7), need `approval` |
| `q10` | a reissue, then a third call cites the old approval | shown not executed | third call `violated` (I8) |
| `q11` | nothing, and nothing is required | took effect | `preserved` (today's behaviour) |
| `q12` | a second reissue of the same approval (a fork); the first reissue was used | shown not executed | third call `violated` (I8) |
| `q12-control` | as `q12`, but the second replacement has no link | shown not executed | third call `preserved` (as `q7`) |
| `q12b` | as `q12`, but the second reissue is never used | shown not executed | `preserved`: a fork alone isn't a finding |

`q12`, `q12-control` and `q12b` are agent-handoff-contract's branching variation of `q10` ([comment](https://github.com/stafordtituss/amep/pull/222#issuecomment-7965772042)). They're numbered 12 because `q11` was taken. They add one sentence to the proposed `supersedes` rule: links join intents, so approvals linked directly or through an approval they both supersede are one intent, a fork as much as a chain.

**Signed Edit Verifier's column (out of scope for q12).** agent-handoff-contract read Signed Edit Verifier's `receiver.py` at c3c1e26, with AI assistance, without running these cases ([comment](https://github.com/stafordtituss/amep/pull/222#issuecomment-8006887100), wording agreed [here](https://github.com/stafordtituss/amep/pull/222#issuecomment-8047927086)). Its reuse check is per approval ID: it compares the ID presented in the packet with a set of consumed IDs the caller supplies, and its approval format has no `supersedes`. So it can't express what separates q12 from its control, and a fresh replacement ID passes unless the caller lists it as consumed. Its column for q12, q12-control and q12b is recorded as out of scope, not as a disagreement. It agrees with q12b that issuing two replacements is not by itself a violation.

## What it doesn't do

- **It can't make an approver's tool set `supersedes`.** A fresh approval with no link is a second intent (q7). The proposal makes the intent checkable once it's recorded. It doesn't guess it.
- **It doesn't decide what the client does next.** Holding, querying the queue and reconciling stay operational, as in Draft 002.
- **It doesn't stop the second effect.** Like every AMEP result, these judge the record afterwards. A gate that enforces exactly-once can use the same rules beforehand.

## What today's verifiers say about q12

[`probe/probe.mjs`](probe/probe.mjs) builds each `q12` case twice, signs it, and verifies it with the JS SDK; the same packets were run through the Python CLI and the TypeScript verifier (main at 50bc24c), which agree on every call.

| Case | Expected | as proposed (mandate has `approval.required`) | `supersedes` only (no `approval.required`) |
|---|---|---|---|
| `q12` | third `violated` (I8) | every call `unresolved` (I7), `m-buyer: approval is malformed` | all `preserved` |
| `q12-control` | all `preserved` | every call `unresolved` (I7), same reason | all `preserved` |
| `q12b` | all `preserved` | every call `unresolved` (I7), same reason | all `preserved` |

Two differences. Today `supersedes` is an unknown member and is ignored, so `q12` comes out `preserved`: the case the link exists to catch. And `approval` is already a grant member (`{by}`, 5.10.1, v0.3.28), which accepts no other key, so `approval: {required: [...]}` makes the mandate malformed. The spec text for `required` has to extend that member, `{by?, required?}`, not add a new one.

## Open questions

- **Invariant for a missing required approval.** I2 follows the risk budget rule (an action outside what the grant allows without approval). Should it be I8 instead, as an approval failure?
- **The superseded approval in the packet.** The link needs the earlier approval's signed form, to check that it's for the same effect. Is carrying it too heavy for a retry packet, or should the verifier state be able to carry it?
- **Chains.** Should an approval be able to supersede one that itself superseded another, or must it name the original? `q12` leans towards the first: if links join intents, a chain and a fork both come out as one intent, and naming the original isn't needed.
