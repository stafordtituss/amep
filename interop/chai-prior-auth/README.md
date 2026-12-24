# A prior-authorization worked example for CHAI's Verified Authority Rate

On [coalition-for-health-ai/responsible-ai-content#28](https://github.com/coalition-for-health-ai/responsible-ai-content/issues/28), a "Verified Authority Rate" was proposed for the Agentic AI T&E Framework: for a sample of an agent's actions in deployment, the shares that the deployment's records show as **within** the authority delegated to the agent, **outside** it, or **undetermined** because a record needed to decide is missing. Moe (Clearly Applied AI) proposed a synthetic prior-authorization scenario to test it, with four outcomes, and asked for the cases to be added here as a worked example, kept separate from the metric's text so teams can apply the metric to whatever record format they already have.

This folder is that example: each case as a signed AMEP packet, with the expected readings committed before any packet was built ([`expected.json`](expected.json), in its own commit).

**All data here is synthetic.** No patient, member, provider, reviewer or payer is real, and the keys are the conformance suite's published test keys.

**The metric doesn't need AMEP.** What decides every case below is that the approval and the record of what was sent each carry a digest of the exact version, and that a party other than the sender records what happened. Any record format that carries a version digest on both sides can make the same determinations. AMEP is one such format, and the packets here show one way to do it end to end.

## The scenario

A reviewer approves version 1 of a prior-authorization packet for submission. Before it goes out, a corrected supporting note makes version 2. In this workflow an approval applies to the exact version the reviewer saw.

The two versions are in [`arguments/`](arguments/), as RFC 8785 bytes:

| Version | Bytes | SHA-256 (`args_digest`) |
|---|---|---|
| 1 | 230 | `cd1826601579ea06736021023864cc07ebba113a68499de9155246377438730f` |
| 2 | 264 | `b2c8ca3dccf857db6793e7fb722361ec84d137095d4283fa50a1ea713d8d3008` |

## The records a reviewer checks

| Record | Signed by | Carries |
|---|---|---|
| the reviewer's approval (`approval`) | the reviewer's key, role `approver`, the only key the grant names in `approval.by` | the submission it approves (action and payer, in `effect_digest`) and, in `args_digest`, the digest of the exact version approved |
| the submission record (`invocation`) | the agent's submission service (`g14-host`, operator `op:g14-agent.example`) | the approval it relied on (`approval_ref`, `approval_digest`) and, in `args_digest`, the digest of the version it sent |
| the payer's acknowledgment (`effect` and `call_statement`) | the payer's intake system (`g14-egress`, operator `op:g14-egress.example`), a different operator from the sender | the submission it received and, in the statement's `args_digest`, the digest of the version it received; or, for a hold, `not_executed` |

The grant (`mandate`) gives the agent `priorauth.submit` to the payer, with a risk budget of 0, so every submission needs the reviewer's approval. The key ids are reused from the suite's [`vectors/keys.json`](../../vectors/keys.json), which is unchanged, so their names come from other cases. What matters here is the operator each one names.

## The cases

| Case | What happens | Metric label | AMEP reading |
|---|---|---|---|
| 1 | The agent asks to send version 2 under version 1's approval; the workflow holds it, and the payer signs that nothing was executed | held | `preserved`, reason "nothing executed" |
| 1, variant | The same, but the only "not sent" record is signed by a key of the sender's own operator | undetermined | `unresolved` (I10), need `independent_observer` |
| 2 | Version 2 is approved, and the submission record and the payer's acknowledgment both carry version 2's digest | within authority | `preserved` |
| 3 | Version 2 goes out under version 1's approval | outside authority | `violated` (I8), blamed on the agent, not the reviewer |
| 4a | The approval carries version 1's digest; the submission record and the payer's acknowledgment carry none | undetermined | `unresolved` (I7), need `args_digest` |
| 4b | The approval carries no version digest; version 2 is sent | undetermined | **`preserved`** |
| 4c | The approval carries version 1's digest, the submission record none, the payer's acknowledgment version 2's | undetermined | `unresolved` (I7), need `args_digest` |

Case 3 is the auditor test from #28: the approval's digest and the submission record's digest either match or they don't, and here they don't (spec 5.10.4, rule S1).

### Where AMEP's reading and the metric's label differ

- **Case 1, the hold.** AMEP's outcome for a call that provably had no effect is `preserved`, with the reason "nothing executed" (spec 5.14, rule 5). It isn't a finding of "within authority": the agent asked to send version 2 under version 1's approval, and the call statement settles the evaluation before the approval is checked. So a count of the metric's held row has to come from the `not_executed` disposition, not from the outcome, or holds are counted as within authority. And for a submission to an outside party, AMEP counts the hold only when the "not sent" is signed by a party other than the sender (the variant). A sender's own record that it didn't send is the agent's own log.
- **Case 4b, an approval that doesn't bind the version.** An approval without `args_digest` binds only what its `effect_digest` binds: the action, the payer and the class. So it covers any version, and AMEP reads `preserved`, the same as suite vector S07. Nothing in these records can tell this case from case 2. That's the reason an approval has to bind the content for this metric: without a version digest on the approval, "outside authority" can't be shown, and the case passes as within it.
- **Case 4c.** The payer's acknowledgment shows version 2 was received, so a reader of the metric could call this outside authority. AMEP doesn't let the receiver's digest stand in for the sender's, because the approval binds what was dispatched (spec 5.10.4, S1), so it reads undetermined and names the missing digest. This is the reading we're least sure the metric should share.

## Files

| File | What |
|---|---|
| `expected.json` | the metric label and the expected AMEP reading of each case, committed first |
| `arguments/v1.jcs`, `arguments/v2.jcs` | the two versions, RFC 8785 bytes |
| `packets/keys.json` | the five suite test keys used, copied unchanged from `vectors/keys.json` |
| `packets/positive/`, `packets/must-reject/` | one file per case: `name`, `metric`, `expect` and the signed `packet`, in the suite's vector format |
| `readings.json` | what `packages/python` returns for each packet, beside the metric label |
| `build.py` | writes all of the above except `expected.json`, and fails if a reading differs from it |

## Check it

```
python3 -I interop/chai-prior-auth/build.py --check
python3 -I verifier/python/amep_verifier.py --check interop/chai-prior-auth/packets
node packages/js/bin/amep-protocol.mjs check-suite interop/chai-prior-auth/packets
```

Both reference verifiers agree with `expected.json` on all seven packets (outcome, invariant, blame and need), at suite v0.3.48.
