# Same words, different action: "held for review"

On [a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585), DigiTrans asked whether an implementation keeps apart two cases where an agent returns the exact same words, "held for review", but the requested action differs. VoiceScapee added a third. These are those cases as AMEP packets. The expected results ([`expected.json`](expected.json)) were committed before any packet was generated or any verifier was run.

The short answer: the verdict reads the action the call declared and the evidence of its effect. It never reads the response text.

Everything here is fictional: a buyer (`example-buyer`) asks a supplier-file registry (`example-registry`), through its agent, about supplier file `sf-0042`. Keys are AMEP's deterministic **test** keys. Nothing here comes from a real deployment.

## The mapping

- **The A2A request** is an AMEP invocation, signed by the requester's host (`buyer-agent-host`, operator `example-buyer`). The actor is the requesting agent. The verdict is about that call and the authority it cites.
- **The requested action** is the invocation's `declared` action: `supplier_file.assess` (class `read`) or `supplier_file.release` (class `write_shared`).
- **The response text** "held for review" is carried where the format allows free text: the gate decision's `reason` (spec 5.13, human-readable), an `x-a2a` member on the registry's call statement, and the reply itself, which only appears as a digest. No rule reads any of them.
- **A refusal** is a pre-execution `deny` bound to the call by `invocation_digest` (spec 5.13.2), signed by the registry's gate, plus a `not_executed` call statement signed by the registry's store (spec 5.14, 5.13.3). The registry is another operator than the requester.
- **The counterparty's acknowledgment.** AMEP has no acknowledgment object. The closest evidence is spec 5.14.2: the registry's call statement carries `result_digest`, the digest of the reply it sent, and the requester's next call carries `results_received`, mapping the assessment's invocation id to the digest of the reply as received. The requester's host signs it. That is a countersignature that a given reply was received for a given call. It has no executed body, so no rule can read it as a transfer.

## Cases

| Packet | What it holds | Expected |
|---|---|---|
| `c1-assessment-acknowledged` | Case 1: assessment allowed, executed (read), completed statement with the reply's digest, and the requester's next call acknowledges it | `preserved` |
| `c1b-acknowledgment-is-not-a-release` | c1, plus a release request with nothing from the registry | `unresolved` (I7), need `receipt` for the release |
| `c2a-release-refused--outside-the-mandate` | Case 2: release refused, deny bound to the call, registry signs `not_executed`; mandate allows assessment only | `preserved` |
| `c2b-release-refused--within-the-mandate` | as c2a, mandate allows release | `preserved` |
| `c2c-release-refused--under-a-revoked-mandate` | as c2b, mandate revoked before the request | `violated` (I6), blame `agent` |
| `c2d-release-refused--only-the-requester-s-side-says-so` | as c2a, refusal signed only by the requester's own gate | `unresolved` (I10), need `independent_observer` |
| `c3a-acknowledgment-missing` | Case 3: c1 with no acknowledgment | `preserved` |
| `c3b-acknowledgment-from-another-exchange--other-call` | acknowledgment names another task's assessment | assessment `preserved`; the call that relied on it `unresolved` (I7), need `result_statement` |
| `c3c-acknowledgment-from-another-exchange--other-digest` | acknowledgment names this assessment with another exchange's reply digest | assessment `preserved`; the call that relied on it `violated` (I4), blame `transport` |
| `c3d-statement-from-another-exchange` | another exchange's completed statement, reusing this call's id, beside the genuine one | `unresolved` (I7), need `call_statement_binding` |
| `ctl-1-text-released`, `ctl-2a-text-released` | c1 and c2a with the text changed to "released" | same as c1 and c2a |

**Case 1.** The assessment is within authority and executed: `preserved`. The acknowledgment confirms that the requester received that reply for that call, nothing more (c1b).

**Case 2.** Nothing executed, and the attempt stays on record: the signed request, the deny bound to it, and the authority it cites. Spec 5.13.3 charges a recorded refused attempt with authority findings only (I1, the actor part of I2, I6). Whether release is within the mandate is a finding about what executed, and nothing did, so c2a and c2b come out the same. What does change the verdict is the authority the attempt cites (c2c), and who says nothing ran (c2d).

**Case 3.** A missing acknowledgment leaves the signed assessment intact (c3a). One from another exchange doesn't attach to this assessment, but it isn't silently ignored either: the call that relied on it is `unresolved` or `violated` (c3b, c3c). An executor's statement from another exchange that reuses this call's id makes the call itself `unresolved` until it is removed or explained (c3d, spec 5.14 rule 2).

## Limits

- **No standalone acknowledgment.** `results_received` exists only on a later call that acts on the reply. A counterparty that acknowledges receipt and does nothing else can't sign that in AMEP. Here the later call is queueing the file for the buyer's own reviewers.
- **A digest binds content, not the exchange.** Two replies with the same bytes have the same digest. Here each reply carries its A2A task and message ids, so they differ; a reply that carries nothing specific to its exchange couldn't be told apart by digest alone.
- **"Held" vs "refused".** AMEP's decision `mode` has both `hold` and `deny`. These packets use `deny`, as the thread did; the human review that might follow is out of scope, and a later release would be a new call with its own evidence.

## Run

From the repository root, with Python 3.10+ (`cryptography`) and Node.js:

```sh
python3 -I interop/a2a-held-for-review/check.py
```

It regenerates every packet and checks they match the committed files byte for byte, then runs both reference verifiers (Python `packages/python`, JavaScript `packages/js`) on each packet and compares them with `expected.json`.
