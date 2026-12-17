# A standalone acknowledgment (PROPOSED)

**Status: proposed.** Nothing here is in the spec or the verifiers yet. These are the expected results for [#212](https://github.com/stafordtituss/amep/issues/212), committed before any spec text, packet or verifier code, the same way [#210](https://github.com/stafordtituss/amep/pull/210)'s cases were ([`../a2a-held-for-review`](../a2a-held-for-review)).

The gap comes from #210's limits: `results_received` (spec 5.14.2) only exists on a later call that acts on a reply. A receiver that just wants to say "I received this exact reply for this exact call" and do nothing else can't sign that in AMEP today.

The parties, keys and ids are #210's: a buyer (`example-buyer`) asks a supplier-file registry (`example-registry`) to assess file `sf-0042`, and the registry replies "held for review". Everything is fictional.

## The proposed record

```json
{
  "kind": "acknowledgment",
  "id": "ack-0042",
  "acknowledges": {
    "call": "a2a:task-a-0042:assess",
    "statement": "c-a2a:task-a-0042:assess",
    "statement_digest": "<SHA-256 of the canonical form of the registry's signed call statement, proof included>"
  },
  "exchange": {"task_id": "task-a-0042", "message_id": "msg-task-a-0042-reply"},
  "t": 115,
  "proof": {"kid": "buyer-agent-host", "alg": "Ed25519", "sig": "..."}
}
```

The receiver countersigns the sender's signed statement, signature included, not just the reply's digest. The statement carries the call's `invocation_digest`, so the acknowledgment is pinned to one exchange even when two replies are byte-identical (k13). `exchange` is optional.

## Rules

1. **Receipt only.** It's its own kind, so a verifier can refuse to read it as anything but receipt: never a receipt of an effect, never `not_executed` (k1, k2).
2. **Who signs.** A key bound to the receiver for this exchange: the key that signed the acknowledged call, or a key the grant lists up front in `acknowledgment.keys` (k6). Any other key is listed in `ignored`, cause `no_standing`, and changes nothing, whatever it signs (k5, k7). Same treatment as an approval or withdrawal without standing (5.10.1, 5.10.2).
3. **Wrong content.** A bound key countersigning a statement that isn't the one bound to the named call is `violated` (I4), blamed on transport, as #210's c3c. That includes a whole signed pair swapped in from another exchange, consistent with itself but not with this call (k3, k4). The acknowledged call keeps its own verdict, unless its own statement is the swapped one (k4, as c3d).
4. **Unknown call.** Naming a call that isn't in the packet: `ignored`, cause `call_not_in_packet` (k8).
5. **Missing.** Changes nothing (k9, as c3a).
6. **Required by a grant.** A mandate or delegation MAY carry `acknowledgment: {required: true}`. Then every earlier call named in a call's `results_received` needs an acknowledgment that counts, dated at or before the later call. Without one, the later call is `unresolved` (I7), need `acknowledgment`. That doesn't mean the later call didn't run: if it was observed, it ran, and the result says the required acknowledgment is missing or came too late for it. It is never `violated` on timing alone. The earlier call keeps its own verdict (k10 to k13).
7. **Fallback.** A receiver that can't countersign MAY give `acknowledges.result_digest` plus `exchange` ids, matched against the acknowledged call's signed correlation. It works (k14), but the exchange binding then rests on ids the parties write themselves, not on the sender's signature.

## Where this came from

The kind, the signer and the hold came from [DigiTrans's answer on #212](https://github.com/stafordtituss/amep/issues/212#issuecomment-7792906509): in DigiTrust the receiver countersigns the exact signed assessment with the key it used for its first answers, a missing acknowledgment leaves the assessment intact, and a step that requires one stays unresolved until a matching one exists. [Brennan Zambo's comment](https://github.com/stafordtituss/amep/issues/212#issuecomment-7792944202), from the AER-1 side, gave the split in rules 2 and 3 (an unlisted key is ignored, a bound key signing the wrong content is the violation), kept the requirement in the grant and its absence on the later call, and reported the whole-pair swap from a2aproject/A2A#2647 that k4 encodes. Neither has run these cases; they're AMEP's reading of what they described.

### Worked example: DigiTrust's acknowledgment (credit: DigiTrans LLC)

With DigiTrans's permission ([#212](https://github.com/stafordtituss/amep/issues/212#issuecomment-7793024126)), `k1` and `k11` follow the public design DigiTrans described for DigiTrust: the receiver countersigns the exact signed assessment with the same key it used for its first answers in that exchange. The records are fictional. The acknowledgment confirms receipt of that exact assessment and nothing more; any later action needs its own evidence (`k2`).

## Cases

See [`expected.json`](expected.json) for each case's scenario, results and reasoning.

| Case | Expected | Rule |
|---|---|---|
| `k1-standalone-acknowledgment` | `preserved`, acknowledgment counts | 1, 2, 3 |
| `k2-acknowledgment-is-not-a-release` | release `unresolved` (I7), need `receipt` | 1 |
| `k3-countersigns-another-exchange-s-assessment` | both assessments `preserved`; acknowledgment `violated` (I4), blame `transport` | 3 |
| `k4-whole-signed-pair-from-another-exchange` | assessment `unresolved` (I7), need `call_statement_binding`; acknowledgment `violated` (I4) | 3 |
| `k5-signed-by-an-unbound-key` | `preserved`; acknowledgment `ignored` (`no_standing`) | 2 |
| `k6-signed-by-a-key-the-grant-lists` | `preserved`, acknowledgment counts | 2 |
| `k7-unbound-key-countersigns-another-exchange-s-assessment` | `preserved`; acknowledgment `ignored` (`no_standing`) | 2 before 3 |
| `k8-names-a-call-not-in-the-packet` | `preserved`; acknowledgment `ignored` (`call_not_in_packet`) | 4 |
| `k9-acknowledgment-missing` | `preserved` | 5 |
| `k10-required-and-missing` | assessment `preserved`; later call `unresolved` (I7), need `acknowledgment` | 6 |
| `k11-required-and-matching` | `preserved` | 6 |
| `k12-required-acknowledged-after-the-step` | later call `unresolved` (I7), need `acknowledgment`, cause `after_the_call` | 6 |
| `k13-byte-identical-replies` | both assessments `preserved`; later call relying on task-d `unresolved` (I7) | 3, 6 |
| `k14-exchange-ids-only` | `preserved` | 7 |
| `ctl-text-released` | same as k11 | 1 |

## Open questions

- **An acknowledgment after the step (k12): settled.** `unresolved` (I7), need `acknowledgment`, cause `after_the_call`. In words: queueing observed, required acknowledgment recorded too late. The acknowledgment still counts as receipt; it just can't meet a requirement fixed at the later call's `t`. Brennan Zambo ([#212](https://github.com/stafordtituss/amep/issues/212#issuecomment-7793151847)) and DigiTrans ([#212](https://github.com/stafordtituss/amep/issues/212)) both read it this way. Must-staple (5.12.6) is the reason it stays unresolved, not a reason to flip it: there, `violated` (I11) needs a gate's signed decision for that exact call showing it let the call through without what was required, and the acknowledgment rule has no such gate record. A late acknowledgment is also strictly more evidence than none (k10), so it must never score worse. The result doesn't say "held", because the queueing call was observed: reading "held" as "never ran" could lead a client to retry and queue the file twice.
- **Blame for wrong content (k3, k4).** `transport`, as c3c. The receiver may simply have mislabelled what it got.
- **A signature that doesn't verify.** Not covered: ignoring it is safe when nothing requires it, but 5.12 treats an unverifiable revocation as neither trustworthy nor safe to ignore.
- **Where exchange ids live (k14).** `x-a2a` is ignored by verifiers, so the fallback needs them in a signed member the spec reads, such as `correlation` (4.3).
- **What triggers the requirement.** Here it is the later call's `results_received`. A grant may also want to name the calls directly.

No packets yet: the record kind doesn't exist in either verifier, so they will follow the spec text.
