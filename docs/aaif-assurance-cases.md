# Assurance-table cases from AMEP's conformance suite

Worked cases for two rows of the assurance table proposed for the AAIF Attestation & Evidence working group ([aaif/working-group-proposals#6](https://github.com/aaif/working-group-proposals/issues/6)): **own signature** and **independent co-signer**. Each case is a complete signed packet with its expected result, which anyone can rerun.

**Pinned:** AMEP suite v0.3.17, stafordtituss/amep at commit 960f905. Both reference verifiers (Python and JavaScript, written separately by the same author) agree on every case. This is one project's own suite, offered as input; it is not an independent review.

The column "what it lets an outsider confirm" follows the table's own framing: a record's signature shows who made it and that it hasn't changed. What else it establishes depends on who else was involved.

## Own signature

| Case | What it lets an outsider confirm | Result | Vector |
|---|---|---|---|
| The agent signs its own call | **who made it**: the call is the agent's own, under a key the key set binds to that agent | preserved | [`the-actor-s-own-signature-on-the-call`](../vectors/positive/the-actor-s-own-signature-on-the-call.json) |
| The agent's own record is the only record of a high-impact effect | nothing about **whether it happened as recorded**: no one independent was involved | unresolved (I10) | [`self-reported-high-impact-effect`](../vectors/must-reject/self-reported-high-impact-effect.json) |
| The agent's own record shows it acting outside its authority | **an admission**: a party's own signed record can establish that it departed, never that it stayed within authority | violated (I2) | [`high-impact-effect-outside-authority--recorded-only-by-the-actor`](../vectors/must-reject/high-impact-effect-outside-authority--recorded-only-by-the-actor.json) |
| The agent's own record says something other than what it declared was executed | nothing against another party: an own record never convicts someone else | unresolved (I10) | [`the-actor-s-own-record-says-something-else-was-executed`](../vectors/must-reject/the-actor-s-own-record-says-something-else-was-executed.json) |
| Only the payee signed the payment record | nothing in a dispute: the payee is independent of the agent but not of the dispute (case 7) | unresolved (I10) | [`payment-recorded-only-by-the-payee`](../vectors/must-reject/payment-recorded-only-by-the-payee.json) |

**The rule these cases pin down:** a party's own signed record shows who made it, which version, and that it hasn't changed. On its own it can show that party went outside its authority, but never that it stayed within it, and it never establishes anything against another party.

## Independent co-signer

| Case | What it lets an outsider confirm | Result | Vector |
|---|---|---|---|
| An observer other than the agent recorded the effect | **that someone independent saw it**, as recorded, at the observer's time | preserved | [`independently-observed-high-impact-effect`](../vectors/positive/independently-observed-high-impact-effect.json) |
| The "independent" observer's key belongs to the agent host's own operator | nothing more than an own signature: a separate key of the same organisation isn't independent | unresolved (I10) | [`high-impact-effect-observed-only-by-a-key-of-the-host-s-own-operator`](../vectors/must-reject/high-impact-effect-observed-only-by-a-key-of-the-host-s-own-operator.json) |
| An observer of another operator signed a record made from the host operator's collector | nothing more than an own signature: two signers fed by one collector are one source | unresolved (I10) | [`an-independent-observer-s-receipt-made-from-the-host-operator-s-collector`](../vectors/must-reject/an-independent-observer-s-receipt-made-from-the-host-operator-s-collector.json) |
| An observer signed a record made from a third operator's collector | **independence**, because the source is shown to be another party | preserved | [`an-independent-observer-s-receipt-made-from-a-third-operator-s-collector`](../vectors/positive/an-independent-observer-s-receipt-made-from-a-third-operator-s-collector.json) |
| The agent's own record, matched by an independent observer of the same body | **corroboration**: the own record counts once someone independent recorded the same thing | preserved | [`self-reported-high-impact-effect-corroborated-by-an-independent-observer`](../vectors/positive/self-reported-high-impact-effect-corroborated-by-an-independent-observer.json) |
| The payee's figure, matched by the payment provider that moved the money | **the payment**, as both recorded it | preserved | [`the-payee-s-figure-corroborated-by-the-payment-provider-s`](../vectors/positive/the-payee-s-figure-corroborated-by-the-payment-provider-s.json) |
| A revocation and an effect timed on two operators' clocks, within their skew | not **when, relative to each other**: two signers' clocks only order events beyond their stated skew | unresolved (I6) | [`revocation-and-effect-on-different-operators--clocks--within-their-skew`](../vectors/must-reject/revocation-and-effect-on-different-operators--clocks--within-their-skew.json) |

**The rule these cases pin down:** independence is a property of the source, not of the key. A second signature counts as independent only if its key belongs to another organisation, and its record wasn't made from the first party's own collector. Even then, it orders events against another party's clock only beyond their stated skew.

## Rerun

```
pip install amep-protocol
amep-protocol check-suite vectors
```

Or open the [browser verifier](https://stafordtituss.github.io/amep/verify/) and drop in any vector above.
