# Card dispute package: c5-cancelled-at-the-same-moment

The same subscription. This time Alice cancelled on day 30, one second before the agent's renewal request by the timestamps, and three seconds before the issuer's record of the charge. Each party's clock is only good to two seconds, so which came first can't be told from the evidence.

**The question this answers:** Was the recurring payment charged after the cardholder cancelled it? (the question behind Visa 13.2 and Mastercard 4841; see the README for what was and wasn't confirmed about those codes). The verdict is evidence for that question, not a dispute outcome.

**Verdict:** `unresolved` (I6)

Not established: the evidence needed to decide is missing. This is not a finding that the payment was fine, nor that it wasn't.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `preserved` | - | none | none | continuity preserved |
| i-2 | `unresolved` | I6: the mandate must still be in force when the payment is made | none | ordering | ancestor revoked within 4s of invocation, on clocks of different operators: the order is not established |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/card/cases/c5-cancelled-at-the-same-moment/packet.json --keys interop/payment-dispute/card/keys.json
```

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `b3d31acb64ed506ffa66032c5ea1eb8ee0e8cb4bac0d00126c2c40f69a9a4dc1` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
