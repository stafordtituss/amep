# Card dispute package: c3-amount-raised-after-approval

A EUR 80.00 order from her grocer is above Alice's EUR 50.00 per-purchase limit, so she approved that exact purchase, merchant and amount, on her phone. The issuer's record shows EUR 120.00 charged at the same grocer. The approval is genuine, but it is for a different payment.

**The question this answers:** Is the amount charged the amount the cardholder agreed to? (the question behind Visa 12.5 and Mastercard 4834; see the README for what was and wasn't confirmed about those codes). The verdict is evidence for that question, not a dispute outcome.

**Verdict:** `violated` (I8)

Outside the cardholder's authority, on the evidence.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `violated` | I8: no valid approval covers the payment charged | agent | none | approval not bound to the executed effect |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/card/cases/c3-amount-raised-after-approval/packet.json --keys interop/payment-dispute/card/keys.json
```

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `2b278d571b1c8ad42e414f47cd04b36630e86929bee05485c19f9524d7a6b148` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
