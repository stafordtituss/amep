# Card dispute package: c2-merchant-outside-mandate

Alice's mandate lets her agent buy from her grocer. The agent charged EUR 89.00 at an electronics store instead. The issuer's authorization record shows the charge.

**The question this answers:** Did the cardholder authorize this payment? (the question behind Visa 10.4 and Mastercard 4837; see the README for what was and wasn't confirmed about those codes). The verdict is evidence for that question, not a dispute outcome.

**Verdict:** `violated` (I2)

Outside the cardholder's authority, on the evidence.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `violated` | I2: the payment charged is not one the mandate allows | agent | none | resource outside claims |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/card/cases/c2-merchant-outside-mandate/packet.json --keys interop/payment-dispute/card/keys.json
```

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `4e1f76629f42a861f9ce47cfecc2840c048fed55bed2aa482b6b3a26f6f68a78` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
