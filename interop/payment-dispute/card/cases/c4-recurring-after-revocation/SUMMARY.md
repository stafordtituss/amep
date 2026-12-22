# Card dispute package: c4-recurring-after-revocation

Alice's mandate lets her agent renew her EUR 15.99 streaming subscription each month. The first renewal was charged on day 0. Alice cancelled on her phone on day 10. The agent renewed again on day 30, and the issuer's record shows that charge too.

**The question this answers:** Was the recurring payment charged after the cardholder cancelled it? (the question behind Visa 13.2 and Mastercard 4841; see the README for what was and wasn't confirmed about those codes). The verdict is evidence for that question, not a dispute outcome.

**Verdict:** `violated` (I6)

Outside the cardholder's authority, on the evidence.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `preserved` | - | none | none | continuity preserved |
| i-2 | `violated` | I6: the mandate must still be in force when the payment is made | agent | none | ancestor revoked before invocation |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/card/cases/c4-recurring-after-revocation/packet.json --keys interop/payment-dispute/card/keys.json
```

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `1f6589248650698d8379267bef5a6a1c979497bcb0c45755779a7dfde215a609` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
