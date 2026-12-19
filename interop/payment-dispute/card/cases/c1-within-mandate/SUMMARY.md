# Card dispute package: c1-within-mandate

Alice's mandate lets her agent buy from her grocer, up to EUR 150.00 a purchase. The agent bought EUR 64.20 of groceries there. The issuer's authorization record shows exactly that charge.

**The question this answers:** Did the cardholder authorize this payment? (the question behind Visa 10.4 and Mastercard 4837; see the README for what was and wasn't confirmed about those codes). The verdict is evidence for that question, not a dispute outcome.

**Verdict:** `preserved`

Within the cardholder's authority, on the evidence.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `preserved` | - | none | none | continuity preserved |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/card/cases/c1-within-mandate/packet.json --keys interop/payment-dispute/card/keys.json
```

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `28fa87732f98503461cffb9cede1ff6ca05d635d3a34a18d3c323dbe98364871` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
