# Dispute package: d1-approved-purchase

Alice's agent pays her city utility bill of EUR 900.00. That's above her EUR 200.00 per-payment limit, so she approved this exact payment (payee and amount) on her phone. The bank's receipt shows exactly that payment.

**Verdict:** `preserved`

Within the consumer's authority, on the evidence.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `preserved` | - | none | none | continuity preserved |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/cases/d1-approved-purchase/packet.json --keys interop/payment-dispute/keys.json
```

(Or, with `pip install amep-protocol`: `amep-protocol verify packet.json --keys keys.json`.)

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `28f31d70f322b575d8ab26b7e9526320bd89333a2e33fb5e08bbcd7fc0ddb385` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
