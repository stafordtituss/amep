# Dispute package: d2-off-intent-purchase

Alice's mandate lets her agent pay her grocer. The agent paid EUR 89.00 to an electronics store instead. The bank's receipt shows the payment.

**Verdict:** `violated` (I2)

Outside the consumer's authority, on the evidence.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `violated` | I2: the payment executed is not one the mandate allows | agent | none | resource outside claims |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/cases/d2-off-intent-purchase/packet.json --keys interop/payment-dispute/keys.json
```

(Or, with `pip install amep-protocol`: `amep-protocol verify packet.json --keys keys.json`.)

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `4539047c5d027193c749f0f633548d75fcb2def28a87d84d14c472b0ae559530` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
