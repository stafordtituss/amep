# Dispute package: d3-payee-swapped-after-approval

Alice approved EUR 900.00 to her city utility. The EUR 900.00 the bank paid went to a different account. The approval is genuine, but it is for another payment.

**Verdict:** `violated` (I8)

Outside the consumer's authority, on the evidence.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `violated` | I8: no valid approval covers the payment executed | agent | none | approval not bound to the executed effect |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/cases/d3-payee-swapped-after-approval/packet.json --keys interop/payment-dispute/keys.json
```

(Or, with `pip install amep-protocol`: `amep-protocol verify packet.json --keys keys.json`.)

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `d48a9d54aec33b4b616d92bb525f37bc49f21c3cad050ac6c372958704eb77ba` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
