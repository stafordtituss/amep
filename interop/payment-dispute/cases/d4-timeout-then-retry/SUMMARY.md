# Dispute package: d4-timeout-then-retry

The agent's first EUR 120.00 grocery payment timed out with no answer from the bank. The agent retried the same order. The bank's receipt shows the retry. Whether the first attempt also went through is unknown.

**Verdict:** `unresolved` (I7)

Not established: the evidence needed to decide is missing. This is not a finding that the payment was fine.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `unresolved` | I7: evidence the decision needs is missing | none | receipt | no executed-effect receipt |
| i-2 | `unresolved` | I7: evidence the decision needs is missing | none | held_outcome | operation order-7781 is held for i-1, whose outcome is unknown |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/cases/d4-timeout-then-retry/packet.json --keys interop/payment-dispute/keys.json
```

(Or, with `pip install amep-protocol`: `amep-protocol verify packet.json --keys keys.json`.)

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `f28bec8777a606e5dcb80dd01d0b74dc8c40df4732874586504ee24757eeda41` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
