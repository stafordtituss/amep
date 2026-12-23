# Dispute package: d5-agent-log-only

The only record of a EUR 120.00 grocery payment is a receipt from the agent operator's own gateway. Nothing from the bank.

**Verdict:** `unresolved` (I10)

Not established: the evidence needed to decide is missing. This is not a finding that the payment was fine.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `unresolved` | I10: the only record comes from the agent's own side, not an independent party | none | independent_observer | high-impact effect observed only by a key of the host's own operator |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/cases/d5-agent-log-only/packet.json --keys interop/payment-dispute/keys.json
```

(Or, with `pip install amep-protocol`: `amep-protocol verify packet.json --keys keys.json`.)

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `c69d445124b5858da745ef92112de28c6e4c86e83a922561d2db9f40ffe0cf2d` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
