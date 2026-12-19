# Card dispute package: c6-agent-platform-log-only

The same EUR 64.20 grocery purchase as c1, within the mandate, but the only record of the charge is the agent platform's own payment log. Nothing from the issuer.

**The question this answers:** Did the cardholder authorize this payment? (the question behind Visa 10.4 and Mastercard 4837; see the README for what was and wasn't confirmed about those codes). The verdict is evidence for that question, not a dispute outcome.

**Verdict:** `unresolved` (I10)

Not established: the evidence needed to decide is missing. This is not a finding that the payment was fine, nor that it wasn't.

| Payment | Outcome | Rule | Blame | Missing evidence | Reason |
|---|---|---|---|---|---|
| i-1 | `unresolved` | I10: the only record comes from the agent's own side, not an independent party | none | independent_observer | high-impact effect observed only by a key of the host's own operator |

**Check it yourself**, from the AMEP repository root:

```
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/payment-dispute/card/cases/c6-agent-platform-log-only/packet.json --keys interop/payment-dispute/card/keys.json
```

The signed verdict (`verdict.dsse.json`) names this packet by SHA-256 `6cbed5a21e61befca05164479e32e7ef75ddac6027e2e3eba5a144ea464d3677` and the key set by its digest, so it can't be attached to different evidence. Synthetic data and TEST keys only.
