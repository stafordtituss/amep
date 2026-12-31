# amep-protocol (Python)

Verify and produce **AMEP™** (Agentic Mandate Evidence Protocol) evidence: signed records proving that what an AI agent actually did stayed within the authority a person delegated.

Specification and conformance suite: https://github.com/stafordtituss/amep

```
pip install amep-protocol
```

## Verify a packet

```
amep-protocol verify packet.json --keys keys.json
```

Each invocation gets an outcome and the deciding invariant. The exit code is 0 for `preserved`, 1 for `violated` and 2 for `unresolved`. `--json` prints machine-readable results. `--state` and `--state-out` carry approval use and risk budgets across a stream of packets.

```python
from amep_protocol import evaluate, verdict

results = evaluate(packet, keys)
print(verdict(results).outcome, verdict(results).invariant)
```

## Judge a call before it runs

A gateway that decides before a call runs (the AuthZEN binding, `spec/bindings/authzen.md` section 1.1) has the effect body it expects, and no receipt for it. Evaluate the call against that predicted effect instead of signing a stand-in receipt:

```python
from amep_protocol import evaluate_predicted, sdk

# packet: the call's evidence (grant, interpretation, invocation, statuses), with no receipt for the call
predicted = sdk.effect_body("pay.transfer", "acct:vendor-9", "financial", "2027-01-04T10:02:00Z")
r = evaluate_predicted(packet, "i-pay", predicted, keys, decider="gw")   # decider: optional, the invocation's key by default
# r.predicted is True, r.phase == "predicted", r.skipped lists what was skipped; r.outcome, r.invariant, r.gaps as usual
```

`r` is a `PredictedResult`, a `Result` with `predicted`, `phase`, `skipped` and `decider`. From the command line: `amep-protocol predict packet.json --invocation i-pay --effect body.json --keys keys.json [--decider KID] [--json]`, with the exit codes of `verify`.

- **What it skips.** Steps 10 to 12 of spec 10.2 (a receipt is present, signed, and from an observer independent of the actor), a required effect closure (step 14b), and the status freshness rule at the effect's own time (spec 5.12 rule 3, which still applies at the invocation's time). `skipped` names them: `receipt_present`, `receipt_signature`, `observer_independence`, `effect_closure`, `status_after_effect`. Everything else applies to the predicted body as to a receipt.
- **One clock.** The predicted body's `t` is the decision's time on the decider's clock. A status or revocation signed by a key of the decider's operator is compared with it at a bound of 0. One from another operator is compared at the declared skews (or the 5-second default, spec 5.12.2), and a call that close to it is `unresolved` (I6 `ordering`, or I7 `revocation_status` with the ordering members): fetch a fresher status, or have both operators declare `clock_skew`.
- **Never evidence.** The result is a statement about a call that has not run. `evaluate` refuses a packet carrying `predicted_effect` or a receipt marked `predicted` (`unresolved`, I7, need `well_formed_packet`), and `evaluate_predicted` refuses a call that already has a receipt, a call statement or a closure. It reads `state` and never writes it.

## Produce evidence

```python
from amep_protocol import sdk

issuer = sdk.Key.generate("issuer-1", ["issuer", "approver"])
host = sdk.Key.generate("host-1", ["host"])
observer = sdk.Key.generate("observer-1", ["observer"])

m = issuer.sign(sdk.mandate("m-1", "user:alice",
        sdk.claims(["fs.*"], ["repo:app/*"], "write_local", exp=1767229200, deny_resources=["repo:app/secrets/*"])))
a = host.sign(sdk.interpretation("a-1", "host_shell", "r9"))
i = host.sign(sdk.invocation("i-1", "m-1", "a-1", 1767225610, "fs.write", "repo:app/src/auth.ts", "write_local"))
e = observer.sign(sdk.effect("e-1", "i-1", "hook:host", "L1",
        sdk.effect_body("fs.write", "repo:app/src/auth.ts", "write_local", 1767225611)))

packet = sdk.packet(m, a, i, e)
keys = sdk.keyset(issuer, host, observer)
```

A key refuses to sign object kinds its roles don't allow, for example a host key signing a mandate.

## Keys from the command line

```
amep-protocol keygen --kid issuer-1 --roles issuer,approver --out issuer-1
amep-protocol sign mandate.json --key issuer-1.key.pem --kid issuer-1 --roles issuer,approver
```

## Conformance

```
amep-protocol check-suite vectors/
```

License: Apache 2.0. "AMEP" is a trademark of Staford Titus Selvaraj.
