# Pipelock receipt v3 as AMEP evidence

[Pipelock](https://github.com/pipelab-org/pipelock) is an open-source agent firewall. It mediates an agent's HTTP, MCP and A2A traffic and signs **receipt v3** records of what it decided and released ([docs/specs/receipt-v3.md](https://github.com/pipelab-org/pipelock/blob/main/docs/specs/receipt-v3.md)).

Each record is:
- a DSSE envelope with an RFC 8785 payload, signed Ed25519 over the DSSE pre-authentication encoding;
- signed by the mediator, not the agent;
- linked into a stream by hash.

An action passes through phases (decision, intent, outcome, hold, resolution), and an outcome carries a class: `completed`, `failed_before_attempt`, `failed_after_attempt`, `attempt_unknown` or `not_released`.

This folder maps those records onto AMEP. The profile is `packages/conformance/src/profiles/pipelock.mjs`, used through `amep-conformance import`.

**The records here are synthetic.** They were written by `run.mjs` from Pipelock's published specification alone, with a deterministic test key, and are not produced by Pipelock. Their `writer.product` says so. A writer implemented from the specification alone is also a test of the specification: running Pipelock's own `verify-receipt` over them would show where the two readings differ. No Pipelock code is run here.

## What a v3 record settles, and what AMEP adds

| AMEP question | From the Pipelock record | Notes |
|---|---|---|
| A record from a party other than the agent (I10) | **Yes** | The mediator signs; its key is not the agent's. Whether the mediator is run by the agent's own operator is a deployment fact, stated as the importer key's operator. |
| What happened to the call | **Yes** | `completed` and `failed_after_attempt` become effects. `attempt_unknown` leaves the call unresolved, as Pipelock's own appraisal does (`outcome_unknown`). `not_released` and `failed_before_attempt` say nothing was released. |
| Within the grant (I2) | **With the verifier's mandate** | `policy.hash` names the config revision that decided; the grant itself is an AMEP mandate the verifier supplies, and the deployment's map gives action and effect class. |
| Declared vs executed (I2) | **With the agent's signed call** | Both intent and outcome are the mediator's records, so the agent's own declaration comes from AMEP's invocation. Without an args digest in the record, the binding to that call is the importer's assertion. |
| Approval bound to the effect (I8) | Partial | Holds and resolutions record that an approval happened and through which channel, not a digest of what was approved. |
| Delegation narrowing (I1) | Missing | `delegation_chain` is a list of names, not signed links. |
| Revocation and standing (I6) | Missing | Not in the format. |

## Cases

Each case is one stream (`records/`): open, the agent's tool call as an intent and an outcome, then close. The AMEP side adds the user's grant (write inside `file:/repo/src/`) and the agent host's signed call.

| # | Case | Verdict (both reference verifiers) |
|---|---|---|
| 1 | The mediator released the write and recorded it `completed`, inside the grant | **preserved** |
| 2 | The agent declared a write inside the grant, but the mediator's record shows it released a write to the CI workflow file | **violated** (I2) |
| 3 | `attempt_unknown` | **unresolved** (I7): not established |
| 4 | `not_released` | **unresolved** (I7). Nothing executed, but AMEP's confirmed non-execution is a signed `not_executed` statement, which the importer doesn't mint from someone else's record |
| 5 | The outcome record's target was edited after signing | **unresolved** (I7): the signature fails and the record is not imported |

The profile checks a record's layout, canonical payload, common members and signature under the pinned mediator key, and a stream's position, prev and genesis links (`checkStream`). It is not a full Pipelock verifier: stream succession, cutover inventories and decision appraisal belong to Pipelock's `verify-receipt`.

## Run

```bash
node interop/pipelock/run.mjs
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/pipelock/packets/2-write-outside-the-grant-completed.json --keys interop/pipelock/keys.json --json
```

Two runs give byte-identical records.

## A fix this found in AMEP

Building this profile showed that `amep-conformance import` left members the source record doesn't carry as `undefined` in the imported effect. They were covered by the signature computed in memory, but vanished when the packet was written as JSON, so a verifier reading the file saw a different object from the one signed. The JavaScript verifier, checking in memory, accepted it. The Python verifier, reading the file, correctly refused it. The importer now drops absent members before signing, for every profile.
