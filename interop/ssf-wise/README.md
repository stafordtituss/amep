# AMEP verdicts as WISE events

A one-page mapping from AMEP verdicts to the Shared Signals WISE profile (Workload Identity Security Events, [openid/ssf-wise-profile](https://github.com/openid/ssf-wise-profile), `openid-wise-profile-1_0.md`, draft 03), with four worked examples built from AMEP's conformance vectors. Thomas Darimont suggested WISE on the Shared Signals list (13 December 2026). WISE treats AI agents as workloads, so an agent already has a subject (`wimse://` or `spiffe://`) without waiting on [openid/sharedsignals#362](https://github.com/openid/sharedsignals/pull/362).

## The mapping

An AMEP verdict says whether one action stayed within the authority delegated for it. WISE events say what happened to a workload. So the mapping sends a WISE event only about the agent's workload, and only when the verdict blames the agent.

| AMEP result | WISE event | Sent by |
|---|---|---|
| `violated`, blamed on the agent | `anomalous-behavior-detected`, `severity` `high`, `anomaly_type` `amep:violated:<invariant>` | the AMEP verifier: a detection, advisory, as WISE intends this event |
| the same, where the authority's policy acts on it | `workload-disabled`, `reason` `policy_violation`, `initiating_entity` `policy` (and the `credential-revoked` events WISE says SHOULD go with it) | the agent's trust domain authority, the only party WISE lets disable a workload |
| `violated`, blamed on another party | none about the agent | (the blamed party's own workload, if it is one) |
| `unresolved` | none | an action not yet shown to be within authority is not evidence of anything about the workload |
| `preserved` | none | |

Every event carries `evidence_ref` ([openid/ssf-wise-profile#62](https://github.com/openid/ssf-wise-profile/issues/62)) to the AMEP verdict record for the action: a [draft-wright-verdict-record](../verdict-record/) record that names the packet and key set by SHA-256, so a Receiver can re-run the check offline. The event never carries the evidence itself.

**Why not the other candidates.** `workload-compromised` says the workload is believed compromised, and an agent acting outside its mandate isn't that. `workload-degraded` (`trust_level` `reduced`, `reason` `policy_drift`) comes close, but [#34](https://github.com/openid/ssf-wise-profile/issues/34) proposes removing it, and its trust levels come from a trust framework WISE leaves open.

**What stays outside WISE.** Whether an action exceeded *delegated* authority is about a grant, not a workload. The WISE editor has said that AI agent credentials delegated from a person are out of scope for WISE ([openid/sharedsignals#344](https://github.com/openid/sharedsignals/issues/344)). So the delegated-authority side belongs in an SSF profile for agents, with AGENT as the principal (#362). WISE carries only what the verdict means for the workload.

## Did the agent stop?

[#62](https://github.com/openid/ssf-wise-profile/issues/62) asks how a Receiver can show that a disabled workload actually stopped acting. AMEP's I6 checks exactly that for actions: an action after the authority behind it ended is `violated` (I6), with its order proved by time evidence or by a witnessed log. Case 1 below is that case: a call under a revoked hop, made after the revocation. Showing the converse, that *no* action followed, also needs a complete record from a party other than the agent (AMEP's I11 and its observer independence). A single packet's `preserved` doesn't show it.

## Worked examples

`gen.py` runs AMEP's Python reference verifier on four conformance vectors, looks up each vector's published verdict record at `d1cfc55`, and writes the unsigned SET payloads to [`events/`](events/). It checks each against [`expected.json`](expected.json), which was committed before the generator (`2c1a04b`), and against draft 03's rules for these events (required `event_timestamp` inside the event, the `severity` and `reason` values, `sub_id` as a URI, no `sub` or `exp`).

| Case | AMEP | Events |
|---|---|---|
| 1. A call under a revoked middle hop, after the revocation | `violated` (I6), agent | `anomalous-behavior-detected` from the verifier, `workload-disabled` from the authority |
| 2. A call outside the grant's scope | `violated` (I2), agent | `anomalous-behavior-detected` from the verifier |
| 3. No receipt, and the revocation status missing | `unresolved` (I7) | none |
| 4. A call under the same hop, before the revocation | `preserved` | none |

4 of 4 matched the expected events on the first run. Each `evidence_ref` cites `records.jsonl` at `d1cfc55`, so its digest is over that commit's line, not today's: `records-d1cfc55.jsonl` holds those four lines unchanged, and `--check` confirms they are the lines in that file at that commit. Until 29 December `gen.py` hashed the current `records.jsonl` instead, so a regeneration after the suite grew would have written digests that don't match the file the link points to. The verifier's and the authority's events in case 1 share a `txn`, so a Receiver sees one cause. WISE asks that of one Transmitter's SETs; using it across the two is this mapping's choice.

```
python3 -I interop/ssf-wise/gen.py            # write events/ and check
python3 -I interop/ssf-wise/gen.py --check    # events/ is byte-identical to what gen.py writes
```

## Open points, with the WISE issues they belong to

- **The evidence pointer.** `evidence_ref` is proposed in [#62](https://github.com/openid/ssf-wise-profile/issues/62), not in draft 03. SSF 1.0 section 4.2.3 already lets a SET carry it, and a Receiver that doesn't know it ignores it.
- **`anomaly_type` has no value list.** `amep:violated:I6` means something only to a Receiver that knows AMEP, the same limit CAEP's `risk_reason` has ([openid/sharedsignals#365](https://github.com/openid/sharedsignals/issues/365)).
- **Instances.** A verdict is about one run of an agent, and WISE subjects name the whole workload. [#60](https://github.com/openid/ssf-wise-profile/issues/60) proposes an `instance` member.

**Limits.** The payloads are unsigned and use example identifiers. A real Transmitter signs each as a JWT with `typ` `secevent+jwt` (SSF 1.0, section 4.1).
