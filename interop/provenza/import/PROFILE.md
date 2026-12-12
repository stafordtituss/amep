# Provenza completeness reports as AMEP evidence (profile `provenza-completeness/1`)

An informative import profile. AMEP core doesn't interpret Provenza reports, and Provenza's specification keeps its own conformance rules. A verifier that knows this profile reads a verified completeness report beside an AMEP packet, and can change a result in exactly two ways.

## What a completeness report says

A Provenza completeness report ([docs/proof-of-authority.md](https://github.com/kironovlaziz-del/provenza/blob/main/docs/proof-of-authority.md), "Completeness") carries a run of consecutive seals covering a period, each with every action it holds. Each seal's record is in Provenza's signed audit log, its root is exactly the Merkle root of the actions given, and each seal names the one before. So the agent's actions in those seals are all the actions Provenza recorded for that agent in the period: none added, dropped or changed.

That is the same claim as an AMEP segment (spec 5.16.1): a sealed, chained window of an observer's log. The two can't be merged: Provenza's signatures are in its own format, and AMEP can't re-sign them. So the report is verified as it is, by a second Provenza verifier ([`../pvp-verify.mjs`](../pvp-verify.mjs), written from Provenza's documents), and its result is imported.

## What the relying party states

Outside the packet, because the packet's signers can't vouch for any of it:

| Member | Meaning |
|---|---|
| `audit_fingerprint` | The Provenza audit key the relying party trusts. |
| `provenza_operator` | Who runs the gateway. |
| `actors` | Which Provenza agent each AMEP host key is. |
| `sole_path` | Whether the gateway is the only path from the agent to the tools (for example, behind Provenza's egress lockdown). AMEP's own rule for a vantage applies: it covers a system only where traffic can't bypass it (spec 5.16). |
| `claim_complete` | Whether the packet is being checked as the agent's complete record for the period. |

The host signs, inside each invocation, the Provenza input digest it sent: `"x-provenza": {"input_sha256": "<hex>"}`. The two projects' canonical forms agree only for ASCII, integer-only arguments, so AMEP's `args_digest` can't stand in for it.

## Steps

1. **AMEP's verdict first**, by the reference verifier. The profile never weakens it.
2. **The report verifies** under `audit_fingerprint`, or the import is `unresolved` (`report_not_verified`) and changes nothing.
3. **Independence.** If the gateway is run by the actor's own operator, it is the actor's word about itself (I10): `unresolved` (`not_independent`).
4. **The agent.** Every invocation's host key must map, in `actors`, to the report's agent: otherwise `unresolved` (`agent_not_mapped`).
5. **Each call** inside the period is matched to the agent's recorded actions by tool and input digest:
   - `recorded`: an action with the same tool and digest;
   - `ambiguous`: actions with the same tool, but none with that digest;
   - `unrecorded`: no action with that tool at all in the period;
   - `not_covered`: the call is outside the report's period.
6. **Unreported actions:** recorded actions of the agent in the period that no call in the packet accounts for.

## What it changes

- **Not executed.** A call that is `unrecorded`, when `sole_path` is stated and AMEP's result was `unresolved` only for want of a receipt (I7, gap `receipt`), becomes `preserved`. Its basis names the report (`imported:provenza-completeness/1:<audit key>`) and the sole path (`sole_path:<operator>`).
- **Omitted from the record.** When `claim_complete` is stated and there are unreported actions, the packet gets a result `violated` (I11), blamed on the host, whose record should have held them.

Nothing else changes. A `recorded` action doesn't make a call `preserved`: Provenza records a decision and digests, not a receipt AMEP can check against the declared effect.

## Why a false digest doesn't help the actor

The host signs the digest, so it could sign a false one, hoping a call it made reads as `unrecorded`, and so as not executed. It can't: the call's tool still appears in the agent's recorded actions, so the call is `ambiguous`, which changes nothing. And under a completeness claim, the real action then has no call to account for it, so the packet is `violated`. Case `c05` tests this.

## Limits

- The import trusts Provenza's view: an action Provenza never saw (an agent calling a tool directly) is exactly what `sole_path` must rule out, and the relying party states it, not the evidence.
- The cases use Provenza's published sample report and its TEST audit key. A run on a report from a live deployment is the next step.
