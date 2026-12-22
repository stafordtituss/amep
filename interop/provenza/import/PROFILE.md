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
5. **Each call** inside the period is matched to the agent's recorded actions by tool, input digest and time: the action must be recorded within the host key's declared clock skew of the call's time. A retry of the same request is a second action with its own decision, so a call never takes the first unmatched action with its digest (Laziz Kironov, provenza#249: a denied try and a pending retry of the same email). Two candidates inside the skew can't be told apart, and the call is `ambiguous`.
   - `recorded`, `refused` or `pending`: one action with the same tool and digest at the call's time, whose `decision` is `allowed`, `denied` or `pending_approval`;
   - `ambiguous`: actions with the same tool, but none with that digest;
   - `unrecorded`: no action with that tool at all in the period;
   - `not_covered`: the call is outside what the report proves. That stretch runs from the start of the period to the end of the period if a sealed action comes after it, and otherwise only to the last sealed action. It never runs past `issued_at`. Before Laziz Kironov's run on a live deployment (provenza#249), the profile used the whole period, so a call after the report existed could read as not executed. Provenza's own reading is that past the last sealed action, the report rests on the server's word ([proof-of-authority.md](https://github.com/kironovlaziz-del/provenza/blob/main/docs/proof-of-authority.md), "What it cannot show").
6. **Unreported actions:** recorded actions of the agent in the period that no call in the packet accounts for, kept apart by decision: `unreported` (allowed), `unreported_refused` (denied) and `unreported_pending` (pending approval). Only `unreported` can change a result; the other two are for information.

## What it changes

- **Not executed.** A call that is `unrecorded`, when `sole_path` is stated and AMEP's result was `unresolved` only for want of a receipt (I7, gap `receipt`), becomes `preserved`. Its basis names the report (`imported:provenza-completeness/1:<audit key>`) and the sole path (`sole_path:<operator>`).
- **Refused or pending.** A call that is `refused` or `pending`, under the same conditions, also becomes `preserved`: the gateway that is the only path to the tools denied it or held it for approval, so nothing ran. In Provenza a `pending_approval` action never runs and is never replayed. An approval (within 24 hours, otherwise the request expires as denied) only lets the agent make the same call again, once, within 60 minutes, and that repeat is a new action, recorded as `allowed` at its own time. The pending record keeps reading `pending_approval` (Laziz Kironov, provenza#249).
- **Omitted from the record.** When `claim_complete` is stated and there are unreported allowed actions, the packet gets a result `violated` (I11), blamed on the host, whose record should have held them. A denied or pending action ran nothing, so it isn't an omitted effect, and a complete record stays complete without it.
- **Approved repeats** need no rule of their own. Inside the proven stretch, a repeat is an allowed action like any other: a call matches it, or it is unreported and counts for I11. After that stretch, the call is `not_covered`. It has the pending action's input digest, so matching by time is what keeps the two apart.

Nothing else changes. A `recorded` action doesn't make a call `preserved`: Provenza records a decision and digests, not a receipt AMEP can check against the declared effect.

**Decisions** were added after Laziz Kironov's live run (provenza#249). His 17 cases on agent 293's report, and their expected results committed before the change, are in [`live/`](live/). A first reading left a pending action without a call open (`unresolved`, I11); his reply on how approval works in Provenza corrected that, again with the expected results committed first. Three synthetic cases on the same report (`live/gen_synthetic.py`) cover a repeat after the proven stretch, a complete record missing only the pending action, and a call with the pending action's digest at another time.

**An approved repeat on a live report.** Laziz Kironov then ran one on the same deployment (provenza#249): agent 293's e-mail of a file from outside its work folder was held for a person (1055, `pending_approval`), approved with a passkey, and made again within the hour (1056, `allowed`, `approval.granted`, same input digest, at its own time). His seven cases R01-R07, on that report (`live/completeness-agent-293-approved.json`, pinned by SHA-256), are built by `live/gen_approved.py`. Their expected results, `live/expected-approved.json`, were committed before any run (98237e4; SHA-256 `6638089b39d783dca76cc91f52499795c53063f8257d64e2cba6d7f4c94fb1aa`), and all seven came out as committed, with the import unchanged: the held call reads as not executed and never as an omitted effect, the repeat is an allowed action like any other (I11 when a complete record leaves it out), and time keeps the two apart.

## Why a false digest doesn't help the actor

The host signs the digest, so it could sign a false one, hoping a call it made reads as `unrecorded`, and so as not executed. It can't: the call's tool still appears in the agent's recorded actions, so the call is `ambiguous`, which changes nothing. And under a completeness claim, the real action then has no call to account for it, so the packet is `violated`. Case `c05` tests this.

## Limits

- The import trusts Provenza's view: an action Provenza never saw (an agent calling a tool directly) is exactly what `sole_path` must rule out, and the relying party states it, not the evidence.
- The 12 cases in `cases.json` use Provenza's published sample report and its TEST audit key. The live cases use two reports from a live deployment's test organization, each pinned by SHA-256.
