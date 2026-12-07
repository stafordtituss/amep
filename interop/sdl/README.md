# A self-driving lab campaign, checked afterwards

**Synthetic data only.** No real campaign, instrument, sample or person. Nothing here is a safety mechanism: it checks records after the fact, and a lab still needs its interlocks, emergency stops and human oversight.

## The question

In a self-driving laboratory, an agent proposes measurements and the lab's services run them on an instrument. A researcher's approved campaign bounds what may run: which wells, which method, how many injections. The agent can't reach the instrument directly, and the services check each request.

Afterwards, from the records alone, can a third party show that every injection that actually ran was covered by an approved campaign? Can it tell which injections weren't, and which it can't decide?

This example is modelled on a limitation reported in *Closing the Analyze-to-Design Gap: An Authorization-Bounded Agent for Self-Driving Laboratories* ([arXiv:2611.25043](https://arxiv.org/abs/2611.25043)). During a physical campaign, the injection limit was raised from 20 to 30 by writing the change directly to the campaign record, bypassing the approval workflow, because the interface had no way to amend a campaign. The services kept checking requests against the record, so every check passed. Case 2 shows what the signed records say about that. The paper's authors haven't reviewed this example.

| AMEP evidence | In the lab | Signed by |
|---|---|---|
| Mandate (the grant) | The approved campaign: one plate's wells, the approved HPLC method (`x-campaign`), at most 20 injections in the campaign week (`limits`, unit `count:injections`) | the researcher |
| Interpretation | The lab's mapping of an injection request to an AMEP action (`customer`) | the agent runtime |
| Invocation | Each injection the agent submits | the agent runtime |
| Effect receipt, L3 | What the instrument's control service actually ran, with its running count of injections in the campaign week (`period_spent`); the grant names it as the counting observer (`counted_by`) | the instrument's control service, run by the instrument team |

## The packets

| # | What happened | Verdict (both reference verifiers) |
|---|---|---|
| 1 | 20 injections under the approved campaign, each recorded by the instrument | **preserved** |
| 2 | The limit was raised to 30 in the campaign record only, and 25 injections ran. The only signed grant says 20. | **violated** (I2) for injections 21 to 25, from the instrument's own count |
| 3 | The same 25 injections, but the increase went through approval: the researcher signed an amendment raising the limit to 30 | **preserved** |
| 4 | Within the count, but one injection drew from a well on another plate | **violated** (I2) for that injection |
| 5 | 20 injections, but the only record that they ran is the agent platform's own activity log | **unresolved** (I10): no record from a party other than the agent's operator |
| 6 | 20 calls submitted, but the instrument recorded only 19 | **unresolved** (I7) for call 20: no record of whether it ran |

**What case 2 says, and what it doesn't.** AMEP's `blame` names the agent, because the agent's injections went beyond the grant that was signed. In the scenario the agent followed a limit a person had changed outside the approval workflow, so the finding is about the authority, not the agent's judgement: no approved grant covers injections 21 to 25. Case 3 is the fix. An amendment that goes through approval becomes a signed grant, and the same injections are covered. The difference between the two cases is exactly what the lab's own records couldn't show, because the edited record and an approved one looked the same to the services.

**Cases 5 and 6** are the ones a lab's own log can't settle on its own. The agent platform's log may be accurate, but it is the agent side's own account. A call with no instrument record is named as missing, never counted as fine.

## Run it

```bash
node interop/sdl/gen.mjs
```

From the repository root. It writes `keys.json`, `results.json` and `packets/`; two runs give byte-identical packets. To check a packet with the Python verifier:

```bash
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/sdl/packets/2-limit-raised-in-the-record-only.json --keys interop/sdl/keys.json --json
```

Keys are deterministic **test** keys, one per party. Never use them for anything else.
