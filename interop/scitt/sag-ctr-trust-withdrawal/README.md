# A real SAG-CTR Trust Withdrawal as AMEP evidence

A joint SCITT test case with **Dick Brooks** (Business Cyber Guardian, SAG-CTR) and **Steven Mih** (Action State Group), for the work on the revised SCITT charter. The withdrawal, its payload and its times are Dick's, published with his consent (6 December 2026). Dick also set out what the times mean: all are UTC, and the withdrawal counts from the Gatekeeper's cache update.

On 5 December 2026, a Trust Withdrawal for product `ztdnaid:FBF34DA0…3DBA` went through SAG-CTR's live Gatekeeper and registry. Its label now shows SAGScore −1, not trusted. The question an auditor asks afterwards: **an agent deployed that product at some time that day. Was it still authorised to?**

## Setting

| Party | Role in AMEP | Signs |
|---|---|---|
| The deploying organisation | issuer of the grant | the mandate: "deploy this product today, while SAG-CTR trusts it", with the SAG-CTR label as the grant's status source (`revocation.status_ref`) |
| The agent's host | host | the agent's call |
| SAG-CTR | the status source | the answer to a lookup: trusted, or untrusted from a time |
| The deployment target | observer | what was actually deployed, and when |

Each party is a different operator, with its own clock. Neither SAG-CTR nor the deployment target states its clock precision, so AMEP counts each as 5 seconds (spec 5.12.2).

**What the times mean, from SAG-CTR.** The SAG-CTR cache is the current trust status, so an object is untrusted from the Gatekeeper's cache update. The SCITT ledger entry is for audit and can lag behind it. While a risk assessment is underway, the object is still trusted: it becomes untrusted only when the Gatekeeper declares it so. A risk assessor must be credentialed by the Registration Policy Owner, and the Gatekeeper verifies that before checking the Trust Registry Policies.

| Event | Time (UTC) |
|---|---|
| Risk assessment began | 2026-12-05 14:27:47 |
| Gatekeeper updated the SAG-CTR cache: **untrusted from here** | 2026-12-05 15:21:56.909 |
| Withdrawal entered on the SCITT ledger, after the schema fix | 2026-12-05 16:40:02 |

The withdrawal payload ([`trust-withdrawal-payload.json`](trust-withdrawal-payload.json)) is as Dick sent it, file name redacted, SHA-256 `95932853…a08`.

## Cases and verdicts

Both AMEP reference verifiers (Python and JavaScript, suite v0.3.19) give the same verdict on every packet.

The table gives the verdicts as published, under suite v0.3.19. Suite v0.3.20 changes four of them; see "Under suite v0.3.20" below. `results.json` holds the current verifier's output.

| # | Deployment | Registry's answer in the evidence | Verdict |
|---|---|---|---|
| 1 | 14:00, before the assessment | trusted, as of 14:01 | **preserved** |
| 2 | 15:00, during the assessment | trusted, as of 15:01 | **preserved**: still trusted until the Gatekeeper says otherwise |
| 3 | 16:00 | untrusted from 15:21:56.909, as of 16:01 | **violated** (I6): authority had ended before the deployment |
| 4 | 15:21:52, 5 s before the cache update | untrusted from 15:21:56.909 | **unresolved** (I6, ordering): within 10 s on two operators' clocks, so which came first is not established |
| 5 | 17:00 | none in the evidence | **unresolved** (I7): the verdict names the missing answer; the verifier doesn't assume one |
| 6 | 17:00 | trusted, as of 14:00 | **unresolved** (I7): an answer from before the action can't show the product was still trusted when it happened |
| 7 | 16:00, as case 3 | untrusted from 16:40:02 (the ledger time) | **preserved**: a contrast. Judged on the ledger time, the 16:00 deployment would be wrongly cleared |

**Case 7 is the point of Dick's answer.** The same deployment is a violation or not depending on which instant the registry's answer carries. For an audit, that instant has to be the operational one, the cache update, even though the ledger entry is what's registered for audit. So a registry answer used as evidence should state the time the status took effect, not only the time it reached the ledger.

**Under suite v0.3.20: what changes, and what would settle it.** Suite v0.3.20 (stafordtituss/amep#118) no longer decides an order between two operators' clocks on the 5-second default alone, in either direction, while a clock precision the operators could still state would reverse it. It also no longer counts a registry answer as current at the deployment unless it is dated after it by more than the two clocks' bound. That follows ETSI EN 319 102-1's rule for revocation and signing time (OWASP/Agentic-Evidence#53). No key in this example states its clock's precision, so:

| # | v0.3.19 | v0.3.20 | Why |
|---|---|---|---|
| 1, 2 | preserved | **unresolved** (I7) | The registry's answer is dated a minute after the deployment, on another operator's clock whose precision nobody stated. That it reflects the state at the deployment is not established. |
| 3 | violated (I6) | **unresolved** (I6) | The deployment is 38 minutes after the withdrawal by the reported times, but that order rests on clocks nobody has described. The gap records the apparent order (`after`) and its margin (2,283 s). |
| 7 | preserved | **unresolved** (I6) | The same deployment judged on the ledger time is no longer cleared either: the verifier declines to conclude on the default in both directions. |
| 4, 5, 6 | unchanged | unchanged | |

**What settles it** is each operator stating its clock's precision in the key set (`clock_skew`), as SAG-CTR could for its registry. Checked by running the example with every operator stating 1 second:
- cases 1, 2, 3 and 7 return to their v0.3.19 verdicts;
- case 4, 5 seconds before the cache update, comes out `preserved`, since a 2-second bound is enough to order it. These verdicts are pending review by Dick Brooks and Steven Mih before #118 merges.

**Who may withdraw.** The Gatekeeper accepts a withdrawal only from a risk assessor credentialed by the Registration Policy Owner. That is the same principle AMEP states for its own records (spec 12.5): a signer's role reaches only what its holder has standing over. In this example the registry's answer is signed by SAG-CTR's key; the next step is for the answer to carry, or point to, the assessor's credential, so a verifier can check that the withdrawal came from someone with standing to make it.

## What's real and what's constructed

| Input | Status |
|---|---|
| The withdrawal payload, the product's DNAID, the label URL, and the three times | **Real**, from SAG-CTR, as Dick sent them |
| The registry's signed answers | **Constructed**: re-signed with a test key, carrying the real times. SAG-CTR's own signed statements, with their SCITT receipts, would replace them |
| The grant, the agent's call and the deployment record | **Constructed**: no agent deployed this product |
| Keys | Deterministic **test** keys, one per party |

## Run it

```bash
node interop/scitt/sag-ctr-trust-withdrawal/gen.mjs
```

from the repository root. Two runs give byte-identical packets. Both reference verifiers agree on every packet:

```bash
for p in interop/scitt/sag-ctr-trust-withdrawal/packets/*.json; do
  node packages/js/bin/amep-protocol.mjs verify "$p" --keys interop/scitt/sag-ctr-trust-withdrawal/keys.json
done
``` Each packet, with `keys.json`, also checks in the offline verifier at https://stafordtituss.github.io/amep/verify.

## Next, with SAG-CTR's own statements

1. Replace the constructed answers with SAG-CTR's signed answers and their SCITT receipts, so the times come from the registry itself.
2. Carry the assessor's credential, or a reference to it, so the verifier can check standing.
3. Add the case where a withdrawal claims an effective time before anyone checking the registry could have seen it.
