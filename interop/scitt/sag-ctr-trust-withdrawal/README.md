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

The table gives the verdicts as published, under suite v0.3.19. For suite v0.3.20, with each clock's precision stated, see "Clock precision, and what it settles" below. `results.json` holds the current verifier's output.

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

**Clock precision, and what it settles (suite v0.3.20).** Suite v0.3.20 (stafordtituss/amep#118) no longer orders two operators' records on a guessed clock tolerance, following ETSI EN 319 102-1's rule for revocation and signing time (OWASP/Agentic-Evidence#53). So the case now records each clock's precision:
- **SAG-CTR:** its server synchronises with chronyd to the AWS Time Sync Service, with an estimated error of ±437 µs (from `chronyc sources`, sent by Dick Brooks on 8 December). This is recorded as 1 ms, rounded up.
- **The other parties:** the deployment target, agent host and deploying organisation are constructed, and are given 1 s.

With those statements, the verdicts are:

| # | Published (v0.3.19, no precision stated) | v0.3.20, precision stated | Why |
|---|---|---|---|
| 1, 2, 3, 5, 6, 7 | as in the table above | **unchanged** | |
| 4 | unresolved (I6) | **preserved** | 5 s before the cache update is more than the two clocks can differ (about 1 s), so the deployment is placed before the withdrawal. Stating the precision is what settles it. |
| 8 *(new)* | — | **unresolved** (I6) | Deployed half a second before the cache update: within the stated precision, so which side it fell on is still not established. |

Without the precision statements, v0.3.20 would leave cases 1, 2, 3 and 7 unresolved as well. A registry answer a minute after the deployment, on a clock nobody described, isn't shown to be current at it. This is the practical point for SCITT registries: stating the precision of the times a registry signs is what lets a verifier rely on them.

**Who may speak for the organisation's grants (suite v0.3.44).** From suite v0.3.44, a revocation or status whose signer's standing nothing states or proves never counts by itself (spec 5.12.5, stafordtituss/amep#235). SAG-CTR's key names no controller and no grant names it, so the key set now says it may speak for grants the deploying organisation signs: `lifecycle.by: ["sag-ctr"]` on `deploying-org`. No packet changed, and the outsider runs in this folder were made against the earlier key set. Without that statement, cases 1, 2, 4 and 7 would come out `unresolved` (I7, need `revocation_status`, cause `standing_unknown`), and cases 3, 8, 9, 9b, 10 and 11 `unresolved` (I6, need `standing`), as `interop/standing-and-key-history/expected.json` lists. With it, every verdict is unchanged. `results.json` also gains `interval_basis` on every result.

**An effective time in the payload, and the ledger as the order (8 December).** Dick Brooks suggested that the Trust Withdrawal payload carry an **effective timestamp**: the time the SAG-CTR cache was updated, which is when trust was in fact withdrawn. **SAG-CTR shipped it the same day:** since 8 December, the Trust Withdrawal statement in production carries `Statement.EffectiveUTC`, for example `"EffectiveUTC": "2026-12-08T19:44:02.874914+00:00"` (sent by Dick Brooks, 8 December 2026). The SCITT ledger entry follows later, as the audit record. That gives a verifier two separate facts:
- **`EffectiveUTC`** (here 15:21:56.909): the operational time. It is the registry's own signed claim, and the time an enforcement point acts on. In AMEP it is the `revoked_at` of the registry's answer, as in cases 3, 4 and 8.
- **The ledger entry** (16:40:02): checkable by anyone, and an upper bound. The withdrawal existed no later than that.

AMEP 0.3.9 can make the ledger itself the order. A grant names the ledger as its revocation log (spec 5.12.7). The withdrawal then takes effect at its position in the ledger, proven by an RFC 9162 inclusion proof against witnessed checkpoints. No clock is consulted, and the withdrawal's time can't be backdated.

**What each record proves (suite v0.3.33).** Tiago Pinto pointed out on scitt@ietf.org (11 December 2026) that the two directions are not symmetric. A checkpoint the call cites before executing shows that the call saw it: a revocation already in it came first. A checkpoint a later record cites is only a *not-before* bound for that record. It shows the record was signed after the ledger had that many entries, not that the ledger had no more, and an older witnessed checkpoint stays valid to cite. What places the deployment before the withdrawal is a *not-after* bound for the deployment: its own record included in the ledger below the withdrawal's entry. Until v0.3.33, case 9 below came out preserved on the second kind of citation alone. Five cases show the difference:

| # | Deployment | What the records show | Verdict |
|---|---|---|---|
| 9 | 16:00: after the cache update, before the ledger entry | The call and the deployment target both cite the ledger at 5 entries; the withdrawal is entry 5 | **unresolved** (I6): need `ordering`, cause `post_checkpoint_not_after`. Preserved until v0.3.33. |
| 9b | 17:00: after the ledger entry | The same two citations, at 5 entries | **unresolved** (I6), the same as case 9. Until v0.3.33 it was preserved too, so the verdict turned on which checkpoint the deployment target chose to cite. |
| 12 | 16:00 | The deployment target's own record is entry 4 of the ledger, before the withdrawal at entry 5 | **preserved** on the ledger's order: inclusion is a not-after bound for the deployment, and no citation is assumed to be anyone's latest view. |
| 10 | 17:00 | The call saw the ledger at 6 entries, which include the withdrawal | **violated** (I6). The order comes from the ledger, with no clock, and the call itself cited a ledger state that contained the withdrawal. |
| 11 | 16:30 | The call saw 5 entries; nothing after the deployment shows a ledger position | **unresolved** (I6): need `ordering`, naming the ledger and the range [5, –] |

A grant can instead accept the second kind of citation, by setting `revocation.trust_post_view: true`. The result then names what it assumed, in its basis: `observer_latest_view:<kid>` for the key that cited the checkpoint.

Cases 3 and 12 are the same deployment and give opposite verdicts, which is Dick's point in two packets. The operational time decides enforcement, and the ledger decides what a third party can prove without trusting the registry's clock. So the payload should carry both:
- `EffectiveUTC`, for the operational fact (in production since 8 December);
- the ledger entry, for the bound.

A verifier that is told which one a grant relies on gives a verdict that says so.

**The schema (10 December).** SAG-CTR's published JSON schema for SCITT Trust Declaration payloads now makes `Statement.EffectiveUTC` a required member: [`SCITTTrustDeclarationSchema.json`](https://github.com/rjb4standards/REA-Products/blob/b20ec5e/DigitalCertificates/SCITTTrustDeclarationSchema.json) at commit `b20ec5e` (JSON Schema 2020-12), SHA-256 `f60456d3ec4269db1760076ee3c011bb908b32abd54a1dff6a8a980e70bb6f64`. The payload in this folder was sent on 5 December, before the member existed, so it has no `EffectiveUTC` and does not validate against `b20ec5e`. It stays as sent, as the record of that day. The schema types `EffectiveUTC` as a non-empty string. Declaring `"format": "date-time"` (RFC 3339) would let a validator reject a time a verifier can't order; that has been suggested to SAG-CTR.

**A production receipt (9 December).** The Trust Withdrawal was registered on a production SCITT transparency service, Justin's ledger at sebbi.pro, as entry [`af83535f…`](https://sebbi.pro/entries/af83535f0834862920abfe9a1a939daf76b3dc5c97ca046a90e25271f9927c2d). The receipt is pinned here as [`receipts/sebbi-pro-af83535f.cose`](receipts/sebbi-pro-af83535f.cose): 393 bytes, SHA-256 `d6d61d1da9c9363595564636f88138b6248aa76d388ac4c047e02fe6f8966718`. It is a COSE_Sign1 (EdDSA) with a detached payload and an inclusion proof, issuer `https://sebbi.pro`, subject `ztdnaid:FBF34DA0…3DBA`, the same object as this payload's `subject`. Its signature and inclusion proof are not yet checked here: the log's verification key has been requested. Until then the receipt is pinned by digest only, and nothing in the packets relies on it.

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
```

The Python reference verifier gives the same verdicts. From a checkout, without installing the package:

```bash
for p in interop/scitt/sag-ctr-trust-withdrawal/packets/*.json; do
  python3 packages/python/src/amep_protocol/cli.py verify "$p" --keys interop/scitt/sag-ctr-trust-withdrawal/keys.json
done
```

(`PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify ...` works too.) Each packet, with `keys.json`, also checks in the offline verifier at https://stafordtituss.github.io/amep/verify.

**File names.** Each packet's name starts with its verdict. Case 4 was published as `4-unresolved-too-close-to-the-cache-update` under v0.3.19 and is preserved from v0.3.20 on, so it is now `4-preserved-5-s-before-the-cache-update-with-stated-precision` (Xinghua Zhao noticed the stale name, scitt@ietf.org, 14 December 2026). The two outsider-run files keep the old name, as the record of those runs. `gen.mjs` now refuses to write a packet whose name disagrees with its verdict.

## Next, with SAG-CTR's own statements

1. Replace the constructed answers with SAG-CTR's signed answers and their SCITT receipts, so the times come from the registry itself. A production receipt is now pinned (above); checking it needs the log's verification key.
2. Carry the assessor's credential, or a reference to it, so the verifier can check standing.
3. Add the case where a withdrawal claims an effective time before anyone checking the registry could have seen it.
4. ~~Carry the effective time in SAG-CTR's Trust Withdrawal payload itself.~~ Done by SAG-CTR on 8 December (`Statement.EffectiveUTC`). Next, replace the constructed answers with a production statement that carries it, and its receipt.
