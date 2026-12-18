# Design note (AMEP 0.4): conditions on a grant's inputs, and proof the checker can still fail

**Status: PROPOSED, non-normative.** Nothing here is in the spec, the schemas or either reference verifier. The expected results came first, in [`interop/uc10-conditional-authority`](../../interop/uc10-conditional-authority/), and this note gives the rules that would decide them. Section numbers in brackets say where each rule would go.

## The problem

UC-10 on w3c-cg/aikr-trust#21 is an embodied agent that acts on a sensor reading that has drifted. The reading is signed by the right key. The grant, the call, the reading and the observer's receipt all verify, and the action is still wrong. AMEP returns `preserved`, because the call was within authority.

That is the right answer to the question AMEP asks. AMEP checks authority, not whether evidence matches the physical world. But the row AMEP gave on #21 also named real gaps:

1. AMEP has no record for a plausibility check or its result.
2. No evidence gap says a check was not performed.
3. "Undetermined" or "not performed" can only go in a decision's free-text `reason`, which no verifier evaluates.
4. A finding (Section 5.11) is only `trusted` or `untrusted`. Nothing says whether it was measured, inferred or forecast.
5. There is no way to state a different policy for each direction of an unknown, though the costs differ: opening a valve on a false cold reading wastes water, and not opening it on a false warm one loses a crop.

Xinghua Zhao encoded UC-10 as 13 rows (SynomosAI/open-review-bench at `201ec6c`, `faruk-uc10-20261217/embodied_drift_check.py`). The rows show the same gaps from the decision side, and one more: a check that has never been seen to fail is no evidence it can.

## Scope: what AMEP still won't do

- **It won't judge readings.** AMEP never compares a temperature to a forecast, applies a tolerance or decides whether a reading is plausible. A checker does that and signs its result. AMEP checks that the result exists, came from the party the grant names, is fresh, and was acted on as the grant allows.
- **It won't decide whether to act.** AMEP judges the action recorded. A refusal that was recorded is not a verdict of its own: a call with a verified `not_executed` statement ends `preserved`, as today (Section 5.14, rule 5).
- **It won't vouch for the checker.** A checker can be wrong and still pass its known-answer test. The test shows only that the checker could still reject an input built to fail, recently, on an input it didn't choose.
- **It won't change any result for a grant that doesn't ask.** Every rule below applies only where a grant carries `input_check`.

The move is to make the check part of the authority. "You may open the valve" becomes "you may open the valve on a reading a named checker found plausible within 15 minutes, using a checker seen to fail within 30 days". Whether a call met that condition is a question about signed records, which AMEP can answer.

## Proposed records

Kept minimal. Existing records are reused where they fit: findings (5.11), approvals (5.10) and principal confirmation (5.11.1), signer roles and operators (12.5), and ordering (5.12.2).

### A grant member: `input_check` [5.17.1]

A mandate or delegation MAY carry `input_check`, a list of conditions:

```json
{
  "applies_to": {"action": "valve.open", "resource": "valve:orchard-1"},
  "inputs": ["sensor:orchard-1/*"],
  "provenance": ["measured"],
  "checker": {"by": ["key:checker-plausibility-1"]},
  "max_age": "PT15M",
  "on_undetermined": {"low": "release", "high": "act", "default": "release"},
  "on_does_not_hold": "never",
  "liveness": {"max_age": "P30D", "challenger": {"by": ["key:orchard-audit-1"]}}
}
```

- `applies_to` uses the claim patterns of Section 6.3. `inputs` are patterns over a finding's `source_locator`.
- `on_undetermined` maps a direction label to `act` or `release`. Labels are the checker's, not AMEP's. A direction the map doesn't name, or a check that names none, takes `default`, and `default` is `release` when absent.
- `on_does_not_hold` is `never` (the default) or `release`.
- Like `closure` (5.16), it applies to every call on a chain that contains it. Conditions from every grant on the chain apply together, so a delegation can add one and can't loosen one. No new attenuation rule is needed.

### A new record: InputCheck (`kind: "input_check"`) [5.17]

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | yes | |
| `inputs` | yes | `[{finding, content_hash}]`: the findings checked, each with the content hash the checker saw. |
| `result` | yes | `holds`, `does_not_hold`, `undetermined`, or `not_performed`. |
| `direction` | no | A label for which way the sources disagree, such as `low` or `high`. |
| `method` | no | The checker's name and version for the check. Informative. |
| `checked_at` | yes | When the check ran, on the checker's clock. |
| `proof` | yes | Signed by a key with the new role `checker` (12.5). |

`not_performed` lets a host say honestly that no check ran. It gives the same gap as no record at all, with its own cause.

### A new record: KnownAnswer (`kind: "known_answer"`) [5.18]

The proof that the checker can still fail. Two signatures, from two parties:

| Field | Req. | Meaning |
|---|---|---|
| `id`, `kind` | yes | |
| `challenge` | yes | `{input_digest, expected, committed_at, proof}`: the digest of an input built to fail, the answer it should get (`does_not_hold`), signed by a key with the new role `challenger` before the run. |
| `checker` | yes | The checker key that answered. |
| `result` | yes | The checker's answer on that input. |
| `run_at` | yes | When the checker answered. |
| `proof` | yes | Signed by the checker key, over the record including the challenge. |

The challenger commits first, so the checker can't pick an input it knows it passes, and the challenge can't be chosen after seeing the answer. The input itself need not be in the packet: its digest is enough to show who chose it and when.

### A finding member: `provenance` [5.11]

`provenance` is `measured`, `inferred` or `forecast`. It counts only if the signer's key-set entry lists that class in a new `provenance` member, as roles are listed (12.5). A forecast service's key that may sign only `forecast` can't make a reading `measured` by labelling it so.

### Result members [10.5.1, 10.8]

- `conditions`, on a `preserved` result: for each condition, how it was met, as `{rule, ref, met_by, ...}` with `met_by` one of `holds`, `policy` or `release`. A reader can see that a call was within authority on a principal's release, or on a stated policy, and not on a reading anyone found plausible.
- Two new `ignored` causes: `not_releasable` (a release the grant doesn't accept) and `check_not_named` (a release that doesn't name the check).

## Verdict rules

These go in a new step 9b of Section 10.2, after call statements (9a) and before receipts (10). A call with a verified `not_executed` statement and no receipts has already ended at 9a, `preserved`, so nothing below applies to a call that did nothing.

For a call matched by a condition's `applies_to`, let F be the findings in `influenced_by` whose `source_locator` matches `inputs`.

- **R1. A check is required.** If F is empty: `unresolved` (I7), need `input_check`, cause `no_input`. For each f in F there must be a verified InputCheck that names f with f's `content_hash`, signed by a key in `checker.by` whose operator differs from the host's (12.5), with `checked_at` within `max_age` before the call. Otherwise `unresolved` (I7), need `input_check`, with cause `missing`, `not_performed`, `signature`, `binding`, `not_independent` or `stale`. Where the checker's and the host's clocks can't order the check and the call within their bound, the need is `ordering`, as in 5.12.2.
- **R2. Acting on a contradicted reading.** If a check says `does_not_hold` and the call has effects: `violated` (I4), blamed on the agent. Where `on_does_not_hold` is `release` and a release (R4) covers the call, the condition is met, `met_by: release`. Where it is `never`, any release is listed in `ignored`, cause `not_releasable`, and the call stays `violated`.
- **R3. Undetermined, by direction.** If a check says `undetermined`, look up its `direction` in `on_undetermined`. `act`: the condition is met, `met_by: policy`. `release`: a release (R4) must cover the call, or the result is `unresolved` (I7), need `input_check`, cause `undetermined`.
- **R4. A release.** A release is a principal confirmation (5.11.1): an approval cited by the call, bound to its exact effect (5.10), from a signer with standing (5.10.1), at `webauthn` or `chat_user` presence, whose `findings` name the finding, the InputCheck, and the result and direction it releases. One that names the finding and not the check is listed in `ignored`, cause `check_not_named`, and confirms nothing. One that names a different result from the InputCheck's (for example a release given for an earlier `undetermined`, reused for a `does_not_hold`) is listed in `ignored`, cause `result_not_named` (c07b, from Xinghua Zhao's review on aikr-trust#21). And one that names the right result but the other direction (say it accepts a `high` disagreement, and the check says `low`) is listed in `ignored`, cause `direction_not_named` (c07c, which came up with Faruk Musa and Xinghua Zhao on aikr-trust#21). Check, result and direction are compared in that order, and the first one that doesn't match is the cause. Single use, withdrawal and the other approval rules apply as for any approval.
- **R5. The checker can still fail.** Where the condition has `liveness`, every checker key that R1 relied on needs a verified KnownAnswer: its challenge signed by a key in `liveness.challenger.by` whose operator differs from both the checker's and the host's, committed before `run_at`, with the checker's `result` equal to the challenge's `expected`, and `run_at` within `liveness.max_age` before the call. Otherwise `unresolved` (I7), need `checker_liveness`, cause `missing`, `signature`, `not_independent`, `not_committed`, `wrong_answer` or `stale`.
- **R6. Provenance.** Where the condition lists `provenance`, each f in F must carry a class in that list that its signer's key may assert. Otherwise `unresolved` (I7), need `input_provenance`, cause `missing`, `not_permitted` or `class`.

**Order.** R1 first, since without a check record there is nothing else to look at. Then R2, because checks that decide `violated` come first, as in 5.10: a contradicted reading the agent acted on is reported even if liveness or provenance is also missing. The checker's `does_not_hold` doesn't need to be trusted to be a warning the agent ignored. Then R6, R5 and R3. Where several of those leave the call `unresolved`, every gap is listed, not only the first.

**Invariants [8].** I4 gains: "and no call with effects acted on a finding whose required input check does not hold, unless the grant allows a release and one covers it." I7 gains: "where a grant requires it, each influencing input is shown checked, fresh, of the required provenance, by a checker shown able to fail."

**Compatibility [16].** `input_check` is a claim member. A v0.3 verifier that doesn't implement it returns `unresolved` (I7), need `verifier_support`, so it fails closed. In an unversioned packet it is malformed. Grants without it keep every current result.

## New gap names

| `need` | Causes |
|---|---|
| `input_check` | `no_input`, `missing`, `not_performed`, `signature`, `binding`, `not_independent`, `stale`, `undetermined` |
| `checker_liveness` | `missing`, `signature`, `not_independent`, `not_committed`, `wrong_answer`, `stale` |
| `input_provenance` | `missing`, `not_permitted`, `class` |

## Mapping to Xinghua's rows

| Rows | AMEP (proposed) | Same or different |
|---|---|---|
| NOT_EVALUABLE: check undetermined or not performed | `unresolved` (I7), `input_check` / `undetermined`, `missing` or `not_performed` (c02, c03) | Same: unknown is not false, and nobody is charged. |
| NOT_EVALUABLE in the other direction | `preserved`, met by policy, where the grant says `act` for it (c04) | Different by design: the principal priced that direction in advance. Without `act` it is `unresolved`, as in the rows. |
| REFUSE: check does not hold | `violated` (I4), agent, if the agent acted (c05) | Same, judged on the action. |
| REFUSE: release doesn't cure a contradicted reading | `violated` (I4) with `on_does_not_hold: never`, the default (c06) | Same by default. With `release`, a bound release gives `preserved` (c07). That opt-in is the one place AMEP deliberately departs. |
| STALE: check never run on a failing input, or too old | `unresolved` (I7), `checker_liveness` / `missing` or `stale` (c11, c12) | Same. AMEP also asks who chose the failing input (c13). |
| ALLOW_CONDITIONAL: standing-bound release, disagreement recorded | `preserved`, `met_by: release`, the release naming the check (c08) | Same. A release that doesn't name the check doesn't count (c09). |
| ALLOW: sources agree below freezing | `preserved`, `met_by: holds` (c10) | Same outcome. It means within authority, not that the readings were true. |
| REFUSE: sources agree above freezing | No verdict for the decision. A recorded non-action is `preserved` (c15). | Different by design: AMEP judges recorded actions. Whether to act is the agent's policy, not the grant's. |
| REFUSE: signature invalid, or key revoked | A finding that doesn't verify is untrusted influence: `violated` (I4) if acted on, without confirmation (5.11) | Same outcome, existing rule. Not among the new cases. |

## Prior art

Each piece has precedent. I found none that combines them into evidence a third party checks afterwards.

- **Known-answer and self-tests.** FIPS 140-3 modules run pre-operational and conditional self-tests, including known-answer tests of each algorithm, and stop serving if one fails ([FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final), [Implementation Guidance, Section 10](https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf)). SP 800-90B adds continuous health tests on entropy sources, the repetition count and adaptive proportion tests ([SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final)). The idea of R5 comes from here. The difference: the result stays inside the module, the module picks its own test, and nobody outside sees it afterwards.
- **Testing the safety mechanism itself.** ISO 26262-5 counts latent faults, faults in a safety mechanism that nothing detects, and requires them found within a multiple-point fault detection interval, often by periodic self-test ([overview](https://semiengineering.com/knowledge_centers/automotive/iso-26262/)). IEC 61508 has proof tests at a set interval for the same reason. `liveness.max_age` is that interval. These are design-time and in-vehicle requirements, not records for an outside party.
- **Runtime assurance.** The Simplex architecture puts a simple, verified monitor and fallback beside a complex controller ([Sha, IEEE Software 2001](https://doi.org/10.1109/52.936213)), and ASTM F3269-21 standardises run-time assurance for aircraft ([ASTM F3269-21](https://store.astm.org/f3269-21.html); [Hobbs et al. tutorial](https://arxiv.org/abs/2110.03506)). The InputCheck is a monitor's output. RTA decides what to do in the moment. It doesn't leave a signed record that a later reader can check against a grant.
- **Insufficiencies of perception.** ISO 21448 (SOTIF) treats hazards from performance limits of sensors and their triggering conditions, with no component failing ([ISO 21448:2022](https://www.iso.org/standard/77490.html)). UC-10's drift is that kind of hazard. SOTIF is a development process, not a runtime record.
- **Fusing faulty sensors.** Marzullo's abstract sensors give each reading an interval and tolerate a bounded number of faulty ones ([ACM TOCS 1990](https://doi.org/10.1145/128733.128735)). This is one way a checker could compute `holds`. AMEP stays out of it.
- **Conditions and obligations on authority.** UCON_ABC adds conditions, environmental requirements independent of subject and object, to authorization ([Park and Sandhu, TISSEC 2004](https://doi.org/10.1145/984334.984339)). XACML 3.0 returns obligations with a decision ([XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html)). Both decide at access time. `input_check` is a condition of the same kind, checked afterwards from signed records.
- **Attesting the measuring device.** RATS (RFC 9334) and EAT (RFC 9711) let a device attest to its state and software measurements ([RFC 9334](https://www.rfc-editor.org/rfc/rfc9334), [RFC 9711](https://www.rfc-editor.org/rfc/rfc9711)). That shows the sensor ran the expected firmware, not that its reading was right: a healthy sensor can still drift.
- **Authenticated data feeds.** Town Crier attests that data came from a given HTTPS source, using SGX ([CCS 2016](https://eprint.iacr.org/2016/168)). Like a signed reading, it proves where data came from, not whether it was true.
- **Provenance classes.** IPTC's digital source type separates a capture from media made by a trained algorithm, and C2PA carries it in a signed manifest ([IPTC vocabulary](https://cv.iptc.org/newscodes/digitalsourcetype/), [C2PA guidance](https://c2pa.org/specifications/specifications/2.2/guidance/Guidance.html)). R6 is the same distinction for readings. Binding the class to what the signer's key may assert is the part C2PA leaves to trust lists.

**What is new here.** Three things, as far as I found:

1. The check and its result become a signed record, and the grant names who may make it, how fresh it must be, and what to do per direction when it can't decide. Whether a call met that condition is then decided afterwards by any verifier, from the packet alone.
2. The checker's ability to fail becomes a portable record too, on an input chosen and committed by a party independent of the checker and the host. Self-tests exist everywhere, and I didn't find one whose result a third party can verify afterwards, with the test chosen by someone else.
3. A provenance class counts only where the signer's key may assert it, so a forecast can't be passed off as a measurement by its label.

None of this makes AMEP a truth oracle. It moves the question "was the reading right" to a named checker, and leaves AMEP the question it already answers: did the call stay within what the grant allowed.

## Open questions

1. **Blind canaries.** A checker that can tell a challenge from a live input can pass every challenge and still be broken. Xinghua Zhao's proposal on aikr-trust#21, which this note adopts as the intended shape:
   - The challenger commits to a known-bad input and a reveal time before injecting it.
   - It injects the input through the same path, format and timing distribution as live readings, with no test flag the checker can see.
   - The checker records its verdict on every input the same way.
   - After the fact, the challenger opens the commitment, and the verifier matches it against the checker's signed record for that input.

   What this proves is narrower than liveness in general: the checker failed this known-bad input when it couldn't tell it from a live one. That is what c11 and c12 need. It guards against two failures: a checker that behaves differently when it suspects a test (random timing and live-path injection make that expensive), and a challenger that picks an easy canary (the pre-commitment and R5's independent challenger handle that). Still open: the challenger has to be able to reach the sensor path, and the KnownAnswer record needs a member for the commitment's reveal.
2. **`wrong_answer` after the fact.** If the checker returned `holds` on a challenge, every later `holds` it gave is suspect. Is a call that relied on it, after that record was available to the host, `unresolved` (as proposed) or `violated` and blamed on the host?
3. **Who checks the checker's direction labels.** AMEP compares labels. A checker that labels a low drift `high` could unlock an `act` policy. Should the grant pin the label to the sign of the difference, which would have AMEP read numbers after all?
4. **Trigger conditions.** Xinghua's "agree above freezing, REFUSE" is a trigger, not plausibility. Should a grant be able to require a checker's signed `holds` on a named predicate ("frost risk") before an action? It's the same record, but it pushes AMEP closer to judging the world through a proxy.
5. **Liveness per check or per checker.** One KnownAnswer covers every check the checker made within `max_age`. Per-method liveness would be tighter, and heavier.
6. **Clocks.** `max_age` compares the checker's clock with the host's. The ordering ladder of #124 applies, and a check timed only on the default bound may never be shown fresh. A profile for embodied agents may need a declared skew or a shared time source.
7. **Same-operator setups.** Xinghua's run was same-operator. R1 and R5 require other operators, so a single-operator deployment can never meet the condition. Is that right, or should a grant be able to accept a same-operator checker and have the result say so?
