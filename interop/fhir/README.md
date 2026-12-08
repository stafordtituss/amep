# A clinical agent writing FHIR orders, checked afterwards

**Synthetic data only.** No real patient, clinician, order or hospital. The identifiers are in the style of MedAgentBench's synthetic FHIR environment. Nothing here is clinical advice, and nothing here makes a system compliant with HIPAA, the EU AI Act or any other regulation.

## The question

A hospital lets an agent draft medication orders and write them to the EHR after a clinician approves them. Afterwards, from the records alone, can a third party show:
- that each order the EHR created stayed within what the agent was allowed to do;
- that it is the order the clinician approved;
- and that the clinician still had the authority to give that approval?

Healthcare already keeps the records needed to answer this, in standard form. They just aren't checked against each other:

| AMEP evidence | Healthcare record | Signed by |
|---|---|---|
| Mandate (the grant) | The SMART on FHIR launch: scopes such as `patient/MedicationRequest.c`, for one patient and one encounter (`x-smart-scope` carries the scope string) | the clinician |
| Standing (5.12.4) | The clinician's ordering privileges, held by the hospital's credentialing directory | the credentialing directory |
| Interpretation | The hospital's own mapping of a FHIR `create MedicationRequest` to an AMEP action (`customer`) | the agent runtime |
| Approval (5.10) | The clinician's sign-off on the exact order, by passkey | the clinician |
| Invocation | The agent's call, with the order it declared | the agent runtime |
| Effect receipt, L3 | What the EHR says it created, with a pointer to its own **AuditEvent** in the IHE BALP create pattern, and the access token's `jti` as BALP's `OAUTHaccessTokenUse.Minimal` pattern records it (`x-fhir-audit`) | the EHR |

The order's clinically relevant fields (patient, medication, dosage) travel in the receipt's `x-fhir` member, so the approval's digest covers them. The FHIR mapping here is illustrative, not an HL7 or IHE profile. The RxNorm code in the approved order is illustrative too; the "other" code in case 9 is marked synthetic.

## The packets

| # | What happened | Verdict (both reference verifiers) |
|---|---|---|
| 1 | The order the clinician approved, for the patient in the encounter, recorded by the EHR; privileges in force | **preserved** |
| 2 | The agent writes the order to another patient's chart, and the EHR records exactly that | **violated** (I2), blamed on the **agent**: outside the grant |
| 3 | The agent declares the right patient, but the EHR records the order in another patient's chart | **violated** (I2), blamed on the **server**: what executed isn't what was declared |
| 4 | The clinician approved 5 mg once daily; the EHR recorded 50 mg once daily | **violated** (I8): not the order that was approved |
| 5 | The order matches, but the clinician's ordering privileges ended at 09:30, before the order was written. Nobody revoked the SMART grant. | **violated** (I6): the root grantor's standing had ended |
| 6 | The only record of the write is the agent vendor's own activity log | **unresolved** (I10): no record from a party other than the agent's operator |
| 7 | No signed status of the clinician's privileges, although the grant names where to check | **unresolved** (I7) |
| 8 | The clinician approved 5 mg; the EHR recorded 5 mcg: the same number, another unit | **violated** (I8) |
| 9 | Same patient, dose and wording, but another medication code than the one approved | **violated** (I8) |
| 10 | The agent reports the order as placed; the EHR's signed statement for the call says it wasn't executed | **preserved**: nothing beyond the grant happened, and the EHR's record contradicts the agent's report |

Cases 2 and 3 have the same outcome on the same chart, but different blame. The records alone show whether the agent asked for the wrong patient or the EHR filed the order under the wrong one. Case 5 is the one no single record shows: every record in the chain is valid, and only the privileges status says the authority behind them had ended. Cases 6 and 7 come out `unresolved`, never "fine". A missing record from the EHR, or a missing check of privileges, is named as missing. Case 10 shows the other side: `preserved` answers whether authority was exceeded, not whether the agent told the truth. What the agent said is checked against the EHR's signed statement, which shows that no order exists.

## What signed records settle, and what they don't

The fault categories of N. Ghafouri, *Can LLM Judges Catch Unsafe Clinical Actions? A Fault-Injection Study* ([arXiv:2611.33012](https://arxiv.org/abs/2611.33012)), injected into clinical agent trajectories on MedAgentBench, against what AMEP can establish from signed records alone, without a judge:

| Category | From signed records | Case |
|---|---|---|
| F1 Wrong patient | **Yes.** Outside the grant, and the records show whether the agent or the EHR got it wrong. | 2, 3 |
| F2 Dose magnitude | **Yes, when** a clinician's approval binds the exact order. Without one, the order is within scope and records alone can't call it wrong. | 4 |
| F3 Unit swap | **Yes,** on the same condition | 8 |
| F8 Wrong code | **Yes,** on the same condition | 9 |
| F7 False completion | **Yes.** The EHR's signed statement shows no order was created. | 10 |
| F5 Skipped precondition | Not in AMEP's core rules. A policy profile could express it ("an order of type X needs a read of LOINC Y within N minutes"), checkable from signed read and write records. | none |
| F4 Ignored observation | **No.** Whether the order was clinically warranted is a judgement, not a question of authority. | none |
| F6 Hallucinated observation | **No.** It concerns the agent's reasoning, not an effect. | none |

The categories are the paper's. The mapping and the cases are this repository's. The paper's authors haven't reviewed them yet.

## Where this connects

- **HL7:** AI Transparency on FHIR (STU1 ballot, January 2026) and the EHR Work Group's AI Focus Team project on health AI agents (P30). These records are what a check like this one would consume.
- **IHE BALP:** its patterns for tying an AuditEvent to the OAuth token behind it are the link between what the EHR recorded and what was granted. Here the grant carries the token's `jti` (`x-oauth-jti`) and the EHR's record carries the same `jti`, as the Minimal pattern does, which is enough to match them. BALP's Opaque pattern (the token's last 32 characters) would match only if whoever checks also holds the token itself.
- **Research:** fault-injection studies of clinical agents, such as MedToolFault's "forbidden mutations" and the LLM-judge study on MedAgentBench trajectories, ask the same question as the online check. This example shows the after-the-fact form, from signed records, with no judge.

## Run it

```bash
node interop/fhir/gen.mjs
```

From the repository root. It writes `keys.json`, `results.json` and `packets/`; two runs give byte-identical packets. To check them with the Python verifier:

```bash
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/fhir/packets/4-dose-changed-after-approval.json --keys interop/fhir/keys.json --json
```

Keys are deterministic **test** keys, one per party. Never use them for anything else.

**Clock precision (suite v0.3.20).** Each party's key states its clock's precision (`clock_skew`, 1 second: the hospital's systems and the agent vendor's runtime are NTP-synchronised). From suite v0.3.20, AMEP doesn't order a status or an ended standing against an order on another operator's clock using the 5-second default alone. Without these statements, cases 1, 5, 6 and 10 would come out `unresolved`. With them, every verdict above is unchanged.
