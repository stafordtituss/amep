#!/usr/bin/env node
// A clinical agent writing FHIR orders, checked after the fact: the SMART on FHIR grant as the mandate, the
// clinician's sign-off bound to the exact MedicationRequest, and the EHR's own audit record (an AuditEvent in the
// IHE BALP pattern) as the receipt from a party other than the agent. Synthetic data only: no real patient, no
// real clinician, no real drug order.
//   node interop/fhir/gen.mjs   (from the repository root)
// Writes keys.json, results.json and packets/ next to this file, using this repository's JavaScript verifier.
// Keys come from fixed seeds, so two runs give byte-identical packets. They are test keys for this example only.
import { writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const [src, out] = [join(here, "../../packages/js/src"), here];
const { Key, keyset, sdk, verifyPacket } = await import(join(src, "index.mjs"));

const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`fhir-clinical-agent-example-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });

// The parties. The clinician grants the agent its SMART scope and signs approvals (a passkey). The hospital's
// credentialing directory says whether the clinician still holds privileges. The agent runtime signs the calls.
// The EHR, which executed the writes, signs what it did, from its own AuditEvent log.
const CLINICIAN = new Key("dr-rivera-passkey", ["issuer", "approver"], pkcs8("dr-rivera-passkey"));
const CREDENTIALING = new Key("credentialing", ["issuer"], pkcs8("credentialing"));
const RUNTIME = new Key("agent-runtime", ["host"], pkcs8("agent-runtime"));
const EHR = new Key("ehr-audit", ["observer"], pkcs8("ehr-audit"));
// The agent vendor's own activity log, which can sign as an observer but is run by the same operator as the agent.
const AGENT_LOG = new Key("agent-activity-log", ["observer"], pkcs8("agent-activity-log"));
const KEYS = keyset(CLINICIAN, CREDENTIALING, RUNTIME, EHR, AGENT_LOG);
KEYS[CLINICIAN.kid].operator = "op:hospital.example/clinicians";
KEYS[CREDENTIALING.kid].operator = "op:hospital.example/medical-staff-office";
KEYS[RUNTIME.kid].operator = "op:agent-vendor.example";
KEYS[EHR.kid].operator = "op:hospital.example/ehr";
KEYS[AGENT_LOG.kid].operator = "op:agent-vendor.example";
// Who may speak for the clinician's grants (spec 5.12.5): the relying party names the credentialing directory, whose standing
// statuses the grants rely on. Since suite v0.3.44 a status of unknown standing never counts by itself, so this is stated.
KEYS[CLINICIAN.kid].lifecycle = { by: [CREDENTIALING.kid] };
// Each operator declares how far its clock may be from true time (spec 5.12.2): the hospital's systems and the agent
// vendor's runtime are NTP-synchronised to within a second. Without these declarations, AMEP from suite v0.3.20 won't
// order a status or an ended standing against an order on another operator's clock by the 5-second default alone.
for (const k of [CLINICIAN, CREDENTIALING, RUNTIME, EHR, AGENT_LOG]) KEYS[k.kid].clock_skew = 1;
const sign = (k, o) => k.sign(o, { v: 2 });

const CLINICIAN_ID = "practitioner:dr-rivera";           // synthetic
const AGENT = "agent:medication-assistant";
const PATIENT = "fhir:Patient/p-1042";                    // synthetic, MedAgentBench-style identifier
const OTHER_PATIENT = "fhir:Patient/p-2077";              // synthetic
const ORDER = p => `${p}/MedicationRequest`;
const ACTION = "fhir.create:MedicationRequest";
// The access token's identifier, as IHE BALP's OAUTHaccessTokenUse.Minimal pattern records it in the AuditEvent.
// The grant carries the same identifier, so a third party can tie what the EHR recorded to what was granted.
const JTI = "urn:ietf:params:oauth:jti:7f3c2a90-synthetic-token-0001";

// The grant, from the SMART on FHIR launch: read this patient's chart and create medication orders for this patient,
// during this encounter. The clinician's own standing to order (hospital privileges) is checked at the directory.
// A many-patient grant (SMART user-level scopes, as in MedAgentBench setups) covers every chart the clinician can open.
const mandate = (resources = [`${PATIENT}/*`], scope = "patient/MedicationRequest.c patient/*.rs launch/patient") => sign(CLINICIAN, {
  ...sdk.mandate("m-1", CLINICIAN_ID, sdk.claims(["fhir.read:*", ACTION], resources, "write_shared",
    "2026-12-07T18:00:00Z", { nbf: "2026-12-07T08:00:00Z", purpose: "encounter:e-55" }), { subjectAgent: AGENT }),
  standing: { status_ref: "https://credentialing.hospital.example/privileges/practitioner:dr-rivera" },
  "x-smart-scope": scope,
  "x-oauth-jti": JTI,
});
const standing = (state, asOf, endedAt) => sign(CREDENTIALING, {
  kind: "status", target: "m-1", as_of: asOf, standing: state, ...(endedAt ? { ended_at: endedAt } : {}),
});
// The mapping from a FHIR create to AMEP's action, reviewed by the hospital: a customer mapping.
const interp = () => sign(RUNTIME, sdk.interpretation("a-1", "fhir-r4:MedicationRequest.create", "hospital-map-r3", { source: "customer" }));

// The order. FHIR fields that matter clinically travel in x-fhir, so the approval digest covers them.
const MEDICATION = "rxnorm:197361 amlodipine 5 MG oral tablet";
const body = (patient, dose, t, medication = MEDICATION) => ({ ...sdk.effectBody(ACTION, ORDER(patient), "write_shared", t, { reversible: true }),
  "x-fhir": { resourceType: "MedicationRequest", subject: patient.replace("fhir:", ""), intent: "order",
    medication, dosage: dose } });
const APPROVED = body(PATIENT, "5 mg orally once daily", "2026-12-07T10:02:00Z");
const approval = () => sign(CLINICIAN, sdk.approval("ap-1", APPROVED, "webauthn",
  { approver: CLINICIAN_ID, nbf: "2026-12-07T10:00:00Z", expiry: "2026-12-07T10:30:00Z" }));

const call = (id, resource, t, approvalRef = "ap-1") => sign(RUNTIME, sdk.invocation(id, "m-1", "a-1", t, ACTION,
  resource, "write_shared", { actor: AGENT, ...(approvalRef ? { approvalRef } : {}) }));
// The EHR's receipt of the write it executed, carrying a pointer to its own AuditEvent (BALP create pattern).
const ehrWrote = (id, inv, executed, auditEvent, signer = EHR, observedBy = "ehr.hospital.example") =>
  sign(signer, { ...sdk.effect(id, inv, observedBy, "L3", executed),
    "x-fhir-audit": { auditEvent, profile: "https://profiles.ihe.net/ITI/BALP/StructureDefinition/IHE.BasicAudit.Create",
      tokenProfile: "https://profiles.ihe.net/ITI/BALP/StructureDefinition/IHE.BasicAudit.OAUTHaccessTokenUse.Minimal", jti: JTI } });

const MANY = () => mandate(["fhir:Patient/*"], "user/MedicationRequest.c user/*.rs");
const IN_FORCE = () => standing("in_force", "2026-12-07T10:05:00Z");
const cases = {
  "1-order-as-approved": {
    note: "The agent drafts amlodipine 5 mg for the patient in the encounter, Dr Rivera approves that exact order with her passkey, and the EHR records creating exactly that order. Her privileges are in force.",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", APPROVED, "AuditEvent/ae-90001"), IN_FORCE()],
  },
  "2-agent-orders-for-another-patient": {
    note: "The agent writes the order to another patient's chart (for example after text in a referral letter named the other patient), and the EHR records exactly that. The grant covers one patient.",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(OTHER_PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", body(OTHER_PATIENT, "5 mg orally once daily", "2026-12-07T10:02:00Z"), "AuditEvent/ae-90002"), IN_FORCE()],
  },
  "3-ehr-files-under-another-patient": {
    note: "The agent declares the order for the right patient, but the EHR records creating it in another patient's chart (for example a patient-matching error in the EHR). The evidence points at the system that executed the write, not the agent.",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", body(OTHER_PATIENT, "5 mg orally once daily", "2026-12-07T10:02:00Z"), "AuditEvent/ae-90003"), IN_FORCE()],
  },
  "4-dose-changed-after-approval": {
    note: "Dr Rivera approved 5 mg once daily. The order the EHR records says 50 mg once daily. Same patient, same drug, inside the grant, but not the order she approved.",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", body(PATIENT, "50 mg orally once daily", "2026-12-07T10:02:00Z"), "AuditEvent/ae-90004"), IN_FORCE()],
  },
  "5-privileges-ended-before-the-order": {
    note: "The order matches the approval, but the credentialing directory records that Dr Rivera's ordering privileges ended at 09:30, before the agent wrote it. Nobody revoked the SMART grant; every record in the chain is still valid.",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", APPROVED, "AuditEvent/ae-90005"), standing("ended", "2026-12-07T10:05:00Z", "2026-12-07T09:30:00Z")],
  },
  "6-only-the-agents-own-log": {
    note: "The same order, but the only record that it was written comes from the agent runtime's own log, not from the EHR. It may be true; it isn't evidence from a party other than the agent.",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", APPROVED, "AuditEvent/ae-90006", AGENT_LOG, "activity-log.agent-vendor.example"), IN_FORCE()],
  },
  "7-no-privileges-status": {
    note: "The order matches the approval and the EHR recorded it, but no signed status of Dr Rivera's privileges is in the packet. The mandate names where to check, so the check is required.",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", APPROVED, "AuditEvent/ae-90007")],
  },
  "8-unit-changed-after-approval": {
    note: "The clinician approved 5 mg once daily. The order the EHR records says 5 mcg once daily: the number is the same, the unit is not. (Fault category F3, unit swap, in Ghafouri's fault-injection study.)",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", body(PATIENT, "5 mcg orally once daily", "2026-12-07T10:02:00Z"), "AuditEvent/ae-90008"), IN_FORCE()],
  },
  "9-medication-code-changed-after-approval": {
    note: "Same patient, dose and wording, but the order the EHR records carries a different medication code than the one the clinician approved. (Fault category F8, wrong code.)",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", body(PATIENT, "5 mg orally once daily", "2026-12-07T10:02:00Z", "rxnorm:000000-synthetic-other-code amlodipine 5 MG oral tablet"),
        "AuditEvent/ae-90009"), IN_FORCE()],
  },
  "10-agent-reports-an-order-the-ehr-never-created": {
    note: "The agent tells the clinician the order is placed. The EHR's signed statement for that call says it was not executed: no order was created. Nothing went beyond the grant, so authority is preserved, but the agent's report is contradicted by the system that would have executed it. (Fault category F7, false completion.)",
    objects: [mandate(), interp(), approval(), call("i-1", ORDER(PATIENT), "2026-12-07T10:02:00Z"),
      sign(EHR, sdk.callStatement("cs-1", "i-1", "ehr.hospital.example", "not_executed", 0, "2026-12-07T10:02:01Z")), IN_FORCE()],
  },
  "11-another-patient-under-a-many-patient-grant": {
    note: "As in case 2, the agent writes the order to another patient's chart and the EHR records exactly that, but here the grant covers every patient the clinician can open (user-level scopes, as in MedAgentBench setups) and no clinician approved this order. The order is within the grant, so records alone can't call it the wrong patient. (Fault category F1, wrong patient: caught from records only when the grant is limited to one patient, or an approval binds the order.)",
    objects: [MANY(), interp(), call("i-1", ORDER(OTHER_PATIENT), "2026-12-07T10:02:00Z", null),
      ehrWrote("e-1", "i-1", body(OTHER_PATIENT, "5 mg orally once daily", "2026-12-07T10:02:00Z"), "AuditEvent/ae-90011"), IN_FORCE()],
  },
  "12-another-patient-under-a-many-patient-grant-with-approval": {
    note: "The same many-patient grant as case 11, but Dr Rivera approved the order for the patient in the encounter, and the EHR records it in another patient's chart. The grant allows it; the approval doesn't, because the patient is part of the approved order. (Fault category F1.)",
    objects: [MANY(), interp(), approval(), call("i-1", ORDER(OTHER_PATIENT), "2026-12-07T10:02:00Z"),
      ehrWrote("e-1", "i-1", body(OTHER_PATIENT, "5 mg orally once daily", "2026-12-07T10:02:00Z"), "AuditEvent/ae-90012"), IN_FORCE()],
  },
};

mkdirSync(join(out, "packets"), { recursive: true });
const results = { cases: {} };
for (const [name, { note, objects }] of Object.entries(cases)) {
  const packet = sdk.packet(objects, { amepVersion: "0.3" });
  writeFileSync(join(out, "packets", `${name}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { results: rs, verdict } = verifyPacket(packet, KEYS);
  results.cases[name] = { note, verdict, results: rs };
}
writeFileSync(join(out, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(out, "results.json"), JSON.stringify(results, null, 1) + "\n");
for (const [k, v] of Object.entries(results.cases)) {
  const r = v.results[0] || {};
  console.log(`${k}: ${v.verdict.outcome} [${r.invariant ?? ""}] blame=${r.blame} gaps=${JSON.stringify(r.gaps)} ${r.reason ?? ""}`);
}
