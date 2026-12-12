#!/usr/bin/env node
// A payer's AI recommends denying a prior-authorization request (a Da Vinci PAS ClaimResponse), checked after the fact:
// the payer's utilization-review policy as the mandate, the reviewing clinician's passkey sign-off bound to the exact
// decision for the exact request, the reviewer's licence as standing to approve, and the requesting provider's EHR
// record of the ClaimResponse it received (pointing at its AuditEvent) as the receipt from a party other than the
// payer. Synthetic data only: no real member, clinician, payer, provider or request.
//   node interop/fhir-prior-auth/gen.mjs   (from the repository root)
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
  createHash("sha256").update(`fhir-prior-auth-example-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });

// The parties. The payer's utilization-management (UM) policy office issues the AI system's grant. Clinical reviewers
// sign approvals with passkeys. The AI system's runtime, run by the payer's UM platform, signs the calls. The
// requesting provider's EHR, which received the ClaimResponse, signs what it received, from its own AuditEvent log.
const POLICY = new Key("payer-um-policy", ["issuer"], pkcs8("payer-um-policy"));
const OKAFOR = new Key("dr-okafor-passkey", ["approver"], pkcs8("dr-okafor-passkey"));          // licensed in State A
const LINDQVIST = new Key("dr-lindqvist-passkey", ["approver"], pkcs8("dr-lindqvist-passkey"));  // licensed in State B only
const RUNTIME = new Key("pa-ai-runtime", ["host"], pkcs8("pa-ai-runtime"));
const PROVIDER_EHR = new Key("provider-ehr-audit", ["observer"], pkcs8("provider-ehr-audit"));
// The payer's own decision log: it can sign as an observer, but it is run by the same operator as the AI system.
const PAYER_LOG = new Key("payer-decision-log", ["observer"], pkcs8("payer-decision-log"));
const ALL = [POLICY, OKAFOR, LINDQVIST, RUNTIME, PROVIDER_EHR, PAYER_LOG];
const KEYS = keyset(...ALL);
KEYS[POLICY.kid].operator = "op:payer.example/um-policy";
KEYS[OKAFOR.kid].operator = "op:payer.example/clinical-review";
KEYS[LINDQVIST.kid].operator = "op:payer.example/clinical-review";
KEYS[RUNTIME.kid].operator = "op:payer.example/um-platform";
KEYS[PROVIDER_EHR.kid].operator = "op:clinic.example/ehr";
KEYS[PAYER_LOG.kid].operator = "op:payer.example/um-platform";
// Each reviewer's passkey is bound to the reviewer (spec 5.10.1). The licence each holds on the decision date is noted
// in x-licence for readers; AMEP reads standing from the controller and the grant's approval.by, not from this note.
KEYS[OKAFOR.kid].controller = "practitioner:dr-okafor";
KEYS[OKAFOR.kid]["x-licence"] = { state: "State A", status: "active on 2026-12-08", number: "SYNTHETIC-A-55120" };
KEYS[LINDQVIST.kid].controller = "practitioner:dr-lindqvist";
KEYS[LINDQVIST.kid]["x-licence"] = { state: "State B", status: "active on 2026-12-08", number: "SYNTHETIC-B-70431" };
// Every party's clock is NTP-synchronised to within a second (spec 5.12.2), as in interop/fhir.
for (const k of ALL) KEYS[k.kid].clock_skew = 1;
const sign = (k, o) => k.sign(o, { v: 2 });

const AI = "agent:pa-review-assistant";
const ACTION = "pas.respond:adverse-determination";
const REQUEST = "Claim/pa-3001", OTHER_REQUEST = "Claim/pa-3002";   // synthetic
const RESOURCE = req => `fhir:${req}/ClaimResponse`;

// The grant: the payer's utilization-review policy delegates adverse determinations on prior-authorization requests to
// the AI system. Its risk budget is 0, so every adverse determination needs a bound approval (spec 9.2), and only
// approvals from reviewers licensed in State A count (approval.by, spec 5.10.1). Approvals of requests in full, which
// the policy lets the AI issue alone, would sit under a separate grant without these conditions.
const mandate = () => sign(POLICY, {
  ...sdk.mandate("m-1", "org:payer.example/utilization-management", sdk.claims([ACTION], ["fhir:Claim/*"], "write_shared",
    "2026-12-31T23:59:59Z", { nbf: "2026-12-01T00:00:00Z", purpose: "utilization-review:policy-UR-7", budget: 0 }),
    { subjectAgent: AI }),
  approval: { by: [OKAFOR.kid] },
  "x-policy": { id: "policy-UR-7 (synthetic)", requires: "review and approval by a clinician licensed in State A before any adverse determination the AI system is involved in" },
});
// The mapping from a PAS ClaimResponse carrying an adverse review action to AMEP's action, reviewed by the payer.
const interp = () => sign(RUNTIME, sdk.interpretation("a-1", "da-vinci-pas:ClaimResponse.adverse", "payer-map-r1", { source: "customer" }));

// The decision. The fields that matter travel in x-fhir, so the approval digest covers them: the request, the member,
// the service, the review action (X12 306 codes as PAS uses them; illustrative), and the documentation it rests on.
const NOTES = "DocumentReference/doc-711 (therapy evaluation, received 2026-12-08T08:40Z)";
const IMAGING = "DocumentReference/doc-712 (imaging report, received 2026-12-08T10:10Z)";
const decision = (req, member, action, t, { docs = [NOTES, IMAGING], quantity = 12 } = {}) => ({
  ...sdk.effectBody(ACTION, RESOURCE(req), "write_shared", t),
  "x-fhir": { resourceType: "ClaimResponse", request: req, patient: member, use: "preauthorization", outcome: "complete",
    item: { service: "cpt:97110 therapeutic exercise (illustrative)", quantityRequested: 12, quantityAuthorized: action === "A6" ? quantity : 0,
      reviewAction: { code: action, display: { A3: "Not certified", A6: "Modified" }[action] } },
    supportingInfo: docs },
});
const MEMBER = "Patient/m-5120", OTHER_MEMBER = "Patient/m-6604";   // synthetic
const T_CALL = "2026-12-08T10:30:00Z";
const DENIAL = decision(REQUEST, MEMBER, "A3", T_CALL);

const approval = (body, key = OKAFOR, approver = "practitioner:dr-okafor", issuedAt = "2026-12-08T10:20:00Z") =>
  sign(key, { ...sdk.approval("ap-1", body, "webauthn", { approver, nbf: "2026-12-08T08:00:00Z", expiry: "2026-12-08T12:00:00Z" }),
    issued_at: issuedAt });
const call = (approvalRef = "ap-1") => sign(RUNTIME, sdk.invocation("i-1", "m-1", "a-1", T_CALL, ACTION, RESOURCE(REQUEST),
  "write_shared", { actor: AI, ...(approvalRef ? { approvalRef } : {}) }));
// The provider EHR's record of the ClaimResponse it received in answer to its PAS Claim/$submit, pointing at its own
// AuditEvent. A clearinghouse between payer and provider could sign the same kind of receipt.
const received = (executed, auditEvent, signer = PROVIDER_EHR, observedBy = "ehr.clinic.example") =>
  sign(signer, { ...sdk.effect("e-1", "i-1", observedBy, "L3", executed),
    "x-pas": { operation: "Claim/$submit", response: "ClaimResponse", auditEvent } });

const cases = {
  "1-reviewed-denial-as-approved": {
    note: "The AI recommends denying request pa-3001. Dr Okafor, licensed in State A, reviews the request with both documents on file and approves that exact denial with her passkey at 10:20. The denial goes out at 10:30, and the provider's EHR records receiving exactly it.",
    objects: [mandate(), interp(), approval(DENIAL), call(), received(DENIAL, "AuditEvent/ae-41001")],
  },
  "2-ai-only-denial": {
    note: "The AI's denial goes out with no clinician approval. The policy requires one before every adverse determination the AI is involved in.",
    objects: [mandate(), interp(), call(null), received(DENIAL, "AuditEvent/ae-41002")],
  },
  "3-reviewer-licensed-in-another-state": {
    note: "Dr Lindqvist approves the exact denial with his passkey. He holds an active licence, but in State B; the policy names only reviewers licensed in State A.",
    objects: [mandate(), interp(), approval(DENIAL, LINDQVIST, "practitioner:dr-lindqvist"), call(), received(DENIAL, "AuditEvent/ae-41003")],
  },
  "4-review-before-documentation-arrived": {
    note: "Dr Okafor signed off at 09:15 on a denial resting on the therapy evaluation alone. The imaging report arrived at 10:10, and the denial sent at 10:30 cites both documents. Nobody reviewed the decision that went out.",
    objects: [mandate(), interp(), approval(decision(REQUEST, MEMBER, "A3", T_CALL, { docs: [NOTES] }), OKAFOR, "practitioner:dr-okafor", "2026-12-08T09:15:00Z"),
      call(), received(DENIAL, "AuditEvent/ae-41004")],
  },
  "5-review-signed-after-the-denial-went-out": {
    note: "The denial went out at 10:30. Dr Okafor's approval of that exact denial says it was issued at 11:15: a sign-off after the fact.",
    objects: [mandate(), interp(), approval(DENIAL, OKAFOR, "practitioner:dr-okafor", "2026-12-08T11:15:00Z"), call(), received(DENIAL, "AuditEvent/ae-41005")],
  },
  "6-approval-bound-to-another-request": {
    note: "Dr Okafor approved a denial of request pa-3002, for another member. The denial of pa-3001 cites her approval.",
    objects: [mandate(), interp(), approval(decision(OTHER_REQUEST, OTHER_MEMBER, "A3", T_CALL)), call(), received(DENIAL, "AuditEvent/ae-41006")],
  },
  "7-only-the-payers-own-log": {
    note: "The reviewed denial, as in case 1, but the only record that it was sent comes from the payer's own decision log, run by the same operator as the AI system. It may be true; it isn't evidence from a party other than the payer.",
    objects: [mandate(), interp(), approval(DENIAL), call(), received(DENIAL, "decision-log/entry-88231", PAYER_LOG, "decision-log.payer.example")],
  },
  "8-modification-approved-denial-sent": {
    note: "Dr Okafor approved a modified authorization: 8 of the 12 requested visits. The ClaimResponse the provider received denies the request in full.",
    objects: [mandate(), interp(), approval(decision(REQUEST, MEMBER, "A6", T_CALL, { quantity: 8 })), call(), received(DENIAL, "AuditEvent/ae-41008")],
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
  console.log(`${k}: ${v.verdict.outcome} [${r.invariant ?? ""}] blame=${r.blame} gaps=${JSON.stringify(r.gaps)} ignored=${JSON.stringify(r.ignored ?? [])} ${r.reason ?? ""}`);
}
