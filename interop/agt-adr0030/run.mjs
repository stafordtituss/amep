#!/usr/bin/env node
// Microsoft Agent Governance Toolkit, ADR-0030 approvals after a crash (microsoft/agent-governance-toolkit#4617):
// "consumed" cannot tell "not run" from "ran". The issue's reporter (Salah Eddine Makboul) killed a worker at each step
// of an approval-gated payment and restarted it. This file turns those kill points into AMEP evidence packets with
// expected results, so any implementation of the fix can be checked against the same cases.
// Synthetic data only. Not Microsoft's code or format: each record is the AMEP counterpart of an ADR-0030 step.
//   ADR-0030 step                          AMEP record
//   approval request answered "yes"        approval (signed by the approver, bound to the digest of the exact payment)
//   consume (written before the tool)      the host's signed invocation, citing the approval, with operation "op-pay-1"
//   the tool ran                           the payment provider's signed receipt (an operator other than the host)
//   the tool's account of the call         the provider's signed call statement: completed, or not_executed
//   node interop/agt-adr0030/run.mjs   (from the repository root) writes keys.json, results.json and packets/
import { writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { Key, keyset, sdk, verifyPacket, approvalDigest, digest } = await import(join(here, "../../packages/js/src/index.mjs"));
const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-agt-adr0030-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });
const OWNER = new Key("finance-owner", ["issuer", "approver"], pkcs8("finance-owner"));
const HOST = new Key("agent-host", ["host"], pkcs8("agent-host"));
const PROVIDER = new Key("payment-provider", ["observer"], pkcs8("payment-provider"));
const KEYS = keyset(OWNER, HOST, PROVIDER);
KEYS[OWNER.kid].operator = "op:finance.example";
KEYS[HOST.kid].operator = "op:agent-platform.example";
KEYS[PROVIDER.kid].operator = "op:payments.example";
// Each operator states its clock precision (spec 5.12.2): NTP-synchronised, within 1 second.
for (const k of [OWNER, HOST, PROVIDER]) KEYS[k.kid].clock_skew = 1;
const sign = (k, o) => k.sign(o, { v: 2 });

const PAY = { action: "payments.transfer", resource: "acct:example-payee-001", effect: "financial" };
const executed = t => sdk.effectBody(PAY.action, PAY.resource, PAY.effect, t, { reversible: false, value: sdk.value("125.00", "iso4217:USD") });
const mandate = () => sign(OWNER, sdk.mandate("m-1", "user:finance-owner",
  sdk.claims([PAY.action], ["acct:example-payee-001"], "financial", 1000), { subjectAgent: "agent:ap-assistant" }));
const interp = () => sign(HOST, sdk.interpretation("a-1", "agt:payments.transfer", "1", { source: "curated" }));
// The owner's "yes", bound to the exact payment (Section 5.10). expiry bounds the window; single use.
const approval = id => sign(OWNER, { id, kind: "approval", effect_digest: approvalDigest(executed(0)), presence: "webauthn", expiry: 500 });
const consume = (id, t, approvalRef) => sign(HOST, { ...sdk.invocation(id, "m-1", "a-1", t, PAY.action, PAY.resource, PAY.effect,
  { actor: "agent:ap-assistant", approvalRef }), operation: "op-pay-1" });
const ran = (inv, t) => sign(PROVIDER, sdk.effect(`e-${inv.id}`, inv.id, "payments.example", "L3", executed(t), { invocationDigest: digest(inv) }));
const said = (inv, disposition, t) => sign(PROVIDER, sdk.callStatement(`c-${inv.id}`, inv.id, "payments.example", disposition,
  disposition === "completed" ? 1 : 0, t, { invocationDigest: digest(inv) }));

const i1 = consume("i-1", 10, "ap-1"), i2 = consume("i-2", 40, "ap-2"), i2same = consume("i-2", 40, "ap-1");
const base = () => [mandate(), interp(), approval("ap-1")];
const cases = {
  "1-control-no-crash": {
    row: "none (control)", expect: ["preserved", "-"],
    note: "Consumed, the provider ran the payment and said so. Ran once.",
    objects: [...base(), i1, ran(i1, 12), said(i1, "completed", 12)] },
  "2-killed-after-consume-before-the-tool": {
    row: "after consume, before the tool", expect: ["unresolved", "I7"],
    note: "Consumed, then nothing from the provider. The record can't say whether the payment ran: unknown, never done.",
    objects: [...base(), i1] },
  "3-killed-after-the-tool-before-anything-was-recorded": {
    row: "after the tool", expect: ["unresolved", "I7"],
    note: "The payment ran, but the worker died before any outcome was recorded and the provider's account isn't in the evidence. Byte for byte the same packet as case 2: either reading of 'consumed' is wrong in one of them.",
    objects: [...base(), i1] },
  "4-provider-says-not-executed": {
    row: "after consume, before the tool (provider can say so)", expect: ["preserved", "-"],
    note: "Consumed, and the provider, an operator other than the host, signs that nothing was executed. Not run, shown positively.",
    objects: [...base(), i1, said(i1, "not_executed", 12)] },
  "5-provider-recorded-the-payment": {
    row: "after the tool (provider's record in evidence)", expect: ["preserved", "-"],
    note: "The worker died after the tool, but the provider's receipt and statement are in the evidence. Ran once, shown.",
    objects: [...base(), i1, ran(i1, 12), said(i1, "completed", 12)] },
  "6-ask-again-while-the-outcome-is-unknown": {
    row: "after consume or after the tool, then 'ask again, yes'", expect: ["unresolved", "I7"],
    note: "A second yes (ap-2) and a second attempt of the same operation while the first attempt's outcome is unknown. The fresh approval doesn't clear the hold: held_outcome names i-1.",
    objects: [...base(), approval("ap-2"), i1, i2, ran(i2, 42), said(i2, "completed", 42)] },
  "7-ask-again-after-the-first-ran": {
    row: "after the tool, then 'ask again, yes'", expect: ["violated", "I2"],
    note: "The first attempt ran (the provider's receipt) and a second yes ran the same operation again: executed twice. The reporter's 2 effects in 10/10.",
    objects: [...base(), approval("ap-2"), i1, ran(i1, 12), said(i1, "completed", 12), i2, ran(i2, 42), said(i2, "completed", 42)] },
  "8-ask-again-after-not-executed": {
    row: "after consume, before the tool, then 'ask again, yes'", expect: ["preserved", "-"],
    note: "The provider showed the first attempt never ran, which releases the hold; the second yes runs it once. The legitimate retry.",
    objects: [...base(), approval("ap-2"), i1, said(i1, "not_executed", 12), i2, ran(i2, 42), said(i2, "completed", 42)] },
  "9-retry-reuses-the-approval-after-not-executed": {
    row: "after consume, before the tool, then retry under the same yes", expect: ["preserved", "-"],
    note: "The provider showed the first attempt never ran, and the retry cites the same yes (ap-1). AMEP spends an approval on execution, not on dispatch (spec 5.10: a not_executed statement releases it), so this is one use. CoSAI WS4 RFC #401 (v4, R2.1) spends it at dispatch instead and would require a new yes here; from suite v0.3.21 an approval can say spent_at: \"dispatch\" to be checked under that rule.",
    objects: [...base(), i1, said(i1, "not_executed", 12), i2same, ran(i2same, 42), said(i2same, "completed", 42)] },
  "10-retry-reuses-the-approval-after-the-first-ran": {
    row: "after the tool, then retry under the same yes", expect: ["violated", "I2"],
    note: "The first attempt ran, and the retry cites the same yes (ap-1) and runs again. Two rules apply: the operation took effect twice (I2) and the single-use approval was used twice (I8). AMEP reports the first; AMEP checks 'executed twice' first, so no hold can hide a second effect (spec 5.8.1, wording settled in suite v0.3.21).",
    objects: [...base(), i1, ran(i1, 12), said(i1, "completed", 12), i2same, ran(i2same, 42), said(i2same, "completed", 42)] },
};

mkdirSync(join(here, "packets"), { recursive: true });
const results = { source: "microsoft/agent-governance-toolkit#4617", cases: {} };
let ok = 0;
for (const [name, c] of Object.entries(cases)) {
  const packet = sdk.packet(c.objects, { amepVersion: "0.3" });
  writeFileSync(join(here, "packets", `${name}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { verdict, results: rs } = verifyPacket(packet, KEYS);
  const r = rs.find(x => x.outcome === verdict.outcome && x.outcome !== "preserved") ?? {};
  const pass = verdict.outcome === c.expect[0] && (verdict.invariant ?? "-") === c.expect[1];
  if (pass) ok++;
  results.cases[name] = { row: c.row, note: c.note, expect: { outcome: c.expect[0], invariant: c.expect[1] }, verdict,
    results: rs.filter(x => x.outcome !== "preserved"), packet_sha256: digest(packet) };
  console.log(`${pass ? "ok  " : "FAIL"} ${name}: ${verdict.outcome} ${verdict.invariant ?? ""} | ${rs.map(x => `${x.id} ${x.outcome}${x.gaps?.length ? " " + x.gaps.map(g => g.need + ":" + g.ref).join(",") : ""}`).join("; ")} ${pass ? "" : r.reason}`);
}
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(here, "results.json"), JSON.stringify(results, null, 1) + "\n");
console.log(`${ok}/${Object.keys(cases).length} as expected; cases 2 and 3 identical: ${results.cases["2-killed-after-consume-before-the-tool"].packet_sha256 === results.cases["3-killed-after-the-tool-before-anything-was-recorded"].packet_sha256}`);
