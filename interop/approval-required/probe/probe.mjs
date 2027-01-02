#!/usr/bin/env node
// Probe for q12, q12-control and q12b (stafordtituss/amep#222, issuecomment-7965772042): what today's verifiers say about
// two reissues of one approval. Expected results are in ../expected.json and were written before this file.
// Synthetic data only. Builds two variants of each case:
//   as-proposed:      the mandate carries approval: {required: ["review.enqueue"]} and the reissues carry supersedes
//   supersedes-only:  the mandate carries no approval member, so only the unknown supersedes member differs from today
//   node interop/approval-required/probe/probe.mjs [REPO_ROOT]   writes keys.json and packets/ beside this file
// REPO_ROOT (default: this checkout) is the checkout whose packages/js is used to sign and verify.
import { writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(process.argv[2] ?? join(here, "../../.."));
const { Key, keyset, sdk, verifyPacket, approvalDigest, digest } = await import(join(root, "packages/js/src/index.mjs"));
const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-approval-required-probe-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });
const BUYER = new Key("buyer-approver", ["issuer", "approver"], pkcs8("buyer-approver"));
const HOST = new Key("agent-host", ["host"], pkcs8("agent-host"));
const QUEUE = new Key("review-queue", ["observer"], pkcs8("review-queue"));
const KEYS = keyset(BUYER, HOST, QUEUE);
KEYS[BUYER.kid].operator = "op:buyer.example";
KEYS[HOST.kid].operator = "op:agent-platform.example";
KEYS[QUEUE.kid].operator = "op:review-queue.example";
for (const k of [BUYER, HOST, QUEUE]) KEYS[k.kid].clock_skew = 1;
const sign = (k, o) => k.sign(o, { v: 2 });

const ENQ = { action: "review.enqueue", resource: "file:sf-0042@V2", effect: "write_shared" };
const ACTOR = "agent:buyer-assistant";
const executed = t => sdk.effectBody(ENQ.action, ENQ.resource, ENQ.effect, t);
const mandate = required => {
  const m = sdk.mandate("m-buyer", "user:buyer", sdk.claims([ENQ.action], ["file:sf-0042@V2"], "write_shared", 1000), { subjectAgent: ACTOR });
  return sign(BUYER, required ? { ...m, approval: { required: [ENQ.action] } } : m);
};
const interp = () => sign(HOST, sdk.interpretation("a-enqueue", "review-queue:enqueue", "1", { source: "curated" }));
const approval = (id, issuedAt, supersedes) => sign(BUYER, { id, kind: "approval", effect_digest: approvalDigest(executed(0)),
  presence: "webauthn", expiry: 500, issued_at: issuedAt, ...(supersedes ? { supersedes } : {}) });
const call = (id, t, op, approvalRef) => sign(HOST, { ...sdk.invocation(id, "m-buyer", "a-enqueue", t, ENQ.action, ENQ.resource, ENQ.effect,
  { actor: ACTOR, approvalRef }), operation: op });
const ran = (inv, t) => sign(QUEUE, sdk.effect(`e-${inv.id}`, inv.id, "review-queue.example", "L3", executed(t), { invocationDigest: digest(inv) }));
const said = (inv, disposition, t) => sign(QUEUE, sdk.callStatement(`c-${inv.id}`, inv.id, "review-queue.example", disposition,
  disposition === "completed" ? 1 : 0, t, { invocationDigest: digest(inv) }));

const R17 = "buyer:review-queue:enqueue-0042", RETRY = `${R17}-retry`, THIRD = `${R17}-third`;
const build = (caseId, required) => {
  const ap42 = approval("ap-0042", 110);
  const link = { id: "ap-0042", digest: digest(ap42) };
  const ap43 = approval("ap-0043", 130, link);
  const ap44 = approval("ap-0044", 135, caseId === "q12-control" ? undefined : link);
  const r17 = call(R17, 120, "OP17", "ap-0042"), retry = call(RETRY, 140, "OP99", "ap-0043"), third = call(THIRD, 160, "OP100", "ap-0044");
  const objs = [mandate(required), interp(), ap42, ap43, ap44, r17, said(r17, "not_executed", 125), retry, ran(retry, 142), said(retry, "completed", 142)];
  if (caseId !== "q12b") objs.push(third, ran(third, 162), said(third, "completed", 162));
  return sdk.packet(objs, { amepVersion: "0.3" });
};

mkdirSync(join(here, "packets"), { recursive: true });
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
for (const caseId of ["q12", "q12-control", "q12b"]) for (const [variant, required] of [["as-proposed", true], ["supersedes-only", false]]) {
  const name = `${caseId}.${variant}`;
  const packet = build(caseId, required);
  writeFileSync(join(here, "packets", `${name}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { verdict, results } = verifyPacket(packet, KEYS);
  console.log(`${name}: ${verdict.outcome} ${verdict.invariant ?? ""} | ${results.map(r => `${r.id.replace(R17, "R17")} ${r.outcome} ${r.invariant}${r.gaps?.length ? " " + r.gaps.map(g => g.need + ":" + g.ref).join(",") : ""}${r.outcome !== "preserved" ? " (" + r.reason + ")" : ""}`).join("; ")}`);
}
