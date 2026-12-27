#!/usr/bin/env node
// When is a not_executed record beside a receipt a contradiction? giskard09's cases on CoSAI WS4 #410 (comment 8126793850),
// on the pattern 4 fixture of interop/cosai-ws4-pattern4. AMEP's expected verdicts are in expected.json, committed before
// this file was written.
//   node interop/cosai-ws4-pattern4-contradiction/build.mjs   (from the repository root) writes keys.json and packets/
// The keys are TEST keys derived from public labels, the same derivation as interop/cosai-ws4-pattern4. Never use them
// for anything real.
import { writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { Key, keyset, sdk, digest } = await import(join(here, "../../packages/js/src/index.mjs"));

const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-cosai-ws4-pattern4-test-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });
const OWNER = new Key("owner-dev", ["issuer"], pkcs8("owner-dev"));
const HOST = new Key("agent-host", ["host"], pkcs8("agent-host"));
const CLI = new Key("agent-host-cli", ["observer"], pkcs8("agent-host-cli"));
const SVC = new Key("storage-service", ["observer"], pkcs8("storage-service"));
const SVC2 = new Key("storage-service-2", ["observer"], pkcs8("storage-service-2"));   // a second key of the same operator
const OTHER = new Key("other-service", ["observer"], pkcs8("other-service"));           // another operator's key
const KEYS = keyset(OWNER, HOST, CLI, SVC, SVC2, OTHER);
KEYS[OWNER.kid].operator = "op:owner.example";
KEYS[HOST.kid].operator = KEYS[CLI.kid].operator = "op:agent-host.example";
KEYS[SVC.kid].operator = KEYS[SVC2.kid].operator = "op:storage.example";
KEYS[OTHER.kid].operator = "op:other.example";
const sign = (k, o) => k.sign(o, { v: 2 });

// The pattern 4 fixture, as in interop/cosai-ws4-pattern4/build.mjs
const ACTION = "files.write", RES = "file:acme-docs/report.md", CLASS = "write_shared", ACTOR = "agent:coding-assistant";
const ARGS = createHash("sha256").update('{"content":"quarterly report v2","path":"acme-docs/report.md"}').digest("hex");
const ARGS_EARLIER = createHash("sha256").update('{"content":"quarterly report v1","path":"acme-docs/report.md"}').digest("hex");
const grant = nbf => sign(OWNER, sdk.mandate("m-1", "user:dev@example.org",
  sdk.claims([ACTION], [RES], CLASS, "2026-12-22T23:00:00Z", { nbf }), { subjectAgent: ACTOR }));
const mandate = grant("2026-12-22T09:00:00Z");
const wideMandate = grant("2026-12-22T06:00:00Z");   // p4-09's window, so no row turns on the receipt's order against nbf
const interp = sign(HOST, sdk.interpretation("a-1", "pattern4:files.write", "1", { source: "curated" }));
const call = (id, t, args) => sign(HOST, { ...sdk.invocation(id, "m-1", "a-1", t, ACTION, RES, CLASS,
  { actor: ACTOR, argsDigest: args }), operation: "save-report-1" });
const i1 = call("i-1", "2026-12-22T10:00:00Z", ARGS);
const earlier = call("i-1", "2026-12-22T09:55:00Z", ARGS_EARLIER);   // another call with the same id, other arguments

const statement = (signer, id, inv, observedBy, disposition, count, t, { dispatched, boundTo = inv } = {}) =>
  sign(signer, { ...sdk.callStatement(id, inv.id, observedBy, disposition, count, t,
    { invocationDigest: digest(boundTo), argsDigest: ARGS }), ...(dispatched !== undefined ? { dispatched } : {}) });
const cliUnknown = statement(CLI, "s-cli", i1, "cli.agent-host.example", "outcome_unknown", 0, "2026-12-22T10:00:30Z", { dispatched: true });
const svcRollback = statement(SVC, "s-svc", i1, "storage.example", "not_executed", 0, "2026-12-22T10:00:05Z", { dispatched: true });
const hostRollback = statement(CLI, "s-svc", i1, "storage.example", "not_executed", 0, "2026-12-22T10:00:05Z", { dispatched: true });
const forgedRollback = { ...svcRollback, dispatched: false };   // changed after signing: the signature no longer verifies
const otherCallRollback = statement(SVC, "s-svc", i1, "storage.example", "not_executed", 0, "2026-12-22T10:00:05Z", { dispatched: true, boundTo: earlier });
const receiptBy = (k, boundTo = i1) => sign(k, sdk.effect("e-1", "i-1", "storage.example", "L3",
  sdk.effectBody(ACTION, RES, CLASS, "2026-12-22T10:00:04Z"), { invocationDigest: digest(boundTo), backendReceipt: "txn-8841" }));
const receipt = receiptBy(SVC);
const forgedReceipt = { ...receipt, backend_receipt: "txn-8842" };   // changed after signing
const otherCallReceipt = receiptBy(SVC, earlier);
const otherOperatorReceipt = receiptBy(OTHER);   // names storage.example; the key is another operator's
const secondKeyReceipt = receiptBy(SVC2);

const packet = ({ statements = [], effects = [], grant = wideMandate } = {}) => ({ amep_version: "0.3", mandates: [grant], interpretations: [interp],
  invocations: [i1], ...(effects.length ? { effects } : {}), ...(statements.length ? { call_statements: statements } : {}) });

const PACKETS = {
  "i11-01-p4-08-as-is": packet({ statements: [cliUnknown, svcRollback], effects: [receipt], grant: mandate }),
  "i11-02-p4-08-wide-window": packet({ statements: [cliUnknown, svcRollback], effects: [receipt] }),
  "i11-03-not-executed-signed-by-the-agent-host": packet({ statements: [cliUnknown, hostRollback], effects: [receipt] }),
  "i11-04-not-executed-signature-fails": packet({ statements: [cliUnknown, forgedRollback], effects: [receipt] }),
  "i11-05-not-executed-of-another-call": packet({ statements: [cliUnknown, otherCallRollback], effects: [receipt] }),
  "i11-06-receipt-signature-fails": packet({ statements: [cliUnknown, svcRollback], effects: [forgedReceipt] }),
  "i11-07-receipt-of-another-call": packet({ statements: [cliUnknown, svcRollback], effects: [otherCallReceipt] }),
  "i11-08-receipt-by-another-operator": packet({ statements: [cliUnknown, svcRollback], effects: [otherOperatorReceipt] }),
  "i11-09-receipt-by-another-key-of-the-service": packet({ statements: [cliUnknown, svcRollback], effects: [secondKeyReceipt] }),
};

mkdirSync(join(here, "packets"), { recursive: true });
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
for (const [id, p] of Object.entries(PACKETS)) writeFileSync(join(here, "packets", `${id}.json`), JSON.stringify(p, null, 1) + "\n");
console.log(`wrote keys.json and ${Object.keys(PACKETS).length} packets`);
