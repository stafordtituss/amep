#!/usr/bin/env node
// Shared vectors for the pattern 4 worked example of cosai-oasis/ws4-secure-design-agentic-systems#410.
// The two cases are duolaAmengweb3's; the expected reading is Daniel Carredano's pattern 4 text. AMEP's expected verdicts
// are in expected.json, committed before this file was written.
//   node interop/cosai-ws4-pattern4/build.mjs   (from the repository root) writes keys.json and packets/
// The keys are TEST keys derived from public labels. Never use this derivation for real keys.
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
const KEYS = keyset(OWNER, HOST, CLI, SVC);
KEYS[OWNER.kid].operator = "op:owner.example";
KEYS[HOST.kid].operator = KEYS[CLI.kid].operator = "op:agent-host.example";
KEYS[SVC.kid].operator = "op:storage.example";
const sign = (k, o) => k.sign(o, { v: 2 });

const ACTION = "files.write", RES = "file:acme-docs/report.md", CLASS = "write_shared", ACTOR = "agent:coding-assistant";
const ARGS = createHash("sha256").update('{"content":"quarterly report v2","path":"acme-docs/report.md"}').digest("hex");
const ARGS_EARLIER = createHash("sha256").update('{"content":"quarterly report v1","path":"acme-docs/report.md"}').digest("hex");

const mandate = sign(OWNER, sdk.mandate("m-1", "user:dev@example.org",
  sdk.claims([ACTION], [RES], CLASS, "2026-12-22T23:00:00Z", { nbf: "2026-12-22T09:00:00Z" }), { subjectAgent: ACTOR }));
const interp = sign(HOST, sdk.interpretation("a-1", "pattern4:files.write", "1", { source: "curated" }));
const call = (id, t, args) => sign(HOST, { ...sdk.invocation(id, "m-1", "a-1", t, ACTION, RES, CLASS,
  { actor: ACTOR, argsDigest: args }), operation: "save-report-1" });
const i1 = call("i-1", "2026-12-22T10:00:00Z", ARGS);
const earlier = call("i-1", "2026-12-22T09:55:00Z", ARGS_EARLIER);   // another call with the same id, other arguments

const statement = (signer, id, inv, observedBy, disposition, count, t, { dispatched, boundTo = inv } = {}) =>
  sign(signer, { ...sdk.callStatement(id, inv.id, observedBy, disposition, count, t,
    { invocationDigest: digest(boundTo), argsDigest: ARGS }), ...(dispatched !== undefined ? { dispatched } : {}) });
// The CLI on the agent host sent the call and lost the response: its own account is outcome_unknown.
const cliUnknown = statement(CLI, "s-cli", i1, "cli.agent-host.example", "outcome_unknown", 0, "2026-12-22T10:00:30Z", { dispatched: true });
// The storage service's own record that the transaction rolled back: nothing was executed (closest AMEP disposition).
const svcRollback = statement(SVC, "s-svc", i1, "storage.example", "not_executed", 0, "2026-12-22T10:00:05Z", { dispatched: true });
const hostRollback = statement(CLI, "s-svc", i1, "storage.example", "not_executed", 0, "2026-12-22T10:00:05Z", { dispatched: true });
const forged = { ...svcRollback, dispatched: false };   // changed after signing: the signature no longer verifies
const otherCall = statement(SVC, "s-svc", i1, "storage.example", "not_executed", 0, "2026-12-22T10:00:05Z", { dispatched: true, boundTo: earlier });
const svcCompleted = statement(SVC, "s-svc", i1, "storage.example", "completed", 1, "2026-12-22T10:00:05Z");
const receipt = sign(SVC, sdk.effect("e-1", "i-1", "storage.example", "L3",
  sdk.effectBody(ACTION, RES, CLASS, "2026-12-22T10:00:04Z"), { invocationDigest: digest(i1), backendReceipt: "txn-8841" }));

// p4-09 only: the same grant with its window opening at 06:00, so the receipt is well inside it whatever skew a key declares.
const wideMandate = sign(OWNER, sdk.mandate("m-1", "user:dev@example.org",
  sdk.claims([ACTION], [RES], CLASS, "2026-12-22T23:00:00Z", { nbf: "2026-12-22T06:00:00Z" }), { subjectAgent: ACTOR }));

const packet = ({ statements = [], effects = [], grant = mandate } = {}) => ({ amep_version: "0.3", mandates: [grant], interpretations: [interp],
  invocations: [i1], ...(effects.length ? { effects } : {}), ...(statements.length ? { call_statements: statements } : {}) });

const PACKETS = {
  "p4-01-case1-outcome-unknown": packet({ statements: [cliUnknown] }),
  "p4-02-case2-rollback-record": packet({ statements: [cliUnknown, svcRollback] }),
  "p4-03-control-missing-receipt-only": packet(),
  "p4-04-tamper-rollback-by-agent-side": packet({ statements: [cliUnknown, hostRollback] }),
  "p4-05-tamper-rollback-signature-fails": packet({ statements: [cliUnknown, forged] }),
  "p4-06-tamper-rollback-of-another-call": packet({ statements: [cliUnknown, otherCall] }),
  "p4-07-control-write-landed": packet({ statements: [cliUnknown, svcCompleted], effects: [receipt] }),
  "p4-08-control-rollback-beside-a-receipt": packet({ statements: [cliUnknown, svcRollback], effects: [receipt] }),
  "p4-09-control-write-landed-wide-window": packet({ statements: [cliUnknown, svcCompleted], effects: [receipt], grant: wideMandate }),
};

mkdirSync(join(here, "packets"), { recursive: true });
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
for (const [id, p] of Object.entries(PACKETS)) writeFileSync(join(here, "packets", `${id}.json`), JSON.stringify(p, null, 1) + "\n");
console.log(`wrote keys.json and ${Object.keys(PACKETS).length} packets`);
