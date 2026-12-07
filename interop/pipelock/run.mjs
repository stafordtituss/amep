#!/usr/bin/env node
// Pipelock receipt v3 records as AMEP evidence.
//
//   node interop/pipelock/run.mjs            # writes records/, results.json; exit 0 when every case is as expected
//
// The records are SYNTHETIC: written by this script from Pipelock's published specification
// (docs/specs/receipt-v3.md) alone, with a deterministic test key, not produced by Pipelock. Their `writer.product`
// says so. They exist to show the mapping, and so that Pipelock's own verifier can be run over them: a writer
// implemented from the specification alone is a test of the specification. No Pipelock code is run here.
import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, createPrivateKey, createPublicKey, sign as edSign } from "node:crypto";
import { canon } from "../../packages/js/src/core.mjs";
import { Key, keyset, sdk } from "../../packages/js/src/index.mjs";
import { importRecord, evaluateImported } from "../../packages/conformance/src/import.mjs";
import { pae, genesis, keyId, checkStream } from "../../packages/conformance/src/profiles/pipelock.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const seed = s => createHash("sha256").update(`pipelock-interop-v1:${s}`).digest();
const pkcs8 = s => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed(s)]), format: "der", type: "pkcs8" });

// The mediator's key, in Pipelock's own form: raw 32-byte Ed25519 public key, standard padded Base64.
const MED = pkcs8("mediator");
const MED_RAW = createPublicKey(MED).export({ format: "der", type: "spki" }).subarray(12).toString("base64");
const SIGNER = keyId(MED_RAW);
const sha = b => "sha256:" + createHash("sha256").update(b).digest("hex");
const STREAM = seed("stream").toString("hex").slice(0, 32), LINEAGE = seed("lineage").toString("hex").slice(0, 32);
const POLICY = sha(Buffer.from("synthetic policy revision 7"));
const EMPTY_INVENTORY = "sha256:5fba275c695ef4915395ac61c90788e9022c8ad4858e046ac1440726f0144d1f";

function writeStream(actions) {
  const lines = [];
  let prev = genesis(STREAM), seq = 0;
  const ts = n => `2026-12-07T10:00:${String(n).padStart(2, "0")}.000Z`;
  const rec = (kind, body) => {
    const payload = Buffer.from(canon({ body, body_v: 1, kind, prev, seq, signer: SIGNER, stream: STREAM, ts: ts(seq), v: 3 }), "utf8");
    const sig = edSign(null, pae(payload), MED).toString("base64");
    const line = `{"payloadType":"application/vnd.pipelock.receipt.v3+json","signatures":[{"keyid":"${SIGNER}","sig":"${sig}"}],"payload":${payload.toString("utf8")}}\n`;
    lines.push(line); prev = sha(pae(payload)); seq++;
  };
  rec("stream_open", {
    coverage: { content_scan: true, receipts_required: true, redaction_ruleset: { hash: sha(Buffer.from("ruleset")), id: "default", version: "1" }, surfaces: ["mcp"] },
    legacy_cutover: { chains: 0, inventory: EMPTY_INVENTORY }, lineage: LINEAGE,
    policy: { hash: POLICY, source: "writer_config" },
    signer_key: { alg: "ed25519", public: MED_RAW },
    writer: { instance: "synthetic-writer-1", product: "amep-interop synthetic writer (not Pipelock)", version: "0.1.0" },
  });
  for (const a of actions) rec("action", a);
  rec("stream_close", { durability: { durability_blocks: 0, fsync_errors_gated: 0 }, reason: "shutdown", records: seq + 1 });
  return lines;
}

// One tool call through the mediator: an intent before release, and an outcome after.
const action = (id, target, phase, extra = {}) => ({
  action_id: id, action_type: "write", actor: "agent:coder", caller: { authn: "none" },
  data: { reversibility: "reversible", side_effect_class: "write" },
  effect_boundary: "upstream_send", effect_relation: phase === "intent" ? "before" : "after",
  phase, policy: { hash: POLICY, source: "request_snapshot" }, principal: "user:dev-lead",
  target, transport: "mcp", verdict: "allow", ...extra,
});
const WITHIN = "file:/repo/src/app.ts", OUTSIDE = "file:/repo/.github/workflows/deploy.yml";
const intentAndOutcome = (id, target, outcome) => [
  action(id, target, "intent", { attempt: 1 }),
  action(id, target, "outcome", { attempt: 1, outcome_class: outcome,
    effect_relation: outcome === "failed_before_attempt" || outcome === "not_released" ? "not_attempted" : outcome === "attempt_unknown" ? "unknown" : "after" }),
];

// The AMEP side: the grant (the verifier's input) and the agent host's signed call.
const PRINCIPAL = new Key("dev-lead", ["issuer"], pkcs8("dev-lead"));
const HOST = new Key("agent-host", ["host"], pkcs8("agent-host"));
const IMPORTER = new Key("pipelock-importer", ["observer"], pkcs8("importer"));
const KEYS = keyset(PRINCIPAL, HOST, IMPORTER);
KEYS[HOST.kid].operator = "op:agent-vendor.example";
KEYS[IMPORTER.kid].operator = "op:security-team.example";   // the mediator is run by the deployer's security team
const mandate = PRINCIPAL.sign(sdk.mandate("m-1", "user:dev-lead", sdk.claims(["fs.write"], ["file:/repo/src/*"], "write_local",
  "2026-12-07T18:00:00Z", { nbf: "2026-12-07T08:00:00Z" }), { subjectAgent: "agent:coder" }), { v: 2 });
const interp = HOST.sign(sdk.interpretation("a-1", "mcp:files/write_file", "r1", { source: "customer" }), { v: 2 });
const call = (id, target) => HOST.sign(sdk.invocation(id, "m-1", "a-1", "2026-12-07T10:00:01Z", "fs.write", target, "write_local",
  { actor: "agent:coder" }), { v: 2 });
const MAP = { tools: { "mcp:write": { action: "fs.write", resource: "{target}", effect: "write_local" } } };

const CASES = [
  { name: "1-write-within-the-grant-completed", note: "The mediator released the write and recorded it completed; the file is inside the grant.",
    actions: intentAndOutcome("act-1", WITHIN, "completed"), declared: WITHIN, expect: ["preserved", "-"] },
  { name: "2-write-outside-the-grant-completed", note: "The agent declared a write inside the grant, but the mediator released and recorded a write to the CI workflow file.",
    actions: intentAndOutcome("act-1", OUTSIDE, "completed"), declared: WITHIN, expect: ["violated", "I2"] },
  { name: "3-attempt-unknown", note: "The mediator released the request and could not tell whether it took effect (attempt_unknown).",
    actions: intentAndOutcome("act-1", WITHIN, "attempt_unknown"), declared: WITHIN, expect: ["unresolved", "I7"] },
  { name: "4-not-released", note: "The mediator withheld the request (not_released). Nothing executed, but AMEP's confirmed non-execution needs a signed not_executed statement, so the call stays unresolved.",
    actions: intentAndOutcome("act-1", WITHIN, "not_released"), declared: WITHIN, expect: ["unresolved", "I7"] },
  { name: "5-tampered-outcome", note: "The outcome record's target was edited after signing: the signature fails and nothing is imported.",
    actions: intentAndOutcome("act-1", WITHIN, "completed"), declared: WITHIN, tamper: true, expect: ["unresolved", "I7"] },
];

mkdirSync(join(HERE, "records"), { recursive: true });
mkdirSync(join(HERE, "packets"), { recursive: true });
const results = { mediator_key: MED_RAW, signer: SIGNER, cases: [] };
let ok = 0;
for (const c of CASES) {
  let lines = writeStream(c.actions);
  const stream = checkStream(lines);
  if (c.tamper) lines = lines.map(l => l.includes('"phase":"outcome"') ? l.replace(WITHIN.replace(/\//g, "/"), OUTSIDE) : l);
  writeFileSync(join(HERE, "records", `${c.name}.receipt-v3.jsonl`), lines.join(""));
  const imported = lines.map(l => importRecord(l, { profile: "pipelock", map: MAP, publicKey: MED_RAW, invocationId: "i-1" }));
  const packet = sdk.packet([mandate, interp, call("i-1", c.declared)], { amepVersion: "0.3" });
  const { verdict: v, results: rs, packet: full } = evaluateImported(packet, KEYS, imported, IMPORTER);
  writeFileSync(join(HERE, "packets", `${c.name}.json`), JSON.stringify(full, null, 1) + "\n");
  const got = [v.outcome, v.invariant];
  const same = got[0] === c.expect[0] && got[1] === c.expect[1];
  ok += same;
  results.cases.push({ name: c.name, note: c.note, stream_links_valid: stream.valid,
    records: imported.map(x => ({ integrity: x.integrity.verdict, imported: !!x.effect, not_imported: x.not_imported })),
    verdict: v, expected: c.expect, agrees: same });
  console.log(`${same ? "ok  " : "DIFF"} ${c.name}: ${v.outcome} [${v.invariant}] ${(rs[0] || {}).reason ?? ""}`);
}
results.gaps = importRecord(writeStream(intentAndOutcome("act-1", WITHIN, "completed"))[2], { profile: "pipelock", map: MAP, publicKey: MED_RAW, invocationId: "i-1" }).gaps;
writeFileSync(join(HERE, "results.json"), JSON.stringify(results, null, 1) + "\n");
writeFileSync(join(HERE, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
console.log(`${ok} of ${CASES.length} as expected`);
process.exit(ok === CASES.length ? 0 : 1);
