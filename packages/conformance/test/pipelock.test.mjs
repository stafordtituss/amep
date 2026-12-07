// Pipelock receipt v3 import profile: layout, signature by the pinned mediator key, stream links, and which outcome
// classes become AMEP effects. Records are written here from the published specification, not by Pipelock.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, sign as edSign } from "node:crypto";
import { canon } from "@stafordtituss/amep/core";
import { importRecord } from "../src/import.mjs";
import { pipelock, pae, genesis, keyId, checkStream } from "../src/profiles/pipelock.mjs";

const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update("pipelock-test").digest()]), format: "der", type: "pkcs8" });
const RAW = createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(12).toString("base64");
const SIGNER = keyId(RAW), STREAM = "0123456789abcdef0123456789abcdef";
const sha = b => "sha256:" + createHash("sha256").update(b).digest("hex");
function record(kind, body, seq, prev) {
  const payload = Buffer.from(canon({ body, body_v: 1, kind, prev, seq, signer: SIGNER, stream: STREAM, ts: "2026-12-07T10:00:00.000Z", v: 3 }), "utf8");
  const sig = edSign(null, pae(payload), priv).toString("base64");
  return { line: `{"payloadType":"application/vnd.pipelock.receipt.v3+json","signatures":[{"keyid":"${SIGNER}","sig":"${sig}"}],"payload":${payload}}\n`, id: sha(pae(payload)) };
}
const outcome = (cls, target = "file:/repo/src/a.ts") => ({ action_id: "a1", action_type: "write", actor: "agent", attempt: 1, caller: { authn: "none" },
  data: { reversibility: "reversible", side_effect_class: "write" }, effect_boundary: "upstream_send", effect_relation: "after",
  outcome_class: cls, phase: "outcome", policy: { source: "unavailable" }, principal: "user", target, transport: "mcp", verdict: "allow" });
const MAP = { tools: { "mcp:write": { action: "fs.write", resource: "{target}", effect: "write_local" } } };

test("detects a v3 record and verifies it under the pinned key", () => {
  const { line } = record("action", outcome("completed"), 1, sha(Buffer.from("x")));
  assert.ok(pipelock.detect(line));
  const out = importRecord(line, { profile: "pipelock", map: MAP, publicKey: RAW, invocationId: "i-1" });
  assert.equal(out.integrity.verdict, "pass");
  assert.equal(out.effect.executed.resource, "file:/repo/src/a.ts");
  assert.equal(out.effect.assurance, "L2");
  assert.ok(!JSON.stringify(out.effect).includes("undefined") && Object.values(out.effect["x-pipelock"]).every(v => v !== undefined));
});

test("a record signed by another key, or edited after signing, is not imported", () => {
  const { line } = record("action", outcome("completed"), 1, sha(Buffer.from("x")));
  const other = createPublicKey(createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 7)]), format: "der", type: "pkcs8" }))
    .export({ format: "der", type: "spki" }).subarray(12).toString("base64");
  assert.equal(importRecord(line, { profile: "pipelock", map: MAP, publicKey: other }).integrity.verdict, "verification failed");
  const edited = line.replace("file:/repo/src/a.ts", "file:/repo/src/b.ts");
  const out = importRecord(edited, { profile: "pipelock", map: MAP, publicKey: RAW });
  assert.equal(out.integrity.verdict, "verification failed");
  assert.equal(out.effect, null);
});

test("only completed and failed_after_attempt outcomes become effects", () => {
  for (const [cls, imported] of [["completed", true], ["failed_after_attempt", true], ["attempt_unknown", false], ["not_released", false], ["failed_before_attempt", false]]) {
    const { line } = record("action", outcome(cls), 1, sha(Buffer.from("x")));
    const out = importRecord(line, { profile: "pipelock", map: MAP, publicKey: RAW, invocationId: "i-1" });
    assert.equal(!!out.effect, imported, cls);
  }
  const intent = { ...outcome("completed"), phase: "intent", effect_relation: "before" }; delete intent.outcome_class;
  assert.equal(importRecord(record("action", intent, 1, sha(Buffer.from("x"))).line, { profile: "pipelock", map: MAP, publicKey: RAW }).effect, null);
});

test("stream links: genesis, prev chain, open first", () => {
  const a = record("stream_open", { x: 1 }, 0, genesis(STREAM));
  const b = record("action", outcome("completed"), 1, a.id);
  assert.equal(checkStream([a.line, b.line]).valid, true);
  const broken = record("action", outcome("completed"), 1, sha(Buffer.from("wrong")));
  assert.equal(checkStream([a.line, broken.line]).valid, false);
});

test("a non-canonical payload is rejected", () => {
  const { line } = record("action", outcome("completed"), 1, sha(Buffer.from("x")));
  const spaced = line.replace('"payload":{', '"payload":{ ');
  assert.match(importRecord(spaced, { profile: "pipelock", map: MAP, publicKey: RAW }).integrity.verdict, /^rejected/);
});
