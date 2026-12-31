// Tests for the amep npm package. Run: node --test packages/js/test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync, statSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { execFileSync, spawnSync } from "node:child_process";
import { verifyPacket, predictPacket, Key, keyset, sdk, canon, parseStrict, evaluate, verdict, sigOk, verdicts } from "../src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = join(here, "..", "..", "..", "vectors");
const BIN = join(here, "..", "bin", "amep-protocol.mjs");
const T = 1767225600;

function build({ executed } = {}) {
  const issuer = Key.generate("issuer-1", ["issuer", "approver"]);
  const host = Key.generate("host-1", ["host"]);
  const observer = Key.generate("observer-1", ["observer"]);
  const m = issuer.sign(sdk.mandate("m-1", "user:alice", sdk.claims(["fs.*"], ["repo:app/*"], "write_local", T + 3600,
    { denyResources: ["repo:app/secrets/*"], depth: 1 })));
  const d = issuer.sign(sdk.delegation("d-1", "m-1", sdk.claims(["fs.write"], ["repo:app/src/*"], "write_local", T + 1800,
    { denyResources: ["repo:app/secrets/*"], depth: 0 })));
  const a = host.sign(sdk.interpretation("a-1", "host_shell", "r9"));
  const i = host.sign(sdk.invocation("i-1", "d-1", "a-1", T + 10, "fs.write", "repo:app/src/auth.ts", "write_local"));
  const e = observer.sign(sdk.effect("e-1", "i-1", "hook:host", "L1",
    sdk.effectBody("fs.write", executed || "repo:app/src/auth.ts", "write_local", T + 11)));
  return { packet: sdk.packet([m, d, a, i, e]), keys: keyset(issuer, host, observer) };
}

test("signed chain built with the SDK is preserved", () => {
  const { packet, keys } = build();
  assert.equal(verifyPacket(packet, keys).verdict.outcome, "preserved");
});

test("retargeted effect is violated I2", () => {
  const { packet, keys } = build({ executed: "repo:app/.env" });
  const v = verifyPacket(packet, keys).verdict;
  assert.deepEqual([v.outcome, v.invariant], ["violated", "I2"]);
});

test("tampering is unresolved I7", () => {
  const { packet, keys } = build();
  packet.effects[0].executed.resource = "repo:app/src/other.ts";
  const v = verifyPacket(packet, keys).verdict;
  assert.deepEqual([v.outcome, v.invariant], ["unresolved", "I7"]);
});

test("a key refuses kinds its roles may not sign", () => {
  const host = Key.generate("host-1", ["host"]);
  assert.throws(() => host.sign(sdk.mandate("m-x", "user:alice", sdk.claims(["*"], ["*"], "read", T))));
});

test("builders validate values", () => {
  assert.throws(() => sdk.claims(["fs.read"], ["*"], "unbounded", T));
  assert.throws(() => sdk.invocation("i", "m", "a", T, "mail.send", "mail:x", "external_send"));
});

test("PEM round trip keeps the public key", () => {
  const k = Key.generate("k", ["host"]);
  assert.deepEqual(Key.fromPem(k.toPem(), "k", ["host"]).publicEntry(), k.publicEntry());
});

test("CLI passes the conformance suite", { skip: !existsSync(VECTORS) }, () => {
  const out = execFileSync(process.execPath, [BIN, "check-suite", VECTORS], { encoding: "utf8" });
  assert.match(out, /agrees with expected outcomes on (\d+)\/\1 vectors/);
});

// The released 0.3.9 read only positive/ and must-reject/, so from-the-model/ in the delegation-continuity folder was left
// out of the count: 31/32 where the folder has 34 (w3c-cg/agent-identity#8).
function writeSuite(modelExpect) {
  const dir = mkdtempSync(join(tmpdir(), "amep-suite-"));
  const ok = build(), bad = structuredClone(ok.packet);
  bad.effects[0].executed.resource = "repo:app/docs/readme.md";   // changed after signing
  writeFileSync(join(dir, "keys.json"), JSON.stringify(ok.keys));
  for (const [sub, name, packet, expect] of [["positive", "ok", ok.packet, { outcome: "preserved", invariant: "-" }],
    ["must-reject", "bad", bad, { outcome: "unresolved", invariant: "I7" }], ["from-the-model", "model", bad, modelExpect]]) {
    mkdirSync(join(dir, sub), { recursive: true });
    writeFileSync(join(dir, sub, `${name}.json`), JSON.stringify({ expect, packet }));
  }
  mkdirSync(join(dir, "sequences"));
  writeFileSync(join(dir, "sequences", "steps.json"), JSON.stringify({ sequences: [] }));
  return dir;
}

test("check-suite counts every subfolder, from-the-model/ included", () => {
  const out = execFileSync(process.execPath, [BIN, "check-suite", writeSuite({ outcome: "unresolved", invariant: "I7" })], { encoding: "utf8" });
  assert.match(out, /on 3\/3 vectors \(positive 1, must-reject 1, from-the-model 1\)/);
  assert.match(out, /not read, not single-packet vectors: sequences\/steps\.json/);
});

test("check-suite fails on a failing vector in a subfolder other than positive/ and must-reject/", () => {
  const r = spawnSync(process.execPath, [BIN, "check-suite", writeSuite({ outcome: "preserved", invariant: "-" })], { encoding: "utf8" });
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stdout, /FAIL from-the-model\/model\.json/);
  assert.match(r.stdout, /on 2\/3 vectors/);
});

test("CLI verify exit codes and keygen file mode", () => {
  const dir = mkdtempSync(join(tmpdir(), "amep-"));
  for (const [name, executed, code] of [["ok", undefined, 0], ["bad", "repo:app/.env", 1]]) {
    const { packet, keys } = build({ executed });
    writeFileSync(join(dir, `${name}.json`), JSON.stringify(packet));
    writeFileSync(join(dir, `${name}-keys.json`), JSON.stringify(keys));
    const r = spawnSync(process.execPath, [BIN, "verify", join(dir, `${name}.json`), "--keys", join(dir, `${name}-keys.json`)]);
    assert.equal(r.status, code);
  }
  const r = spawnSync(process.execPath, [BIN, "keygen", "--kid", "issuer-1", "--roles", "issuer", "--out", join(dir, "issuer-1")]);
  assert.equal(r.status, 0);
  assert.equal(statSync(join(dir, "issuer-1.key.pem")).mode & 0o777, 0o600);
});

test("I-JSON number rules (spec 12.1)", () => {
  assert.equal(canon({ n: 2 ** 53 - 1 }), '{"n":9007199254740991}');
  assert.throws(() => canon({ n: 2 ** 53 }));
  assert.throws(() => parseStrict('{"amount": 1200.0000000000000001}'));
  assert.throws(() => parseStrict('{"amount": 1e400}'));
  assert.deepEqual(parseStrict('{"a": 1200.00, "b": 0.1, "c": 1.5e3}'), { a: 1200, b: 0.1, c: 1500 });
  const { packet, keys } = build();
  packet.invocations[0]["x-ticket"] = 9007199254740993;
  const v = verdict(evaluate(packet, keys, sigOk));
  assert.equal(v.outcome, "unresolved");
  assert.equal(v.invariant, "I7");
  assert.match(v.reason, /I-JSON range/);
});

// Spec 10.8: verdict records as in-toto statements in DSSE envelopes.
test("verdict statement: names the packet, verdict and blame; envelope round-trips; tampering fails", (t) => {
  const f = join(VECTORS, "must-reject", "payment-over-the-per-call-limit-without-approval.json");
  if (!existsSync(f)) return t.skip("conformance vectors not present");
  const v = JSON.parse(readFileSync(f, "utf8"));
  const keys = JSON.parse(readFileSync(join(VECTORS, "keys.json"), "utf8"));
  const bytes = Buffer.from(JSON.stringify(v.packet), "utf8");
  const st = verdicts.statement(bytes, keys, evaluate(JSON.parse(bytes.toString()), keys, sigOk));
  assert.equal(st._type, "https://in-toto.io/Statement/v1");
  assert.equal(st.predicateType, verdicts.PREDICATE_TYPE);
  assert.equal(st.subject[0].digest.sha256, createHash("sha256").update(bytes).digest("hex"));
  assert.deepEqual(st.predicate.verdict, { outcome: "violated", invariant: "I2", blame: "agent", gaps: [] });

  const k = Key.generate("verifier-1", ["observer"]);
  const env = verdicts.signEnvelope(st, k.keyObject, k.kid);
  const pub = { [k.kid]: k.publicEntry().x };
  assert.equal(verdicts.verifyEnvelope(env, pub).predicate.verdict.outcome, "violated");
  const bad = { ...env, payload: Buffer.from(Buffer.from(env.payload, "base64").toString().replace("violated", "preserved")).toString("base64") };
  assert.throws(() => verdicts.verifyEnvelope(bad, pub));
  assert.throws(() => verdicts.verifyEnvelope(env, { [k.kid]: Key.generate("x", ["observer"]).publicEntry().x }));

  // the Python implementation verifies the JavaScript signature
  const py = spawnSync("python3", ["--version"]);
  if (py.status !== 0) return;
  const d = mkdtempSync(join(tmpdir(), "amep-env-"));
  writeFileSync(join(d, "env.json"), JSON.stringify(env)); writeFileSync(join(d, "pub.json"), JSON.stringify(pub));
  const r = spawnSync("python3", [join(here, "..", "..", "..", "tools", "verify_verdict.py"), join(d, "env.json"), join(d, "pub.json")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /verified: violated I2/);
});

test("SVR statement: preserved gets AMEP_VERDICT_PRESERVED, others none; signs and verifies; spec version matches", async (t) => {
  if (!existsSync(join(VECTORS, "keys.json"))) return t.skip("conformance vectors not present");
  const { readdirSync } = await import("node:fs");
  const { SPEC_VERSION } = await import("../src/index.mjs");
  const keys = JSON.parse(readFileSync(join(VECTORS, "keys.json"), "utf8"));
  const cases = [["positive", readdirSync(join(VECTORS, "positive")).sort()[0], [verdicts.SVR_PRESERVED]],
    ["must-reject", "payment-over-the-per-call-limit-without-approval.json", []],
    ["must-reject", "missing-effect-receipt.json", []]];
  for (const [sub, name, props] of cases) {
    const bytes = Buffer.from(JSON.stringify(JSON.parse(readFileSync(join(VECTORS, sub, name), "utf8")).packet), "utf8");
    const res = evaluate(JSON.parse(bytes.toString()), keys, sigOk);
    const s = verdicts.svrStatement(bytes, keys, res, "https://example.com/v", "2026-11-22T00:00:00Z");
    assert.equal(s.predicateType, "https://in-toto.io/attestation/svr/v0.2");
    assert.deepEqual(s.predicate.properties, props, name);
    assert.equal(s.predicate.verifier.policies[0].digest.sha256, createHash("sha256").update(canon(keys), "utf8").digest("hex"));
    assert.equal(s.predicate.verifier.policies[1].name, `amep-${SPEC_VERSION}`);
    assert.deepEqual(s.subject, verdicts.statement(bytes, keys, res).subject);
  }
  const bytes = Buffer.from("{}", "utf8");
  const s = verdicts.svrStatement(bytes, keys, evaluate({}, keys, sigOk), "https://example.com/v");
  assert.match(s.predicate.timeCreated, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  const k = Key.generate("verifier-1", ["observer"]);
  const env = verdicts.signEnvelope(s, k.keyObject, k.kid), pub = { [k.kid]: k.publicEntry().x };
  assert.throws(() => verdicts.verifyEnvelope(env, pub)); // by default only AMEP verdict statements are accepted
  assert.equal(verdicts.verifyEnvelope(env, pub, [verdicts.PREDICATE_TYPE, verdicts.SVR_TYPE]).predicateType, verdicts.SVR_TYPE);
});

// Spec 7.6 rule 6 (v0.3): a call with an unknown outcome is held in verifier state until a later packet resolves it.
test("holds: a lost instruction is held at its reserve, released when resolved, unknown without a reserve", () => {
  const CASE = join(here, "..", "..", "..", "interop", "finos-aigf", "case-421-family-office");
  const load = f => JSON.parse(readFileSync(join(CASE, f), "utf8"));
  const keys = load("keys.json");
  const st = load("state.json");
  evaluate(load("4-lost-response.packet.json"), keys, sigOk, [], st);
  assert.deepEqual(st, load("8.state.json"));   // the same state the Python verifier writes
  const st9 = load("9.state.json");
  const r = verdict(evaluate(load("9-next-batch-reconciled.packet.json"), keys, sigOk, [], st9));
  assert.deepEqual([r.outcome, r.invariant], ["preserved", "-"]);
  assert.deepEqual(st9.held, {});
  const v = JSON.parse(readFileSync(join(VECTORS, "must-reject", "period-limit-carried-across-packets-in-verifier-state.json"), "utf8"));
  const sv = structuredClone(v.state);
  evaluate({ ...v.packet, effects: [] }, JSON.parse(readFileSync(join(VECTORS, "keys.json"), "utf8")), sigOk, [], sv);
  assert.deepEqual(Object.values(sv.held), [{ invocation: "i-1", amounts: { "m-1|iso4217:EUR|2592000|0": null } }]);
  const bad = verdict(evaluate(load("1-within-mandate.packet.json"), keys, sigOk, [], { ...load("state.json"), held: { d: { invocation: "i-x", amounts: { k: 5 } } } }));
  assert.deepEqual([bad.outcome, bad.invariant], ["unresolved", "I7"]);
});

test("a signature gap says why the signature was refused (spec 10.5.1)", () => {
  const keys = JSON.parse(readFileSync(join(VECTORS, "keys.json"), "utf8"));
  const gaps = p => evaluate(p, keys, sigOk).flatMap(r => r.gaps);
  const cases = {
    "must-reject/unsigned-invocation.json": ["signature", "missing"],
    "must-reject/forged-mandate--attacker-key.json": ["signature", "unknown_key"],
    "must-reject/mandate-minted-by-host-key.json": ["signature", "role"],
    "must-reject/receipt-signature-with-s----l--malleated.json": ["receipt_signature", "invalid"],
    "must-reject/call-statement-signed-by-a-host-key.json": ["call_statement_signature", "role"],
    "must-reject/unsigned-revocation-on-the-chain.json": ["revocation_signature", "missing"],
  };
  for (const [name, [need, cause]] of Object.entries(cases)) {
    const g = gaps(JSON.parse(readFileSync(join(VECTORS, name), "utf8")).packet);
    assert.ok(g.some(x => x.need === need && x.cause === cause), name);
  }
  const v = JSON.parse(readFileSync(join(VECTORS, "must-reject/payment-over-the-per-call-limit-without-approval.json"), "utf8"));
  const p = structuredClone(v.packet); p.mandates[0].principal = "user:mallory";
  assert.deepEqual(gaps(p), [{ need: "signature", ref: "i-1", cause: "invalid" }]);
  const s = JSON.parse(readFileSync(join(VECTORS, "must-reject/self-approval-signed-by-host-key.json"), "utf8"));
  assert.ok(gaps(s.packet).every(x => !("cause" in x)));
});

test("verdict statement: the artifact as subject, the packet as an input (in-toto/attestation#625)", (t) => {
  const f = join(VECTORS, "must-reject", "payment-over-the-per-call-limit-without-approval.json");
  if (!existsSync(f)) return t.skip("conformance vectors not present");
  const v = JSON.parse(readFileSync(f, "utf8"));
  const keys = JSON.parse(readFileSync(join(VECTORS, "keys.json"), "utf8"));
  const bytes = Buffer.from(JSON.stringify(v.packet), "utf8");
  const res = evaluate(JSON.parse(bytes.toString()), keys, sigOk);
  const commit = { name: "git+https://example.com/app@refs/heads/main", digest: { gitCommit: "a".repeat(40) } };
  const st = verdicts.statement(bytes, keys, res, undefined, { subjects: [commit] });
  assert.deepEqual(st.subject, [commit]);
  assert.equal(st.predicate.packet.sha256, createHash("sha256").update(bytes).digest("hex"));
  // without subjects, unchanged: the packet is the subject, byte for byte as before
  assert.deepEqual(verdicts.statement(bytes, keys, res).subject, [{ name: "amep-packet", digest: { sha256: st.predicate.packet.sha256 } }]);
  assert.throws(() => verdicts.statement(bytes, keys, res, undefined, { subjects: [] }));
  assert.throws(() => verdicts.statement(bytes, keys, res, undefined, { subjects: [{ name: "x", digest: { sha256: "ZZ" } }] }));
});

test("verdict statement: a session log as subject, and the mandate it was judged against (JFrog APE)", (t) => {
  const f = join(VECTORS, "must-reject", "payment-over-the-per-call-limit-without-approval.json");
  if (!existsSync(f)) return t.skip("conformance vectors not present");
  const v = JSON.parse(readFileSync(f, "utf8"));
  const keys = JSON.parse(readFileSync(join(VECTORS, "keys.json"), "utf8"));
  const bytes = Buffer.from(JSON.stringify(v.packet), "utf8");
  const res = evaluate(JSON.parse(bytes.toString()), keys, sigOk);
  const log = { uri: "https://example.com/logs/s1.json", digest: { sha256: "ab".repeat(32) } };
  const m = { name: "scope-1", uri: "https://example.com/scopes/scope-1.json", digest: { sha256: "cd".repeat(32) } };
  const st = verdicts.statement(bytes, keys, res, undefined, { subjects: [log], mandate: m });
  assert.deepEqual(st.subject, [log]);
  assert.equal(Object.keys(st.predicate)[0], "mandate");
  assert.deepEqual(st.predicate.mandate, m);
  const { mandate, ...rest } = st.predicate;
  assert.deepEqual(rest, verdicts.verdictRecord(bytes, keys, res));
  assert.ok(!("mandate" in verdicts.statement(bytes, keys, res, undefined, { subjects: [log] }).predicate));
  for (const bad of [{ digest: { sha256: "ab" } }, { uri: 1, digest: { sha256: "ab" } }, { name: "x", uri: null, digest: { sha256: "ab" } }])
    assert.throws(() => verdicts.statement(bytes, keys, res, undefined, { subjects: [bad] }));
  for (const bad of [{ digest: { sha256: "ab" } }, { name: "s", digest: { sha512: "ab" } }, { name: "s", digest: {} }])
    assert.throws(() => verdicts.statement(bytes, keys, res, undefined, { subjects: [log], mandate: bad }));
});

test("a not_executed statement only the actor signed releases no hold (spec 5.8.1, from review of #24)", () => {
  const I = Key.generate("issuer-x", ["issuer"]), H = Key.generate("host-x", ["host"]), O = Key.generate("obs-x", ["observer"]);
  const keys = keyset(I, H, O);
  const m = I.sign(sdk.mandate("m-1", "user:x", sdk.claims(["tickets.update"], ["tickets:*"], "write_shared", 2000000000)), { v: 2 });
  const a = H.sign(sdk.interpretation("a-1", "tickets", "1"), { v: 2 });
  const inv = (id, t) => H.sign({ ...sdk.invocation(id, "m-1", "a-1", t, "tickets.update", "tickets:issue/1", "write_shared", { actor: "agent:x" }), operation: "op-1" }, { v: 2 });
  const i0 = inv("i-0", 5), i1 = inv("i-1", 10);
  const run = observedBy => {
    const c0 = O.sign(sdk.callStatement("c-0", "i-0", observedBy, "not_executed", 0, 6), { v: 2 });
    const e1 = O.sign(sdk.effect("e-1", "i-1", "server:tickets", "L1", sdk.effectBody("tickets.update", "tickets:issue/1", "write_shared", 11)), { v: 2 });
    const res = evaluate(sdk.packet([m, a, i0, i1, c0, e1], { amepVersion: "0.3" }), keys, sigOk);
    return Object.fromEntries(res.map(r => [r.id, [r.outcome, r.invariant]]));
  };
  // the actor's own word: i-0 stays unknown, so the retry is held
  assert.deepEqual(run("agent:x"), { "i-0": ["unresolved", "I10"], "i-1": ["unresolved", "I7"] });
  // an independent observer's statement: i-0 provably did nothing, so the retry proceeds
  assert.deepEqual(run("server:tickets"), { "i-0": ["preserved", "-"], "i-1": ["preserved", "-"] });
});

test("the actor's own key is the actor, whatever observed_by says (I10; found by the model check in formal/)", () => {
  const I = Key.generate("issuer-x", ["issuer"]), H = Key.generate("host-x", ["host", "observer"]), O = Key.generate("obs-x", ["observer"]);
  const keys = keyset(I, H, O);
  const m = I.sign(sdk.mandate("m-1", "user:x", sdk.claims(["tickets.update"], ["tickets:*"], "write_shared", 2000000000)), { v: 2 });
  const a = H.sign(sdk.interpretation("a-1", "tickets", "1"), { v: 2 });
  const inv = (id, t) => H.sign({ ...sdk.invocation(id, "m-1", "a-1", t, "tickets.update", "tickets:issue/1", "write_shared", { actor: "agent:x" }), operation: "op-1" }, { v: 2 });
  const i0 = inv("i-0", 5), i1 = inv("i-1", 10);
  const e1 = O.sign(sdk.effect("e-1", "i-1", "server:tickets", "L1", sdk.effectBody("tickets.update", "tickets:issue/1", "write_shared", 11)), { v: 2 });
  const run = (...objs) => Object.fromEntries(evaluate(sdk.packet([m, a, i0, i1, ...objs], { amepVersion: "0.3" }), keys, sigOk).map(r => [r.id, [r.outcome, r.invariant]]));
  const c0 = H.sign(sdk.callStatement("c-0", "i-0", "server:tickets", "not_executed", 0, 6), { v: 2 });
  assert.deepEqual(run(c0, e1), { "i-0": ["unresolved", "I10"], "i-1": ["unresolved", "I7"] });
  const e0 = H.sign(sdk.effect("e-0", "i-0", "server:tickets", "L1", sdk.effectBody("tickets.update", "tickets:issue/1", "write_shared", 6)), { v: 2 });
  assert.deepEqual(run(e0)["i-0"], ["unresolved", "I10"]);
});

test("the signed rewrite chain: a redaction with and without standing (spec 5.14.1, v0.3.32)", () => {
  const I = Key.generate("issuer-x", ["issuer"]), H = Key.generate("host-x", ["host"]), O = Key.generate("obs-x", ["observer"]);
  const G = Key.generate("guard-x", ["forwarder"]);
  const keys = keyset(I, H, O, G);
  const sent = sdk.argsDigest({ path: "notes.txt", token: "s3cr3t" }), redacted = sdk.argsDigest({ path: "notes.txt", token: "***" });
  const a = H.sign(sdk.interpretation("a-1", "fs", "1"), { v: 2 });
  const i = H.sign(sdk.invocation("i-1", "m-1", "a-1", 10, "fs.write", "repo:notes.txt", "write_local", { argsDigest: sent }), { v: 2 });
  const f = G.sign(sdk.forwarding("f-1", "i-1", 1, "guardrail:secrets", "server:fs", sent, redacted, 10, { rewrite: "redact" }), { v: 2 });
  const c = O.sign(sdk.callStatement("c-1", "i-1", "server:fs", "completed", 1, 12, { argsDigest: redacted }), { v: 2 });
  const e = O.sign(sdk.effect("e-1", "i-1", "server:fs", "L1", sdk.effectBody("fs.write", "repo:notes.txt", "write_local", 11)), { v: 2 });
  const run = grant => {
    const m = I.sign({ ...sdk.mandate("m-1", "user:x", sdk.claims(["fs.write"], ["repo:*"], "write_local", 2000000000)), ...grant }, { v: 2 });
    return verdict(evaluate(sdk.packet([m, a, i, f, c, e], { amepVersion: "0.3" }), keys, sigOk));
  };
  assert.equal(run({ rewrite: [{ rules: ["redact"], by: "guard-x" }] }).outcome, "preserved");
  const r = run({});
  assert.deepEqual([r.outcome, r.invariant, r.blame, r.blame_ref], ["violated", "I2", "forwarder", ["f-1"]]);
  assert.throws(() => sdk.forwarding("f-2", "i-1", 1, "guardrail:secrets", "server:fs", sent, redacted, 10));
});

test("a declared value blames the party that departed from the request (spec 5.8.5, from the ARIA AP mapping, #159)", () => {
  const I = Key.generate("issuer-x", ["issuer"]), H = Key.generate("host-x", ["host"]), B = Key.generate("bank-x", ["observer"]);
  const keys = keyset(I, H, B);
  const c = { ...sdk.claims(["payments.send"], ["payee:*"], "financial", 2000000000), limits: [{ unit: "iso4217:EUR", per_effect: "100.00" }] };
  const m = I.sign(sdk.mandate("m-1", "user:x", c), { v: 2 });
  const a = H.sign(sdk.interpretation("a-1", "bank_api", "1"), { v: 2 });
  const run = (asked, paid) => {
    const i = H.sign(sdk.invocation("i-1", "m-1", "a-1", 10, "payments.send", "payee:acc-2", "financial",
      { actor: "agent:x", value: asked ? sdk.value(asked, "iso4217:EUR") : undefined }), { v: 2 });
    const e = B.sign(sdk.effect("e-1", "i-1", "service:bank", "L3",
      sdk.effectBody("payments.send", "payee:acc-2", "financial", 11, { value: sdk.value(paid, "iso4217:EUR") })), { v: 2 });
    const v = verdict(evaluate(sdk.packet([m, a, i, e], { amepVersion: "0.3" }), keys, sigOk));
    return [v.outcome, v.invariant, v.blame ?? null];
  };
  assert.deepEqual(run("10.00", "600.00"), ["violated", "I2", "server"]);
  assert.deepEqual(run("600.00", "600.00"), ["violated", "I2", "agent"]);
  assert.deepEqual(run("10.00", "12.00"), ["violated", "I2", "server"]);
  assert.deepEqual(run("10", "10.00"), ["preserved", "-", null]);
  assert.deepEqual(run(undefined, "600.00"), ["violated", "I2", "agent"]);
  assert.throws(() => sdk.invocation("i-1", "m-1", "a-1", 10, "payments.send", "payee:acc-2", "financial",
    { actor: "agent:x", value: { amount: 10, unit: "iso4217:EUR" } }));
});

// vectors/sequences: verifier state carried across packets; each step's verdict and the operation state it leaves
// (spec 5.8.1). From Andrii Akhtanin's review: rejected evidence must not release a hold or record an operation done.
test("operation-state sequences: verdict and carried state at every step", () => {
  const doc = JSON.parse(readFileSync(join(VECTORS, "sequences", "operation-state.json"), "utf8"));
  assert.equal(doc.sequences.length, 24);
  for (const seq of doc.sequences) {
    const state = {};
    seq.steps.forEach((step, n) => {
      const v = verdict(evaluate(step.packet, doc.keys, sigOk, [], state));
      const got = Object.fromEntries(["operations_held", "operations_done"].map(k =>
        [k, Object.fromEntries(Object.entries(state[k] || {}).map(([o, h]) => [o, h.invocation]))]));
      if ("approvals_used" in step.state_after) got.approvals_used = Object.fromEntries(Object.entries(state.approvals_used || {}).map(([a, u]) => [a, u[0]]));
      if ("approvals_withdrawn" in step.state_after)   // v0.3.42
        got.approvals_withdrawn = Object.fromEntries(Object.entries(state.approvals_withdrawn || {}).map(([a, w]) => [a, w.ref]));
      assert.deepEqual([v.outcome, v.invariant], [step.expect.outcome, step.expect.invariant], `${seq.name}, step ${n + 1}`);
      assert.deepEqual(got, step.state_after, `${seq.name}, step ${n + 1}`);
      // v0.3.50: every member of the state the step leaves, as both cores must leave it (spec 10.7)
      if ("state" in step) assert.deepEqual(JSON.parse(JSON.stringify(state)), step.state, `${seq.name}, step ${n + 1}: state`);
    });
  }
});

// AuthZEN binding, section 1.1: judging a call before it runs, against a predicted effect. Raised by Nicholas Irving
// (DarkEdges). The expected results are shared with the Python package's tests (packages/python/tests/predicted_expect.json).
// The CFO case: a payment grant issued at 10:00 and withdrawn at 10:05.
const PREDICTED = JSON.parse(readFileSync(join(here, "..", "..", "python", "tests", "predicted_expect.json"), "utf8")).cases;
const at = hms => `2027-01-04T${hms}Z`;
function cfo({ call, pay = call, revoked = true, statusBy = null, statusAt = null, statusRevokedAt = null, ran = false } = {}) {
  const k = { cfo: Key.generate("cfo", ["issuer"]), gw: Key.generate("gw", ["host"]), gwStatus: Key.generate("gw-status", ["issuer"]),
    otherStatus: Key.generate("status-svc", ["issuer"]), bank: Key.generate("bank", ["observer"]) };
  const keys = keyset(...Object.values(k));
  Object.assign(keys.cfo, { operator: "acme", clock_skew: 1 });
  Object.assign(keys.gw, { operator: "gateway", clock_skew: 1 });
  Object.assign(keys["gw-status"], { operator: "gateway", clock_skew: 1 });
  Object.assign(keys["status-svc"], { operator: "status-co" });   // declares no skew: the default bound applies
  Object.assign(keys.bank, { operator: "bank", clock_skew: 1 });
  const m = k.cfo.sign({ ...sdk.mandate("m-cfo", "user:cfo", sdk.claims(["pay.*"], ["acct:*"], "financial", at("18:00:00")),
    { statusRef: statusBy ? "https://status.example/m-cfo" : undefined }), issued_at: at("10:00:00") }, { v: 2 });
  const a = k.gw.sign(sdk.interpretation("a-pay", "pay_gateway", "1"), { v: 2 });
  const i = k.gw.sign(sdk.invocation("i-pay", "m-cfo", "a-pay", at(call), "pay.transfer", "acct:vendor-9", "financial", { actor: "agent:ap-bot" }), { v: 2 });
  const objs = [m, a, i];
  if (revoked) objs.push(k.cfo.sign(sdk.revocation("m-cfo", at("10:05:00"), { id: "r-cfo" }), { v: 2 }));
  if (statusBy) objs.push(k[statusBy].sign(sdk.status("m-cfo", at(statusAt), { id: "s-cfo", revokedAt: statusRevokedAt ? at(statusRevokedAt) : undefined }), { v: 2 }));
  const predicted = sdk.effectBody("pay.transfer", "acct:vendor-9", "financial", at(pay));
  if (ran) objs.push(k.bank.sign(sdk.effect("e-pay", "i-pay", "bank:ledger", "L2", predicted), { v: 2 }));
  return { packet: sdk.packet(objs, { amepVersion: "0.3" }), keys, predicted };
}
const shown = r => Object.fromEntries(Object.entries(r).filter(([, v]) => v !== null && v !== undefined));
function expectCase(name, r) {
  const want = PREDICTED[name], got = shown(r);
  const brief = { id: got.id, outcome: got.outcome, invariant: got.invariant, ...(got.gaps && got.gaps.length ? { need: got.gaps[0].need } : {}),
    ...(got.predicted ? { predicted: got.predicted, phase: got.phase } : {}) };
  const { result, ...outline } = want;
  assert.deepEqual(brief, outline, name);
  if (result) assert.deepEqual(JSON.parse(JSON.stringify(got)), result, `${name}: the whole result, as the Python package gives it`);
  if (r.predicted) assert.deepEqual(r.skipped, ["receipt_present", "receipt_signature", "observer_independence", "effect_closure", "status_after_effect"]);
}

test("predicted: the CFO's payment at 10:02 is preserved, at 10:07 violated I6, both marked as predictions", () => {
  for (const [call, name] of [["10:02:00", "cfo_predicted_1002"], ["10:07:00", "cfo_predicted_1007"]]) {
    const { packet, keys, predicted } = cfo({ call });
    expectCase(name, predictPacket(packet, "i-pay", predicted, keys));
  }
});

test("predicted: a status the decider's own operator read 1 s before a 10:05 decision decides it (bound 0)", () => {
  const { packet, keys, predicted } = cfo({ call: "10:04:59", pay: "10:05:00", revoked: false, statusBy: "gwStatus", statusAt: "10:04:59" });
  expectCase("status_same_operator", predictPacket(packet, "i-pay", predicted, keys));
});

test("predicted: a status from another operator within the default bound is unresolved, with the ordering", () => {
  const { packet, keys, predicted } = cfo({ call: "10:04:59", pay: "10:05:00", revoked: false, statusBy: "otherStatus", statusAt: "10:04:59" });
  const r = predictPacket(packet, "i-pay", predicted, keys);
  expectCase("status_other_operator", r);
  assert.equal(r.gaps[0].basis, "default");
});

test("predicted: the 10:05 withdrawal, a second before the decision, decides on the decider's clock and not across operators", () => {
  // read off the decider's own operator's status: one clock, bound 0, so 10:05:00 is before 10:05:01
  let x = cfo({ call: "10:05:01", revoked: false, statusBy: "gwStatus", statusAt: "10:05:00", statusRevokedAt: "10:05:00" });
  expectCase("withdrawal_status_same_operator", predictPacket(x.packet, "i-pay", x.predicted, x.keys));
  // the CFO's own revocation, on the CFO's clock: within the two clocks' 2 s bound, so the order is open
  x = cfo({ call: "10:05:01" });
  expectCase("withdrawal_other_operator_close", predictPacket(x.packet, "i-pay", x.predicted, x.keys));
});

test("predicted: a predicted effect is never evidence in a packet's verification", () => {
  const { packet, keys, predicted } = cfo({ call: "10:02:00" });
  expectCase("predicted_effect_member_in_packet", verifyPacket({ ...packet, predicted_effect: predicted }, keys).results[0]);
  const bank = Key.generate("bank", ["observer"]);
  const forged = bank.sign({ ...sdk.effect("e-pay", "i-pay", "bank:ledger", "L2", predicted), predicted: true }, { v: 2 });
  const k2 = { ...keys, bank: { ...bank.publicEntry(), operator: "bank" } };
  expectCase("receipt_marked_predicted_in_packet", verifyPacket({ ...packet, effects: [forged] }, k2).results[0]);
});

test("predicted: a call that already ran is judged on its receipts, not on a prediction; state is not written", () => {
  const { packet, keys, predicted } = cfo({ call: "10:02:00", ran: true });
  expectCase("prediction_for_a_call_that_ran", predictPacket(packet, "i-pay", predicted, keys));
  assert.equal(verifyPacket(packet, keys).verdict.outcome, "preserved");
  const fresh = cfo({ call: "10:02:00" }), state = {};
  predictPacket(fresh.packet, "i-pay", fresh.predicted, fresh.keys, { state });
  assert.deepEqual(state, {});
});

test("predicted: the CLI's predict command gives the same result and exits by it", () => {
  const dir = mkdtempSync(join(tmpdir(), "amep-predict-"));
  const { packet, keys, predicted } = cfo({ call: "10:07:00" });
  for (const [f, v] of [["p.json", packet], ["k.json", keys], ["e.json", predicted]]) writeFileSync(join(dir, f), JSON.stringify(v));
  const r = spawnSync(process.execPath, [BIN, "predict", join(dir, "p.json"), "--invocation", "i-pay", "--effect", join(dir, "e.json"),
    "--keys", join(dir, "k.json"), "--json"], { encoding: "utf8" });
  assert.equal(r.status, 1);
  assert.deepEqual(JSON.parse(r.stdout), PREDICTED.cfo_predicted_1007.result);
});
