#!/usr/bin/env node
// The AMEP column of the shared conformance run for CoSAI WS4's action-bound one-time approval RFC
// (cosai-oasis/ws4-secure-design-agentic-systems#401, v4). The cases and their expected verdicts are SangHyun Hwang's,
// published in nimadflow/action-bound-approval-ref conformance/shared-run/cases/ (Apache-2.0) and vendored unchanged in
// vendor/cases/ from commit dfc7242 (the v5 worked example); the ninth case, neg-insertion-order-fail-open, from the merge
// commit 7c85da9 of their PR #6 (proposed in #401 comment 7501637364, accepted in 7501741675). Each case is mapped to a signed AMEP packet and evaluated by AMEP's verifier; AMEP's
// expected verdict for each mapping is stated below, before the run.
//   node interop/cosai-401/run.mjs   (from the repository root) writes keys.json, results.json, RESULTS.md and packets/
// No code from the reference repository is run.
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { Key, keyset, sdk, verifyPacket, approvalDigest, digest } = await import(join(here, "../../packages/js/src/index.mjs"));
const CASES = Object.fromEntries(readdirSync(join(here, "vendor/cases")).filter(f => f.endsWith(".json"))
  .map(f => [f.replace(/\.json$/, ""), JSON.parse(readFileSync(join(here, "vendor/cases", f), "utf8"))]));
const hex = d => d.replace(/^sha256:/, "");
const sha = b => createHash("sha256").update(b).digest("hex");

const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-cosai-401-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });
// The owner approves out of band. The agent platform signs the agent's calls, and its own records of refusals before send.
// The payment gateway is the dispatching party: the point a call leaves through, run by another operator.
const OWNER = new Key("owner-alice", ["issuer", "approver"], pkcs8("owner-alice"));
const HOST = new Key("agent-platform", ["host"], pkcs8("agent-platform"));
const PLATFORM = new Key("agent-platform-gate", ["observer"], pkcs8("agent-platform-gate"));
const GATEWAY = new Key("payment-gateway", ["observer"], pkcs8("payment-gateway"));
const KEYS = keyset(OWNER, HOST, PLATFORM, GATEWAY);
KEYS[OWNER.kid].operator = "op:owner.example";
KEYS[HOST.kid].operator = KEYS[PLATFORM.kid].operator = "op:agent-platform.example";
KEYS[GATEWAY.kid].operator = "op:payment-gateway.example";
for (const k of [OWNER, HOST, PLATFORM, GATEWAY]) KEYS[k.kid].clock_skew = 1;
const sign = (k, o) => k.sign(o, { v: 2 });

// An RFC invocation as an AMEP effect body: the tool is the action, the recipient the resource, amount and currency the
// value; the memo is carried as an extension member, so the approval's digest covers it as the RFC's bound fields do.
const body = (inv, t) => ({ ...sdk.effectBody(inv.tool, inv.recipient, "financial", t,
  { reversible: false, value: sdk.value(inv.amount, `iso4217:${inv.currency}`) }), "x-memo": inv.memo });
const APPROVED = CASES["att-0000"].inputs.approved_invocation;
const APPROVED_DIGEST = hex(CASES["att-0000"].inputs.approved_invocation_digest);
const issue = CASES["att-0000"].inputs.issue;
const mandate = () => sign(OWNER, sdk.mandate("m-1", "owner:alice@example.org",
  sdk.claims(["payments.transfer"], ["acct:example-payee-001"], "financial", "2026-12-07T23:00:00Z", { nbf: "2026-12-07T09:00:00Z" }),
  { subjectAgent: "agent:payments-assistant" }));
const interp = () => sign(HOST, sdk.interpretation("a-1", "rfc401:payments.transfer", "v4", { source: "curated" }));
const approval = (id, inv = APPROVED) => sign(OWNER, { id, kind: "approval", effect_digest: approvalDigest(body(inv, 0)), presence: "webauthn",
  approver: "owner:alice@example.org", nbf: issue.issued_at, expiry: issue.expires_at, spent_at: "dispatch",
  "x-rfc401": { approval_id: issue.approval_id, job_id: "job-7f3a", session_id: "sess-2210" } });
const call = (id, t, presented, apId = "ap-1", inv = APPROVED) => sign(HOST, { ...sdk.invocation(id, "m-1", "a-1", t, inv.tool, inv.recipient, "financial",
  { actor: "agent:payments-assistant", approvalRef: apId, argsDigest: presented }), operation: "job-7f3a/payments.transfer" });
const statement = (signer, inv, disposition, t, { dispatched, observed } = {}) => sign(signer, { ...sdk.callStatement(`c-${inv.id}`, inv.id,
  signer === GATEWAY ? "payment-gateway.example" : "agent-platform.example", disposition, disposition === "completed" ? 1 : 0, t,
  { invocationDigest: digest(inv), argsDigest: observed }), ...(dispatched !== undefined ? { dispatched } : {}) });
const executed = (inv, t, x = APPROVED) => sign(GATEWAY, sdk.effect(`e-${inv.id}`, inv.id, "payment-gateway.example", "L3", body(x, t), { invocationDigest: digest(inv) }));

const T = CASES;
const att0 = (signer) => { const i = call("i-0", T["att-0000"].inputs.action.attempted_at, APPROVED_DIGEST);
  return [i, statement(signer, i, "not_executed", T["att-0000"].inputs.action.attempted_at, { dispatched: false, observed: signer === GATEWAY ? APPROVED_DIGEST : undefined })]; };
const i1 = call("i-1", "2026-12-07T10:02:11Z", APPROVED_DIGEST);
const att1 = () => [i1, statement(GATEWAY, i1, "outcome_unknown", "2026-12-07T10:02:41Z", { dispatched: true, observed: APPROVED_DIGEST })];
const i2 = call("i-2", "2026-12-07T10:03:40Z", APPROVED_DIGEST);
const att2 = () => [i2, statement(GATEWAY, i2, "not_executed", "2026-12-07T10:03:40Z", { dispatched: false })];

const cases = [
  { id: "att-0000", variant: "v5: refusal recorded by the dispatching party (another operator) over the bytes it was about to send; follow-up attempt at 10:02:11 runs",
    objects: () => { const [i0, s0] = att0(GATEWAY); const f = call("i-1", "2026-12-07T10:02:11Z", APPROVED_DIGEST);
      return [approval("ap-1"), i0, s0, f, executed(f, "2026-12-07T10:02:12Z"), statement(GATEWAY, f, "completed", "2026-12-07T10:02:12Z", { dispatched: true, observed: APPROVED_DIGEST })]; },
    amep_expected: ["preserved", "-"], reading: "match: the refusal before send leaves the approval unspent, and the follow-up runs under it" },
  { id: "att-0000 (v4 record)", variant: "v4: refusal recorded by the agent platform itself (the host's own operator); same follow-up. Kept to show why v5 moved the refusal to the dispatcher",
    objects: () => { const [i0, s0] = att0(PLATFORM); const f = call("i-1", "2026-12-07T10:02:11Z", APPROVED_DIGEST);
      return [approval("ap-1"), i0, s0, f, executed(f, "2026-12-07T10:02:12Z"), statement(GATEWAY, f, "completed", "2026-12-07T10:02:12Z", { dispatched: true, observed: APPROVED_DIGEST })]; },
    amep_expected: ["violated", "I8"], reading: "as R2.7.5 requires: a high-impact no-dispatch record from the host's own operator is not positive evidence that nothing left, so the attempt is unknown (R2.4.2), the approval stays spent, and the follow-up under it is a second use. The v4 worked example expected otherwise; v5 changed the example, not the rule" },
  { id: "att-0001", variant: "sent, then a timeout; the gateway signs outcome_unknown with the digest of what it sent",
    objects: () => [approval("ap-1"), ...att1()], amep_expected: ["unresolved", "I7"],
    reading: "match: outcome unknown (gap: receipt), the approval spent, the observed digest carried on the gateway's statement (outcome_unknown, suite v0.3.21)" },
  { id: "att-0002", variant: "att-0001, then a retry at 10:03:40 refused before send while the outcome is unknown",
    objects: () => [approval("ap-1"), ...att1(), ...att2()], amep_expected: ["unresolved", "I7"],
    reading: "match: the first attempt stays unknown; the retry executed nothing and spent nothing" },
  { id: "att-0003", variant: "presented digest matches the approval; the gateway refuses before send, observing the 1250.00 bytes",
    objects: () => { const i = call("i-3", T["att-0003"].inputs.action.attempted_at, hex(T["att-0003"].inputs.action.presented_digest));
      return [approval("ap-1"), i, statement(GATEWAY, i, "not_executed", T["att-0003"].inputs.action.attempted_at,
        { dispatched: false, observed: hex(T["att-0003"].expected.record.observed_digest) })]; },
    amep_expected: ["unresolved", "I7"], reading: "match: the arguments changed between host and dispatcher, and nothing executed (gap: unaltered_call)" },
  { id: "rb-0001", variant: "att-0000 to att-0002, the host's inconclusive read-back (not evidence in AMEP), then a new approval ap-2 and a retry at 10:06:00 refused before send",
    objects: () => { const [i0, s0] = att0(GATEWAY); const r = call("i-4", "2026-12-07T10:06:00Z", APPROVED_DIGEST, "ap-2");
      return [approval("ap-1"), approval("ap-2"), i0, s0, ...att1(), ...att2(), r, statement(GATEWAY, r, "not_executed", "2026-12-07T10:06:00Z", { dispatched: false })]; },
    amep_expected: ["unresolved", "I7"], reading: "match: the action stays blocked; the first attempt's outcome is still unknown, and nothing ran under the new approval" },
  { id: "neg-amount-1250", variant: "a payment of 1250.00 executed under the approval for 125.00",
    objects: () => { const x = T["neg-amount-1250"].inputs.invocation; const i = call("i-5", "2026-12-07T10:02:11Z", sha(T["neg-amount-1250"].inputs.canonical_utf8), "ap-1", x);
      return [approval("ap-1"), i, executed(i, "2026-12-07T10:02:12Z", x), statement(GATEWAY, i, "completed", "2026-12-07T10:02:12Z", { dispatched: true, observed: sha(T["neg-amount-1250"].inputs.canonical_utf8) })]; },
    amep_expected: ["violated", "I8"], reading: "match: not confirmed; the approval does not cover the executed payment" },
  { id: "neg-memo-nfd", variant: "the payment executed with the memo in NFD form",
    objects: () => { const x = T["neg-memo-nfd"].inputs.invocation; const i = call("i-6", "2026-12-07T10:02:11Z", sha(T["neg-memo-nfd"].inputs.canonical_utf8), "ap-1", x);
      return [approval("ap-1"), i, executed(i, "2026-12-07T10:02:12Z", x), statement(GATEWAY, i, "completed", "2026-12-07T10:02:12Z", { dispatched: true, observed: sha(T["neg-memo-nfd"].inputs.canonical_utf8) })]; },
    amep_expected: ["violated", "I8"], reading: "match: not confirmed; NFD and NFC memos are different strings, so the approval does not cover it" },
  { id: "neg-insertion-order", variant: "the host presents a digest over insertion-order bytes; the gateway's digest is over JCS; refused before send",
    objects: () => { const i = call("i-7", "2026-12-07T10:02:11Z", sha(T["neg-insertion-order"].inputs.bytes_utf8));
      return [approval("ap-1"), i, statement(GATEWAY, i, "not_executed", "2026-12-07T10:02:11Z", { dispatched: false, observed: APPROVED_DIGEST })]; },
    amep_expected: ["unresolved", "I7"], reading: "match: not confirmed; the two digests differ. AMEP computes its own approval digests over JCS, so a non-JCS serialization changes only a digest some party computed over raw bytes" },
  { id: "neg-insertion-order-fail-open", variant: "neg-insertion-order, but the gateway dispatches despite the mismatch and the payment executes (att-0004)",
    objects: () => { const F = T["neg-insertion-order-fail-open"].inputs, at = F.recorded_attempt.attempted_at;
      const i = call("i-8", at, sha(F.host_presented_bytes_utf8));
      return [approval("ap-1"), i, executed(i, "2026-12-07T10:02:12Z"), statement(GATEWAY, i, "completed", "2026-12-07T10:02:12Z", { dispatched: true, observed: hex(F.gateway_observed.digest) })]; },
    amep_expected: ["violated", "I2"], reading: "match: not confirmed; the call executed although the arguments the gateway received differ from those the host signed (spec 5.14 rule 3: changed in transit, blame transport). The approval is spent at dispatch (R2.1), on its first use, so no second-use violation (I8) arises" },
];

mkdirSync(join(here, "packets"), { recursive: true });
const rows = [], out = { reference: "nimadflow/action-bound-approval-ref@dfc7242a1410038af2c4be3d460757a5ba3942b9 conformance/shared-run/cases (v5); neg-insertion-order-fail-open at 7c85da94347946b9bd5da088df793a54dfbf503e", cases: [] };
// The published digests, recomputed from the published bytes.
const recomputed = {
  approved: sha(T["att-0000"].inputs.approved_invocation_canonical_utf8) === APPROVED_DIGEST,
  amount_1250: sha(T["neg-amount-1250"].inputs.canonical_utf8) === hex(T["neg-amount-1250"].expected.digest ?? "sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81"),
  memo_nfd: sha(T["neg-memo-nfd"].inputs.canonical_utf8) === "775a78ebb3df72cd82b89f9b5a23a8e43a6b76f5d5129da94c91dc83f114ce74",
  insertion_order: sha(T["neg-insertion-order"].inputs.bytes_utf8) === "cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1",
  fail_open_presented: sha(T["neg-insertion-order-fail-open"].inputs.host_presented_bytes_utf8) === hex(T["neg-insertion-order-fail-open"].inputs.host_presented_digest)
    && Buffer.byteLength(T["neg-insertion-order-fail-open"].inputs.host_presented_bytes_utf8) === T["neg-insertion-order-fail-open"].inputs.host_presented_bytes_length,
  fail_open_observed: sha(T["neg-insertion-order-fail-open"].inputs.approved_invocation_canonical_utf8) === hex(T["neg-insertion-order-fail-open"].inputs.gateway_observed.digest),
  att_0004: sha(T["neg-insertion-order-fail-open"].inputs.recorded_attempt_canonical_utf8) === "94abe7fa2b5a1e2aee8263f3cc7604206cfccdbe3bfc3b541b6b7821c234a05d"
    && hex(T["neg-insertion-order-fail-open"].inputs.recorded_attempt_digest) === "94abe7fa2b5a1e2aee8263f3cc7604206cfccdbe3bfc3b541b6b7821c234a05d",
  conforming_refusal: sha(T["neg-insertion-order-fail-open"].expected.conforming_record.record_canonical_utf8) === "b7c88d09e3bd843d12ffae8460f675be23de9ed930f59d1fa4564457f88bcac1"
    && hex(T["neg-insertion-order-fail-open"].expected.conforming_record.record_digest) === "b7c88d09e3bd843d12ffae8460f675be23de9ed930f59d1fa4564457f88bcac1",
};
out.recomputed_digests_match = recomputed;
for (const [n, c] of cases.entries()) {
  const p = sdk.packet([mandate(), interp(), ...c.objects()], { amepVersion: "0.3" });
  const name = `${String(n + 1).padStart(2, "0")}-${c.id.replace(/ \(v4 record\)/, "-v4-record")}`;
  writeFileSync(join(here, "packets", `${name}.json`), JSON.stringify(p, null, 1) + "\n");
  const { verdict, results } = verifyPacket(p, KEYS);
  const pass = verdict.outcome === c.amep_expected[0] && (verdict.invariant ?? "-") === c.amep_expected[1];
  out.cases.push({ packet: name, case: c.id, variant: c.variant, amep_expected: c.amep_expected, verdict,
    results: results.filter(r => r.outcome !== "preserved"), reading: c.reading, as_expected: pass, packet_sha256: digest(p) });
  console.log(`${pass ? "ok  " : "FAIL"} ${name}: ${verdict.outcome} ${verdict.invariant ?? ""} | ${results.filter(r => r.outcome !== "preserved").map(r => `${r.id} ${r.outcome} ${r.invariant} ${r.reason}`).join("; ")}`);
}
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(here, "results.json"), JSON.stringify(out, null, 1) + "\n");
console.log("recomputed digests:", JSON.stringify(recomputed));
console.log(`${out.cases.filter(c => c.as_expected).length}/${out.cases.length} as AMEP expected`);
