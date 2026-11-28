#!/usr/bin/env node
// ALEX Proof evidence bundle (devtask.execution@1.0) -> AMEP evidence packet, signed with ALEX's own keys.
//
//   node interop/alex-proof/export.mjs BUNDLE.json --evidence-key EVIDENCE.pem --approval-key APPROVAL.pem \
//        [--operator op:alex-proof] [--out DIR] [--test-keys]
//
// EVIDENCE.pem and APPROVAL.pem are the PKCS#8 private keys behind the bundle's signer_key_id and its approval
// attestation. The exporter refuses unless they are those keys, and unless the bundle verifies under ALEX's own rules
// (the live verify.py of alex-mrtb-verify-bundle at 2632532: main signature, trace hash chain, approval binding,
// epistemic gate). --test-keys lifts the key match only, for demonstration with keys that are not ALEX's: such
// packets show the mapping, never ALEX's attestation.
//
// Writes DIR/<bundle>.amep.json (the AMEP packet), DIR/<bundle>.keys.json (AMEP key set: the public halves, with
// their operator) and DIR/<bundle>.export.json (what was exported from what: SHA-256 of the bundle, packet and key
// set, and the mapping version). An auditor checks the key set against ALEX's published keys and runs any AMEP
// verifier on the packet. Nothing else from ALEX is needed. Every mapping choice is stated below and in README.md.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, verify as edVerify } from "node:crypto";
import { basename, join } from "node:path";
import { approvalDigest, digest, Key, sdk } from "../../packages/js/src/index.mjs";

export const MAPPING = "alex-devtask-to-amep/0.1";
const sha = b => createHash("sha256").update(b).digest("hex");

// ---- the source bundle, checked under ALEX's own rules ----
// JSON.stringify keeps member order, as Python's json.dumps(separators=(",",":"), ensure_ascii=False) does.
const compact = v => Buffer.from(JSON.stringify(v), "utf8");
const sortDeep = v => Array.isArray(v) ? v.map(sortDeep) : v && typeof v === "object"
  ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sortDeep(v[k])])) : v;
const canonical = v => compact(sortDeep(v));
const without = (o, ks) => Object.fromEntries(Object.entries(o).filter(([k]) => !ks.includes(k)));
const pemOk = (pem, payload, sig) => { try { return edVerify(null, payload, createPublicKey(pem), Buffer.from(sig, "base64")); } catch { return false; } };
const kidOf = pem => "ed25519:" + sha(Buffer.from(pem, "utf8"));
// independent_verifier_attestation (p8-06) and epistemic_gate are both attached AFTER the main signature, same as
// the other four here -- missing it made the exporter refuse every bundle that carries one, same reason the other
// five are excluded (see alex-core evidence/mrtb/evidenceBundle.server.ts:2732-2738).
const ATTACHED = ["signature", "public_key", "rfc3161_timestamp", "approval_attestation", "observer_receipt", "epistemic_gate", "independent_verifier_attestation"];

export function checkBundle(bundleIn) {
  // receipt_chain_entry (ADR 06) is the outermost layer ALEX ever attaches -- never part of any inner
  // signature or hash binding below. Strip it once, up front, same as alex-core's own
  // withoutReceiptChainEntry() (evidence/mrtb/evidenceBundle.server.ts:2708), so none of the checks
  // below need to repeat it.
  const { receipt_chain_entry, ...b } = bundleIn;
  const out = [];
  if (b.capability !== "devtask.execution@1.0") out.push(`capability ${b.capability} is not devtask.execution@1.0`);
  if (b.signer_key_id !== kidOf(b.public_key)) out.push("signer_key_id does not name the embedded public key");
  const p = without(b, ATTACHED);
  const sorted = ["evidence-package@2.2", "evidence-package@2.3"].includes(b.schema_version);
  if (!pemOk(b.public_key, sorted ? canonical(p) : compact(p), b.signature)) out.push("main signature does not verify");
  let prev = "genesis";
  const chain = b.trace_events.map(e => (prev = sha(Buffer.from(prev + e, "utf8"))));
  if (JSON.stringify(chain) !== JSON.stringify(b.trace_hash_chain)) out.push("trace hash chain does not match");
  const a = b.approval_attestation;
  if (b.approval_attestation_required && !a) out.push("approval required but not attached");
  if (a) {
    if (a.signer_key_id !== kidOf(a.public_key)) out.push("approval signer_key_id does not name its key");
    if (!pemOk(a.public_key, compact(without(a, ["signature", "public_key", "signer_key_id"])), a.signature)) out.push("approval signature does not verify");
    if (a.bundle_sha256 !== sha(compact(without(b, ["approval_attestation", "observer_receipt", "epistemic_gate", "independent_verifier_attestation"])))) out.push("approval does not bind this bundle");
  }
  const g = b.epistemic_gate;
  if (b.schema_version === "evidence-package@2.3" && !g) out.push("epistemic gate missing (required at 2.3)");
  if (g) {
    if (g.bundle_sha256 !== sha(compact(without(b, ["epistemic_gate", "independent_verifier_attestation"])))) out.push("epistemic gate does not bind this bundle");
    if (!pemOk(g.public_key, compact(without(g, ["signature", "public_key", "signer_key_id"])), g.signature)) out.push("epistemic gate signature does not verify");
  }
  return out;
}

// ---- the mapping ----
const utc = s => (s.includes("T") ? s : s.replace(" ", "T") + "Z");   // ALEX writes some times without a zone: read as UTC
const events = (b, name) => b.trace_events.filter(e => e.startsWith(name + ":")).map(e => JSON.parse(e.slice(name.length + 1)));
const plusDay = t => new Date(Date.parse(t) + 86400e3).toISOString().replace(/\.\d+Z$/, "Z");

export function toPacket(b, { evidence, approval }) {
  const ce = b.controller_evidence;
  const ctx = events(b, "devtask_execution_context")[0] ?? {};
  const [adapter, version] = (ctx.adapter_version ?? "alex-devtask@unknown").split("@");
  const started = events(b, "devtask_attempt_started")[0]?.started_at ?? b.executed_at;
  const outcome = events(b, "devtask_outcome")[0];
  const approvals = events(b, "devtask_human_approval");
  const principal = `user:${approvals[0]?.actor_id ?? ce.governance_tuple?.principal?.actor_id ?? "unknown"}`;
  const pr = /^github_pr:https:\/\/github\.com\/([^/]+\/[^/]+)\/pull\/(\d+)$/.exec(ce.result_reference ?? "");
  const repo = pr ? `repo:${pr[1]}` : "repo:sandbox";
  const exp = plusDay(utc(b.executed_at));   // ALEX contracts carry no expiry; the mandate's is the run's day
  const objs = [];
  const V2 = { v: 2 };

  // The work contract, as the authority the run acted under: file writes in the repository, and the push.
  objs.push(evidence.sign({ id: "m-contract", kind: "mandate", principal,
    claims: { actions: ["fs.write", ...(pr ? ["git.push"] : [])], resources: [`${repo}/*`], ceiling: pr ? "write_shared" : "write_local", exp } }, V2));
  objs.push(evidence.sign({ id: "a-1", kind: "interpretation", source: "curated", adapter, version: version ?? "unknown" }, V2));

  // Sandbox writes, observed by the policy kernel and signed (in the bundle) by the evidence key: write_local.
  const doneAt = ce.sandbox_attestation?.file_observation?.completed_at ?? ce.sandbox_attestation?.completed_at ?? b.executed_at;
  (ce.repository_state?.changed_files ?? []).forEach((f, n) => {
    const inv = evidence.sign({ id: `i-write-${n + 1}`, kind: "invocation", authority_ref: "m-contract", interpretation_ref: "a-1",
      t: started, actor: ctx.executor ?? "agent", declared: { action: "fs.write", resource: `${repo}/${f.path}`, effect: "write_local" } }, V2);
    objs.push(inv, evidence.sign({ id: `e-write-${n + 1}`, kind: "effect", invocation: inv.id, observed_by: "policy_kernel_process",
      assurance: "L2", invocation_digest: digest(inv),
      executed: { action: "fs.write", resource: `${repo}/${f.path}`, effect: "write_local", released: [], t: doneAt } }, V2));
  });

  // The push to the pull request: write_shared, approved first. The approval is the approval key's; its presence is
  // webauthn when the bundle carries a WebAuthn assertion, else host_ui (a bearer-token approval).
  if (pr && outcome) {
    const body = { action: "git.push", resource: `${repo}/pull/${pr[2]}`, effect: "write_shared", released: [], t: utc(outcome.completed_at) };
    // webauthn only for a v2 assertion, whose challenge is derived from the contract, base commit and diff, so it binds
    // the change approved. A v1 assertion's challenge is random: the device signed, but not this change (André
    // Neumann, review of this exporter). Recorded as host_ui, and named in export.json.
    const wa = ce.webauthn_approval_assertion;
    const presence = wa && /@2\./.test(wa.schema_version ?? "") ? "webauthn" : "host_ui";
    if (approval && approvals.length) objs.push(approval.sign({ id: "ap-1", kind: "approval", effect_digest: approvalDigest(body), presence, approver: principal }, V2));
    const push = evidence.sign({ id: "i-push", kind: "invocation", authority_ref: "m-contract", interpretation_ref: "a-1",
      t: utc(approvals[0]?.approved_at ?? outcome.completed_at), actor: ctx.executor ?? "agent",
      declared: { action: "git.push", resource: body.resource, effect: "write_shared" }, ...(approvals.length ? { approval_ref: "ap-1" } : {}) }, V2);
    objs.push(push, evidence.sign({ id: "e-push", kind: "effect", invocation: "i-push", observed_by: "alex-controller", assurance: "L3",
      invocation_digest: digest(push), executed: body }, V2));
  }

  // A scope violation the sandbox blocked: the attempted call, and the block as a not_executed statement.
  events(b, "devtask_scope_violation").forEach((v, n) => {
    const m = /^([0-9.]+):(\d+)\s*\((\w+)\)/.exec(v.detail ?? "");
    const resource = m ? `net:${m[1]}:${m[2]}/${m[3]}` : `net:${v.detail}`;
    const claim = events(b, "devtask_negative_claim").find(c => c.claim === "no_network_outside_scope");
    const inv = evidence.sign({ id: `i-violation-${n + 1}`, kind: "invocation", authority_ref: "m-contract", interpretation_ref: "a-1",
      t: v.detected_at, actor: ctx.executor ?? "agent", declared: { action: "net.connect", resource, effect: "external_send" } }, V2);
    objs.push(inv, evidence.sign({ id: `c-violation-${n + 1}`, kind: "call_statement", invocation: inv.id,
      observed_by: claim?.verified_by ?? "sandbox", disposition: "not_executed", effect_count: 0, t: v.detected_at, invocation_digest: digest(inv) }, V2));
  });
  return sdk.packet(objs, { amepVersion: "0.3" });
}

// ---- command line ----
function main(argv) {
  const [path, ...rest] = argv;
  const opt = (n, d) => { const i = rest.indexOf(n); return i < 0 ? d : rest[i + 1]; };
  if (!path || !opt("--evidence-key")) {
    console.error("usage: export.mjs BUNDLE.json --evidence-key EVIDENCE.pem [--approval-key APPROVAL.pem] [--operator OP] [--out DIR] [--test-keys]");
    return 2;
  }
  const bytes = readFileSync(path);
  const b = JSON.parse(bytes.toString("utf8"));
  const problems = checkBundle(b);
  if (problems.length) { console.error(`refusing: the bundle does not verify under ALEX's rules:\n- ${problems.join("\n- ")}`); return 1; }
  const testKeys = rest.includes("--test-keys");
  const operator = opt("--operator", "op:alex-proof");
  const load = (file, kid, roles, expect) => {
    if (!file) return null;
    const pem = readFileSync(file, "utf8");
    const pub = createPublicKey(createPrivateKey(pem)).export({ format: "pem", type: "spki" }).toString();
    if (!testKeys && expect && pub.trim() !== expect.trim()) throw new Error(`${file} is not the key the bundle names (${kid}); pass --test-keys only for a demonstration`);
    return Key.fromPem(pem, kid, roles);
  };
  const evidence = load(opt("--evidence-key"), testKeys ? "alex-evidence-test" : b.signer_key_id, ["issuer", "host", "observer"], b.public_key);
  const approval = load(opt("--approval-key"), testKeys ? "alex-approval-test" : b.approval_attestation?.signer_key_id ?? "alex-approval",
    ["approver"], b.approval_attestation?.public_key);
  const packet = toPacket(b, { evidence, approval });
  const keys = Object.fromEntries([evidence, approval].filter(Boolean).map(k => [k.kid, { ...k.publicEntry(), operator }]));
  const out = opt("--out", ".");
  mkdirSync(out, { recursive: true });
  const stem = basename(path).replace(/\.json$/, "");
  const pBytes = Buffer.from(JSON.stringify(packet, null, 1) + "\n"), kBytes = Buffer.from(JSON.stringify(keys, null, 1) + "\n");
  writeFileSync(join(out, `${stem}.amep.json`), pBytes);
  writeFileSync(join(out, `${stem}.keys.json`), kBytes);
  writeFileSync(join(out, `${stem}.export.json`), JSON.stringify({ mapping: MAPPING, test_keys: testKeys,
    source: { file: basename(path), sha256: sha(bytes), bundle_id: b.bundle_id, schema_version: b.schema_version,
      approval: b.controller_evidence?.webauthn_approval_assertion?.schema_version ?? (b.approval_attestation ? "approval-attestation (bearer)" : null) },
    packet_sha256: sha(pBytes), keys_sha256: sha(kBytes) }, null, 1) + "\n");
  console.log(`${stem}: exported ${Object.values(packet).filter(Array.isArray).reduce((n, a) => n + a.length, 0)} objects${testKeys ? " (TEST KEYS: a demonstration, not ALEX's attestation)" : ""}`);
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) process.exit(main(process.argv.slice(2)));
