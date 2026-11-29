#!/usr/bin/env node
// Runs pvp-verify.mjs over Provenza's Proof of Authority vectors and sets each verdict and reason beside Provenza's.
//   node interop/provenza/run-vectors.mjs path/to/sdk/testdata/authority-vectors.json [--json results.json]
// Each case's document and options are passed exactly as tools/audit_vectors.py --exec passes them.
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import { run } from "./pvp-verify.mjs";

const file = process.argv[2], vectors = JSON.parse(readFileSync(file, "utf8")), rows = [];
for (const c of vectors.cases) {
  const dir = mkdtempSync(join(tmpdir(), "pvp-")), doc = join(dir, "document.json");
  writeFileSync(doc, typeof c.document === "string" ? c.document : JSON.stringify(c.document, null, 1));
  const a = c.args, argv = [c.command, doc];
  for (const x of a.fingerprint ?? []) argv.push("--fingerprint", x);
  if (a.agent_fingerprint) argv.push("--agent-fingerprint", a.agent_fingerprint);
  for (const x of a.passkey ?? []) argv.push("--passkey", x);
  for (const x of a.proxy_fingerprint ?? []) argv.push("--proxy-fingerprint", x);
  if (a.require_full) argv.push("--require-full");
  const { code, out } = run(argv);
  rmSync(dir, { recursive: true, force: true });
  const verdict = code === 0 ? "verified" : "not_verified";
  const reasonMatches = c.reason == null ? null : out.includes(c.reason);
  rows.push({ case: c.name, expect: c.expect, verdict, agree: verdict === c.expect, provenza_reason: c.reason ?? null, reason_matches: reasonMatches, output: out });
  console.log(`${verdict === c.expect ? "ok  " : "FAIL"}  ${c.name.padEnd(54)} ${verdict}${reasonMatches === false ? "  (other reason)" : ""}`);
}
const agree = rows.filter(r => r.agree).length, reasons = rows.filter(r => r.reason_matches !== null), same = reasons.filter(r => r.reason_matches).length;
console.log(`${agree} of ${rows.length} cases reach Provenza's verdict; ${same} of ${reasons.length} failures give Provenza's reason`);
const j = process.argv.indexOf("--json");
if (j > 0) writeFileSync(process.argv[j + 1], JSON.stringify({ vectors: "kironovlaziz-del/provenza sdk/testdata/authority-vectors.json", provenza: process.env.PROVENZA_REF ?? "unstated",
  vectors_sha256: createHash("sha256").update(readFileSync(file)).digest("hex"), agree: `${agree} of ${rows.length}`, reasons: `${same} of ${reasons.length}`, cases: rows }, null, 1) + "\n");
process.exit(agree === rows.length ? 0 : 1);
