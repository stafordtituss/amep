// AMEP v0.3 reference verifier, Node CLI (no dependencies). Independent of the Python implementation.
// Usage: node verifier/typescript/amep_verifier.mjs vectors            check the conformance suite
//        node verifier/typescript/amep_verifier.mjs --packet p.json keys.json   evaluate one packet
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { createPublicKey, verify as edVerify, createHash } from "node:crypto";
import { evaluate, evaluateText, verdict, signingInput, sha256Hex, canon } from "../../packages/js/src/core.mjs";

function sigOk(obj, key) {
  const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(key.x, "hex")]); // Ed25519 SPKI prefix
  const pub = createPublicKey({ key: der, format: "der", type: "spki" });
  return edVerify(null, Buffer.from(signingInput(obj), "utf8"), pub, Buffer.from(obj.proof.sig, "hex"));
}

// self-test: the pure-JS SHA-256 used by the core must match node:crypto
for (const s of ["", "abc", "café ☕ 😀", "x".repeat(1000)])
  if (sha256Hex(s) !== createHash("sha256").update(s, "utf8").digest("hex")) { console.error("sha256 self-test failed"); process.exit(2); }

if (process.argv[2] === "--packet") {
  const keys = JSON.parse(readFileSync(process.argv[4], "utf8"));
  const res = evaluateText(readFileSync(process.argv[3], "utf8"), keys, sigOk); // parsed strictly (spec 12.1)
  for (const r of res) console.log(`${r.id}\t${r.outcome}\t${r.invariant}\t${r.reason}`);
  const v = verdict(res); console.log(`verdict: ${v.outcome} ${v.invariant}`);
  process.exit(v.outcome === "preserved" ? 0 : 1);
}

const dir = process.argv[2] || "vectors";
const keys = JSON.parse(readFileSync(join(dir, "keys.json"), "utf8"));
let ok = 0, n = 0, oi = 0; const fails = [];   // oi: outcome and invariant only; ok: every check of spec 15.2
// from-the-model/ (delegation-continuity): cases from a formal model, each judged against its own `expect`
const subs = ["positive", "must-reject", ...(existsSync(join(dir, "from-the-model")) ? ["from-the-model"] : [])];
for (const sub of subs) for (const f of readdirSync(join(dir, sub)).filter(f => f.endsWith(".json")).sort()) {
  const d = JSON.parse(readFileSync(join(dir, sub, f), "utf8")); const st = d.state ? structuredClone(d.state) : {};
  const r = verdict(d.packet_text !== undefined ? evaluateText(d.packet_text, keys, sigOk, [], st) : evaluate(d.packet, keys, sigOk, [], st));
  n++; if (r.outcome === d.expect.outcome && r.invariant === d.expect.invariant) oi++;
  if (r.outcome === d.expect.outcome && r.invariant === d.expect.invariant &&
    (!("within_window" in d.expect) || JSON.stringify(r.within_window ?? null) === JSON.stringify(d.expect.within_window)) &&
    ["basis", "with_notice", "blame"].every(m => !(m in d.expect) || JSON.stringify(r[m] ?? null) === JSON.stringify(d.expect[m])) &&   // spec 5.12.8; blame, spec 15.2 (v0.3.31)
    ["blame_ref", "gaps"].every(m => !(m in d.expect) || canon(r[m] ?? null) === canon(d.expect[m])) &&   // spec 5.14.1 (v0.3.32)
    (!("need" in d.expect) || (r.gaps ?? []).some(g => g.need === d.expect.need))) ok++;   // spec 15.2: one of the verdict's gaps has that need
  else fails.push(`${sub}/${f}: got ${r.outcome}/${r.invariant} (${r.reason})`);
}
// spec 15.2 (v0.3.61): two counts, as Konrad Gruszka's run 4 report gave them: outcome and invariant, and every check
console.log(`node verifier agrees with expected outcomes on ${ok}/${n} vectors (outcome+invariant: ${oi}/${n}; all spec 15.2 checks: ${ok}/${n})`); if (fails.length) console.log(fails.join("\n"));
process.exit(ok === n ? 0 : 1);
