#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on the ARIA AP bundles, comparing more than the suite runner does:
// outcome, invariant, the party blamed for a violation, and the missing record named for an unresolved result, and,
// where a bundle states them, the gap's ref and the verdict's trust basis.
// Run from the repository root:  node interop/aria-ap/run.mjs
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const dir = join(dirname(fileURLToPath(import.meta.url)), "bundles");
const keys = JSON.parse(readFileSync(join(dir, "keys.json"), "utf8"));
let ok = 0, n = 0;
for (const sub of ["positive", "must-reject"]) for (const f of readdirSync(join(dir, sub)).filter(f => f.endsWith(".json")).sort()) {
  const d = JSON.parse(readFileSync(join(dir, sub, f), "utf8"));
  const v = verdict(evaluateText(JSON.stringify(d.packet), keys, sigOk));
  const got = { outcome: v.outcome, invariant: v.invariant, blame: v.blame ?? null, need: v.gaps?.[0]?.need ?? null };
  const want = { outcome: d.expect.outcome, invariant: d.expect.invariant, blame: d.expect.blame ?? null, need: d.expect.need ?? null };
  // where a bundle also expects the gap's ref or the verdict's trust basis (case 4, L3), compare those too
  if ("ref" in d.expect) { got.ref = v.gaps?.[0]?.ref ?? null; want.ref = d.expect.ref; }
  if ("basis" in d.expect) { got.basis = [...(v.basis ?? [])].sort(); want.basis = d.expect.basis; }
  const same = JSON.stringify(got) === JSON.stringify(want);
  n++; ok += same;
  console.log(`${same ? "ok  " : "FAIL"} ${d.name.padEnd(36)} ${got.outcome.padEnd(10)} ${got.invariant.padEnd(3)} ${got.blame ?? ""} ${got.need ?? ""}`);
}
console.log(`javascript verifier agrees on outcome, invariant, blame and need for ${ok}/${n} bundles`);
process.exit(ok === n ? 0 : 1);
