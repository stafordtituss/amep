#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on the ADA CG Worked Case 1 packets.
// Prints the same JSON shape as generate.py's Python run, so the two can be compared field by field.
// Each packet is also evaluated with its revocation statuses removed ("without_statuses").
// Run from the repo root:  node interop/adacg-worked-case-1/run.mjs [DIR]   (DIR defaults to this folder)
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const dir = process.argv[2] || dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(dir, "keys.json"), "utf8"));
const summarize = res => res.map(r => ({ id: r.id, outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null,
  gaps: r.gaps ?? [], basis: r.basis ?? null, reason: r.reason }));
const run = text => { const res = evaluateText(text, keys, sigOk); const v = verdict(res);
  return { verdict: { outcome: v.outcome, invariant: v.invariant }, results: summarize(res) }; };

const out = { packets: {}, without_statuses: {} };
for (const f of readdirSync(join(dir, "packets")).filter(f => f.endsWith(".json")).sort()) {
  const text = readFileSync(join(dir, "packets", f), "utf8");
  out.packets[f.slice(0, -5)] = run(text);                       // parsed strictly (spec 12.1)
  const { statuses, ...rest } = JSON.parse(text);
  out.without_statuses[f.slice(0, -5)] = run(JSON.stringify(rest));
}
process.stdout.write(JSON.stringify(out));
