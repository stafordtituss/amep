#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on the a2a-open-task packets and sequences.
// Prints the same JSON shape as generate.py's Python run, so the two can be compared field by field.
// Run from the repo root:  node interop/a2a-open-task/run.mjs [DIR]   (DIR defaults to this folder)
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const dir = process.argv[2] || dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(dir, "keys.json"), "utf8"));
const summarize = res => res.map(r => ({ id: r.id, outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null, gaps: r.gaps ?? [], reason: r.reason }));
const carried = st => Object.fromEntries(["operations_held", "operations_done"].map(k =>
  [k, Object.fromEntries(Object.entries(st[k] ?? {}).map(([o, h]) => [o, h.invocation]))]));

const out = { packets: {}, sequences: {} };
for (const f of readdirSync(join(dir, "packets")).filter(f => f.endsWith(".json")).sort()) {
  const res = evaluateText(readFileSync(join(dir, "packets", f), "utf8"), keys, sigOk);   // parsed strictly (spec 12.1)
  const v = verdict(res);
  out.packets[f.slice(0, -5)] = { verdict: { outcome: v.outcome, invariant: v.invariant }, results: summarize(res) };
}
const seqs = JSON.parse(readFileSync(join(dir, "sequences.json"), "utf8")).sequences;
for (const [name, steps] of Object.entries(seqs)) {
  const state = {}; const rows = [];
  for (const { step, packet } of steps) {
    const res = evaluateText(JSON.stringify(packet), keys, sigOk, [], state);
    const v = verdict(res);
    rows.push({ step, verdict: { outcome: v.outcome, invariant: v.invariant }, results: summarize(res), state_after: carried(state) });
  }
  out.sequences[name] = rows;
}
process.stdout.write(JSON.stringify(out));
