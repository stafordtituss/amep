#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on every packet. Prints, per case and call,
// [outcome, invariant, [gap needs], blame], and each window's total after the packet: the same shape gen.py builds
// from the Python verifier. Every packet starts from a fresh verifier: the signed ledger records carry the state.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(here, "keys.json"), "utf8"));
const files = [];
const walk = d => readdirSync(d).sort().forEach(f => statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : files.push(join(d, f)));
walk(join(here, "packets"));
const out = {};
for (const f of files) {
  const state = {};
  const res = evaluateText(readFileSync(f, "utf8"), keys, sigOk, [], state);
  const row = Object.fromEntries(res.map(r => [r.id, [r.outcome, r.invariant, (r.gaps ?? []).map(g => g.need), r.blame ?? null]]));
  row._totals = Object.fromEntries(Object.entries(state.period_totals ?? {}).sort().map(([k, v]) => [k.split("|")[0], v]));
  out[relative(join(here, "packets"), f).replace(/\.json$/, "")] = row;
}
process.stdout.write(JSON.stringify(out));
