#!/usr/bin/env node
// The JavaScript reference verifier (packages/js, as verifier/typescript/amep_verifier.mjs runs it) on the 10 AuthZEN
// London packets. Prints, per file, the packet's verdict: {outcome, invariant, gaps, status_basis}, the same shape
// check.py builds from the Python verifier.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluate, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(here, "keys.json"), "utf8"));
const out = {};
for (const sub of ["positive", "must-reject"]) for (const f of readdirSync(join(here, sub)).filter(f => f.endsWith(".json")).sort()) {
  const v = verdict(evaluate(JSON.parse(readFileSync(join(here, sub, f), "utf8")).packet, keys, sigOk));
  out[`${sub}/${f}`] = { outcome: v.outcome, invariant: v.invariant, gaps: v.gaps ?? [], status_basis: v.status_basis ?? null };
}
process.stdout.write(JSON.stringify(out));
