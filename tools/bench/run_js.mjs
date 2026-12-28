// Time the JavaScript reference verifier on one workload file written by tools/bench/bench.py. Prints one JSON object.
// Usage: node tools/bench/run_js.mjs WORKLOAD.json
// Each item is evaluated from its exact text (evaluateText: strict parse, then spec 10) with the package's node:crypto
// signature check, as a relying party using the npm package would. Parsing the workload file and copying state happen
// outside the timer. Run in a fresh process per workload, so the peak resident set reported is this workload's.
import { readFileSync } from "node:fs";
import { evaluateText, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/node.mjs";

const w = JSON.parse(readFileSync(process.argv[2], "utf8"));
const { keysets, items, repeats } = w;
const warmup = w.warmup ?? 1;
const rssBefore = process.resourceUsage().maxRSS * 1024;
const times = items.map(() => []);
const outcomes = items.map(() => null);
let state = null;
for (let rep = 0; rep < repeats + warmup; rep++) {
  state = w.mode === "sequence" ? structuredClone(w.state) : null;
  items.forEach((it, n) => {
    if (w.mode === "sequence" && it.reset) state = {}; // a new sequence starts with empty state
    const st = w.mode === "sequence" ? state : (it.state ? structuredClone(it.state) : {});
    const t0 = process.hrtime.bigint();
    const res = evaluateText(it.text, keysets[it.keys], sigOk, [], st);
    const dt = Number(process.hrtime.bigint() - t0);
    if (rep >= warmup) times[n].push(dt);
    outcomes[n] = verdict(res).outcome;
  });
}
console.log(JSON.stringify({ verifier: "javascript", times_ns: times, outcomes, rss_before: rssBefore,
  rss_peak: process.resourceUsage().maxRSS * 1024, state_bytes: w.mode === "sequence" ? JSON.stringify(state).length : null }));
