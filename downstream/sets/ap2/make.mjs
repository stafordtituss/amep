// Writes the AMEP packets that interop/ap2/verdicts.mjs evaluates, one file per payment, so the downstream canary can
// run them through both CLIs. verdicts.json and verdicts-checkout.json are the published columns that nmatt1 (APAF-1)
// and Brennan Zambo (AER-1) joined against; their per-payment results become the acknowledged values.
//   node downstream/sets/ap2/make.mjs          (rewrite)
//   node downstream/sets/ap2/make.mjs --check  (exit 1 if a file would change)
//   node downstream/sets/ap2/make.mjs --list F (also write each payment's path, sequence, step and acknowledged result to F)
import { createHash, createPrivateKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { analyseBundle } from "../../../packages/conformance/src/profiles/ap2.mjs";
import { Key, keyset } from "../../../packages/js/src/node.mjs";
import { amepOf } from "../../../interop/ap2/compare.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const FIX = join(ROOT, "packages", "conformance", "test", "fixtures", "ap2");
const FAMILIES = { "verdicts.json": { sdk: "sdk-bundles.json", synthetic: "bundles.json" },
  "verdicts-checkout.json": { "sdk-checkout": "sdk-bundles-v2.json" } };
// the importer's keys, derived exactly as interop/ap2/compare.mjs derives them
const seed = label => createHash("sha256").update(`amep-test-vector-key-v1:${label}`).digest();
const ed = (kid, roles) => new Key(kid, roles, createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed(kid)]), format: "der", type: "pkcs8" }));
const KEYS = keyset(ed("ap2-importer-issuer", ["issuer"]), ed("ap2-importer-host", ["host"]), ed("ap2-importer-observer", ["observer"]));

const files = { "keys.json": KEYS };
const packets = [];
for (const [vfile, fams] of Object.entries(FAMILIES)) {
  const published = JSON.parse(readFileSync(join(ROOT, "interop", "ap2", vfile), "utf8"));
  for (const [fam, fx] of Object.entries(fams)) {
    const fixture = JSON.parse(readFileSync(join(FIX, fx), "utf8"));
    for (const [name, b] of Object.entries(fixture.bundles)) {
      const a = amepOf(analyseBundle(b, fixture.trust));
      const budget = (a.packets[0]?.mandates[0]?.claims?.limits ?? []).find(l => l.per_period);
      const state = budget ? { period_totals: { [`m-1|${budget.unit}|${budget.period}|0`]: "0.00" } } : {};
      const dir = `${fam}/${name}`;
      files[`${dir}/state-0.json`] = state;
      a.packets.forEach((pk, i) => {
        const p = published.families[fam].vectors[name].payments[i];
        files[`${dir}/payment-${i + 1}.json`] = pk;
        packets.push({ path: `${dir}/payment-${i + 1}.json`, sequence: `${fam}/${name}`, step: i + 1,
          ...(i === 0 ? { state_in: `${dir}/state-0.json` } : {}),
          acknowledged: { outcome: p.outcome, invariant: p.invariant, blame: p.blame, first_gap_need: p.gaps[0]?.need ?? null } });
      });
    }
  }
}
const li = process.argv.indexOf("--list");
if (li > 0) writeFileSync(process.argv[li + 1], JSON.stringify(packets, null, 1) + "\n");  // the registry entries, for whoever registers the set
let stale = false;
for (const [rel, obj] of Object.entries(files)) {
  const path = join(HERE, rel), text = JSON.stringify(obj, null, 1) + "\n";
  if (process.argv.includes("--check")) { if (!existsSync(path) || readFileSync(path, "utf8") !== text) { console.error(`stale: ${rel}`); stale = true; } }
  else { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); }
}
console.log(`${packets.length} payments in ${Object.keys(files).length} files${stale ? ", some stale" : ""}`);
if (stale) process.exit(1);
