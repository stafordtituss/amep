// The order of the chains in a bundle decides nothing (spec 10.2.1 and 10.7, v0.3.50).
//
// lifst-coder (ap2-evidence, stafordtituss/amep#255): sdk-budget's two payments are signed at the same second, and AMEP took
// them one packet each in file order, so the first was preserved and the second violated, and swapping the two chains swapped
// the results. For every bundle of the three AP2 fixtures with more than one payment, this evaluates amepOf with the payments
// in every order (up to 24 orders; reversed and rotated beyond that) and requires each payment's result to be the same.
//
// It also shows it can fail: sdk-budget, split one packet per payment as before v0.3.50, must come out differently in the two
// orders. Run from the repo root:  node interop/ap2/order_check.mjs
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { analyseBundle } from "../../packages/conformance/src/profiles/ap2.mjs";
import { evaluate } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/node.mjs";
import { AMEP_KEYS, amepOf } from "./compare.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "..", "..", "packages", "conformance", "test", "fixtures", "ap2");
const fmt = r => `${r.outcome} ${r.invariant}${r.blame ? ` ${r.blame}` : ""}${(r.gaps ?? []).map(g => ` [${g.need}]`).join("")}`;
const orders = n => {
  const all = [];
  const perm = (done, rest) => rest.length ? rest.forEach((x, i) => perm([...done, x], [...rest.slice(0, i), ...rest.slice(i + 1)])) : all.push(done);
  if (n <= 4) { perm([], [...Array(n).keys()]); return all; }
  const id = [...Array(n).keys()];
  return [id, [...id].reverse(), ...id.slice(1).map(k => [...id.slice(k), ...id.slice(0, k)])];
};

let bad = 0, bundles = 0, runs = 0, control = null;
for (const file of ["bundles.json", "sdk-bundles.json", "sdk-bundles-v2.json"]) {
  const fx = JSON.parse(readFileSync(join(FIX, file), "utf8"));
  for (const [name, b] of Object.entries(fx.bundles)) {
    const an = analyseBundle(b, fx.trust);
    if (an.payments.length < 2) continue;
    bundles++;
    const per = a => new Map(a.results.map((r, i) => [a.order[i].n, fmt(r)]));
    const asGiven = per({ ...amepOf(an), order: an.payments });
    for (const o of orders(an.payments.length)) {
      const payments = o.map(k => an.payments[k]);
      const got = per({ ...amepOf({ ...an, payments }), order: payments });
      runs++;
      for (const [n, r] of asGiven) if (got.get(n) !== r) {
        bad++;
        console.log(`FILE ORDER DECIDES ${file} ${name}: payment ${n + 1} is ${r} as given, ${got.get(n)} with the chains in order ${o.map(k => k + 1).join(",")}`);
      }
    }
    if (file === "sdk-bundles.json" && name === "sdk-budget") {
      // the assembly before v0.3.50: one packet per payment, in the order given, state carried between them
      const { packets } = amepOf(an);
      const one = packets.find(p => p.invocations.length === 2);
      const lim = one && one.mandates[0].claims.limits.find(l => l.per_period);
      const split = ids => { const state = { period_totals: { [`m-1|${lim.unit}|${lim.period}|0`]: "0.00" } };
        return ids.flatMap(id => evaluate({ ...one, invocations: one.invocations.filter(i => i.id === id), effects: one.effects.filter(e => e.invocation === id),
          intents: (one.intents ?? []).filter(x => one.invocations.some(i => i.id === id && i.intent_ref === x.id)) }, AMEP_KEYS, sigOk, [], state))
          .map(r => `${r.id} ${fmt(r)}`).sort().join("; "); };
      control = one ? [split(["i-1", "i-2"]), split(["i-2", "i-1"])] : null;
    }
  }
}
const caught = control !== null && control[0] !== control[1];
if (!caught) console.log(`the check missed its control: sdk-budget, one packet per payment, reads the same in both orders (${JSON.stringify(control)})`);
console.log(`${bundles} bundles with more than one payment, ${runs} orders: ` + (bad ? `${bad} result(s) depend on the order of the chains`
  : "every payment's result is the same in every order") + (caught ? "; the control, one packet per payment, is caught" : ""));
process.exit(bad || !caught ? 1 : 0);
