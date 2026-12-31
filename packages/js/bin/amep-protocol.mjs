#!/usr/bin/env node
// amep-protocol command-line tool (JavaScript). Same commands and exit codes as the Python package:
//   amep-protocol verify PACKET --keys KEYS [--state FILE] [--state-out FILE] [--protected PATH ...] [--json]
//                          [--verdict-out FILE] [--svr-out FILE [--verifier-id URI]] [--sign-with KEY --sign-kid KID]
//   amep-protocol predict PACKET --invocation ID --effect BODY --keys KEYS [--decider KID] [--state FILE] [--json]
//   amep-protocol check-suite DIR
//   amep-protocol keygen --kid KID --roles issuer,approver --out PREFIX
//   amep-protocol sign OBJECT --key PEM --kid KID [--roles ROLES]
//   amep-protocol approval-digest BODY
//   amep-protocol version
// verify and predict exit 0 preserved, 1 violated, 2 unresolved, 3 usage or input error. predict judges one call before it
// runs, against the effect body it is expected to have (AuthZEN binding, section 1.1); its result is a prediction.
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { evaluate, evaluateText, evaluatePredicted, verdict, approvalDigest, canon, parseStrict } from "../src/core.mjs";
import { sigOk, Key, ROLES } from "../src/node.mjs";
import { VERSION, SPEC_VERSION } from "../src/index.mjs";
import { statement, signEnvelope, svrStatement } from "../src/verdict.mjs";

const EXIT = { preserved: 0, violated: 1, unresolved: 2 };
const load = p => parseStrict(readFileSync(p === "-" ? 0 : p, "utf8"));   // spec 12.1: strict number literals
// spec 15.2: outcome and deciding invariant, plus whatever else the vector's `expect` pins. `need` passes when one of the
// verdict's gaps has that need; the gap's ref and bounds are not compared.
const meets = (r, expect) => r.outcome === expect.outcome && r.invariant === expect.invariant &&
  ["within_window", "basis", "with_notice", "blame", "blame_ref", "gaps", "reliance"].every(m => !(m in expect) || canon(r[m] ?? null) === canon(expect[m])) &&
  (!("need" in expect) || (r.gaps ?? []).some(g => g.need === expect.need));
const roleList = s => (s || "").split(",").filter(Boolean);

function run(argv) {
  const [cmd, ...rest] = argv;
  const { values: o, positionals: pos } = parseArgs({ args: rest, allowPositionals: true, options: {
    keys: { type: "string" }, state: { type: "string" }, "state-out": { type: "string" },
    protected: { type: "string", multiple: true }, json: { type: "boolean" },
    kid: { type: "string" }, roles: { type: "string" }, out: { type: "string" }, key: { type: "string" },
    invocation: { type: "string" }, effect: { type: "string" }, decider: { type: "string" },
    "verdict-out": { type: "string" }, "sign-with": { type: "string" }, "sign-kid": { type: "string" }, "svr-out": { type: "string" }, "verifier-id": { type: "string" } } });
  switch (cmd) {
    case "verify": {
      if (!pos[0] || !o.keys) throw new Error("usage: amep-protocol verify PACKET --keys KEYS");
      const state = o.state ? load(o.state) : {};
      // the packet is parsed strictly inside evaluateText, so malformed text yields unresolved (I7) instead of an exception
      const bytes = readFileSync(pos[0] === "-" ? 0 : pos[0]), keySet = load(o.keys);
      const results = evaluateText(bytes.toString("utf8"), keySet, sigOk, o.protected || [], state);
      const v = verdict(results);
      if (o["state-out"]) writeFileSync(o["state-out"], JSON.stringify(state, null, 1));
      if (o["verdict-out"]) { // spec 10.8: an in-toto statement of this verdict, signed in a DSSE envelope with --sign-with
        let stmt = statement(bytes, keySet, results, { name: "@stafordtituss/amep", version: VERSION });
        if (o["sign-with"]) { const k = Key.fromPem(readFileSync(o["sign-with"]), o["sign-kid"] || "verifier", ["observer"]); stmt = signEnvelope(stmt, k.keyObject, k.kid); }
        writeFileSync(o["verdict-out"], JSON.stringify(stmt, null, 1));
      }
      if (o["svr-out"]) { // the same verdict as an in-toto Simple Verification Result, for policy engines that read SVRs
        let svr = svrStatement(bytes, keySet, results, o["verifier-id"] || `https://www.npmjs.com/package/@stafordtituss/amep/v/${VERSION}`);
        if (o["sign-with"]) { const k = Key.fromPem(readFileSync(o["sign-with"]), o["sign-kid"] || "verifier", ["observer"]); svr = signEnvelope(svr, k.keyObject, k.kid); }
        writeFileSync(o["svr-out"], JSON.stringify(svr, null, 1));
      }
      if (o.json) console.log(JSON.stringify({ verdict: v, results }, null, 1));
      else { for (const r of results) console.log(`${r.id}\t${r.outcome}\t${r.invariant}\t${r.reason}`); console.log(`verdict: ${v.outcome} ${v.invariant}`); }
      return EXIT[v.outcome];
    }
    case "predict": {   // AuthZEN binding, section 1.1: one call judged before it runs; the carried state is read, never written
      if (!pos[0] || !o.keys || !o.invocation || !o.effect) throw new Error("usage: amep-protocol predict PACKET --invocation ID --effect BODY --keys KEYS");
      const r = evaluatePredicted(load(pos[0]), o.invocation, load(o.effect), load(o.keys), sigOk,
        { decider: o.decider, extraProtected: o.protected || [], state: o.state ? load(o.state) : {} });
      if (o.json) console.log(JSON.stringify(Object.fromEntries(Object.entries(r).filter(([, v]) => v !== null && v !== undefined)), null, 1));
      else { console.log(`${r.id}\t${r.outcome}\t${r.invariant}\t${r.reason}`); console.log(`predicted: ${r.outcome} ${r.invariant} (skipped: ${r.skipped.join(", ")})`); }
      return EXIT[r.outcome];
    }
    case "check-suite": {
      const dir = pos[0]; const keys = load(join(dir, "keys.json")); let n = 0, ok = 0; const per = [], other = [];
      // positive/ and must-reject/ first, then every other subfolder (from-the-model/ in the delegation-continuity folder),
      // so that no folder of vectors is left out of the count without saying so
      const subs = readdirSync(dir).filter(s => !s.startsWith(".") && statSync(join(dir, s)).isDirectory()).sort();
      for (const sub of [...["positive", "must-reject"].filter(s => subs.includes(s)), ...subs.filter(s => s !== "positive" && s !== "must-reject")]) {
        let m = 0;
        for (const f of readdirSync(join(dir, sub)).filter(f => f.endsWith(".json")).sort()) {
          const v = load(join(dir, sub, f));
          // not a single-packet vector (vectors/sequences/, for one): listed, not counted
          if (!(v && typeof v === "object" && !Array.isArray(v) && ("packet" in v || "packet_text" in v))) { other.push(`${sub}/${f}`); continue; }
          n++; m++;
          if (!v.expect || typeof v.expect !== "object") { console.log(`FAIL ${sub}/${f}: no expect`); continue; }
          const st = v.state ? structuredClone(v.state) : {};
          const r = verdict(v.packet_text !== undefined ? evaluateText(v.packet_text, keys, sigOk, [], st) : evaluate(v.packet, keys, sigOk, [], st));
          if (meets(r, v.expect)) ok++; else console.log(`FAIL ${sub}/${f}: got ${r.outcome}/${r.invariant} (${r.reason})`);
        }
        if (m) per.push(`${sub} ${m}`);
      }
      console.log(`amep ${VERSION} agrees with expected outcomes on ${ok}/${n} vectors (${per.join(", ") || "none found"})`);
      if (other.length) console.log(`not read, not single-packet vectors: ${other.join(", ")}`);
      return ok === n && n ? 0 : 1;
    }
    case "keygen": {
      if (!o.kid || !o.roles || !o.out) throw new Error("usage: amep-protocol keygen --kid KID --roles ROLES --out PREFIX");
      const k = Key.generate(o.kid, roleList(o.roles)); k.save(`${o.out}.key.pem`);
      console.log(JSON.stringify({ [o.kid]: k.publicEntry() }, null, 1));
      console.error(`private key written to ${o.out}.key.pem (mode 0600); add the entry above to your key set`);
      return 0;
    }
    case "sign": {
      if (!pos[0] || !o.key || !o.kid) throw new Error("usage: amep-protocol sign OBJECT --key PEM --kid KID");
      const k = Key.fromPem(readFileSync(o.key, "utf8"), o.kid, roleList(o.roles).length ? roleList(o.roles) : ROLES);
      console.log(JSON.stringify(k.sign(load(pos[0])), null, 1));
      return 0;
    }
    case "approval-digest": console.log(approvalDigest(load(pos[0]))); return 0;
    case "version": console.log(`amep ${VERSION} (AMEP ${SPEC_VERSION})`); return 0;
    default: throw new Error("commands: verify, check-suite, keygen, sign, approval-digest, version");
  }
}

try { process.exitCode = run(process.argv.slice(2)); }
catch (e) { console.error(`amep-protocol: ${e.message}`); process.exitCode = 3; }
