// Mutation analysis of the AMEP conformance suites against the JavaScript evaluator (#4).
//
// Generates mutants of the JavaScript evaluation core (packages/js/src/core.mjs) and runs every conformance vector
// against each one, as paper/eval/mutation.py does for the Python core, with the same operators and the same two
// suites. A mutant is killed when at least one vector's verdict differs from the expected one, by the Node verifier's
// own test (verifier/typescript/amep_verifier.mjs): outcome, deciding invariant and, where a vector states it,
// within_window. Operators:
//
//   CHECK   delete one evaluation check (a check(...) call in evaluate, or a violated result it pushes)
//   RULE    delete one rejection rule of the claim algebra (a `return [false, ...]` in narrower, effectOk) and the
//           signer-role rule in verify
//   BOUND   flip one boundary comparison (< <-> <=, > <-> >=) in a time, ceiling, depth, budget or amount test
//   VERDICT fail-open (checks that yield `unresolved` let evaluation continue) and swapped verdict precedence
//
// Each mutant is imported from a data: URL in its own worker thread, so nothing is written to disk and a mutant that
// loops is stopped after a time limit (reported as killed, by timeout).
//
// Run from the repository root:  node paper/eval/mutation.mjs [--json out.json] [--check] [--list]
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { availableParallelism } from "node:os";
import { createPublicKey, verify as edVerify } from "node:crypto";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CORE = join(ROOT, "packages/js/src/core.mjs");
const SUITES = { core: join(ROOT, "vectors"), delegation: join(ROOT, "interop/w3c-agent-identity/delegation-continuity") };
const TIMEOUT_MS = 120_000;

// ---- running one core against the suites (in a worker) ----

function loadSuite(d) {
  const keys = JSON.parse(readFileSync(join(d, "keys.json"), "utf8"));
  const vectors = [];
  for (const sub of ["positive", "must-reject"])
    for (const f of readdirSync(join(d, sub)).filter(f => f.endsWith(".json")).sort())
      vectors.push([`${sub}/${f}`, JSON.parse(readFileSync(join(d, sub, f), "utf8"))]);
  return { keys, vectors };
}

function run(core, { keys, vectors }) {
  const sigOk = (obj, key) => {   // as in verifier/typescript/amep_verifier.mjs
    const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(key.x, "hex")]);
    const pub = createPublicKey({ key: der, format: "der", type: "spki" });
    return edVerify(null, Buffer.from(core.signingInput(obj), "utf8"), pub, Buffer.from(obj.proof.sig, "hex"));
  };
  const fails = [];
  for (const [f, d] of vectors) {
    let ok;
    try {
      const st = d.state ? structuredClone(d.state) : {};
      const r = core.verdict(d.packet_text !== undefined ? core.evaluateText(d.packet_text, keys, sigOk, [], st)
        : core.evaluate(d.packet, keys, sigOk, [], st));
      ok = r.outcome === d.expect.outcome && r.invariant === d.expect.invariant
        && (!("within_window" in d.expect) || JSON.stringify(r.within_window ?? null) === JSON.stringify(d.expect.within_window));
    } catch { ok = false; }   // a crash is a detected difference
    if (!ok) fails.push(f);
  }
  return fails;
}

if (!isMainThread) {
  let core = null;
  try { core = await import("data:text/javascript;base64," + Buffer.from(workerData.src, "utf8").toString("base64")); }
  catch (e) { parentPort.postMessage({ invalid: String(e.message || e) }); }
  if (core) {
    const suites = Object.fromEntries(Object.entries(SUITES).map(([k, d]) => [k, loadSuite(d)]));
    parentPort.postMessage({ kills: Object.fromEntries(Object.entries(suites).map(([k, s]) => [k, run(core, s)])) });
  }
}

function inWorker(src) {
  return new Promise(resolve => {
    const w = new Worker(fileURLToPath(import.meta.url), { workerData: { src } });
    const timer = setTimeout(() => { w.terminate(); resolve({ timeout: true }); }, TIMEOUT_MS);
    w.once("message", m => { clearTimeout(timer); w.terminate(); resolve(m); });
    w.once("error", e => { clearTimeout(timer); resolve({ error: String(e && e.message || e) }); });
  });
}

// ---- reading the source: which characters are code (not a string, template, comment or regex literal) ----

function codeMask(src) {
  const code = new Uint8Array(src.length);
  let i = 0, prev = "";   // prev: the last significant code character, to tell a regex literal from a division
  const skipString = q => { i++; while (i < src.length && src[i] !== q) i += src[i] === "\\" ? 2 : 1; i++; };
  while (i < src.length) {
    const c = src[i], n = src[i + 1];
    if (c === "/" && n === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (c === "/" && n === "*") { const e = src.indexOf("*/", i + 2); i = e < 0 ? src.length : e + 2; continue; }
    if (c === '"' || c === "'") { skipString(c); prev = c; continue; }
    if (c === "`") {   // a template literal, ${...} included, is not mutated
      i++; let depth = 0;
      while (i < src.length) {
        if (src[i] === "\\") { i += 2; continue; }
        if (depth === 0 && src[i] === "`") break;
        if (src[i] === "$" && src[i + 1] === "{") { depth++; i += 2; continue; }
        if (depth > 0 && (src[i] === '"' || src[i] === "'")) { skipString(src[i]); continue; }
        if (depth > 0 && src[i] === "{") depth++;
        if (depth > 0 && src[i] === "}") depth--;
        i++;
      }
      i++; prev = "`"; continue;
    }
    if (c === "/" && (prev === "" || "(,=:[!&|?{};".includes(prev) || /\breturn\s*$/.test(src.slice(Math.max(0, i - 12), i)))) {
      i++; let cls = false;   // a regex literal
      while (i < src.length && (cls || src[i] !== "/")) {
        if (src[i] === "\\") { i += 2; continue; }
        if (src[i] === "[") cls = true; else if (src[i] === "]") cls = false;
        i++;
      }
      i++; while (/[a-z]/.test(src[i] || "")) i++;
      prev = "/"; continue;
    }
    code[i] = 1;
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return code;
}

// ---- mutants ----

function mutants(src) {
  const code = codeMask(src);
  const lineStart = [0];
  for (let i = 0; i < src.length; i++) if (src[i] === "\n") lineStart.push(i + 1);
  const lineOf = pos => { let lo = 0, hi = lineStart.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (lineStart[m] <= pos) lo = m; else hi = m - 1; } return lo + 1; };
  const lines = src.split("\n");
  const close = (open, a, b) => { let d = 0; for (let i = open; i < src.length; i++) if (code[i]) { if (src[i] === a) d++; else if (src[i] === b && --d === 0) return i; } return -1; };
  // character range of a function: its declaration to the brace that closes its body
  const fn = re => { const m = re.exec(src); if (!m) throw new Error(`not found in core.mjs: ${re}`);
    const open = m[0].endsWith("{") ? m.index + m[0].length - 1 : src.indexOf("{", src.indexOf(")", m.index));
    return [m.index, close(open, "{", "}")]; };
  const R = { narrower: fn(/^function narrower\(/m), effectOk: fn(/^function effectOk\(/m), evaluate: fn(/^export function evaluate\(/m),
    verify: fn(/^ {2}const verify = o => \{/m) };
  const inFn = (pos, ...names) => names.some(n => R[n][0] <= pos && pos <= R[n][1]);
  const at = (pos, len, text) => src.slice(0, pos) + text + src.slice(pos + len);
  const label = ln => (/"(I\d+)"/.exec(lines[ln - 1] + (lines[ln] ?? "")) || [, "?"])[1];
  const out = [];
  const add = (op, pos, lab, mut) => out.push({ op, line: lineOf(pos), label: lab, src: lines[lineOf(pos) - 1].trim().slice(0, 110), mut });
  const codeMatches = re => [...src.matchAll(re)].filter(m => code[m.index]);
  // CHECK: one per check(...) call and per violated result pushed in the evaluation procedure
  for (const m of codeMatches(/(?<![\w.$])check\(/g))
    if (inFn(m.index, "evaluate")) add("CHECK", m.index, label(lineOf(m.index)), at(m.index, 6, "(() => {})("));
  for (const m of codeMatches(/out\.push\(result\(/g)) {
    const ln = lineOf(m.index);
    if (inFn(m.index, "evaluate") && /^out\.push\(result\([^)]*"violated"/.test((lines[ln - 1] + lines[ln]).slice(m.index - lineStart[ln - 1])))
      add("CHECK", m.index, label(ln), at(m.index, 9, "(() => {})("));
  }
  // RULE: rejection rules of the claim algebra and the signer-role rule
  for (const m of codeMatches(/return \[false,/g)) {
    if (!inFn(m.index, "narrower", "effectOk")) continue;
    const end = close(m.index + 7, "[", "]");
    add("RULE", m.index, inFn(m.index, "narrower") ? "I1 (attenuation)" : "I2/I5 (effect)", at(m.index, end + 1 - m.index, "void 0"));
  }
  for (const m of codeMatches(/return false/g)) {
    const ln = lineOf(m.index);
    if (inFn(m.index, "verify") && lines[ln - 1].includes("SIGNER_ROLES")) add("RULE", m.index, "I7 (signer role)", at(m.index, 12, "void 0"));
  }
  // BOUND: relational operators in time, ceiling, depth, budget, amount and revocation-window tests
  const flip = { "<": "<=", "<=": "<", ">": ">=", ">=": ">" };
  for (let ln = 1; ln <= lines.length; ln++) {
    const s = lineStart[ln - 1], e = s + lines[ln - 1].length;
    if (!inFn(s, "narrower", "effectOk", "evaluate") || !/toTime|CEILING\.indexOf|depth|budget|amountUnits|\brT\b/.test(lines[ln - 1])) continue;
    for (let i = s; i < e; i++) {
      if (!code[i] || (src[i] !== "<" && src[i] !== ">")) continue;
      if (src[i] === ">" && src[i - 1] === "=") continue;                       // =>
      if (src[i + 1] === src[i]) { i += src[i + 2] === src[i] ? 2 : 1; continue; }   // << >> >>>
      const tok = src[i + 1] === "=" ? src[i] + "=" : src[i];
      add("BOUND", i, `${tok}->${flip[tok]}`, at(i, tok.length, flip[tok]));
      i += tok.length - 1;
    }
  }
  // VERDICT: fail-open (a check whose outcome is `unresolved` lets evaluation continue, as a two-valued checker that
  // treats missing evidence as permission would) and swapped verdict precedence
  for (const m of codeMatches(/const check = \(cond, outcome, invariant, reason, tags\) => \{ if \(cond\)/g))
    add("VERDICT", m.index, "fail-open", at(m.index, m[0].length, m[0].replace("if (cond)", 'if (cond && outcome !== "unresolved")')));
  for (const m of codeMatches(/\["violated", "unresolved"\]/g))
    add("VERDICT", m.index, "precedence", at(m.index, m[0].length, '["unresolved", "violated"]'));
  return out;
}

// Mutants shown to be equivalent for schema-valid input, identified by the source text of the mutated line. As in
// mutation.py, equivalent means the same outcome and deciding invariant on every packet; the reason and named gap may
// differ.
const EQUIVALENT = new Set([
  // Depths are non-negative integers (schemas/v0.2/common.json), so a child of a depth-0 parent always fails the
  // strictly-decreasing rule that follows (or the missing-depth rule before it); deleting this rule changes no verdict.
  'if (p.depth === 0) return [false, "parent may not be delegated (depth 0)"];',
  // With no grant matching the action, the resource rule two lines down (or the deny rule between) rejects too, and
  // every caller maps all three reasons to the same invariant (I2).
  'if (!act.length) return [false, "action outside claims"];',
  // Without this check the next statement reads v.unit of a non-object value, or passes undefined to amountUnits, and
  // throws at the same point; evaluate() turns that into the same unresolved (I7). Kept for the gap it names (value).
  'check(!v || typeof v !== "object" || Array.isArray(v), "unresolved", "I7", "value must be an object"',
  // Capped approvals: without this check the next statement reads x.value.unit of the missing value and throws a
  // TypeError at the same point, which evaluate() turns into the same unresolved (I7). Kept for the gap it names.
  'check(!("value" in x), "unresolved", "I7", "the approval names a maximum',
  // Not listed, though mutation.py lists their Python twins: `check(v === undefined, ...)` and the unknown-hold check
  // `check(unknown.length > 0, ...)` in the quantity limits. Both run inside defer(), which keeps a Stop so that a
  // violation found by another limit or effect still wins (spec 7.6), but rethrows the TypeError or Malformed that
  // deleting either check produces. A call with a second, over-limit payment then ends unresolved (I7) instead of
  // violated (I2), in both verifiers, so a vector can kill each one.
]);

async function main() {
  const src = readFileSync(CORE, "utf8");
  if (process.argv.includes("--list")) {   // list the mutants without running them
    for (const r of mutants(src)) console.log(`${r.op.padEnd(7)} line ${String(r.line).padStart(4)} [${r.label}]  ${r.src}`);
    return 0;
  }
  const base = await inWorker(src);
  if (!base.kills) throw new Error(`unmutated core did not run: ${JSON.stringify(base)}`);
  for (const [k, f] of Object.entries(base.kills)) if (f.length) throw new Error(`unmutated core fails suite ${k}: ${f.join(", ")}`);
  const nVec = Object.fromEntries(Object.entries(SUITES).map(([k, d]) => [k, loadSuite(d).vectors.length]));
  const ms = mutants(src);
  const results = new Array(ms.length);
  let next = 0;
  const pool = Array.from({ length: Math.max(1, Math.min(4, availableParallelism() - 1)) }, async () => {
    while (next < ms.length) {
      const n = next++, { mut, ...m } = ms[n];
      const r = await inWorker(mut);
      if (r.invalid || r.error) { console.error(`skip invalid mutant at line ${m.line}: ${r.invalid || r.error}`); continue; }
      const timeout = !!r.timeout;
      results[n] = { ...m, killed_by_core: timeout ? ["(timeout)"] : r.kills.core, killed_by_delegation: timeout ? [] : r.kills.delegation, ...(timeout ? { timeout } : {}) };
    }
  });
  await Promise.all(pool);
  const done = results.filter(Boolean);
  const by = {};
  for (const r of done) {
    const b = by[r.op] ??= { n: 0, core: 0, deleg: 0, either: 0 };
    b.n++; b.core += r.killed_by_core.length > 0; b.deleg += r.killed_by_delegation.length > 0;
    b.either += r.killed_by_core.length > 0 || r.killed_by_delegation.length > 0;
  }
  const tot = Object.fromEntries(["n", "core", "deleg", "either"].map(k => [k, Object.values(by).reduce((s, b) => s + b[k], 0)]));
  const hc = `killed(core ${nVec.core})`, hd = `killed(deleg ${nVec.delegation})`;
  console.log(`${"operator".padEnd(8)} ${"mutants".padStart(7)} ${hc.padStart(16)} ${hd.padStart(17)} ${"killed(either)".padStart(15)}`);
  for (const [op, b] of [...Object.entries(by), ["total", tot]])
    console.log(`${op.padEnd(8)} ${String(b.n).padStart(7)} ${String(b.core).padStart(16)} ${String(b.deleg).padStart(17)} ${String(b.either).padStart(15)}`);
  const alive = done.filter(r => !r.killed_by_core.length && !r.killed_by_delegation.length);
  console.log("\nsurvivors (no vector in either suite detects them):");
  for (const r of alive) console.log(`  ${r.op.padEnd(7)} line ${String(r.line).padStart(4)} [${r.label}]  ${r.src}`);
  const timeouts = done.filter(r => r.timeout);
  if (timeouts.length) console.log(`\n${timeouts.length} mutant(s) ran past ${TIMEOUT_MS / 1000}s and count as killed: lines ${timeouts.map(r => r.line).join(", ")}`);
  const json = process.argv.indexOf("--json");
  if (json > 0) writeFileSync(process.argv[json + 1], JSON.stringify({ by_operator: by, total: tot, mutants: done }, null, 1) + "\n");
  const survivors = alive.filter(r => ![...EQUIVALENT].some(e => r.src.includes(e)));
  if (process.argv.includes("--check") && survivors.length) {
    console.error(`\n${survivors.length} surviving mutant(s) are not known to be equivalent: add a vector that kills each one, `
      + "or document why it is equivalent in EQUIVALENT.");
    return 1;
  }
  return 0;
}

if (isMainThread) process.exitCode = await main();
