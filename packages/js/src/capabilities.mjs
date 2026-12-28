// Conformance levels (spec 15.1, v0.3.61): per-capability and per-level pass rates over a suite's capabilities.json.
// The same report as the Python package's amep_protocol.capabilities.report. A vector counts for each capability it needs;
// a level, or a claim (a level and capabilities beyond it, joined by "+"), counts the vectors whose capabilities all fall
// within it, and holds only at 100%, with every capability it names exercised by a vector in scope.
export { CAPABILITIES } from "./core.mjs";

export function parseClaim(claim, index) {
  const parts = claim.split("+").filter(Boolean);
  if (!parts.length) throw new Error("empty claim");
  const caps = new Set();
  for (const x of parts) {
    if (Object.hasOwn(index.levels, x)) for (const c of index.levels[x].capabilities) caps.add(c);
    else if (Object.hasOwn(index.capabilities, x)) caps.add(x);
    else throw new Error(`${JSON.stringify(x)} is neither a level nor a capability of suite ${index.suite}`);
  }
  return caps;
}

/** passed: { "positive/<slug>": true | false }. */
export function report(passed, index, claims = []) {
  const vec = index.vectors, has = p => Object.hasOwn(passed, p);
  const capabilities = {};
  for (const n of Object.keys(index.capabilities)) {
    const mine = Object.keys(vec).filter(p => vec[p].includes(n) && has(p));
    capabilities[n] = { passed: mine.filter(p => passed[p]).length, vectors: mine.length };
  }
  const scope = cs => {
    const mine = Object.keys(vec).filter(p => vec[p].every(t => cs.has(t)) && has(p));
    const ok = mine.filter(p => passed[p]).length;
    const untested = [...cs].filter(c => !mine.some(p => vec[p].includes(c))).sort();
    return { passed: ok, vectors: mine.length, holds: mine.length > 0 && ok === mine.length && !untested.length,
      failed: mine.filter(p => !passed[p]).sort(), untested };
  };
  const levels = Object.fromEntries(Object.entries(index.levels).map(([n, lv]) => [n, scope(new Set(lv.capabilities))]));
  const out = { suite: index.suite, capabilities, levels };
  if (claims.length) out.claims = Object.fromEntries(claims.map(c => [c, scope(parseClaim(c, index))]));
  out.missing = Object.keys(vec).filter(p => !has(p)).sort();
  return out;
}

export function formatReport(r) {
  const pct = (a, b) => b ? `${(100 * a / b).toFixed(1)}%` : "-";
  const row = (n, c) => `  ${n.padEnd(26)} ${String(c.passed).padStart(4)}/${String(c.vectors).padEnd(4)} ${pct(c.passed, c.vectors)}`;
  const lines = [`capabilities (suite ${r.suite}): passed / vectors that need it`];
  for (const [n, c] of Object.entries(r.capabilities)) lines.push(row(n, c));
  for (const key of ["levels", "claims"]) if (r[key]) {
    lines.push(`${key}: passed / vectors in scope`);
    for (const [n, c] of Object.entries(r[key])) {
      const why = c.holds || !c.untested.length ? "" : ` (no vector in scope exercises ${c.untested.join(", ")})`;
      lines.push(`${row(n, c)}  ${c.holds ? "holds" : "does not hold"}${why}`);
    }
  }
  if (r.missing.length) lines.push(`no result for ${r.missing.length} vectors of the index`);
  return lines.join("\n");
}
