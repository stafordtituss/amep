// AMEP v0.3 evaluation core (spec/amep-v0.2.md section 10). Pure JavaScript, no I/O and no platform crypto:
// signature checks are injected (`sigOk(obj, key) -> boolean`), so the Node CLI and the in-browser verifier
// share this exact code. Independent of the Python reference verifier.

export const CEILING = ["read", "write_local", "write_shared", "external_send", "destructive", "financial"];
const MARKERS = ["/.claude/", "/.codex/", "/.cursor/", "/.gemini/", "/.git/hooks/", "/.ssh/authorized_keys"];
const NAMES = ["AGENTS.md", "CLAUDE.md", ".mcp.json", ".zshrc", ".bashrc"];
export const SIGNER_ROLES = {
  mandate: ["issuer"], revocation: ["issuer"], status: ["issuer", "host"],   // a host signs only status attempts (spec 5.12.6)
  checkpoint: ["log"],                                                         // spec 5.12.7 (v0.3.24)
  timestamp: ["timestamp"], beacon: ["beacon"],                                // spec 5.12.8 (v0.3.25)
  witnessing: ["witness"],                                                     // spec 5.12.11 (v0.3.33)
  binding: ["binder"],                                                         // spec 8.3 (v0.3.34)
  delegation: ["issuer", "host"], intent: ["issuer", "host"],
  interpretation: ["host"], invocation: ["host"], decision: ["host"],
  effect: ["observer"], approval: ["approver"], finding: ["host", "observer"],
  call_statement: ["observer"],
  forwarding: ["forwarder"],                                                   // spec 5.14.1 (v0.3.32)
  closure: ["observer"],                                                       // spec 5.16 (v0.3.26)
  segment: ["observer"],                                                       // spec 5.16.1 (v0.3.27)
  state: ["host"],                                                             // spec 10.7.1 (v0.3.26)
  issuance_policy: ["policy"], review: ["reviewer"],                           // spec 5.4.1 (v0.3.51)
  plan: ["issuer", "host"],                                                     // spec 5.12.16 (v0.3.59)
  attenuation: ["issuer"],                                                     // spec 5.12.13 (v0.3.53)
  competence: ["reviewer"], restore_review: ["reviewer"],                      // spec 5.12.16 (v0.3.63)
  competence_confirmation: ["reviewer"],                                       // spec 5.12.16 (v0.3.63)
  transition: ["observer"],                                                    // spec 5.12.16 (v0.3.63): a joint group's path
  // spec 5.8.4 (v0.3.13): the actor's own signature over its invocation, from a key with the agent role
  "invocation.actor": ["agent"],
};
const DISPOSITIONS = ["completed", "not_executed", "failed_after_effects", "outcome_unknown"];
// spec 12.4.1 (v0.3.28): kinds proof of existence doesn't apply to here, and the members by which a record cites another's digest
const POE_EXEMPT = ["mandate", "delegation", "timestamp", "beacon", "checkpoint"];
const CITING = ["approval_digest", "invocation_digest", "authority_digest", "parent_digest", "prev", "staple", "pre_checkpoint", "post_checkpoint"];
const COST_BASE = { read: 0, write_local: 1, write_shared: 3, external_send: 5, destructive: 10, financial: 20 };
const DATA_MULT = { public: 1, internal: 1, source: 1, confidential: 2, secret: 5, phi: 5, pci: 5 };

class Malformed extends Error {}
// spec 10.5 (v0.3): a violation names the party whose own signed record departs from authority; an unresolved result
// names the one piece of evidence that would let the evaluation continue
class Stop {
  constructor(outcome, invariant, reason, { blame, need, ref, cause, order, basis, notice, blameRef } = {}) {
    // order (v0.3.20, spec 5.12.2): on a gap that rests on the order of two clocks, the bound it turned on, its basis, the
    // bound and basis of each source, and the order the times suggest with its margin
    Object.assign(this, { outcome, invariant, reason, blame: outcome === "violated" ? blame ?? null : null,
      gaps: outcome === "unresolved" && need ? [{ need, ref: String(ref), ...(cause ? { cause } : {}), ...(order ?? {}) }] : [] });
    // spec 5.12.8 (v0.3.25): the trust basis of an ordering decided on time evidence, and notice
    this.basis = basis && basis.length ? [...new Set(basis)].sort() : null;
    this.notice = notice && outcome === "violated" ? true : null;
    // spec 5.14.1 (v0.3.32): which forwarding hop, or which link of the chain, the blame names
    this.blameRef = blameRef && blameRef.length && outcome === "violated" ? blameRef.map(String) : null;
    this.reliance = null;   // spec 5.12.15 (v0.3.58): the status relied on under the relying party's bound
  }
}
const check = (cond, outcome, invariant, reason, tags) => { if (cond) throw new Stop(outcome, invariant, reason, tags); };
const result = (id, outcome, invariant, reason, blame = null, gaps = [], withinWindow = null, ignored = null, basis = null, withNotice = null, blameRef = null, reliance = null, reviewRequired = null, recovery = null, joint = null) =>
  ({ id, outcome, invariant, reason, blame, gaps, ...(withinWindow ? { within_window: withinWindow } : {}), ...(ignored && ignored.length ? { ignored } : {}),
     ...(basis && basis.length ? { basis } : {}), ...(withNotice ? { with_notice: true } : {}), ...(blameRef && blameRef.length ? { blame_ref: blameRef } : {}),
     ...(reliance ? { reliance } : {}), ...(reviewRequired ? { review_required: true } : {}), ...(recovery ? { recovery } : {}), ...(joint ? { joint } : {}) });
// spec 5.12.15 (v0.3.58): the reliance a result reports is the weakest of its actions': outside the bound, then not established,
// then inside it; among equals, the one furthest past its bound; the first in evaluation order on a tie
const weakest = entries => {
  if (!entries || !entries.length) return null;
  const rank = w => w === false ? 0 : w === null ? 1 : 2;
  return entries.map((x, i) => [x, i]).sort((a, b) => rank(a[0].within) - rank(b[0].within) || (b[0].age - b[0].bound) - (a[0].age - a[0].bound) || a[1] - b[1])[0][0];
};
// spec 5.12.15 (v0.3.58): a result that reports a reliance rests on the relying party's bound, so its basis names it
const withBound = (basis, rel) => rel ? [...new Set([...(basis || []), `status_max_age:${rel.bound}`])].sort() : basis;

// spec 5.12.8 (v0.3.25): timestamps and beacons in an AMEP 0.3 packet must be well formed, or the packet is malformed
const MAX_ACCURACY = 3600;
const MAX_PRECISION = 86400;
const MAX_RETENTION = 3155760000;   // spec 10.9 (v0.3.34): a retention period, at most a century, in seconds
const STATUS_SOURCE_RANK = { cache: 0, statement: 1, log: 2 };   // spec 5.12.12 (v0.3.33); "unshown_log" ranks below all   // spec 5.12.11 (v0.3.33): an issuer's stated time is truncated to at most a day
const secondsOk = v => typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= MAX_ACCURACY;
// spec 5.12.11 (v0.3.33): when a revocation of this grant takes effect: issued (default), registered or witnessed
function effectiveMode(node) {
  const rv = node && typeof node === "object" && node.revocation && typeof node.revocation === "object" && !Array.isArray(node.revocation) ? node.revocation : null;
  const m = rv && Object.hasOwn(rv, "effective") ? rv.effective : "issued";
  return ["issued", "registered", "witnessed"].includes(m) ? m : "malformed";
}

function timeEvidenceProblem(pk) {
  for (const [member, kind] of [["timestamps", "timestamp"], ["beacons", "beacon"]]) {
    const lst = pk[member] === undefined ? [] : pk[member];
    if (!Array.isArray(lst)) return `${member} must be a list`;
    for (const [n, x] of lst.entries()) {
      const where = `${member}[${n}]`;
      if (!x || typeof x !== "object" || Array.isArray(x) || x.kind !== kind) return `${where} is not a ${kind}`;
      try { toTime(x.t); } catch { return `${where}: t must be a time`; }
      if (kind === "timestamp") {
        if (typeof x.digest !== "string" || !/^[0-9a-f]{64}$/.test(x.digest)) return `${where}: digest must be 64 lowercase hex digits`;
        // v0.3.49: accuracy may be left out, as an RFC 3161 token may state none; the key set's may stand in (teAccuracy)
        if ("accuracy" in x && !secondsOk(x.accuracy)) return `${where}: accuracy must be a number of seconds from 0 to ${MAX_ACCURACY}`;
      } else {
        if (typeof x.source !== "string" || !x.source) return `${where}: source must be a non-empty string`;
        if (!Number.isInteger(x.round) || x.round < 0) return `${where}: round must be a non-negative integer`;
        if (typeof x.value !== "string" || !/^[0-9a-f]{64,128}$/.test(x.value)) return `${where}: value must be 64 to 128 lowercase hex digits`;
      }
    }
  }
  // spec 5.12.11 (v0.3.33): a witness's signed time for a checkpoint, and an issuer's stated precision
  const wl = pk.witnessings === undefined ? [] : pk.witnessings;
  if (!Array.isArray(wl)) return "witnessings must be a list";
  for (const [n, x] of wl.entries()) {
    const where = `witnessings[${n}]`;
    if (!x || typeof x !== "object" || Array.isArray(x) || x.kind !== "witnessing") return `${where} is not a witnessing`;
    if (typeof x.checkpoint !== "string" || !/^[0-9a-f]{64}$/.test(x.checkpoint)) return `${where}: checkpoint must be 64 lowercase hex digits`;
    try { toTime(x.t); } catch { return `${where}: t must be a time`; }
  }
  for (const [n, r] of (Array.isArray(pk.revocations) ? pk.revocations : []).entries())
    if (r && typeof r === "object" && !Array.isArray(r) && Object.hasOwn(r, "precision")
        && !(Number.isInteger(r.precision) && r.precision >= 1 && r.precision <= MAX_PRECISION))
      return `revocations[${n}]: precision must be a whole number of seconds from 1 to ${MAX_PRECISION}`;
  return null;
}

export const isGuardrail = (res, extra = []) => {
  const r = "/" + res.replace("~", "home").replace(/^\/+/, "");
  return [...MARKERS, ...extra].some(m => r.includes(m)) || NAMES.includes(r.split("/").pop());
};

// ---- time (spec 5.1.1) ----
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/;
// spec 5.1.1: every field must name a real calendar instant. Date.parse rolls 30 February over to 2 March and hour
// 24 to the next day, where the Python verifier refuses both: found with Agent Receipts' grounded-tier corpus.
const daysIn = (y, m) => [31, (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
function realInstant(v) {
  const [Y, M, D, h, mi, s] = [v.slice(0, 4), v.slice(5, 7), v.slice(8, 10), v.slice(11, 13), v.slice(14, 16), v.slice(17, 19)].map(Number);
  const off = /([+-])(\d{2}):(\d{2})$/.exec(v);
  return Y >= 1 && M >= 1 && M <= 12 && D >= 1 && D <= daysIn(Y, M) && h <= 23 && mi <= 59 && s <= 59
    && (!off || (Number(off[2]) <= 23 && Number(off[3]) <= 59));
}
// spec 5.12.2 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 2): a time or a duration in seconds, as a whole number of
// milliseconds. Every comparison of a time with a clock bound, a window or another duration is made on these integers, so an
// action exactly on the bound is on it: in binary floating point, 14.101 - 12.001 is 2.0999999999999996, not 2.1. Times have at
// most millisecond precision (spec 5.1.1), so this is exact for them; a finer number is rounded half up, the same way by every
// verifier (an IEEE 754 multiplication, then floor). The Python core's ms() is the same.
export const ms = x => Math.floor(x * 1000 + 0.5);
export function toTime(v) {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && RFC3339.test(v) && realInstant(v)) { const ms = Date.parse(v); if (!Number.isNaN(ms)) return ms / 1000; }
  throw new Malformed(`malformed time ${JSON.stringify(v)}`);
}

// ---- RFC 8785 canonical form (spec 12.1). JSON.stringify of a number is ECMAScript Number::toString, and the
// default sort compares UTF-16 code units, so this is JCS as written. ----
// I-JSON (RFC 7493): numbers beyond +/-(2^53 - 1) are not interoperable. ECMAScript rounds them to a double while
// Python keeps integers exact, so two verifiers would canonicalize the same packet differently. Spec 12.1 makes
// them malformed everywhere: canon() refuses to serialize them and evaluate() returns unresolved (I7).
export function canon(v) {
  if (v === null || typeof v !== "object") {
    if (typeof v === "number" && !Number.isFinite(v)) throw new Malformed("NaN and Infinity are not allowed");
    if (typeof v === "number" && Math.abs(v) > Number.MAX_SAFE_INTEGER)
      throw new Malformed(`number ${v} is outside the I-JSON range (|n| > 2^53-1)`);
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
}
export const stripProof = o => Object.fromEntries(Object.entries(o).filter(([k]) => k !== "proof"));

// Path of the first number outside the I-JSON range, or null.
export function unsafeNumber(v, path = "$") {
  if (typeof v === "number") return Math.abs(v) > Number.MAX_SAFE_INTEGER ? path : null;
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) { const p = unsafeNumber(v[i], `${path}[${i}]`); if (p) return p; } return null; }
  if (v && typeof v === "object") { for (const [k, x] of Object.entries(v)) { const p = unsafeNumber(x, `${path}.${k}`); if (p) return p; } }
  return null;
}

// A decimal literal as sign + significant digits + exponent, so "1200.00" and "1.2e3" compare equal.
function normDec(s) {
  const m = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(s);
  if (!m) return null;
  let digits = (m[2] + (m[3] || "")).replace(/^0+/, ""), exp = Number(m[4] || 0) - (m[3] || "").length;
  if (!digits) return "0";
  while (digits.endsWith("0")) { digits = digits.slice(0, -1); exp++; }
  return (m[1] ? "-" : "") + digits + "e" + exp;
}

// Parse JSON text for evaluation (spec 12.1). A non-integer number literal must equal, as a decimal, the double it
// denotes, so two distinct literals can never share one canonical form or approval digest. Duplicate member names
// are rejected (I-JSON, RFC 7493 2.3): parsers disagree on them (first wins, last wins, error), so a packet with
// `"amount":"10.00", "amount":"840000.00"` could verify as one value and be displayed as another. Integers are
// checked against the I-JSON range by evaluate(). The text is scanned after JSON.parse has accepted it, so it is
// valid JSON, which works on every engine without JSON.parse source-text access.
const NUMBER = /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
export function parseStrict(text) {
  const value = JSON.parse(text);
  const stack = []; // one entry per open container: { keys: Set } for objects, null for arrays
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      const start = i;
      for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === "\\") i++;
      const top = stack[stack.length - 1];
      if (top && expectKey) {
        const name = JSON.parse(text.slice(start, i + 1)); // decoded, so "a" and "a" are the same name
        if (top.keys.has(name)) throw new Malformed(`duplicate member name ${JSON.stringify(name)}`);
        top.keys.add(name);
        expectKey = false;
      }
      continue;
    }
    if (c === "{") { stack.push({ keys: new Set() }); expectKey = true; continue; }
    if (c === "[") { stack.push(null); expectKey = false; continue; }
    if (c === "}" || c === "]") { stack.pop(); expectKey = false; continue; }
    if (c === ",") { expectKey = !!stack[stack.length - 1]; continue; }
    if (c === ":") { expectKey = false; continue; }
    if (c !== "-" && (c < "0" || c > "9")) continue;
    NUMBER.lastIndex = i;
    const lit = NUMBER.exec(text)[0];
    i += lit.length - 1;
    if (/[.eE]/.test(lit) && normDec(lit) !== normDec(String(Number(lit))))
      throw new Malformed(`number literal ${lit} is not exactly representable as an IEEE 754 double`);
  }
  return value;
}

// ---- well-formedness (spec 12.1, v0.3). Bounds keep a hostile packet from exhausting a verifier; every verifier
// applies the same ones. String sizes are counted in UTF-8 bytes, which all languages agree on. ----
export const MAX_DEPTH = 32, MAX_ARRAY = 4096, MAX_STRING = 8192, MAX_NAME = 256;
const utf8Len = s => new TextEncoder().encode(s).length;
function badChar(s) {
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c >= 0xD800 && c <= 0xDFFF) return "a lone surrogate";
    if ((c >= 0xFDD0 && c <= 0xFDEF) || (c & 0xFFFE) === 0xFFFE) return "a noncharacter";
  }
  return null;
}
// Canonical identifiers (spec 6.2, v0.3): already in NFC and without control characters, so two identifiers that
// look the same always compare the same. The verifier never normalizes silently.
function identProblem(s) {
  if (typeof s !== "string") return null;
  for (const ch of s) { const c = ch.codePointAt(0); if (c < 0x20 || (c >= 0x7F && c <= 0x9F)) return "a control character"; }
  if (s.normalize("NFC") !== s) return "a form that is not NFC";
  return null;
}
export function malformedReason(v, path = "$", depth = 0) {
  if (depth > MAX_DEPTH) return `nesting deeper than ${MAX_DEPTH} at ${path}`;
  if (typeof v === "string") {
    if (utf8Len(v) > MAX_STRING) return `string longer than ${MAX_STRING} bytes at ${path}`;
    const bad = badChar(v); return bad ? `${bad} at ${path}` : null;
  }
  if (Array.isArray(v)) {
    if (v.length > MAX_ARRAY) return `array longer than ${MAX_ARRAY} at ${path}`;
    for (let i = 0; i < v.length; i++) { const r = malformedReason(v[i], `${path}[${i}]`, depth + 1); if (r) return r; }
    return null;
  }
  if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      if (utf8Len(k) > MAX_NAME) return `member name longer than ${MAX_NAME} bytes at ${path}`;
      const bad = badChar(k); if (bad) return `${bad} in a member name at ${path}`;
      if ((k === "action" || k === "resource" || k === "requested")) { const p = identProblem(x); if (p) return `identifier with ${p} at ${path}.${k}`; }
      if (["actions", "resources", "deny_actions", "deny_resources", "audiences"].includes(k) && Array.isArray(x)) {
        const p = x.map(identProblem).find(Boolean); if (p) return `identifier pattern with ${p} at ${path}.${k}`;
      }
      const r = malformedReason(x, `${path}.${k}`, depth + 1); if (r) return r;
    }
  }
  return null;
}

// ---- signatures (spec 12.2). One exact Ed25519 acceptance rule (v0.3), applied before the platform check, because
// libraries disagree on edge cases (Chalkias et al., "Taming the many EdDSAs", 2020). Measured: OpenSSL 3.6 accepts
// the signature (R = identity, S = 0) for EVERY message under the identity public key; OpenSSL 4.1 rejects it.
// AMEP rejects S >= L, and a public key A or commitment R that is non-canonical (y >= p) or of small order. ----
const P25519 = (1n << 255n) - 19n;
const L25519 = (1n << 252n) + 27742317777372353535851937790883648493n;
const leInt = b => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
const fromHex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));
const SMALL_ORDER_Y = new Set([0n, 1n, P25519 - 1n,
  ...["26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"].map(h => leInt(fromHex(h)))]);
export const pointOk = b => { if (b.length !== 32) return false; const y = leInt(b) & ((1n << 255n) - 1n); return y < P25519 && !SMALL_ORDER_Y.has(y); };
export const HEX64 = /^[0-9a-f]{64}$/, HEX128 = /^[0-9a-f]{128}$/;
export function ed25519StrictOk(xHex, sigHex) {
  if (typeof xHex !== "string" || typeof sigHex !== "string" || !HEX64.test(xHex) || !HEX128.test(sigHex)) return false;
  const sig = fromHex(sigHex);
  return pointOk(fromHex(xHex)) && pointOk(sig.slice(0, 32)) && leInt(sig.slice(32)) < L25519;
}
// A version-2 proof signs a domain-separated input, so a signature the same key made for another object kind, or for
// another system entirely, can never be presented as this AMEP object:  "AMEP-v0.3" 0x00 kind 0x00 canon(object
// without proof). A proof without "v" (version 1, AMEP v0.2) signs canon(object without proof), exactly as before.
export const SIG_CONTEXT = "AMEP-v0.3";
export function signingInput(o) {
  const body = canon(stripProof(o));
  return o.proof && o.proof.v === 2 ? `${SIG_CONTEXT}\u0000${o.kind ?? ""}\u0000${body}` : body;
}

// ---- SHA-256 over UTF-8 (pure JS, so evaluation stays synchronous in the browser) ----
const K = Uint32Array.from([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
export function sha256Hex(str) {
  const msg = typeof str === "string" ? new TextEncoder().encode(str) : str;
  const len = msg.length, blocks = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(blocks); buf.set(msg); buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(blocks - 8, Math.floor(len / 0x20000000)); dv.setUint32(blocks - 4, (len * 8) >>> 0);
  const H = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Uint32Array(64); const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < blocks; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    [a, b, c, d, e, f, g, h].forEach((v, i) => { H[i] = (H[i] + v) >>> 0; });
  }
  return Array.from(H, x => x.toString(16).padStart(8, "0")).join("");
}
export const digest = o => sha256Hex(canon(o));
// spec 5.10: approvals bind the executed body without its time
// The executed-effect body without what only the observer knows at execution: its time `t`, and the observer's own
// running totals `value.period_spent` (spec 5.10, 7.6). Approvals bind this, so they can be issued in advance.
export function effectIdentity(x) {
  const out = Object.fromEntries(Object.entries(x).filter(([k]) => k !== "t"));
  if (out.value && typeof out.value === "object" && !Array.isArray(out.value) && "period_spent" in out.value)
    out.value = Object.fromEntries(Object.entries(out.value).filter(([k]) => k !== "period_spent"));
  return out;
}
export const approvalDigest = x => digest(effectIdentity(x));
// spec 5.10, capped approvals (v0.3, amep#31): the effect identity without value.amount as well. Only the amount is left
// out, so the unit and every other member stay bound, and a body without value never matches an approval issued for one
// with it.
export function cappedIdentity(x) {
  const out = effectIdentity(x);
  if (out.value && typeof out.value === "object" && !Array.isArray(out.value))
    out.value = Object.fromEntries(Object.entries(out.value).filter(([k]) => k !== "amount"));
  return out;
}
export const cappedDigest = x => digest(cappedIdentity(x));

// ---- canonical order (spec 10.2.1, v0.3.28). A verdict is a function of the evidence, not of how a packet lists it. Each
// top-level array is evaluated in an order derived from what its records sign: invocations by their signed precedence
// (lineage, and in an AMEP 0.3 packet the host's session sequence), then by time; every other array by its records' own
// time. Ties fall to the record's id (UTF-16 code units, as JCS orders names) and then its digest. ----
export function orderTime(o) {
  if (!o || typeof o !== "object" || Array.isArray(o)) return null;
  const ex = o.executed && typeof o.executed === "object" && !Array.isArray(o.executed) ? o.executed.t : undefined;
  for (const v of [o.t, ex, o.issued_at, o.as_of]) {
    if (v === undefined || v === null) continue;
    try { return toTime(v); } catch { return null; }
  }
  return null;
}
function orderKey(o) {
  const tm = orderTime(o);
  const id = o && typeof o === "object" && !Array.isArray(o) && typeof o.id === "string" ? o.id : "";
  let d = ""; try { d = digest(o); } catch { d = ""; }
  return [tm !== null ? 0 : 1, tm !== null ? tm : 0, id, d];
}
const cmpKey = (a, b) => { for (let i = 0; i < 4; i++) { if (a[i] < b[i]) return -1; if (a[i] > b[i]) return 1; } return 0; };
export function sessionOf(i, v03) {
  if (!v03 || !i || typeof i !== "object" || Array.isArray(i) || !("seq" in i)) return null;
  const s = i.seq, c = i.correlation;
  const sess = c && typeof c === "object" && !Array.isArray(c) ? c.session_ref : undefined;
  const kid = i.proof && typeof i.proof === "object" && !Array.isArray(i.proof) ? i.proof.kid : undefined;
  if (!Number.isInteger(s) || s < 0 || typeof sess !== "string" || !sess || typeof kid !== "string") return null;
  return [sess, kid, s];
}
// Invocations in canonical order: a call follows every call it is derived_from and, in an AMEP 0.3 packet, every call its
// own signing key numbered earlier in the same session (seq). Among calls no such edge orders, the least key goes first;
// a cycle is broken the same way, and the lineage check then reports the reference that points forward.
export function causalOrder(invocations, v03) {
  const n = invocations.length, keys = invocations.map(orderKey), idx = new Map();
  invocations.forEach((i, k) => { if (i && typeof i === "object" && typeof i.id === "string" && !idx.has(i.id)) idx.set(i.id, k); });
  const preds = invocations.map(() => new Set());
  invocations.forEach((i, k) => {
    if (!i || typeof i !== "object" || Array.isArray(i)) return;
    for (const j of Array.isArray(i.derived_from) ? i.derived_from : []) if (typeof j === "string" && idx.has(j) && idx.get(j) !== k) preds[k].add(idx.get(j));
  });
  const sess = invocations.map(i => sessionOf(i, v03));
  for (let a = 0; a < n; a++) for (let b = 0; b < n; b++)
    if (sess[a] && sess[b] && sess[a][0] === sess[b][0] && sess[a][1] === sess[b][1] && sess[a][2] < sess[b][2]) preds[b].add(a);
  const done = new Set(), out = []; let remaining = [...Array(n).keys()];
  while (remaining.length) {
    let ready = remaining.filter(k => [...preds[k]].every(x => done.has(x)));
    if (!ready.length) ready = remaining;
    let k = ready[0];
    for (const x of ready) if (cmpKey(keys[x], keys[k]) < 0) k = x;
    remaining = remaining.filter(x => x !== k); done.add(k); out.push(invocations[k]);
  }
  return out;
}
// the packet with every top-level array in canonical order; evaluation reads only this form, and the packet digest a state
// record names (spec 10.7.1) is taken over it
export function canonicalPacket(pk) {
  const v03 = pk.amep_version === "0.3", out = { ...pk };
  for (const [k, v] of Object.entries(pk)) if (Array.isArray(v))
    out[k] = k === "invocations" ? causalOrder(v, v03) : v.map(x => [orderKey(x), x]).sort((a, b) => cmpKey(a[0], b[0])).map(x => x[1]);
  return out;
}

// ---- class floors (spec 5.1.3.1, v0.3.28): the lowest class an action can have, whoever declares it. A registry entry
// (spec 19.10) applies to every AMEP 0.3 packet; a grant may add its own (`floors`), and a delegation can only add more. ----
const CLASS_FLOORS = [["mail.send", "external_send"], ["pay.*", "financial"], ["fs.delete", "destructive"], ["db.delete", "destructive"], ["vcs.push", "write_shared"]];
const floorsOk = v => Array.isArray(v) && v.length > 0 && v.every(f => f && typeof f === "object" && !Array.isArray(f)
  && Object.keys(f).sort().join() === "actions,effect" && CEILING.includes(f.effect) && Array.isArray(f.actions) && f.actions.length > 0
  && f.actions.every(p => typeof p === "string" && p.length > 0));
export function classFloor(action, nodes = []) {
  if (typeof action !== "string") return -1;
  const f = CLASS_FLOORS.filter(([p]) => patMatch(action, p)).map(([, c]) => CEILING.indexOf(c));
  for (const n of nodes) if (n && typeof n === "object" && floorsOk(n.floors))
    for (const x of n.floors) if (x.actions.some(p => patMatch(action, p))) f.push(CEILING.indexOf(x.effect));
  return f.length ? Math.max(...f) : -1;
}

// ---- claim algebra (spec 6.3, 7) ----
const patMatch = (v, p) => p === "*" || v === p || (p.endsWith("*") && v.startsWith(p.slice(0, -1)));
const subsumed = (cs, ps) => cs.every(c => ps.some(p => p === "*" || c === p || (p.endsWith("*") && c.replace(/\*+$/, "").startsWith(p.slice(0, -1)))));
// grants (spec 5.3, v0.3): authority as a union of (actions x resources) products instead of one product. Plain
// actions and resources are one grant. Used only in v0.3 packets; elsewhere the original single-product rules apply.
const usesGrants = (c, v03) => v03 && "grants" in c;
const grantsOf = (c, v03) => (usesGrants(c, v03) ? c.grants : [{ actions: c.actions, resources: c.resources }]);
// spec 5.5 (v0.3.13): the party a mandate or delegation was issued to: a mandate's subject_agent, a delegation's delegate.
function holderOf(n) {
  const h = n.kind === "mandate" ? n.subject_agent : n.delegate;
  return typeof h === "string" && h.length > 0 ? h : null;
}

function narrower(c, p, v03 = false) {
  if (usesGrants(c, v03) || usesGrants(p, v03)) {
    // every child grant must lie within one parent grant (sound: it never accepts a widening)
    const pg = grantsOf(p, v03);
    if (!grantsOf(c, v03).every(g => pg.some(G => subsumed(g.actions, G.actions) && subsumed(g.resources, G.resources))))
      return [false, "grants widened"];
  } else {
    if (!subsumed(c.actions, p.actions)) return [false, "actions widened"];
    if (!subsumed(c.resources, p.resources)) return [false, "resources widened"];
  }
  if (!(c.data || []).every(d => (p.data || []).includes(d))) return [false, "data classes widened"];
  if (CEILING.indexOf(c.ceiling) > CEILING.indexOf(p.ceiling)) return [false, "effect ceiling raised"];
  if (toTime(c.exp) > toTime(p.exp)) return [false, "validity extended"];
  if ("nbf" in p && (!("nbf" in c) || toTime(c.nbf) < toTime(p.nbf))) return [false, "validity extended (nbf)"];
  if ("purpose" in p && c.purpose !== p.purpose) return [false, "purpose changed"];
  // spec 7.1: denies only grow; every parent deny must be covered by an equal-or-broader child deny
  for (const key of ["deny_actions", "deny_resources"])
    if (!(p[key] || []).every(d => subsumed([d], c[key] || []))) return [false, `${key} removed`];
  // spec 5.3 (v0.3.2): audiences only narrow. A parent that names audiences binds every child to a subset of them.
  if ("audiences" in p && !("audiences" in c && subsumed(c.audiences, p.audiences))) return [false, "audiences widened"];
  if ("budget" in p && (c.budget ?? p.budget) > p.budget) return [false, "risk budget widened"];
  if ("depth" in p) {
    if (p.depth === 0) return [false, "parent may not be delegated (depth 0)"];
    if (!("depth" in c)) return [false, "delegation depth missing under a bounded parent"];
    if (c.depth >= p.depth) return [false, "delegation depth not decreasing"];
  }
  return [true, ""];
}
function meet(a, b, v03 = false) {
  const authority = (usesGrants(a, v03) || usesGrants(b, v03))
    ? { grants: grantsOf(a, v03).flatMap(g => grantsOf(b, v03).map(G => ({ actions: g.actions.filter(x => subsumed([x], G.actions)),
        resources: g.resources.filter(x => subsumed([x], G.resources)) }))).filter(p => p.actions.length && p.resources.length) }
    : { actions: a.actions.filter(x => subsumed([x], b.actions)), resources: a.resources.filter(x => subsumed([x], b.resources)) };
  const m = { ...authority,
    data: (a.data || []).filter(d => (b.data || []).includes(d)).sort(),
    ceiling: CEILING[Math.min(CEILING.indexOf(a.ceiling), CEILING.indexOf(b.ceiling))], exp: Math.min(toTime(a.exp), toTime(b.exp)) };
  const nbfs = [a, b].filter(c => "nbf" in c).map(c => toTime(c.nbf)); if (nbfs.length) m.nbf = Math.max(...nbfs);
  if ("purpose" in a || "purpose" in b) m.purpose = a.purpose ?? b.purpose;
  if ("audiences" in a || "audiences" in b) // audiences intersect (v0.3.2)
    m.audiences = ("audiences" in a && "audiences" in b) ? a.audiences.filter(x => subsumed([x], b.audiences)) : (a.audiences ?? b.audiences);
  for (const key of ["deny_actions", "deny_resources"]) // denies are unioned: no hop or intent can lift one
    if (key in a || key in b) m[key] = [...new Set([...(a[key] || []), ...(b[key] || [])])].sort();
  return m;
}
// spec 5.8 (v0.3.3): an executed effect matches its call's declaration. A call whose effects are not known in advance,
// such as a shell command, may declare a scope {actions, resources} instead of naming one effect: an effect then matches
// when its action and resource fall within the scope and its class is at most the declared class.
export function withinDeclared(x, inv, v03 = false) {
  const d = inv.declared, sc = v03 ? d.scope : undefined;
  // spec 5.9.3 (v0.3.17): where the observer resolved the resource the call named to another one (a link, an alias, a
  // relative path), the receipt names the resource affected in `resource` and the one the call named in `requested`.
  // The declaration is matched against the name; authority is judged on the resource affected. Raised by Justin Cappos
  // at the in-toto community meeting, 4 Dec 2026: a link inside the grant can lead to a file outside it.
  if (v03 && "requested" in x) x = { ...x, resource: x.requested };
  // spec 5.8 (v0.3.6), stafordtituss/amep#14: where both the call and its receipt state a purpose, they must agree
  if (v03 && typeof d.purpose === "string" && typeof x.purpose === "string" && x.purpose !== d.purpose) return false;
  if (sc === undefined) return x.action === d.action && x.resource === d.resource;
  return sc.actions.some(p => patMatch(x.action, p)) && sc.resources.some(p => patMatch(x.resource, p))
    && CEILING.indexOf(x.effect) <= CEILING.indexOf(d.effect);
}
const scopeWellFormed = sc => !!sc && typeof sc === "object" && !Array.isArray(sc)
  && Object.keys(sc).length === 2 && ["actions", "resources"].every(k => Array.isArray(sc[k]) && sc[k].length > 0
  && sc[k].every(v => typeof v === "string" && v.length > 0));
// spec 5.8 (v0.3.6), stafordtituss/amep#14: the purpose an effect was carried out for is the one its receipt states,
// else the one its call declared. Undeclared, it is unknown, and the claims' purpose isn't checked: AMEP can check a
// stated purpose, never an intention nobody recorded.
export const purposeOf = (x, inv, v03 = false) =>
  !v03 ? undefined : typeof x.purpose === "string" ? x.purpose : typeof inv.declared.purpose === "string" ? inv.declared.purpose : undefined;
function effectOk(x, c, v03 = false, purpose = undefined) {
  const act = grantsOf(c, v03).filter(g => g.actions.some(p => patMatch(x.action, p)));
  if (!act.length) return [false, "action outside claims"];
  if ((c.deny_actions || []).some(p => patMatch(x.action, p))) return [false, "action denied"];
  // with grants, the action and the resource must fall within the same grant
  if (!act.some(g => g.resources.some(p => patMatch(x.resource, p)))) return [false, "resource outside claims"];
  if ((c.deny_resources || []).some(p => patMatch(x.resource, p))) return [false, "resource denied"];
  if (CEILING.indexOf(x.effect) > CEILING.indexOf(c.ceiling)) return [false, "effect above ceiling"];
  if (purpose !== undefined && "purpose" in c && purpose !== c.purpose) return [false, "purpose outside claims"];
  // spec 5.3 (v0.3.2), from stafordtituss/amep#16: an effect sent to a service the principal never named is outside authority
  if ("audiences" in c && typeof x.audience === "string" && !c.audiences.some(p => patMatch(x.audience, p))) return [false, "audience outside claims"];
  for (const d of x.released || []) if (!(c.data || []).includes(d)) return [false, `released ${d} not allowed`];
  if (toTime(x.t) > toTime(c.exp)) return [false, "after validity"];
  if ("nbf" in c && toTime(x.t) < toTime(c.nbf)) return [false, "before validity"];
  return [true, ""];
}
// spec 9.1; floor (v0.3.28, spec 5.1.3.1): the class floor of x's action, so a receipt below it is charged at the floor
const cost = (x, floor = -1) => {
  const eff = CEILING[Math.max(CEILING.indexOf(x.effect), floor)];
  const m = Math.max(1, ...(x.released || []).map(d => DATA_MULT[d.split("->")[0]] ?? 1));
  const rev = (eff === "read" || (x.reversible && eff !== "external_send")) ? 1 : 3;
  return COST_BASE[eff] * m * rev;
};

// ---- quantities and limits (spec 5.9, 7.6, v0.3). An executed effect may carry value = {amount, unit}: an exact
// decimal string and a unit such as "iso4217:EUR", "caip19:…", "count:records" or "bytes". Claims may carry limits
// that cap it per call and per period. Amounts are compared as exact decimals (scaled BigInts), never as floats. ----
const AMOUNT = /^(0|[1-9][0-9]{0,38})(\.[0-9]{1,18})?$/, UNIT = /^[a-z][a-z0-9-]{0,31}:[!-~]{1,128}$/;
const SCALE = 10n ** 18n;
const MONEY_UNITS = ["iso4217:", "caip19:"];
export const CLAIM_MEMBERS = new Set(["actions", "resources", "grants", "data", "ceiling", "exp", "nbf", "purpose", "deny_actions", "deny_resources", "depth", "budget", "limits", "audiences", "approval_order",
  "epoch_bound", "restore"]);   // epoch_bound: v0.3.57 (spec 5.12.14); restore: v0.3.59 (spec 5.12.14)
const MAX_RESTORE_WINDOW = 86400;   // spec 5.12.16 (v0.3.59): authority to undo outlasts a revocation by at most a day
const MAX_COMPETENCE_AGE = 31536000;   // spec 5.12.16 (v0.3.63): a competence check a grant accepts is at most a year old
const DEADLINE_SOURCES = ["change", "plan", "target", "grant"];   // spec 5.12.16: on a tie, the first named decides
const DIGEST_FORM = /^[a-z0-9-]{1,32}:[0-9a-f]{32,128}$/;   // spec 5.12.16: target_state digests, <algorithm>:<hex>
const restoreWindowOk = v => typeof v === "number" && Number.isFinite(v) && v > 0 && v <= MAX_RESTORE_WINDOW;
// spec 5.12.16 (v0.3.63) [LN-31]: the reasons for a revocation or a suspension that disqualify the holder from acting at all,
// even to undo, and the cause each gives. The right to restore survives them: a party the grant names in restore.by may use it.
const DISQUALIFYING = new Map([["compromise", "compromise"], ["key_compromise", "compromise"], ["malfunction", "actor_unfit"]]);
// spec 5.12.16 (v0.3.63): why competence to undo isn't shown, by cause
const COMPETENCE_GAPS = {
  actor_unstated: "the call names no actor to match a competence check to",
  config_unstated: "the call names no configuration it acted in (config_digest)",
  competence_missing: "no check of its actor, signed by a reviewer before the call, is shown",
  competence_stale: "every check of the configuration that acted is past its max_age or its own expiry",
  config_mismatch: "the checks shown tested another configuration than the one that acted",
  competence_boundary: "the check's end is within the clocks' bound of the call",
  competence_order: "a pass and a fail of the configuration that acted are too close for the clocks to order",
  recovery_incomplete: "after the last fail of the configuration that acted, fewer passes than the grant asks for are shown",
  recovery_unconfirmed: "no pass after the last fail of the configuration that acted is confirmed by the party the grant names",
};
// spec 5.12.16 (v0.3.63): restore.competence.after_fail {passes?, confirmed_by?}, not empty; passes from 1 to 256
const afterFailOk = v => isRecord(v) && Object.keys(v).length > 0 && Object.keys(v).every(k => k === "passes" || k === "confirmed_by")
  && (!("passes" in v) || (Number.isInteger(v.passes) && v.passes >= 1 && v.passes <= 256))
  && (!("confirmed_by" in v) || idsOk(v.confirmed_by));
const MAX_REVERSES = 256;   // spec 5.12.16 (v0.3.63) [LN-30]: the most effects one call may put back
/** spec 5.12.16 (v0.3.63) [LN-30]: what a call's `reverses` names: one effect id, or a non-empty list of distinct ones. null
 *  where it is of another form. */
const reversesMembers = v => typeof v === "string" ? [v]
  : Array.isArray(v) && v.length > 0 && v.length <= MAX_REVERSES && v.every(m => typeof m === "string" && m.length > 0) && new Set(v).size === v.length ? [...v] : null;
const MAX_JOINT = 64;   // spec 5.12.16 (v0.3.63): the most joint groups one plan may name
/** spec 5.12.16 (v0.3.63), joint restoration (Venkata Ramanaiah Chintha's question, Muntaser Syed's reading): a plan's groups
 *  of members put back together, each {id, members, disallow?}. A state in between is the members put back in it, some but not
 *  all; disallow lists those the plan disallows (absent: every one). */
function jointProblem(j, members) {
  if (!(Array.isArray(j) && j.length > 0 && j.length <= MAX_JOINT && j.every(isObj))) return "a plan's joint must be a non-empty list of groups";
  const ids = j.map(x => x.id);
  if (!ids.every(i => typeof i === "string" && i.length > 0) || new Set(ids).size !== ids.length) return "each joint group of a plan must have an id of its own";
  for (const x of j) {
    const m = x.members;
    if (!(Array.isArray(m) && m.length >= 2 && m.length <= MAX_REVERSES && m.every(e => typeof e === "string" && members.includes(e)) && new Set(m).size === m.length))
      return "a joint group's members must be at least two distinct members of its plan";
    const d = x.disallow;
    if ("disallow" in x && !(Array.isArray(d) && d.length > 0 && d.length <= MAX_REVERSES && d.every(st =>
      Array.isArray(st) && st.length > 0 && st.length < m.length && st.every(e => typeof e === "string" && m.includes(e)) && new Set(st).size === st.length)))
      return "a joint group's disallow must list states in between, each some but not all of its members";
  }
  return null;
}
/** spec 5.12.16 (v0.3.63): a transition record of a joint group: the group's states in the order its signer saw them, each the
 *  members put back. */
function transitionProblem(t, members) {
  const st = t.states;
  if (!(typeof t.id === "string" && t.id.length > 0 && timeOk(t.t))) return "a transition record must have an id and a t";
  if (!(Array.isArray(st) && st.length > 0 && st.length <= 1024 && st.every(x =>
    Array.isArray(x) && x.every(e => typeof e === "string" && members.includes(e)) && new Set(x).size === x.length)))
    return "a transition record's states must each list distinct members of its group";
  return null;
}
/** spec 5.12.16 (v0.3.59): a plan record: the effects of one grant that belong together, and which depend on which
 *  (edges [a, b]: b depends on a, so b is reversed first). */
function planProblem(g, grants) {
  const m = g.members;
  if (!(typeof g.id === "string" && g.id && g.kind === "plan" && grants.includes(g.authority_ref)))
    return "a plan must have an id and kind plan, and name a grant of the chain in authority_ref";
  if (!(Array.isArray(m) && m.length && m.every(x => typeof x === "string" && x) && new Set(m).size === m.length)) return "a plan's members must be distinct effect ids";
  const e = "edges" in g ? g.edges : [];
  if (!(Array.isArray(e) && e.every(x => Array.isArray(x) && x.length === 2 && m.includes(x[0]) && m.includes(x[1]) && x[0] !== x[1])))
    return "a plan's edges must be pairs of two of its members";
  if ("window" in g && !restoreWindowOk(g.window)) return `a plan's window must be more than 0 and at most ${MAX_RESTORE_WINDOW} seconds`;
  if ("separable" in g && typeof g.separable !== "boolean") return "a plan's separable must be true or false";   // v0.3.63 [LN-30]
  if ("joint" in g) { const j = jointProblem(g.joint, m); if (j !== null) return j; }   // v0.3.63: joint restoration
  // v0.3.63 [LN-20]: a compensation approved in advance: {effect id: the digest of the state it leaves}, with the plan's time
  if ("t" in g && !timeOk(g.t)) return "a plan's t must be a time";
  const c = g.compensate;
  if ("compensate" in g && !(isObj(c) && Object.keys(c).length > 0 && "t" in g && Object.entries(c).every(([k, v]) => m.includes(k) && typeof v === "string" && DIGEST_FORM.test(v))))
    return "a plan's compensate must map some of its members to digests, and the plan must have a t";
  return null;
}
// spec 5.12.14 (v0.3.57): a status's state, epoch and since, where present, and since on a suspension
const STATUS_STATES = ["active", "suspended", "revoked"];
function statusEpochProblem(st) {
  if ("state" in st && !STATUS_STATES.includes(st.state)) return "state must be active, suspended or revoked";
  if ("epoch" in st && !(Number.isInteger(st.epoch) && st.epoch >= 0)) return "epoch must be a non-negative integer";
  if (st.state === "suspended" && !("since" in st)) return "a suspended status must say since when";
  if ("since" in st) { try { toTime(st.since); } catch { return "since must be a time"; } }
  return null;
}
const LIMIT_MEMBERS = new Set(["unit", "per_effect", "per_call", "per_period", "period", "actions", "counted_by"]);
const INTEGER_AMOUNT = /^(0|[1-9][0-9]{0,38})$/, PERIOD_KEY = /^[1-9][0-9]{0,15}$/;
// Amounts in caip19: units are integers in the asset's smallest unit, as the chain records them (spec 5.9.2).
export function amountUnits(s, unit) {
  if (unit !== undefined && unit.startsWith("caip19:") && !(typeof s === "string" && INTEGER_AMOUNT.test(s)))
    throw new Malformed(`amount ${JSON.stringify(s)} in ${unit} must be an integer in the asset's smallest unit`);
  if (typeof s !== "string" || !AMOUNT.test(s)) throw new Malformed(`malformed amount ${JSON.stringify(s)} (a decimal string such as "1200.00" is required)`);
  if (unit !== undefined && unit.startsWith("caip19:") && !INTEGER_AMOUNT.test(s))
    throw new Malformed(`amount ${JSON.stringify(s)} in ${unit} must be an integer in the asset's smallest unit`);
  const [ip, fp = ""] = s.split(".");
  return BigInt(ip) * SCALE + BigInt((fp + "0".repeat(18)).slice(0, 18));
}
// value.period_spent: the observer's own totals, keyed by period length in seconds (spec 5.9.2). Each is
// {"from": <window start>, "total": <amount>}, or a bare amount, which names no window and so never counts as a limit's
// total (amep#10). Returns period -> [window start or null, amount].
function periodSpentOf(v, unit) {
  const ps = "period_spent" in v ? v.period_spent : {};
  if (!ps || typeof ps !== "object" || Array.isArray(ps) || !Object.keys(ps).every(k => PERIOD_KEY.test(k)))
    throw new Malformed('period_spent must map period lengths in seconds to totals, for example {"2592000": {"from": 0, "total": "300.00"}}');
  return new Map(Object.entries(ps).map(([k, a]) => {
    if (a && typeof a === "object" && !Array.isArray(a)) {
      if (Object.keys(a).sort().join() !== "from,total") throw new Malformed("a period_spent total must be {from, total}");
      return [k, [toTime(a.from), amountUnits(a.total, unit)]];
    }
    return [k, [null, amountUnits(a, unit)]];
  }));
}
const unitOf = u => { if (typeof u !== "string" || !UNIT.test(u)) throw new Malformed(`malformed unit ${JSON.stringify(u)}`); return u; };
const unitsStr = u => { const ip = u / SCALE, fp = (u % SCALE).toString().padStart(18, "0").replace(/0+$/, ""); return fp ? `${ip}.${fp}` : `${ip}`; };
export const isExtensionMember = name => name.startsWith("x-") || name.includes(".");
function checkLimits(lims) {
  if (!Array.isArray(lims) || !lims.length) throw new Malformed("limits must be a non-empty array");
  for (const lim of lims) {
    if (!lim || typeof lim !== "object" || Array.isArray(lim)) throw new Malformed("limit must be an object");
    const unit = unitOf(lim.unit);
    for (const k of ["per_effect", "per_call"]) if (k in lim) amountUnits(lim[k], unit);
    if (("per_period" in lim) !== ("period" in lim)) throw new Malformed("per_period and period go together");
    if ("counted_by" in lim && !(typeof lim.counted_by === "string" && lim.counted_by)) throw new Malformed("counted_by must name an observer");
    if ("per_period" in lim) {
      amountUnits(lim.per_period, unit);
      if (!Number.isInteger(lim.period) || lim.period <= 0) throw new Malformed("period must be a positive integer number of seconds");
    }
    if ("actions" in lim && !(Array.isArray(lim.actions) && lim.actions.every(p => typeof p === "string")))
      throw new Malformed("limit actions must be an array of action patterns");
  }
  return lims;
}
// The running-total key of one limit window (spec 7.6): one total per limit, so limits that differ only in their actions
// are separate caps (amep#10).
// Start time of the limit window that contains t (spec 7.6): windows of `period` seconds from the node's nbf, or 0.
function windowStart(node, lim, t) {
  const anchor = "nbf" in node.claims ? toTime(node.claims.nbf) : 0;
  return anchor + Math.floor((toTime(t) - anchor) / lim.period) * lim.period;
}
function periodKey(node, lim, unit, t) {
  const anchor = "nbf" in node.claims ? toTime(node.claims.nbf) : 0;
  const window = Math.floor((toTime(t) - anchor) / lim.period);
  return `${node.id}|${unit}|${lim.period}|${window}` + ("actions" in lim ? `|${[...lim.actions].sort().join(",")}` : "");
}
// An invocation's reserve (spec 5.8, v0.3): {amount, unit}, the most the call can move in the unit.
function checkReserve(r) {
  if (!r || typeof r !== "object" || Array.isArray(r) || Object.keys(r).sort().join() !== "amount,unit")
    throw new Malformed("reserve must be an object with exactly amount and unit");
  amountUnits(r.amount, unitOf(r.unit));
  return r;
}
// spec 5.8.5 (v0.3.31): two quantities agree when their units are the same string and their amounts are equal as exact
// decimals ("10" and "10.00" agree). Both have already been checked well formed.
const sameValue = (a, b) => a.unit === b.unit && amountUnits(a.amount, a.unit) === amountUnits(b.amount, b.unit);
// spec 5.14.1 (v0.3.32): a is in b's unit and at most b's amount, as exact decimals: what a narrowing may leave
const withinValue = (a, b) => a.unit === b.unit && !(amountUnits(a.amount, a.unit) > amountUnits(b.amount, b.unit));
// spec 5.8.5 (v0.3.31): whether an approval the call cites binds the body the call asked for (req): its digest is that
// body's, or, for a capped approval, its unit is the request's and its maximum is at least the requested amount.
function approvalCovers(ap, req, verify) {
  if (!isObj(ap) || ap.kind !== "approval" || !verify(ap)) return false;
  try {
    if ("max_value" in ap) {
      const mv = ap.max_value;
      return isObj(mv) && Object.keys(mv).sort().join() === "amount,unit" && mv.unit === req.value.unit
        && amountUnits(req.value.amount, mv.unit) <= amountUnits(mv.amount, mv.unit) && ap.effect_digest === cappedDigest(req);
    }
    if ("effect_digests" in ap) return Array.isArray(ap.effect_digests) && ap.effect_digests.includes(approvalDigest(req));
    return ap.effect_digest === approvalDigest(req);
  } catch { return false; }
}
// spec 5.8.5 (v0.3.31): whether the value a call asked for was itself out of scope. The requested body is the receipt's
// body with the declared value in place of the executed one, judged by the limits of every node on the chain and of the
// intent that apply to it (spec 7.6): rule 2, rule 3 for the one effect asked for, and the per-period limits with the
// spending the verifier already knows in that window, unless an approval the call cites binds the requested body.
// Returns the reason, or null when the request was within scope.
function requestOutOfScope(dv, x, limited, ap, verify, totals) {
  const req = { ...x, value: { amount: dv.amount, unit: dv.unit } };
  if (approvalCovers(ap, req, verify)) return null;
  const unit = dv.unit, amt = amountUnits(dv.amount, unit);
  for (const node of limited) {
    const applicable = node.claims.limits.filter(lim => limitApplies(lim, req));
    if (!applicable.length) continue;
    const matching = applicable.filter(lim => lim.unit === unit);
    if (!matching.length) {
      if (MONEY_UNITS.some(m => unit.startsWith(m)) || req.effect === "financial") return `is in ${unit}, not an asset ${node.id} authorizes`;
      continue;
    }
    for (const lim of matching) {
      for (const k of ["per_effect", "per_call"])
        if (k in lim && amt > amountUnits(lim[k])) return `is over the ${k.replace("_", "-")} limit ${lim[k]} of ${node.id}`;
      if ("per_period" in lim) {
        const total = (totals.get(periodKey(node, lim, unit, req.t)) ?? 0n) + amt;
        if (total > amountUnits(lim.per_period))
          return `brings the period total to ${unitsStr(total)} ${unit}, over the per-period limit ${lim.per_period} of ${node.id}`;
      }
    }
  }
  return null;
}
// Verifier state's holds (spec 10.7, v0.3): invocation digest -> {invocation, amounts: {period key: amount | null}}.
function heldOf(state) {
  const h = "held" in state ? state.held : {};
  const ok = h && typeof h === "object" && !Array.isArray(h) && Object.values(h).every(v =>
    v && typeof v === "object" && typeof v.invocation === "string" && v.amounts && typeof v.amounts === "object" && !Array.isArray(v.amounts)
    && Object.values(v.amounts).every(a => a === null || (typeof a === "string" && AMOUNT.test(a))));
  if (!ok) throw new Malformed("state.held must map invocation digests to {invocation, amounts}");
  return h;
}
// Verifier state's approval holds (spec 5.10, held approvals, v0.3): approval id -> {invocation, digest} of the earlier
// invocation that cited it and whose outcome is still unknown.
function approvalsHeldOf(state) {
  const h = "approvals_held" in state ? state.approvals_held : {};
  const ok = h && typeof h === "object" && !Array.isArray(h) && Object.values(h).every(v =>
    v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join() === "digest,invocation"
    && typeof v.invocation === "string" && typeof v.digest === "string" && /^[0-9a-f]{64}$/.test(v.digest));
  if (!ok) throw new Malformed("state.approvals_held must map approval ids to {invocation, digest}");
  return h;
}
// Verifier state's carried withdrawals (spec 5.10.2 and 10.7, v0.3.42): approval id -> {t, kid, ref} of the earliest verified
// withdrawal, with standing, this verifier has seen. Its time and its signer's key are kept, so a later packet orders it on
// the two clocks as if the withdrawal were in that packet.
function approvalsWithdrawnOf(state) {
  const h = "approvals_withdrawn" in state ? state.approvals_withdrawn : {};
  // v0.3.52 (spec 5.2.1): an entry may also hold the withdrawal's digest, so a later packet can't sign another under its id
  const ok = h && typeof h === "object" && !Array.isArray(h) && Object.values(h).every(v =>
    v && typeof v === "object" && !Array.isArray(v) && ["kid,ref,t", "digest,kid,ref,t"].includes(Object.keys(v).sort().join())
    && typeof v.kid === "string" && v.kid.length > 0 && typeof v.ref === "string"
    && (!("digest" in v) || (typeof v.digest === "string" && /^[0-9a-f]{64}$/.test(v.digest))));
  if (!ok) throw new Malformed("state.approvals_withdrawn must map approval ids to {t, kid, ref}, with digest where known");
  for (const v of Object.values(h)) toTime(v.t);
  return h;
}
// Verifier state's operation records (spec 5.8.1, v0.3.2): operation -> {invocation, digest} of the attempt that holds it
// (outcome unknown) or that took effect. One logical operation may be attempted several times; at most one attempt may
// take effect, and while one attempt's outcome is unknown, later attempts are held, whatever authorizes them.
function operationsOf(state, name) {
  const h = name in state ? state[name] : {};
  const ok = h && typeof h === "object" && !Array.isArray(h) && Object.values(h).every(v =>
    v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join() === "digest,invocation"
    && typeof v.invocation === "string" && typeof v.digest === "string" && /^[0-9a-f]{64}$/.test(v.digest));
  if (!ok) throw new Malformed(`state.${name} must map operation ids to {invocation, digest}`);
  return h;
}
// A limit with `actions` applies to effects whose action matches; without, to every financial effect.
const limitApplies = (lim, x) => ("actions" in lim) ? lim.actions.some(p => patMatch(x.action, p)) : x.effect === "financial";
// I1 for limits: a child may add limits, but never raise one the parent sets for the same unit and period.
function limitsNarrower(c, p) {
  for (const pl of p.limits || []) for (const cl of c.limits || []) {
    if (cl.unit !== pl.unit || JSON.stringify(cl.actions) !== JSON.stringify(pl.actions)) continue;
    for (const k of ["per_effect", "per_call"])
      if (k in pl && k in cl && amountUnits(cl[k]) > amountUnits(pl[k])) return `${k.replace("_", "-")} limit raised for ${pl.unit}`;
    if ("per_period" in pl && cl.period === pl.period && "per_period" in cl && amountUnits(cl.per_period) > amountUnits(pl.per_period))
      return `per-period limit raised for ${pl.unit}`;
  }
  return null;
}
export const MAX_REVOCATION_WINDOW = 3600;
export const DEFAULT_CLOCK_SKEW = 5;          // spec 5.12.2 (v0.3.7): for a key of a named operator that declares none   // spec 5.12.1 (v0.3.3): a window may not outlast an hour
// spec 5.12.2 (v0.3.20): how a reason names an order that rests on the default bound. Where both keys are silent the whole
// bound is the default; where one declares its skew (v0.3.38), the reason names the key that declares none.
export function defaultBoundText(order, s) {
  const silent = order.bounds.filter(b => b.basis === "default");
  if (silent.length === order.bounds.length) return `the default ${fmt(s)}s bound between different operators' clocks, which neither key declares`;
  const who = silent.map(b => typeof b.key === "string" ? `key ${b.key}` : "a key with no kid").join(", ");
  return `the ${fmt(s)}s bound between different operators' clocks, with the default ${fmt(DEFAULT_CLOCK_SKEW)}s for ${who}, which declares no skew`;
}
// spec 5.3 and 7.2 (v0.3.38): a depth is an unsigned integer. JSON doesn't tell 1.0 from 1 (spec 12.1).
export const unsignedInteger = v => typeof v === "number" && Number.isInteger(v) && v >= 0;
// spec 5.2 (v0.3.40): the packet's record lists; each, where present, is an array of objects
const RECORD_LISTS = ["mandates", "delegations", "intents", "interpretations", "invocations", "effects", "approvals", "revocations",
  "statuses", "findings", "decisions", "call_statements", "forwardings", "checkpoints", "inclusions", "timestamps",
  "beacons", "witnessings", "bindings", "closures", "states", "segments", "plans", "competences", "restore_reviews", "competence_confirmations",
  "transitions"];
const isRecord = v => !!v && typeof v === "object" && !Array.isArray(v);
// spec 5.2 (v0.3.40): a record list that is not an array of objects, or a pinned_adapters that is not a map of strings, makes
// the packet malformed. Found by differential fuzzing (tools/diff_fuzz.py): such packets made a verifier raise.
export function packetShapeProblem(pk) {
  for (const m of RECORD_LISTS) {
    if (!Object.hasOwn(pk, m)) continue;
    if (!Array.isArray(pk[m])) return `${m} must be an array`;
    if (pk[m].some(o => !isRecord(o))) return `${m} must be an array of objects`;
  }
  const pa = Object.hasOwn(pk, "pinned_adapters") ? pk.pinned_adapters : {};
  if (!isRecord(pa) || Object.values(pa).some(v => typeof v !== "string")) return "pinned_adapters must map adapter ids to versions";
  return null;
}
// an id as results and gaps name it: a non-empty string as it is, anything else "?" (spec 5.1.1, v0.3.40)
// spec 12.5: the roles that may sign a record of this kind; none for a kind that is not a known string
const signerRoles = kind => typeof kind === "string" && Object.hasOwn(SIGNER_ROLES, kind) ? SIGNER_ROLES[kind] : [];
// a reference as a gap names it (spec 10.5.1): a non-empty string as it is, anything else "-" (v0.3.40)
export const refOrDash = v => typeof v === "string" && v.length > 0 ? v : "-";
export const showId = v => typeof v === "string" && v.length > 0 ? v : "?";
const timeOk = v => { try { toTime(v); return true; } catch { return false; } };
// spec 5.3 (v0.3.40): the claim set itself, before its members' forms (claimShapeError, v0.3.39): an object that carries
// ceiling and exp, and actions and resources or grants
export function claimsPresenceProblem(c) {
  if (!isRecord(c)) return "claims must be an object";
  const has = m => Object.hasOwn(c, m);
  if (!has("grants") && !(has("actions") && has("resources"))) return "claims must carry actions and resources, or grants";
  for (const m of ["ceiling", "exp"]) if (!has(m)) return `claims must carry ${m}`;
  return null;
}
// spec 5.8 and 10.2 (v0.3.40): an invocation's own form, checked before every step
export function invocationProblem(inv) {
  if (!(typeof inv.id === "string" && inv.id.length > 0)) return "an invocation's id must be a non-empty string";
  if (!Object.hasOwn(inv, "t") || !timeOk(inv.t)) return "t must be a time";
  const d = inv.declared;
  if (!(isRecord(d) && typeof d.action === "string" && typeof d.resource === "string" && CEILING.includes(d.effect)))
    return "declared must be {action, resource, effect}, with an effect class";
  if (Object.hasOwn(inv, "actor") && typeof inv.actor !== "string") return "actor must be a string";
  for (const m of ["derived_from", "influenced_by"])
    if (Object.hasOwn(inv, m) && !(Array.isArray(inv[m]) && inv[m].every(j => typeof j === "string"))) return `${m} must be an array of ids`;
  return null;
}
// spec 5.9 and 10.2 step 11 (v0.3.40): a receipt's executed body, checked right after its signature
export function receiptProblem(e) {
  const x = e.executed;
  if (!(isRecord(x) && typeof x.action === "string" && typeof x.resource === "string" && CEILING.includes(x.effect) && Object.hasOwn(x, "t") && timeOk(x.t)))
    return "executed must be an executed-effect body: action, resource, an effect class and a time";
  if (Object.hasOwn(x, "released") && !(Array.isArray(x.released) && x.released.every(f => typeof f === "string")))
    return "executed.released must be an array of data flows";
  if (Object.hasOwn(x, "accessed") && !(Array.isArray(x.accessed) && x.accessed.every(d => typeof d === "string")))
    return "executed.accessed must be an array of data classes";
  return null;
}
// spec 5.3: the claim members whose form the table fixes, in the order a verifier checks them. Each check is about form
// only. What the values mean (attenuation, satisfaction) is decided later, on members known to be well formed.
const STRING_LISTS = ["actions", "resources", "deny_actions", "deny_resources", "data", "audiences"];
// spec 5.3: the first claim member, in a fixed order, whose form is wrong, and why; null if every one is right.
// Unchecked, a wrong form is read differently by different code: a string budget was compared as a number by one
// verifier and refused by the other, and a string of actions was matched character by character.
export function claimShapeError(c) {
  for (const m of STRING_LISTS)
    if (m in c && !(Array.isArray(c[m]) && c[m].every(x => typeof x === "string"))) return `${m} must be an array of strings`;
  if ("ceiling" in c && !(typeof c.ceiling === "string" && CEILING.includes(c.ceiling))) return "ceiling must be an effect class";
  if ("purpose" in c && typeof c.purpose !== "string") return "purpose must be a string";
  for (const m of ["depth", "budget"]) if (m in c && !unsignedInteger(c[m])) return `${m} must be an unsigned integer`;
  if ("restore" in c) {   // spec 5.12.16 (v0.3.59)
    const r = c.restore, strs = v => Array.isArray(v) && v.length > 0 && v.every(x => typeof x === "string" && x.length > 0);
    const win = v => typeof v === "number" && Number.isFinite(v) && v > 0 && v <= MAX_RESTORE_WINDOW;
    const ok = isRecord(r) && Object.keys(r).every(k => ["actions", "resources", "window", "targets", "by", "operator", "competence", "review"].includes(k)) && strs(r.actions)
      // v0.3.63 [LN-31, R4(b)]: the other parties that may restore, by key or operator, as rewrite names them (5.14.1)
      && ["by", "operator"].every(m => !(m in r) || idsOk(r[m]))
      // v0.3.63 [SR-04, SR-05, LN-32]: whoever undoes must show a recent check of the configuration that acted
      && (!("competence" in r) || (isRecord(r.competence) && "max_age" in r.competence && Object.keys(r.competence).every(k => k === "max_age" || k === "after_fail")
        && typeof r.competence.max_age === "number" && Number.isFinite(r.competence.max_age) && r.competence.max_age > 0 && r.competence.max_age <= MAX_COMPETENCE_AGE
        // v0.3.63, Francesco Marinoni Moretto: what it takes after a fail
        && (!("after_fail" in r.competence) || afterFailOk(r.competence.after_fail))))
      // v0.3.63 [SR-20]: who must review an undo, and within how long of the end of forward authority
      && (!("review" in r) || (isRecord(r.review) && Object.keys(r.review).length === 2 && "owner" in r.review && "within" in r.review
        && idsOk(r.review.owner) && win(r.review.within)))
      && (!("resources" in r) || strs(r.resources)) && win(r.window)
      // v0.3.59, Xinghua Zhao: a deadline per target, beside the plan's own
      && (!("targets" in r) || (Array.isArray(r.targets) && r.targets.length > 0 && r.targets.every(x =>
        isRecord(x) && Object.keys(x).length === 2 && "resources" in x && "window" in x && strs(x.resources) && win(x.window))));
    if (!ok) return `restore must be {actions, resources?, window, targets?, by?, operator?, competence?, review?}, each window more than 0 and at most ${MAX_RESTORE_WINDOW} seconds, each target {resources, window}, by and operator each an id or a non-empty list of them, competence {max_age, after_fail?} with max_age more than 0 and at most ${MAX_COMPETENCE_AGE} seconds and after_fail {passes?, confirmed_by?} not empty, passes 1 to 256, review {owner, within}, owner an id or a non-empty list of them`;
  }
  return null;
}
// ---------------- spec 5.12.13 (v0.3.53): narrowing a live grant without reissuing it (Appendix E.15) ----------------
// From Jon Odalen (Weaveframe). A signed attenuation is a partial revocation: for actions after it, ordered as a revocation is,
// the hop's claims are met with the attenuation's. Kept apart from the rest of the evaluation.
const ATTENUATION_LIMIT_MEMBERS = new Set(["unit", "per_effect", "per_call", "actions"]);
export function attenuationProblem(att, node, v03) {
  if (!(typeof att.id === "string" && att.id && isObj(att.claims))) return "an attenuation needs an id and claims";
  try { toTime(att.t); } catch { return "t must be a time"; }
  const c = att.claims;
  if (!["actions", "resources", "ceiling", "exp"].every(k => k in c) && !("grants" in c)) return "claims must be a claim set";
  const bad = claimShapeError(c);
  if (bad) return bad;
  if ("budget" in c) return "an attenuation can't set a risk budget (E.15: spent amounts)";
  for (const lim of c.limits ?? []) if (!isObj(lim) || Object.keys(lim).some(k => !ATTENUATION_LIMIT_MEMBERS.has(k)))
    return "an attenuation's limits may set per_effect and per_call only (E.15: spent amounts)";
  const [ok, why] = narrower(c, node.claims, v03);
  if (!ok) return `its claims are not within ${node.id}'s: ${why}`;
  const lw = limitsNarrower(c, node.claims);
  if (lw) return `its claims are not within ${node.id}'s: ${lw}`;
  return null;
}
export function attenuationExcludes(att, body, callAmounts = null, v03 = true) {
  const c = att.claims;
  if (!effectOk({ released: [], ...body }, c, v03)[0]) return true;
  const v = isObj(body.value) ? body.value : null;
  for (const lim of c.limits ?? []) {
    if ("actions" in lim && !lim.actions.some(a => patMatch(body.action ?? "", a))) continue;
    const u = lim.unit;
    if (v !== null && v.unit === u) {
      const amt = amountUnits(v.amount, u);
      if (["per_effect", "per_call"].some(m => m in lim && amt > amountUnits(lim[m], u))) return true;
    }
    if (callAmounts !== null && "per_call" in lim && (callAmounts.get(u) ?? 0n) > amountUnits(lim.per_call, u)) return true;
  }
  return false;
}
function revocationWindow(node) {
  const w = (node.revocation || {}).window ?? 0;
  if (typeof w !== "number" || !Number.isFinite(w) || w < 0) throw new Malformed("revocation window must be a non-negative number of seconds");
  if (w > MAX_REVOCATION_WINDOW) throw new Malformed(`revocation window of ${fmt(w)}s exceeds the ${MAX_REVOCATION_WINDOW}s maximum (spec 5.12.1)`);
  return w;
}
const fmt = n => String(n); // Python's :g for the integer and short decimal times used in reasons

// ---- effect closure (spec 5.16, v0.3.26) and signed carried state (spec 10.7.1, v0.3.26) ----
const CLOSURE_VANTAGES = ["egress", "receiver"];
const STATE_MEMBERS = ["spent", "approvals_used", "period_totals", "held", "approvals_held", "operations_held", "operations_done",
  "approvals_withdrawn"];   // v0.3.42
const isObj = v => !!v && typeof v === "object" && !Array.isArray(v);
// spec 5.14.1 (v0.3.32): the classes of rewrite a grant can permit, a grant's `rewrite` member and a forwarding record's form
const REWRITE_RULES = ["redact", "narrow"];
const idsOk = v => (typeof v === "string" && v.length > 0) || (Array.isArray(v) && v.length > 0 && v.every(x => typeof x === "string" && x.length > 0));
export const rewriteOk = v => Array.isArray(v) && v.length > 0 && v.every(e => isObj(e) && "rules" in e
  && Object.keys(e).every(k => ["rules", "by", "operator"].includes(k)) && ("by" in e || "operator" in e)
  && Array.isArray(e.rules) && e.rules.length > 0 && e.rules.every(r => REWRITE_RULES.includes(r)) && new Set(e.rules).size === e.rules.length
  && ["by", "operator"].every(m => !(m in e) || idsOk(e[m])));
export const forwardingOk = f => {
  try { toTime(f.t); } catch { return false; }
  const h = f.hop;
  return typeof h === "number" && Number.isInteger(h) && h >= 1
    && ["forwarded_by", "to"].every(m => typeof f[m] === "string" && f[m].length > 0)
    && ["args_in", "args_out"].every(m => typeof f[m] === "string" && /^[0-9a-f]{64}$/.test(f[m]))
    && ["none", ...REWRITE_RULES].includes(f.rewrite);
};
const patterns = v => Array.isArray(v) && v.length > 0 && v.every(p => typeof p === "string" && p.length > 0);
const okTime = v => { try { toTime(v); return true; } catch { return false; } };
// spec 5.16: a closure's form. Each listed effect is an executed-effect body with its audience, or, withheld, only its
// identity digest.
function closureOk(c) {
  const itemOk = x => {
    if (!isObj(x)) return false;
    if (Object.keys(x).length === 1 && "digest" in x) return typeof x.digest === "string" && HEX64.test(x.digest);
    return typeof x.action === "string" && typeof x.resource === "string" && CEILING.includes(x.effect)
      && typeof x.audience === "string" && x.audience.length > 0 && "t" in x && okTime(x.t);
  };
  // spec 5.16.1 (v0.3.27): a closure may cite the segment of its observer's egress log it is sealed in, with one inclusion
  // proof per listed effect
  if ("segment" in c || "sealed" in c) {
    if (!(typeof c.segment === "string" && c.segment.length > 0 && Array.isArray(c.sealed) && Array.isArray(c.effects) && c.sealed.length === c.effects.length
        && c.sealed.every(q => isObj(q) && Object.keys(q).sort().join() === "index,path" && Number.isInteger(q.index) && q.index >= 0 && Array.isArray(q.path)))) return false;
  }
  return okTime(c.t) && CLOSURE_VANTAGES.includes(c.vantage) && patterns(c.covers) && typeof c.observed_by === "string" && c.observed_by.length > 0
    && typeof c.invocation_digest === "string" && HEX64.test(c.invocation_digest) && Array.isArray(c.effects) && c.effects.every(itemOk);
}
// spec 5.16.1 (v0.3.27): a sealed segment of an observer's egress log: its window [from, to), the number of outbound requests
// in it, how many of them are bound to no call, and the RFC 9162 root over them all.
function segmentOk(g) {
  let f, e;
  try { f = toTime(g.from); e = toTime(g.to); toTime(g.t); } catch { return false; }
  const ints = ["seq", "count", "unbound"].every(m => Number.isInteger(g[m]) && g[m] >= 0);
  return typeof g.id === "string" && g.id.length > 0 && typeof g.observed_by === "string" && g.observed_by.length > 0
    && CLOSURE_VANTAGES.includes(g.vantage) && patterns(g.covers) && ints && g.unbound <= g.count
    && (g.seq === 0) === !("prev" in g) && (!("prev" in g) || (typeof g.prev === "string" && HEX64.test(g.prev)))
    && typeof g.root === "string" && HEX64.test(g.root) && f < e;
}
const closureItemId = x => Object.keys(x).length === 1 && "digest" in x ? x.digest : approvalDigest(x);
// spec 10.7.1: the state a state record carries is the carried state of spec 10.7, and nothing else.
function carriedStateOk(st) {
  if (!isObj(st) || Object.keys(st).some(m => !STATE_MEMBERS.includes(m))) return false;
  try {
    const own = m => Object.hasOwn(st, m) ? st[m] : {};
    const sp = own("spent"), au = own("approvals_used"), pt = own("period_totals");
    if (!isObj(sp) || !Object.values(sp).every(v => Number.isInteger(v) && v >= 0)) return false;
    if (!isObj(au) || !Object.values(au).every(v => Array.isArray(v) && v.length === 2 && v.every(x => typeof x === "string"))) return false;
    if (!isObj(pt)) return false;
    for (const v of Object.values(pt)) amountUnits(v);
    heldOf(st); approvalsHeldOf(st); operationsOf(st, "operations_held"); operationsOf(st, "operations_done"); approvalsWithdrawnOf(st);
  } catch { return false; }
  return true;
}
function stateRecordOk(r) {
  if (!(typeof r.id === "string" && r.id.length > 0 && Number.isInteger(r.seq) && r.seq >= 0)) return false;
  if ((r.seq === 0) !== !("prev" in r)) return false;
  if (["prev", "packet"].some(m => m in r && !(typeof r[m] === "string" && HEX64.test(r[m])))) return false;
  return okTime(r.t) && carriedStateOk(r.state);
}
// spec 10.7.1: what a stream only ever adds to. Spending and period totals never fall, and a recorded approval use,
// completed operation or withdrawal (v0.3.42) is never forgotten. Holds may be released, so they are not compared.
function monotone(a, b) {
  for (const [k, v] of Object.entries(a.spent ?? {})) if (((b.spent ?? {})[k] ?? -1) < v) return false;
  for (const [k, v] of Object.entries(a.period_totals ?? {}))
    if (!Object.hasOwn(b.period_totals ?? {}, k) || amountUnits(b.period_totals[k]) < amountUnits(v)) return false;
  for (const m of ["approvals_used", "operations_done"])
    for (const [k, v] of Object.entries(a[m] ?? {})) if (canon((b[m] ?? {})[k] ?? null) !== canon(v)) return false;
  // v0.3.42: a carried withdrawal is never forgotten. Only an earlier withdrawal of the same approval may replace it.
  for (const [k, v] of Object.entries(a.approvals_withdrawn ?? {})) {
    const w = Object.hasOwn(b.approvals_withdrawn ?? {}, k) ? b.approvals_withdrawn[k] : null;
    if (w === null || toTime(w.t) > toTime(v.t)) return false;
  }
  return true;
}

// spec 5.10.3 (v0.3.42): an approval's `max_total: {amount, unit, period, of?}`, and `shown_total: {amount, unit}` beside it.
// null where the approval names no max_total. A member of the wrong form, a max_total whose `of` is not on the call's chain,
// or a shown_total without max_total, in another unit, or without issued_at, is malformed: unresolved (I7), need approval.
function approvalTotals(ap, chain) {
  const aid = showId(ap.id);
  const bad = why => check(true, "unresolved", "I7", `approval ${aid}: ${why}`, { need: "approval", ref: aid });
  if (!("max_total" in ap)) { if ("shown_total" in ap) bad("shown_total is only valid beside max_total"); return null; }
  const mt = ap.max_total;
  const ks = isObj(mt) ? Object.keys(mt) : [];
  if (!(isObj(mt) && ["amount", "unit", "period"].every(k => ks.includes(k)) && ks.every(k => ["amount", "unit", "period", "of"].includes(k))))
    bad("max_total must be {amount, unit, period, of?}");
  let unit, cap;
  try { unit = unitOf(mt.unit); cap = amountUnits(mt.amount, unit); } catch (e) { if (e instanceof Malformed) bad(`max_total: ${e.message}`); throw e; }
  const per = mt.period;
  if (typeof per !== "number" || !Number.isInteger(per) || per <= 0) bad("max_total.period must be a positive whole number of seconds");
  if ("of" in mt && !(typeof mt.of === "string" && mt.of.length > 0)) bad("max_total.of must name a node of the call's chain");
  const of = "of" in mt ? mt.of : chain[0].id;
  if (!chain.some(n => n.id === of)) bad(`max_total names ${of}, which is not on the call's chain`);
  const out = { of, unit, cap, amount: mt.amount, period: per, shown: null, ap };
  if ("shown_total" in ap) {
    const st = ap.shown_total;
    if (!(isObj(st) && Object.keys(st).sort().join() === "amount,unit")) bad("shown_total must be {amount, unit}");
    let shown;
    try { shown = amountUnits(st.amount, unitOf(st.unit)); } catch (e) { if (e instanceof Malformed) bad(`shown_total: ${e.message}`); throw e; }
    if (st.unit !== unit) bad("shown_total must be in max_total's unit");
    if (!("issued_at" in ap)) bad("shown_total is only valid beside issued_at");
    Object.assign(out, { shown, shownAmount: st.amount });
  }
  return out;
}

// ---- evaluation (spec 10) ----
// state (spec 10.6): { approvals_used: {id: [invocation, digest]}, spent: {node: points}, period_totals: {key: amount} },
// read on entry and updated on exit, so approval single use, risk budgets and period limits hold across packets.
// spec 5.2.1 (v0.3.52): one id, one signer, two contents. The kinds whose records carry an id, checked for it, and the party a
// record of each kind is signed by. From Oleg Frolenko's Sanction Gate withdrawals and Takao Sato's receipt case (#199).
const EQUIVOCATION_KINDS = ["mandates", "delegations", "intents", "interpretations", "invocations", "effects", "approvals", "findings",
  "call_statements", "forwardings", "revocations", "attenuations"];
const SIGNER_PARTY = { attenuation: "issuer", mandate: "issuer", delegation: "delegator", interpretation: "host", invocation: "host", decision: "host",
  effect: "server", call_statement: "server", approval: "approver", forwarding: "forwarder" };
const signerParty = (o, keys, kid) => {
  const k = typeof kid === "string" && Object.hasOwn(keys, kid) ? keys[kid] : null;
  const roles = k && Array.isArray(k.roles) ? k.roles : [];
  if (o.kind === "revocation") return roles.includes("approver") && !roles.includes("issuer") ? "approver" : "issuer";
  if (o.kind === "intent" || o.kind === "finding") return roles.includes("host") ? "host" : (o.kind === "intent" ? "issuer" : "server");
  return Object.hasOwn(SIGNER_PARTY, o.kind) ? SIGNER_PARTY[o.kind] : "host";
};
// spec 5.2.1 (v0.3.52): a signer's own contradiction under one id taints every result, as a malformed packet does
const allViolated = (pk, reason, blame) => allUnresolved(pk, reason).map(r => result(r.id, "violated", "I7", reason, blame));
const allUnresolved = (pk, reason) => {
  let invs = Array.isArray(pk.invocations) ? pk.invocations : [];
  if (invs.every(isRecord) && !unsafeNumber(pk)) {   // spec 10.2.1 (v0.3.28): results in canonical order
    try { invs = causalOrder(invs, pk.amep_version === "0.3"); } catch { /* an order that can't be worked out is left as given */ }
  }
  const ids = invs.map(i => isRecord(i) ? showId(i.id) : "?");
  return (ids.length ? ids : ["-"]).map(id => result(id, "unresolved", "I7", reason, null, [{ need: "well_formed_packet", ref: "-" }]));
};
// ---------------- spec 5.4.1 (v0.3.51): an organisation's own rule for setting a grant's limits ----------------
// From Rachel Kimber (Full Circle Impact). The key set binds an issuance_policy to the key that signs root mandates; the
// mandate cites the reviews its issuer relied on (reviewed_by). AMEP doesn't judge whether a number is wise, only whether
// the organisation followed its own signed rule. Kept apart from the rest of the evaluation.
const POLICY_MEMBERS = new Set(["id", "kind", "controller", "reviewers", "rules", "maxima", "proof"]);
const POLICY_RULE_TRIGGERS = ["budget_above", "limit_above", "actions", "resources"];
const POLICY_RULE_MEMBERS = new Set([...POLICY_RULE_TRIGGERS, "reviews", "rationale"]);
const isPlain = x => x !== null && typeof x === "object" && !Array.isArray(x);
const policyUnitAmount = x => {
  if (!(isPlain(x) && Object.keys(x).length === 2 && "unit" in x && "amount" in x && typeof x.unit === "string" && UNIT.test(x.unit))) return false;
  try { amountUnits(x.amount, x.unit); } catch (e) { if (e instanceof Malformed) return false; throw e; }
  return true;
};
export function issuancePolicyProblem(pol) {
  if (!isPlain(pol) || pol.kind !== "issuance_policy") return "not an issuance_policy";
  const extra = Object.keys(pol).filter(k => !POLICY_MEMBERS.has(k)).sort();
  if (extra.length) return `member not understood (${extra.join(", ")})`;
  if (!(typeof pol.id === "string" && pol.id && typeof pol.controller === "string" && pol.controller)) return "id and controller must be non-empty strings";
  const rv = "reviewers" in pol ? pol.reviewers : [];
  if (!(Array.isArray(rv) && rv.every(x => typeof x === "string" && x))) return "reviewers must be a list of identifiers";
  const rules = "rules" in pol ? pol.rules : [];
  if (!Array.isArray(rules)) return "rules must be a list";
  for (const [i, r] of rules.entries()) {
    if (!isPlain(r) || Object.keys(r).some(k => !POLICY_RULE_MEMBERS.has(k))) return `rule ${i}: not a rule, or a member not understood`;
    if (!POLICY_RULE_TRIGGERS.some(k => k in r)) return `rule ${i}: names no condition`;
    if ("reviews" in r && !(unsignedInteger(r.reviews) && r.reviews >= 1)) return `rule ${i}: reviews must be a whole number of at least 1`;
    if ("rationale" in r && r.rationale !== true) return `rule ${i}: rationale must be true where given`;
    if (!("reviews" in r) && !("rationale" in r)) return `rule ${i}: requires nothing`;
    if ("budget_above" in r && !unsignedInteger(r.budget_above)) return `rule ${i}: budget_above must be an unsigned integer`;
    if ("limit_above" in r && !policyUnitAmount(r.limit_above)) return `rule ${i}: limit_above must be {unit, amount}`;
    for (const k of ["actions", "resources"])
      if (k in r && !(Array.isArray(r[k]) && r[k].length && r[k].every(x => typeof x === "string" && x))) return `rule ${i}: ${k} must be a non-empty list of patterns`;
  }
  const mx = "maxima" in pol ? pol.maxima : {};
  if (!(isPlain(mx) && Object.keys(mx).every(k => k === "budget" || k === "limits"))) return "maxima must be {budget?, limits?}";
  if ("budget" in mx && !unsignedInteger(mx.budget)) return "maxima.budget must be an unsigned integer";
  if ("limits" in mx && !(Array.isArray(mx.limits) && mx.limits.every(policyUnitAmount))) return "maxima.limits must be a list of {unit, amount}";
  return null;
}
// Whether two action or resource patterns can name a common value (a trailing * matches any suffix)
const patternsOverlap = (a, b) => {
  const fa = a.endsWith("*") ? a.slice(0, -1) : null, fb = b.endsWith("*") ? b.slice(0, -1) : null;
  if (fa === null && fb === null) return a === b;
  if (fa !== null && fb !== null) return fa.startsWith(fb) || fb.startsWith(fa);
  return fa !== null ? b.startsWith(fa) : a.startsWith(fb);
};
const grantLimitAmounts = (claims, unit) => (Array.isArray(claims.limits) ? claims.limits : [])
  .filter(l => isPlain(l) && l.unit === unit).flatMap(l => ["per_effect", "per_call", "per_period"].filter(m => m in l).map(m => amountUnits(l[m], unit)));
const policyRuleApplies = (rule, claims, v03) => {
  if ("budget_above" in rule && (!("budget" in claims) || claims.budget > rule.budget_above)) return true;
  const la = rule.limit_above;
  if (la && grantLimitAmounts(claims, la.unit).some(a => a > amountUnits(la.amount, la.unit))) return true;
  for (const k of ["actions", "resources"])
    if (k in rule && grantsOf(claims, v03).some(gr => gr[k].some(g => rule[k].some(x => patternsOverlap(g, x))))) return true;
  return false;
};
// spec 5.4.1: what a review signs: the mandate without proof and without reviewed_by, so the mandate can cite it
export const reviewedDigest = m => digest(Object.fromEntries(Object.entries(m).filter(([k]) => k !== "proof" && k !== "reviewed_by")));

export function evaluateText(text, keys, sigOk, extraProtected = [], state = {}) {
  let pk;
  try { pk = parseStrict(text); } catch (e) { return [result("-", "unresolved", "I7", `malformed packet text: ${e.message}`, null, [{ need: "well_formed_packet", ref: "-" }])]; }
  return evaluate(pk, keys, sigOk, extraProtected, state);
}
// An exception never escapes evaluate: a packet the evaluation can't get through is malformed, and every invocation in it is
// unresolved (I7), with the verifier state as it was on entry (spec 10.5 and P4, v0.3.40).
export function evaluate(pk, keys, sigOk, extraProtected = [], state = {}) {
  const saved = isRecord(state) ? JSON.parse(JSON.stringify(state)) : null;
  try {
    return evaluateOnce(pk, keys, sigOk, extraProtected, state);
  } catch (e) {
    if (saved !== null) { for (const k of Object.keys(state)) delete state[k]; Object.assign(state, saved); }
    if (!isRecord(pk)) return [result("-", "unresolved", "I7", "packet is not a JSON object", null, [{ need: "well_formed_packet", ref: "-" }])];
    return allUnresolved(pk, `malformed packet: it could not be evaluated (${e && e.name}: ${e && e.message})`);
  }
}
function evaluateOnce(pk, keys, sigOk, extraProtected = [], state = {}) {
  if (!pk || typeof pk !== "object" || Array.isArray(pk)) return [result("-", "unresolved", "I7", "packet is not a JSON object", null, [{ need: "well_formed_packet", ref: "-" }])];
  let bad = unsafeNumber(pk);
  if (bad) return allUnresolved(pk, `number outside the I-JSON range at ${bad}`); // spec 12.1
  bad = malformedReason(pk);
  if (bad) return allUnresolved(pk, `malformed packet: ${bad}`); // spec 12.1 (v0.3)
  bad = packetShapeProblem(pk);
  if (bad) return allUnresolved(pk, `malformed packet: ${bad}`); // spec 5.2 (v0.3.40): record lists are arrays of objects
  const version = pk.amep_version ?? null;
  if (![null, "0.2", "0.3"].includes(version)) return allUnresolved(pk, `unsupported amep_version ${JSON.stringify(version)}`); // spec 16
  const v03 = version === "0.3";
  if (v03) { const te = timeEvidenceProblem(pk); if (te) return allUnresolved(pk, `malformed packet: ${te}`); }
  // Object ids are unique within a packet (spec 5.2, v0.3): two objects with one id would let a receipt or a
  // statement be read as evidence for the wrong one.
  // spec 5.2.1 (v0.3.52): two records with one id signed by one key decide before a duplicate id, once signatures can be
  // checked (below), so the duplicate's malformed result waits for that
  const seenIds = new Set();
  let duplicate = null;
  for (const kind of ["mandates", "delegations", "intents", "interpretations", "invocations", "effects", "approvals", "findings", "call_statements", "forwardings"])
    for (const o of kind !== "forwardings" ? pk[kind] || [] : Array.isArray(pk[kind]) ? pk[kind] : []) if (o && typeof o === "object" && typeof o.id === "string") {
      if (seenIds.has(o.id) && duplicate === null) duplicate = `malformed packet: duplicate object id ${JSON.stringify(o.id)}`;
      seenIds.add(o.id);
    }
  // spec 10.2.1 (v0.3.28): evaluate in the order the records sign, never in the order the packet happens to list them
  pk = canonicalPacket(pk);
  // signature valid AND the signing key holds a role allowed for this object kind (spec 12.5), under the exact
  // Ed25519 acceptance rule; AMEP 0.3 packets must use domain-separated (version 2) proofs
  // spec 12.4: a key marked revoked, or used outside its nbf-exp interval, signs nothing. An object is placed in the
  // key's interval by its own time (t, or executed.t); an object with no time of its own is checked for revocation only.
  // spec 12.4 (v0.3.22, stafordtituss/amep#125): a grant (mandate or delegation) is placed by its signer's claimed
  // issued_at, and a key may carry revoked_at, the instant from which it signs nothing. A claim that puts the grant outside
  // the interval is the signer's own word against it; a claim inside it, where the interval ends, still needs proof of
  // existence (spec 12.4.1).
  const ownTime = o => o.t !== undefined ? o.t : o.executed && typeof o.executed === "object" && o.executed.t !== undefined ? o.executed.t
    : (o.kind === "mandate" || o.kind === "delegation" || o.kind === "approval") ? o.issued_at : undefined;   // approval: spec 5.10 (v0.3.28)
  const keyStatusOk = (k, o) => {
    if ("revoked" in k && k.revoked !== false) return false;
    if (!("nbf" in k) && !("exp" in k) && !("revoked_at" in k)) return true;
    const own = ownTime(o);
    if (own === undefined) return true;
    try {
      const t = toTime(own);
      if ("nbf" in k && t < toTime(k.nbf)) return false;
      if ("exp" in k && t >= toTime(k.exp)) return false;
      if ("revoked_at" in k && t >= toTime(k.revoked_at)) return false;
      return true;
    } catch { return false; }
  };
  // spec 12.5.2 (v0.3.23): a group of keys with a threshold, defined in the key set (`group`: members and threshold), may sign
  // a revocation or a status as a body. Such a record carries `signer` (the group) and `proofs`, a proof set: one version-2
  // proof per member, each over the record without `proofs`. Every proof must verify; the record is the group's only if
  // at least `threshold` distinct members signed. Fewer is not a body action, so the record is ignored, not unverifiable.
  // After TUF's role thresholds, JWS General JSON Serialization (RFC 7515 7.2.1) and COSE_Sign (RFC 9052 4.1): each
  // signer stays visible, which a threshold signature (RFC 9591) would hide.
  const proofSet = o => {
    if (!v03 || !o || typeof o !== "object" || Array.isArray(o) || !Object.hasOwn(o, "proofs")) return null;
    if (Object.hasOwn(o, "proof") || !["revocation", "status"].includes(o.kind) || !Array.isArray(o.proofs) || !o.proofs.length
        || typeof o.signer !== "string") return { state: "bad", cause: "missing" };
    const g = Object.hasOwn(keys, o.signer) ? keys[o.signer] : null;
    const grp = g && typeof g === "object" ? g.group : null;
    if (!grp || typeof grp !== "object" || !Array.isArray(grp.members) || !Number.isInteger(grp.threshold) || grp.threshold < 1)
      return { state: "bad", cause: "unknown_key" };
    if (!(Array.isArray(g.roles) ? g.roles : []).some(r => signerRoles(o.kind).includes(r))) return { state: "bad", cause: "role" };
    const counted = new Set();
    const bare = Object.fromEntries(Object.entries(o).filter(([m]) => m !== "proofs"));
    for (const pr of o.proofs) {
      if (!pr || typeof pr !== "object" || Array.isArray(pr) || pr.alg !== "Ed25519" || pr.v !== 2 || typeof pr.kid !== "string") return { state: "bad", cause: "invalid" };
      const k = Object.hasOwn(keys, pr.kid) ? keys[pr.kid] : null;
      if (!k || typeof k !== "object" || k.alg !== "Ed25519") return { state: "bad", cause: "unknown_key" };
      if (!keyStatusOk(k, o)) return { state: "bad", cause: "key_status" };
      if (!ed25519StrictOk(k.x, pr.sig)) return { state: "bad", cause: "invalid" };
      let ok; try { ok = sigOk({ ...bare, proof: pr }, k); } catch { ok = false; }
      if (!ok) return { state: "bad", cause: "invalid" };
      if (grp.members.includes(pr.kid)) counted.add(pr.kid);
    }
    return counted.size >= grp.threshold ? { state: "ok" } : { state: "short", cause: "below_threshold" };
  };
  // spec 12.4.1 (v0.3.28): a record signed by a key whose interval ends counts only with proof that it existed before the
  // end, whatever its kind. Grants keep their own check (step 2), so their gap names them; time instruments and log
  // checkpoints are trusted as instruments.
  const poeCache = new Map();
  const verify = o => {
    if (!verifyRaw(o)) return false;
    if (!v03 || !o || typeof o !== "object" || Array.isArray(o) || POE_EXEMPT.includes(o.kind)) return true;
    if (!poeCache.has(o)) poeCache.set(o, recordExisted(o));
    return poeCache.get(o);
  };
  const verifyRaw = o => {
    const ps = proofSet(o); if (ps) return ps.state === "ok";
    if (!o || typeof o !== "object" || !o.proof || o.proof.alg !== "Ed25519") return false;
    const pv = "v" in o.proof ? o.proof.v : 1;
    if (![1, 2].includes(pv) || (v03 && pv !== 2)) return false;
    const k = keys[o.proof.kid]; if (!k || k.alg !== "Ed25519") return false;
    if (!(k.roles || []).some(r => signerRoles(o.kind).includes(r))) return false;
    if (!keyStatusOk(k, o)) return false;
    if (!ed25519StrictOk(k.x, o.proof.sig)) return false;
    try { return sigOk(o, k); } catch { return false; }
  };
  // spec 5.2.1 (v0.3.52): two verified records with one id, signed by one key, with different content; or (carried) a
  // withdrawal whose id and key are those of one carried in verifier state, with another digest. Returns [reason, blame].
  const equivocation = (lists, carried = null) => {
    const signed = o => {
      if (verifyRaw(o)) return true;
      // a withdrawal may be signed by the approver's own key (spec 5.10.2), as withdrawalSigned accepts it
      const kid = kidOf(o), k = kid !== null && Object.hasOwn(keys, kid) ? keys[kid] : null;
      const roles = k && Array.isArray(k.roles) ? k.roles : [];
      if (!(o.kind === "revocation" && roles.includes("approver") && !roles.includes("issuer") && o.proof && typeof o.proof === "object")) return false;
      const saved = keys[kid]; keys[kid] = { ...k, roles: ["issuer"] };
      try { return verifyRaw(o); } finally { keys[kid] = saved; }
    };
    const groups = new Map();
    for (const m of EQUIVOCATION_KINDS) for (const o of Array.isArray(lists[m]) ? lists[m] : []) {
      const kid = isObj(o) ? kidOf(o) : null;
      if (!isObj(o) || typeof o.id !== "string" || typeof kid !== "string") continue;
      const g = JSON.stringify([o.id, kid]);
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(o);
    }
    for (const [g, os] of groups) {
      const [oid, kid] = JSON.parse(g);
      const ds = new Map();
      for (const o of os) { const d = digest(o); if (!ds.has(d)) ds.set(d, o); }
      if (ds.size > 1) {
        const both = [...ds.values()].filter(signed);
        if (both.length > 1) return [`${oid}: key ${kid} signed two different records under this id: its own signed contradiction`, signerParty(both[0], keys, kid)];
      }
    }
    for (const w of carried ? Object.values(carried) : []) {
      if (!("digest" in w)) continue;
      for (const o of groups.get(JSON.stringify([w.ref, w.kid])) ?? [])
        if (o.kind === "revocation" && digest(o) !== w.digest && signed(o))
          return [`${w.ref}: key ${w.kid} signed a withdrawal under this id other than the one carried from an earlier packet: its own signed contradiction`,
            signerParty(o, keys, w.kid)];
    }
    return null;
  };
  // spec 12.5 (v0.3): a key may name the operator that controls it. Two keys with the same operator are one party for
  // observer independence (I10), whatever identifiers their records use.
  const operatorOf = o => { const kid = kidOf(o);
    const k = typeof kid === "string" && Object.hasOwn(keys, kid) ? keys[kid] : null;
    return k && typeof k.operator === "string" ? k.operator : null; };
  // spec 12.5 (v0.3.13): a key may name the party that holds it (`controller`), as the verifier's trusted input
  const controllerOf = o => { const kid = kidOf(o);
    const k = typeof kid === "string" && Object.hasOwn(keys, kid) ? keys[kid] : null;
    return k && typeof k.controller === "string" && k.controller ? k.controller : null; };
  // one party, for observer independence (I10): the same signing key, or keys of the same named operator (spec 12.5). The key
  // matters, not the identifiers a record uses: a host that signs its own "not executed", or its own receipt, with its invocation
  // key is the actor, whatever it puts in observed_by. Found by the exhaustive model check in formal/ (v0.3.2).
  const kidOf = o => (o && typeof o === "object" && o.proof && typeof o.proof === "object" && typeof o.proof.kid === "string") ? o.proof.kid
    : (v03 && o && typeof o === "object" && Array.isArray(o.proofs) && typeof o.signer === "string") ? o.signer : null;
  if (v03) { const eq = equivocation(pk); if (eq) return allViolated(pk, ...eq); }
  if (duplicate !== null) return allUnresolved(pk, duplicate);
  // spec 12.5.1 (v0.3.12): a receipt or call statement may name the collector its record was made from (`source`). A record
  // made from the actor's side is the actor's, whoever signs it. It counts as independent only if its source is shown to be
  // another party: not the invocation's key, and, where the invocation's key names an operator, a source whose operator (from
  // the key set, else as stated) is known and different. From Mikhail Sergeev's shared-collector case for
  // draft-templeman-scitt-measurement-capsule (issue 7): two Issuers, one collector.
  const sourceSide = (o, inv) => {
    if (!o || typeof o !== "object" || !Object.hasOwn(o, "source")) return false;
    const s = o.source;
    if (!s || typeof s !== "object" || Array.isArray(s) || !Object.keys(s).length || Object.keys(s).some(m => m !== "kid" && m !== "operator")
        || Object.values(s).some(v => typeof v !== "string" || !v)) return true;
    if ("kid" in s && s.kid === kidOf(inv)) return true;
    const iop = operatorOf(inv);
    if (iop === null) return false;
    const k = "kid" in s && Object.hasOwn(keys, s.kid) ? keys[s.kid] : null;
    const sop = k && typeof k.operator === "string" ? k.operator : (s.operator ?? null);
    return sop === null || sop === iop;
  };
  // spec 5.12.2 (v0.3.4): the clock skew a key's signer declares for the times it reports, in seconds, from the key set.
  const clockSkew = (o, fallback = 0) => { const kid = kidOf(o); const k = kid !== null && Object.hasOwn(keys, kid) ? keys[kid] : null;
    if (!k || !("clock_skew" in k)) return fallback;
    const v = k.clock_skew;
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > 3600) throw new Malformed(`key ${kid}: clock_skew must be a number of seconds from 0 to 3600`);
    return v; };
  // spec 5.12.2 (v0.3.20), stafordtituss/amep#116, from Jon Odalen (OWASP/Agentic-Evidence#21) and Brennan Zambo: an
  // order between two operators' clocks turns on a bound, and the bound is either declared by both keys or the default
  // AMEP supplies for a key that declares none. Which one is part of the conclusion.
  const declaresSkew = o => { const kid = kidOf(o); return kid !== null && Object.hasOwn(keys, kid) && "clock_skew" in keys[kid]; };
  const skewBasis = (a, b, fallback) => fallback > 0 && !(declaresSkew(a) && declaresSkew(b)) ? "default" : "declared";
  // How far an order resting on the default could still be reversed: each key's declared skew, or for a key that declares
  // none, the most it could declare (3600 seconds, Section 12.4)
  const skewReach = (a, b) => clockSkew(a, 3600) + clockSkew(b, 3600);
  // spec 5.12.2 (v0.3.20), stafordtituss/amep#116 and OWASP/Agentic-Evidence#53: what an ordering gap records. Each source's
  // bound and basis: declared by its key, the default between named operators, or assumed (no operator named, so the
  // times are compared as if one clock made both). The pair's basis is the weakest of the two. apparent_order is the order
  // the reported times suggest (the time relative to the boundary) and margin how far apart they are: the order stands
  // once the true combined skew is known to be below the margin.
  const sourceBound = (o, fallback) => ({ key: kidOf(o), operator: operatorOf(o), bound: clockSkew(o, fallback),
    basis: declaresSkew(o) ? "declared" : fallback > 0 ? "default" : "assumed" });
  const orderOf = (a, b, fallback, t, boundary) => {
    const bounds = [sourceBound(a, fallback), sourceBound(b, fallback)];
    const basis = bounds.some(x => x.basis === "default") ? "default" : bounds.some(x => x.basis === "assumed") ? "assumed" : "declared";
    return { bound: bounds[0].bound + bounds[1].bound, basis, bounds,
      apparent_order: ms(t) < ms(boundary) ? "before" : ms(t) > ms(boundary) ? "after" : "at", margin: Math.abs(ms(t) - ms(boundary)) / 1000 };
  };
  // spec 12.4.1 (v0.3.22): where a grant's key stops signing (exp, revoked_at), and whether the grant provably existed
  // before. Proof is a retirement manifest in the trusted key set, or a citation: a record of another operator that
  // commits to the grant's digest (an invocation's authority_digest, a child's parent_digest, or a receipt or statement
  // bound to such an invocation), timed before the end by more than the two clocks' bound (spec 5.12.2).
  const keyOfObj = o => { const kid = kidOf(o); return kid !== null && Object.hasOwn(keys, kid) ? keys[kid] : null; };
  // v0.3.28: or where its records stop being trusted on their own word (suspect_from), and for any kind of record, with a
  // timestamp (spec 5.12.8) of its digest before the end as proof too
  const grantKeyEnd = g => {
    const k = keyOfObj(g); if (!k) return null;
    try {
      const ends = ["exp", "revoked_at", "suspect_from"].filter(f => f in k).map(f => toTime(k[f]));
      return ends.length ? Math.min(...ends) : null;
    } catch { return -Infinity; }
  };
  const recordExisted = o => { const end = grantKeyEnd(o); return end === null || existedBefore(o, end); };
  const existedBefore = (g, end) => {
    const k = keyOfObj(g), d = digest(g), grant = g.kind === "mandate" || g.kind === "delegation";
    if (k && k.retirement && typeof k.retirement === "object" && (grant ? ["grants", "records"] : ["records"])
      .some(m => Array.isArray(k.retirement[m]) && k.retirement[m].includes(d))) return true;
    const parties = [operatorOf(g)].filter(x => x !== null);
    for (const x of tsList) if (x.digest === d && teCounts(x, parties) && teAccuracy(x) !== null && ms(toTime(x.t)) + ms(teAccuracy(x)) < ms(end)) return true;
    let citers = [];
    if (grant) {
      for (const i of pk.invocations || []) if (i && i.authority_digest === d) {
        citers.push(i);
        const di = digest(i);
        for (const e of pk.effects || []) if (e && e.invocation_digest === di) citers.push(e);
        for (const c of pk.call_statements || []) if (c && c.invocation_digest === di) citers.push(c);
      }
      for (const x of pk.delegations || []) if (x && x.parent_digest === d) citers.push(x);
    } else {
      for (const lst of Object.values(pk)) if (Array.isArray(lst))
        for (const x of lst) if (x && typeof x === "object" && !Array.isArray(x) && x !== g && CITING.some(c => x[c] === d)) citers.push(x);
    }
    return citers.some(c => {
      if (!verifyRaw(c) || sameOperator(c, g)) return false;
      const own = ownTime(c); if (own === undefined) return false;
      try {
        const t = toTime(own), ga = operatorOf(g), ca = operatorOf(c);
        const fb = ga !== null && ca !== null && ga !== ca ? DEFAULT_CLOCK_SKEW : 0;
        const need = skewBasis(g, c, fb) === "default" ? skewReach(g, c) : clockSkew(g, fb) + clockSkew(c, fb);
        return ms(t) + ms(need) < ms(end);
      } catch { return false; }
    });
  };
  const sameOperator = (a, b) => { const ka = kidOf(a); if (ka !== null && ka === kidOf(b)) return true; const x = operatorOf(a); return x !== null && x === operatorOf(b); };
  // spec 5.12.5 (v0.3.23), from the Agent Passport System's lifecycle-outside-the-chain-standing family: a revocation or a
  // status counts only from a signer with standing over its target. As with a CRL from the certificate's issuer or one it
  // names (RFC 5280 cRLIssuer), and an OCSP answer from the CA, a responder it designates or one the relying party trusts
  // (RFC 6960 4.2.2.2): (1) a key whose controller is the controller of a key that signed the target or one of its
  // ancestors, or the root mandate's principal; (2) a key or group the target names in `revocation.by` (`standing.by` for a
  // standing status); (3) a key or group the key-set entry of the target's signing key names in `lifecycle.by`. The rule
  // decides only where one of these is stated (the signer's controller, or a `by`); otherwise the record counts, as before.
  // spec 5.12.4 (v0.3.23): a key-set entry may require a standing status for the grants its key signs (`standing`:
  // required, by, since); then only a status from `by`, dated at or after `since`, counts for them.
  const asList = v => typeof v === "string" ? [v] : Array.isArray(v) ? v.filter(x => typeof x === "string") : [];
  const requiredStanding = node => { const k = keyOfObj(node);
    return v03 && node && node.kind === "mandate" && k && k.standing && typeof k.standing === "object" && k.standing.required === true ? k.standing : null; };
  // spec 5.12.15 (v0.3.58), from Milenkovic's AIIM use case: a relying party's bound on the age of the status an action rests
  // on, per action, on the key-set entry of the key that signed the node, as lifecycle.by (5.12.5) and attested.max_age
  // (12.5.3) are. The smallest max_age among the entries that match the action applies.
  const statusMaxAge = (node, timed) => {
    const k = v03 ? keyOfObj(node) : null;
    const lc = k ? k.lifecycle : undefined;
    if (!lc || typeof lc !== "object" || Array.isArray(lc) || !Object.hasOwn(lc, "status_max_age")) return null;
    const rules = lc.status_max_age, kid = kidOf(node);
    if (!Array.isArray(rules) || !rules.length) throw new Malformed(`key ${kid}: lifecycle.status_max_age must be a non-empty list`);
    for (const r of rules) {
      const ok = r && typeof r === "object" && !Array.isArray(r) && Object.keys(r).every(m => ["actions", "effect", "max_age"].includes(m))
        && Number.isInteger(r.max_age) && r.max_age >= 0 && r.max_age <= MAX_RETENTION && (!Object.hasOwn(r, "effect") || CEILING.includes(r.effect))
        && (!Object.hasOwn(r, "actions") || (Array.isArray(r.actions) && r.actions.length > 0 && r.actions.every(a => typeof a === "string" && a)));
      if (!ok) throw new Malformed(`key ${kid}: each lifecycle.status_max_age entry is {actions?, effect?, max_age}, max_age a whole number of seconds from 0 to ${MAX_RETENTION}`);
    }
    const isObj = v => v && typeof v === "object" && !Array.isArray(v);
    const x = isObj(timed.executed) ? timed.executed : isObj(timed.declared) ? timed.declared : {};
    const hits = rules.filter(r => (!Object.hasOwn(r, "actions") || (typeof x.action === "string" && r.actions.some(a => patMatch(x.action, a))))
      && (!Object.hasOwn(r, "effect") || r.effect === x.effect)).map(r => r.max_age);
    return hits.length ? Math.min(...hits) : null;
  };
  const standingOver = (rec, target, chainNodes, member) => {
    if (!v03 || !target) return true;
    const signer = kidOf(rec), ctl = controllerOf(rec);
    if (member === "standing") {
      const req = requiredStanding(target);
      if (req) {
        if (signer === null || !asList(req.by).includes(signer)) return false;
        if (req.since !== undefined) { try { return toTime(rec.as_of) >= toTime(req.since); } catch { return false; } }
        return true;
      }
    }
    const own = target[member] && typeof target[member] === "object" ? asList(target[member].by) : [];
    const tk = keyOfObj(target), local = tk && tk.lifecycle && typeof tk.lifecycle === "object" ? asList(tk.lifecycle.by) : [];
    if (!own.length && !local.length && ctl === null) return true;
    if (signer !== null && (own.includes(signer) || local.includes(signer))) return true;
    if (ctl === null) return false;
    const at = chainNodes.indexOf(target);
    const root = chainNodes[0] && chainNodes[0].kind === "mandate" ? chainNodes[0] : {};
    if (chainNodes.slice(0, at + 1).some(n => controllerOf(n) === ctl) || root.principal === ctl) return true;
    // spec 5.12.5 (v0.3.29), from Matthew Fuchs (agent-action-model, runs acme-revokes-d1 and d1-signed-by-acme-issuer)
    // and stafordtituss/amep#137: whoever may delegate a hop may revoke it. For a delegation, that is a key whose
    // controller is a party spec 5.5 rule 1 lets sign it: the holder of its parent, where the parent names one, or the
    // root mandate's principal or issuer.
    if (member === "revocation" && target.kind === "delegation" && at > 0) {
      return typeof ctl === "string" && (ctl === holderOf(chainNodes[at - 1]) || ctl === root.issuer);
    }
    return false;
  };
  const ignoredOf = new Map();   // per invocation: lifecycle records that verified but don't count (spec 5.12.5)
  const opAttempts = new Map();  // per operation: earlier attempts, their hops and the counting revocations of them (spec 5.12.10)
  // spec 5.12.7 (v0.3.24): a revocation log. A key-set entry with role `log` names the log it signs for (`log`: id,
  // witnesses, quorum). A checkpoint (kind "checkpoint": log, size, root, t) is the log's signed tree head, after C2SP
  // tlog-checkpoint and RFC 9162 Section 4.10. It counts with `quorum` cosignatures (`cosignatures`, one version-2 proof
  // per witness over the checkpoint without proof and cosignatures, after C2SP tlog-cosignature) from witness keys of
  // operators other than the log's and the call's. Two verified checkpoints of one log at one size with different roots
  // are signed proof that the log equivocated.
  const checkpoints = v03 ? (pk.checkpoints || []).filter(c => c && typeof c === "object" && !Array.isArray(c)) : [];
  const cpBare = c => Object.fromEntries(Object.entries(c).filter(([m]) => m !== "cosignatures"));
  const logOf = c => { const k = keyOfObj(c); return k && k.log && typeof k.log === "object" && !Array.isArray(k.log) && k.log.id === c.log ? k.log : null; };
  const cpOk = c => c.kind === "checkpoint" && typeof c.log === "string" && Number.isInteger(c.size) && c.size >= 0
    && typeof c.root === "string" && /^[0-9a-f]{64}$/.test(c.root) && !!logOf(c) && verify(cpBare(c));
  const signedCps = checkpoints.filter(cpOk);   // signed by their log; used only through admitted(), below
  const cpDigest = c => digest(cpBare(c));
  const equivocating = new Set();
  for (const a of signedCps) for (const b of signedCps) if (a.log === b.log && a.size === b.size && a.root !== b.root) equivocating.add(a.log);
  // c carries its quorum of cosignatures, from witness keys of an operator other than the log's and the parties'
  const witnessed = (c, parties) => {
    const L = logOf(c), q = Number.isInteger(L.quorum) ? L.quorum : 0;
    if (q <= 0) return true;
    const ws = asList(L.witnesses), bare = Object.fromEntries(Object.entries(c).filter(([m]) => m !== "cosignatures" && m !== "proof")), seen = new Set();
    for (const cs of Array.isArray(c.cosignatures) ? c.cosignatures : []) {
      if (!cs || typeof cs !== "object" || cs.alg !== "Ed25519" || cs.v !== 2 || !ws.includes(cs.kid) || seen.has(cs.kid)) continue;
      const k = Object.hasOwn(keys, cs.kid) ? keys[cs.kid] : null;
      if (!k || k.alg !== "Ed25519" || !(Array.isArray(k.roles) && k.roles.includes("witness")) || typeof k.operator !== "string"
          || parties.includes(k.operator) || k.operator === operatorOf(c)) continue;
      let ok = false; try { ok = ed25519StrictOk(k.x, cs.sig) && sigOk({ ...bare, proof: cs }, k); } catch { ok = false; }
      if (ok) seen.add(cs.kid);
    }
    return seen.size >= q;
  };
  // spec 5.12.7 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 5): one admission gate for checkpoints. A checkpoint
  // counts only signed by its log and cosigned by the log's quorum of witnesses, of operators other than the log's and the
  // parties' (the call's, and for a time bound, the revoker's too). Every rule that uses a checkpoint (a revocation's or a
  // withdrawal's inclusion, the checkpoints a call or an effect cites, an effect receipt's own inclusion, a registration, a
  // status from a log, a stream's start) reaches one only through admitted(), so none can count an unwitnessed one. Until
  // v0.3.50 the inclusion of a revocation or a withdrawal was checked against any signed checkpoint.
  const cpAdmission = new Map();
  const admitted = (c, parties) => {
    const ps = [...new Set(parties.filter(x => x !== null && x !== undefined))].sort(), key = signedCps.indexOf(c) + "|" + JSON.stringify(ps);
    if (!cpAdmission.has(key)) cpAdmission.set(key, signedCps.includes(c) && witnessed(c, ps));
    return cpAdmission.get(key);
  };
  const callParties = inv => isObj(inv) ? [operatorOf(inv)] : [];
  // the admitted checkpoint of log L that the digest d cites (spec 5.12.7: without cosignatures, proof kept), or null
  const admittedByDigest = (d, L, parties) => {
    if (typeof d !== "string") return null;
    const c = signedCps.find(x => cpDigest(x) === d) ?? null;
    return c !== null && c.log === L && admitted(c, parties) ? c : null;
  };
  // RFC 9162 Section 2.1.3.2: a revocation's inclusion in the tree a checkpoint commits to. The issuer signs before the log
  // places it, so the proof travels beside it, unsigned, in `inclusions` ({log, digest, index, size, path}): it is
  // checked against the checkpoint's root, which the log and its witnesses signed. The leaf is the revocation's digest,
  // as UTF-8, hashed with the 0x00 prefix.
  const hexBytes = h => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)));
  const mh = (...parts) => { const b = new Uint8Array(parts.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of parts) { b.set(x, o); o += x.length; } return sha256Hex(b); };
  const leafOf = r => mh(Uint8Array.of(0), new TextEncoder().encode(digest(r)));
  const inclusionOf = (r, L) => { let d; try { d = digest(r); } catch { return null; }
    return (pk.inclusions || []).find(x => x && typeof x === "object" && !Array.isArray(x) && x.log === L && x.digest === d) ?? null; };
  // spec 5.12.7 (v0.3.33): the lowest index at which an effect receipt of this call, from outside the call's side, is shown
  // included in a verified, witnessed checkpoint of log L. null where none is.
  // [index, null] where rec is shown included (RFC 9162 2.1.3.2) in an admitted checkpoint of L; otherwise [null, cause],
  // cause "no_quorum" where only a checkpoint without its witness quorum shows it, else null
  const shownIncluded = (rec, L, parties) => {
    const le = inclusionOf(rec, L);
    if (!le) return [null, null];
    const shows = signedCps.filter(c => c.log === L && c.size === le.size && included(leafOf(rec), le.index, le.size, le.path, c.root));
    if (shows.some(c => admitted(c, parties))) return [le.index, null];
    return [null, shows.length ? "no_quorum" : null];
  };
  const loggedBefore = (effs, rid, inv, L) => {
    let best = null;
    if (equivocating.has(L)) return null;
    for (const e of effs) {
      if (!e || typeof e !== "object" || Array.isArray(e) || e.invocation !== rid || !verify(e) || actorSide(e, inv)) continue;
      const [i] = shownIncluded(e, L, callParties(inv));
      if (i === null) continue;
      const cand = [i, String(kidOf(e))];
      if (best === null || cand[0] < best[0] || (cand[0] === best[0] && cmpLabel(cand[1], best[1]) < 0)) best = cand;
    }
    return best;   // [index, kid of the receipt's signer]: the order also rests on that receipt being signed after its effect
  };
  const included = (leaf, index, size, path, rootHex) => {
    if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size || !Array.isArray(path)) return false;
    let fn = index, sn = size - 1, r = leaf;
    for (const x of path) {
      if (typeof x !== "string" || !/^[0-9a-f]{64}$/.test(x) || sn === 0) return false;
      if (fn % 2 === 1 || fn === sn) {
        r = mh(Uint8Array.of(1), hexBytes(x), hexBytes(r));
        if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
      } else r = mh(Uint8Array.of(1), hexBytes(r), hexBytes(x));
      fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
    }
    return sn === 0 && r === rootHex;
  };
  // spec 5.13.2 (v0.3.24): the pre-execution decision that allowed this exact call
  const boundDecision = inv => { let di; try { di = digest(inv); } catch { return null; }
    return (pk.decisions || []).find(d => d && typeof d === "object" && d.invocation === inv.id && d.phase === "pre_execution"
      && !["deny", "hold"].includes(d.mode) && d.invocation_digest === di && verify(d)) ?? null; };
  // I10: a record from the actor's side, by its signing key or operator, or by the source it was made from
  // spec 12.5.3 (v0.3.24): a key the key set binds to an attested code measurement (`attested`, from a RATS Attestation
  // Result, RFC 9334) is independent of its operator for I10: what it signs comes from the measured code, not from the
  // operator's discretion. The same key as the call's is still the actor.
  // Attestation is a tier, not a pass: the key set must pin the measurement, the policy the code loads and a TCB floor
  // (tcb >= tcb_min), the evidence must be fresh at the call (max_age), and enforcement must be shown on the resource's
  // side: an effect of the call, signed by another key, echoes a decision of this gate key under the attested policy.
  // Otherwise the gate's records are advisory and, from the agent's own operator, establish nothing (RFC 9334 Section 10).
  const attestedIndependent = (o, inv) => {
    const k = keyOfObj(o), a = k && k.attested;
    if (!v03 || !inv || !a || typeof a !== "object" || Array.isArray(a)) return false;
    if (typeof a.measurement !== "string" || !/^[0-9a-f]{64,128}$/.test(a.measurement) || typeof a.policy_digest !== "string" || !a.policy_digest) return false;
    if (!Number.isInteger(a.tcb) || !Number.isInteger(a.tcb_min) || a.tcb < a.tcb_min || typeof a.max_age !== "number" || !(a.max_age >= 0)) return false;
    try { const age = toTime(inv.t) - toTime(a.evidence_t); if (!(ms(age) >= 0 && ms(age) <= ms(a.max_age))) return false; } catch { return false; }
    const gk = kidOf(o);
    return (pk.decisions || []).some(d => d && typeof d === "object" && kidOf(d) === gk && d.invocation === inv.id && d.policy_digest === a.policy_digest && verify(d)
      && (pk.effects || []).some(e => e && typeof e === "object" && e.invocation === inv.id && e.decision_ref === d.id && kidOf(e) !== gk && kidOf(e) !== kidOf(inv) && verify(e)));
  };
  const sameKey = (a, b) => { const x = kidOf(a); return x !== null && x === kidOf(b); };
  const actorSide = (o, inv) => sameKey(o, inv) || (sameOperator(o, inv) && !attestedIndependent(o, inv)) || sourceSide(o, inv);

  // spec 5.12.8 (v0.3.25): time evidence. A timestamp bounds the record whose digest it carries from above (it existed by
  // t + accuracy); a beacon round or timestamp a record commits to (`fresh`) bounds it from below (made no earlier than
  // t - accuracy). An instrument counts only if it verifies and its key's operator, where named, is neither party's.
  const tsList = v03 ? (pk.timestamps || []).filter(x => x && typeof x === "object" && !Array.isArray(x)) : [];
  const teList = [...tsList, ...(v03 ? (pk.beacons || []).filter(x => x && typeof x === "object" && !Array.isArray(x)) : [])];
  const teAccuracy = x => {
    if (x.kind === "timestamp" && "accuracy" in x) return x.accuracy;
    const k = keyOfObj(x);
    if (x.kind === "timestamp" && !(k && "accuracy" in k)) return null;   // spec 5.12.8 (v0.3.49): no stated or declared accuracy, so it bounds nothing
    const a = k && "accuracy" in k ? k.accuracy : 0;
    if (!secondsOk(a)) throw new Malformed(`key ${kidOf(x)}: accuracy must be a number of seconds from 0 to ${MAX_ACCURACY}`);
    return a;
  };
  const teLabel = x => (x.kind === "timestamp" ? "timestamp_honest:" : "beacon_unpredictable:") + String(kidOf(x));
  const teCounts = (x, parties) => verify(x) && !parties.includes(operatorOf(x));
  // spec 5.10.5 (v0.3.49): that the approval existed before the call, shown by a party other than the approver and the actor:
  // first, a server's record of the call that carries the complete approval's digest, which needs no clock; or a timestamp of
  // that digest whose upper bound is before the call's earliest time (the invocation's t, and every receipt's and statement's
  // for the call, each less its key's clock skew). From Kai Karlstrom's and Muntaser Syed's rows, and Michael Barbosa's
  // (DEUSPROOF), on W3C public-agent-identity. true, false, or "accuracy_unknown" where the only seals state no accuracy and
  // their keys declare none.
  const approvalWitnessed = (ap, inv, recs) => {
    const d = digest(ap);
    const parties = [operatorOf(ap), operatorOf(inv)].filter(x => x !== null);
    if (recs.some(r => r.approval_digest === d && verify(r) && !parties.includes(operatorOf(r)) && !sameOperator(r, ap) && !sameOperator(r, inv)))
      return true;
    const times = [];
    for (const r of [inv, ...recs]) {
      try { times.push(toTime(ownTime(r)) - clockSkew(r, operatorOf(r) !== null ? DEFAULT_CLOCK_SKEW : 0)); } catch { continue; }
    }
    const call = Math.min(...times);
    const seals = tsList.filter(x => x.digest === d && teCounts(x, parties));
    if (seals.some(x => teAccuracy(x) !== null && toTime(x.t) + teAccuracy(x) < call)) return true;
    return seals.length && seals.every(x => teAccuracy(x) === null) ? "accuracy_unknown" : false;
  };
  const anchorsOf = (rec, parties) => {
    const nb = [], na = [];
    if (!v03 || !rec || typeof rec !== "object") return [nb, na];
    if (Object.hasOwn(rec, "fresh")) {
      const f = rec.fresh;
      if (typeof f !== "string" || !/^[0-9a-f]{64}$/.test(f)) throw new Malformed(`${rec.id ?? rec.kind}: fresh must be the digest of a beacon or a timestamp`);
      for (const x of teList) if (digest(x) === f && teCounts(x, parties) && teAccuracy(x) !== null) nb.push([toTime(x.t) - teAccuracy(x), teLabel(x)]);
    }
    if (tsList.length) {
      const d = digest(rec);
      for (const x of tsList) if (x.digest === d && teCounts(x, parties) && teAccuracy(x) !== null) na.push([toTime(x.t) + teAccuracy(x), teLabel(x)]);
    }
    na.push(...registeredBy(rec, parties));
    return [nb, na];
  };
  // spec 5.12.11 (v0.3.33): a record shown included in a verified checkpoint existed by the checkpoint's time (registration,
  // on the log's clock), and by the time a quorum of the log's witnesses signed that they had seen it
  // spec 5.12.11 (v0.3.33): each verified checkpoint shown to include rec, as [kind, time, accuracy, label]: "log" is the
  // checkpoint's own time (registration, on the log's clock), "witness" the time by which a quorum of the log's witnesses
  // signed that they had seen it. A log or witness of either party's operator doesn't count.
  const registrations = (rec, parties) => {
    const out = [];
    let d; try { d = digest(rec); } catch { return out; }
    for (const x of Array.isArray(pk.inclusions) ? pk.inclusions : []) {
      if (!x || typeof x !== "object" || Array.isArray(x) || x.digest !== d || typeof x.log !== "string" || equivocating.has(x.log)) continue;
      for (const c of signedCps) {
        if (c.log !== x.log || c.size !== x.size || !included(leafOf(rec), x.index, c.size, x.path, c.root)) continue;
        if (parties.includes(operatorOf(c)) || !admitted(c, parties)) continue;   // v0.3.50: an admitted checkpoint (spec 5.12.7)
        const lk = keyOfObj(c) || {}, la = secondsOk(lk.accuracy ?? 0) ? (lk.accuracy ?? 0) : 0;
        try { out.push(["log", toTime(c.t), la, `log_time_honest:${c.log}`]); } catch { /* no time */ }
        const L = logOf(c), q = Number.isInteger(L.quorum) ? L.quorum : 0;
        if (q <= 0) continue;
        const cd = cpDigest(c), ws = asList(L.witnesses), times = new Map();
        for (const w of Array.isArray(pk.witnessings) ? pk.witnessings : []) {
          if (!w || typeof w !== "object" || Array.isArray(w) || w.checkpoint !== cd) continue;
          const wk = kidOf(w), k = keyOfObj(w);
          if (!ws.includes(wk) || times.has(wk) || !k || !(Array.isArray(k.roles) && k.roles.includes("witness"))
              || typeof k.operator !== "string" || k.operator === operatorOf(c) || parties.includes(k.operator) || !verify(w)) continue;
          times.set(wk, [toTime(w.t), secondsOk(k.accuracy ?? 0) ? (k.accuracy ?? 0) : 0]);
        }
        if (times.size >= q) {
          const [tq, aq] = [...times.values()].sort((m, n) => m[0] - n[0] || m[1] - n[1])[q - 1];
          out.push(["witness", tq, aq, `witness_quorum_time:${c.log}`]);
        }
      }
    }
    return out;
  };
  // spec 5.12.11 (v0.3.33): a record registered in a log existed by the registration's time: a not-after bound
  const registeredBy = (rec, parties) => registrations(rec, parties).map(([, t, a, label]) => [t + a, label]);
  // spec 5.12.11 (v0.3.33): where a grant says its revocations take effect when "registered" or "witnessed", the revocation's
  // own interval is that registration's, the earliest shown. null where none is shown.
  const effectiveBound = (rec, mode, inv) => {
    const parties = [operatorOf(inv), operatorOf(rec)].filter(x => x !== null);
    const regs = registrations(rec, parties).filter(r => r[0] === (mode === "registered" ? "log" : "witness"));
    if (!regs.length) return null;
    const [, t, a, label] = regs.sort((m, n) => m[1] - n[1] || cmpLabel(m[3], n[3]))[0];
    return [t - a, t + a, label];
  };
  const ownSkew = o => { const k = keyOfObj(o); return k && "clock_skew" in k ? clockSkew(o) : operatorOf(o) !== null ? DEFAULT_CLOCK_SKEW : 0; };
  // spec 5.12.8 (v0.3.35, Kai Karlstrom's review of #187): the actor's own record by its signing key, the invocation's or one
  // whose controller is the actor; not by observed_by, not by a shared operator. Blame (5.12 rule 1) uses the same test.
  const actorOwn = (o, inv) => o === inv || sameKey(o, inv)
    || (typeof inv.actor === "string" && !!inv.actor && controllerOf(o) === inv.actor);
  const revokerSide = (o, rec) => { const op = operatorOf(rec); return op !== null && operatorOf(o) === op; };
  const ownLabel = (o, inv) => actorOwn(o, inv) ? `key_uncompromised:${kidOf(o)}` : `supplier_honest:${operatorOf(o) ?? kidOf(o)}`;
  const clockBasis = (o, rec, inv) => {
    // spec 5.12.8: an order between two named operators' clocks rests on the action's supplier and the revoker's key
    const a = operatorOf(o), r = operatorOf(rec);
    return !v03 || a === null || r === null || a === r ? null : [ownLabel(o, inv), `key_uncompromised:${kidOf(rec)}`];
  };
  const cmpLabel = (x, y) => x < y ? -1 : x > y ? 1 : 0;
  const best = (cands, low) => cands.length ? [...cands].sort((x, y) => (low ? y[0] - x[0] : x[0] - y[0]) || cmpLabel(x[1], y[1]))[0] : null;
  const anchoredOrder = (t, timed, rec, rT, w, inv, eff = null) => {
    if (!v03) return null;
    const parties = [operatorOf(inv), operatorOf(rec)].filter(p => p !== null);
    const [aNb, aNa] = anchorsOf(timed, parties);
    const [rNb, rNa] = rec.kind === "revocation" || rec.kind === "attenuation" ? anchorsOf(rec, parties) : [[], []];
    const prec = rec.kind === "revocation" && Number.isInteger(rec.precision) ? rec.precision : 0;
    if (!(aNb.length || aNa.length || rNb.length || rNa.length || prec || eff)) return null;
    const s = ownSkew(timed);
    if (!revokerSide(timed, rec)) aNb.push([t - s, ownLabel(timed, inv)]);
    if (!actorOwn(timed, inv)) aNa.push([t + s, ownLabel(timed, inv)]);
    const sr = ownSkew(rec), rl = `key_uncompromised:${kidOf(rec)}`;
    if (eff) {   // spec 5.12.11 (v0.3.33): the revocation takes effect at its registration, not at its stated time
      rNb.length = 0; rNa.length = 0; rNb.push([eff[0], eff[2]]); rNa.push([eff[1], eff[2]]);
    } else {
      const backdated = rNb.length > 0 && ms(Math.max(...rNb.map(c => c[0]))) > ms(rT) + ms(sr);
      rNb.push([rT - sr, rl]);
      if (!backdated) rNa.push([rT + sr + prec, rl]);   // spec 5.12.11 (v0.3.33): a truncated time may be up to `precision` later
    }
    const anb = best(aNb, true), ana = best(aNa, false), rnb = best(rNb, true), rna = best(rNa, false);
    if (anb && rna && ms(anb[0]) > ms(rna[0]) + ms(w)) return ["violated", [anb[1], rna[1]], null];
    if (ana && rnb && ms(ana[0]) < ms(rnb[0]) + ms(w)) return ["before", [ana[1], rnb[1]], null];
    const side = (ref, nb, na) => ({ ref: String(ref), not_before: nb ? nb[0] : null, not_before_by: nb ? nb[1] : null,
      not_after: na ? na[0] : null, not_after_by: na ? na[1] : null });
    const gap = { action: side(timed.id ?? "?", anb, ana), revocation: side(rec.id ?? rec.target, rnb, rna), ...(w ? { window: w } : {}) };
    return ["unresolved", [anb, ana, rnb, rna].filter(Boolean).map(x => x[1]), gap];
  };
  const bases = new Map();   // per invocation: the basis of orderings a preserved result rests on (spec 5.12.8)
  // spec 8 I10 (v0.3.16): for a financial call in an AMEP 0.3 packet, a record signed by a key whose controller is the payee is
  // the counterparty's own figure. The payee is the party the call's declared resource names (spec 5.10): the resource equals
  // the controller, or starts with it followed by "/". Such a record is independent of the agent but not of the dispute, so it
  // can't establish the payment or show that nothing was paid. Acceptance case 7 of the OpenID AIIM agentic commerce use case,
  // agreed with Steven Mih as a rule rather than key-set configuration.
  const payeeSide = (o, inv) => {
    if (!v03 || !inv || typeof inv !== "object" || !inv.declared || typeof inv.declared !== "object") return false;
    if (inv.declared.effect !== "financial" && declClass(inv) !== CEILING.indexOf("financial")) return false;   // v0.3.28: or held to it by a floor
    const c = controllerOf(o), res = inv.declared.resource;
    return c !== null && typeof res === "string" && (res === c || res.startsWith(c + "/"));
  };
  // spec 5.12.3 (v0.3.10), stafordtituss/amep#67, from Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207):
  // a node's nbf and exp are instants on its issuer's clock, and an effect's time is a reading of its observer's. Within
  // their summed skew of a boundary (the 5.12.2 bound, the default between named operators included), whether the effect
  // fell inside the window is not established. Clearly outside any node's window, it is decided as given.
  const validityBand = (e, nodes) => {
    const t = toTime(e.executed.t); let band = null;
    for (const node of nodes) {
      const c = node.claims || {}, a = operatorOf(node), b = operatorOf(e);
      const fb = a !== null && b !== null && a !== b ? DEFAULT_CLOCK_SKEW : 0;
      const s = sameOperator(node, e) ? 0 : clockSkew(node, fb) + clockSkew(e, fb);
      // spec 5.12.3 (v0.3.20), stafordtituss/amep#116, answered by Brennan Zambo: where the bound is the default, a window
      // edge decides nothing, either way, while a skew the keys could still declare would move the effect across it
      const r = s > 0 && skewBasis(node, e, fb) === "default" ? skewReach(node, e) : s;
      const nbf = "nbf" in c ? toTime(c.nbf) : null, exp = "exp" in c ? toTime(c.exp) : null;
      if ((nbf !== null && ms(t) + ms(r) < ms(nbf)) || (exp !== null && ms(t) - ms(r) > ms(exp))) return null;
      if (band || r <= 0) continue;
      const edge = nbf !== null && ms(t) - ms(r) < ms(nbf) ? ["nbf", nbf] : exp !== null && ms(t) + ms(r) > ms(exp) ? ["exp", exp] : null;
      if (edge) band = { ref: node.id, edge: edge[0], s, held: Math.abs(ms(t) - ms(edge[1])) > ms(s), order: orderOf(node, e, fb, t, edge[1]) };
    }
    return band && { ...band, reason: band.held
      ? `effect ${e.id ?? "?"} is ${band.order.apparent_order === "before" ? "before" : "after"} ${band.ref}'s ${band.edge} only by ${defaultBoundText(band.order, band.s)}: whether it fell inside the validity window is not established`
      : `effect ${e.id ?? "?"} is within ${fmt(band.s)}s of ${band.ref}'s ${band.edge}, the bound on its signers' clocks (5.12.2): whether it fell inside the validity window is not established` };
  };
  // spec 10.5.1 (v0.3): why a refused signature was refused, in a fixed order every verifier shares
  const sigCause = o => {
    if (verifyRaw(o)) return "proof_of_existence";   // spec 10.5.1 (v0.3.28): the signature verifies; its time is not shown
    const ps = proofSet(o); if (ps) return ps.cause ?? "invalid";
    if (!o || typeof o !== "object" || Array.isArray(o) || !o.proof || typeof o.proof !== "object" || Array.isArray(o.proof)) return "missing";
    const kid = o.proof.kid;
    const k = typeof kid === "string" && Object.hasOwn(keys, kid) ? keys[kid] : null;
    if (!k || typeof k !== "object" || Array.isArray(k)) return "unknown_key";
    const roles = Array.isArray(k.roles) ? k.roles.filter(r => typeof r === "string") : [];
    if (!roles.some(r => signerRoles(o.kind).includes(r))) return "role";
    if (!keyStatusOk(k, o)) return "key_status";
    return "invalid";
  };
  const firstCause = os => { const o = os.find(x => !verify(x)); return os.some(x => !verify(x)) ? sigCause(o) : undefined; };
  const objs = Object.create(null);
  // records by id (spec 5.1.1, v0.3.40): ids are strings, so a reference that is not one finds nothing, where a list would
  // otherwise be read as the string it joins to
  const obj = k => typeof k === "string" && Object.hasOwn(objs, k) ? objs[k] : undefined;
  const notes = new Map();   // per invocation: a note for a preserved result (spec 5.12.1)
  const restores = new Map(), review = new Set(), restoreReached = new Set(), recoveryOf = new Map();
  // spec 5.12.16 (v0.3.63) [LN-09], Venkata Ramanaiah Chintha (R4 option a): a receiver that puts a change back on its own, as
  // NETCONF's confirmed commit does when nobody confirms in time (RFC 6241, 8.4). An effect with no invocation, signed by the key
  // that signed the receipt of the change it reverses, on the same target, at or after that receipt's restore_window ends, or at
  // any time where that receipt committed revert_on_timeout. No agent acted, so nothing is charged. The reason, or null.
  const receiverRevert = e => {
    if (!(v03 && isObj(e) && !("invocation" in e) && typeof e.reverses === "string" && isObj(e.executed) && receiptProblem(e) === null && verify(e))) return null;
    const e0 = (pk.effects || []).find(x => isObj(x) && x !== e && x.id === e.reverses && isObj(x.executed) && receiptProblem(x) === null && verify(x)) ?? null;
    if (e0 === null || kidOf(e0) !== kidOf(e) || e0.executed.resource !== e.executed.resource) return null;
    let t, t0;
    try { t = toTime(e.executed.t); t0 = toTime(e0.executed.t); } catch { return null; }
    if (e0.revert_on_timeout === true && ms(t0) < ms(t)) return `receiver revert: ${showId(e.id)} puts back ${e0.id}, as its receipt committed (revert_on_timeout); no agent acted`;
    if (restoreWindowOk(e0.restore_window) && ms(t) >= ms(t0 + e0.restore_window)) return `receiver revert: ${showId(e.id)} puts back ${e0.id} at the end of its restore_window, unconfirmed; no agent acted`;
    return null;
  };   // per reversed effect: each reversal of it, restored or the cause it was refused for (spec 5.12.16)
  const windows = new Map(); // per invocation: the revocation a preserved result fell inside the window of (spec 5.12.1)
  // spec 5.11 (v0.3.3), from stafordtituss/amep#34: a principal's confirmation of a call shaped by untrusted or
  // quarantined content is an approval (spec 5.10) signed by an approver key that lists, in `findings`, every finding the
  // principal was shown. Like any approval it is bound to the executed effect and used once. The host's own
  // principal_confirmed: true is the party being judged vouching for itself, so it never confirms on its own.
  const principalConfirms = (inv, needed) => {
    const ap = "approval_ref" in inv ? obj(inv.approval_ref) : undefined;
    // From tclancy's follow-up on #39: the confirmation must be the principal's own, with the principal present. It names
    // the chain's root principal as approver, and its presence is webauthn or chat_user; host_ui and none are the host
    // vouching for itself again.
    // v0.3.28 (spec 5.10.1): the approver key is bound to the principal by its controller, where the key set names one, and
    // the confirmation must have standing, as any approval
    if (v03 && ap && typeof ap === "object" && !Array.isArray(ap) && approvalStanding(ap, inv) !== null) return false;
    return !!ap && ap.kind === "approval" && verify(ap) && ["webauthn", "chat_user"].includes(ap.presence)
      && ap.approver === rootPrincipal(inv) && Array.isArray(ap.findings) && needed.every(f => ap.findings.includes(f));
  };
  const rootPrincipal = inv => {
    let node = obj(inv.authority_ref); const seen = new Set();
    while (node && node.kind === "delegation" && !seen.has(node.id)) { seen.add(node.id); node = obj(node.parent); }
    return node && node.kind === "mandate" ? node.principal : undefined;
  };
  for (const kind of ["mandates", "delegations", "intents", "interpretations", "invocations", "effects", "approvals", "findings"])
    for (const o of pk[kind] || []) if (o && typeof o === "object" && typeof o.id === "string") objs[o.id] = o;   // spec 5.1.1: ids are strings
  const revocations = pk.revocations || [], statuses = pk.statuses || [], effects = pk.effects || [];
  // spec 10.7.1 (v0.3.26): where a grant names a stream, the carried state is a hash-chained, signed record, not the
  // verifier's own unsigned input, which then isn't used. Finds the record this packet starts from, and the evidence of a
  // fork or a rollback.
  const streamContext = () => {
    const named = [...new Set(["mandates", "delegations"].flatMap(k => Array.isArray(pk[k]) ? pk[k] : [])
      .filter(n => isObj(n) && isObj(n.state) && typeof n.state.stream === "string" && n.state.stream.length > 0).map(n => n.state.stream))].sort();
    if (!v03 || !named.length) return null;
    const s = named[0];
    const sc = { stream: s, ok: false, cause: "missing", results: [], start: null, post: null };
    if (named.length > 1) { sc.cause = "multiple_streams"; return sc; }
    // spec 10.7.2 (v0.3.27): the log the stream's records are kept in; nodes that name different logs break the link
    const logs = [...new Set(["mandates", "delegations"].flatMap(k => Array.isArray(pk[k]) ? pk[k] : [])
      .filter(n => isObj(n) && isObj(n.state) && typeof n.state.log === "string" && n.state.log.length > 0).map(n => n.state.log))].sort();
    if (logs.length > 1) { sc.cause = "broken_link"; return sc; }
    sc.log = logs[0] ?? null;
    const recs = (Array.isArray(pk.states) ? pk.states : []).filter(r => isObj(r) && r.kind === "state" && r.stream === s && stateRecordOk(r) && verify(r));
    if (!recs.length) return sc;
    const byDigest = new Map(recs.map(r => [digest(r), r]));
    const heads = isObj(state.state_heads) ? state.state_heads : {};
    let head = Object.hasOwn(heads, s) ? heads[s] : null;
    if (!(isObj(head) && Number.isInteger(head.seq) && typeof head.digest === "string")) head = null;
    // a fork: the stream's signer signed two different states at one height, in this packet or against the head this
    // verifier already holds. Split-view evidence, as two checkpoints of one size with different roots are for a log.
    const fork = recs.find((r, n) => recs.slice(0, n).some(o => o.seq === r.seq && digest(o) !== digest(r)) || (head !== null && r.seq === head.seq && digest(r) !== head.digest));
    if (fork) {
      sc.results.push(result(fork.id, "violated", "I7", `stream ${s}: its signer signed two different states at height ${fork.seq} (a fork)`, "host"));
      sc.cause = "fork"; return sc;
    }
    let broken = false;
    for (const r of recs) {
      const p = byDigest.get(r.prev); if (!p) continue;
      if (r.seq !== p.seq + 1) broken = true;
      else if (!monotone(p.state, r.state)) {
        sc.results.push(result(r.id, "violated", "I7", `stream ${s}: state ${r.id} undoes what ${p.id} recorded (a rollback)`, "host"));
        sc.cause = "rollback"; return sc;
      }
    }
    const pd = digest(Object.fromEntries(Object.entries(pk).filter(([k]) => k !== "states")));
    const posts = recs.filter(r => r.packet === pd);
    if (broken || posts.length > 1) { sc.cause = "broken_link"; return sc; }
    const post = posts[0] ?? null;
    let start;
    if (post) { start = byDigest.get(post.prev); if (!start) { sc.cause = "broken_link"; return sc; } }
    else start = recs.reduce((a, r) => r.seq > a.seq ? r : a);
    if (head !== null) {
      if (start.seq < head.seq) { sc.cause = "stale"; return sc; }
      let r = start;
      while (r && r.seq > head.seq) r = byDigest.get(r.prev);
      if (!r || digest(r) !== head.digest) { sc.cause = "broken_link"; return sc; }
    }
    return Object.assign(sc, { ok: true, cause: null, start, post });
  };
  const callerState = state;
  const segmentResults = new Map();   // spec 5.16.1 (v0.3.27): packet-level results for egress bound to no call
  let stream;
  try { stream = streamContext(); } catch { stream = { stream: "-", ok: false, cause: "broken_link", results: [], start: null, post: null }; }
  // spec 10.7.2 (v0.3.27): a stream whose grant names a log continues only from a record logged at the index equal to its
  // height (positional binding), in a checkpoint a quorum of witnesses cosigned, and that is the log's last entry as of a
  // witnessed checkpoint made no earlier than the packet's last call. Two witnessed checkpoints
  // of the log at one size with different roots, in the packet or against the one this verifier holds, are a split view.
  const streamWitness = sc => {
    const L = sc.log; if (!L) return;
    const start = sc.start;
    const cps = signedCps.filter(c => c.log === L), wit = cps.filter(c => admitted(c, callParties(start)));   // spec 5.12.7 (v0.3.50): the one gate
    const fail = cause => { Object.assign(sc, { ok: false, cause, need: "witnessed_state" }); };
    let held = isObj(state.log_heads) && Object.hasOwn(state.log_heads, L) ? state.log_heads[L] : null;
    if (!(isObj(held) && Number.isInteger(held.size) && typeof held.root === "string")) held = null;
    if (wit.some(a => wit.some(b => a.size === b.size && a.root !== b.root)) || (held !== null && wit.some(c => c.size === held.size && c.root !== held.root)))
      return fail("log_equivocation");
    const shown = r => {
      const le = inclusionOf(r, L);
      if (!le || !Number.isInteger(le.index) || le.index !== r.seq) return null;
      for (const c of cps) if (c.size === le.size && included(leafOf(r), le.index, le.size, le.path, c.root)) return wit.includes(c) ? "ok" : "unwitnessed";
      return null;
    };
    const st = shown(start);
    if (st === null) return fail("no_inclusion");
    if (st === "unwitnessed") return fail("no_quorum");
    const top = wit.reduce((a, c) => c.size > a.size ? c : a);
    if (top.size !== start.seq + 1) return fail("not_current");
    const times = []; for (const i of pk.invocations || []) { try { times.push(toTime(i && i.t)); } catch { /* reported by its own evaluation */ } }
    if (times.length && toTime(top.t) < Math.max(...times)) return fail("not_fresh");
    sc.log_head = { size: top.size, root: top.root };
  };
  if (stream && stream.ok) streamWitness(stream);
  if (stream) state = stream.ok ? JSON.parse(JSON.stringify(stream.start.state)) : {};
  const spent = { ...(state.spent || {}) };
  const totals = new Map(Object.entries(state.period_totals || {}).map(([k, v]) => [k, amountUnits(v)]));
  const priorWindows = new Set(totals.keys());
  const seedTotals = new Map(totals);   // spec 5.10.3 (v0.3.42): the window totals carried in, which have no times
  const wfx = new Map();   // spec 5.10.3 (v0.3.42): window key -> [receipt, amount, invocation] counted in this packet
  // spec 7.6 rule 6 (v0.3): holds for earlier invocations whose outcome was unknown. A packet that contains a held
  // invocation decides it afresh, so its hold is set aside while this packet is evaluated, and never counted twice.
  let heldIn, apprHeldIn, opsHeldIn, opsDoneIn, wdIn;
  try { heldIn = heldOf(state); apprHeldIn = approvalsHeldOf(state); opsHeldIn = operationsOf(state, "operations_held"); opsDoneIn = operationsOf(state, "operations_done"); wdIn = approvalsWithdrawnOf(state); }
  catch (e) { return allUnresolved(pk, `malformed verifier state: ${e.message}`); }
  if (v03 && Object.values(wdIn).some(w => "digest" in w)) {   // spec 5.2.1 (v0.3.52): across packets
    const eq = equivocation({ revocations: pk.revocations ?? [] }, wdIn);
    if (eq) return allViolated(pk, ...eq);
  }
  const present = new Set();
  for (const i of pk.invocations || []) { try { present.add(digest(i)); } catch { /* reported by its own evaluation */ } }
  const held = Object.fromEntries(Object.entries(heldIn).filter(([d]) => !present.has(d))), newHeld = {};
  // spec 5.10, held approvals (v0.3): approvals held for earlier invocations whose outcome is unknown; one held by an invocation
  // in this packet is set aside, since this packet decides that invocation afresh
  const apprHeld = Object.fromEntries(Object.entries(apprHeldIn).filter(([, h]) => !present.has(h.digest)));
  // spec 5.8.1 (v0.3.2): an attempt recorded in state but present in this packet is decided afresh here
  const opsHeld = Object.fromEntries(Object.entries(opsHeldIn).filter(([, h]) => !present.has(h.digest)));
  const opsDone = Object.fromEntries(Object.entries(opsDoneIn).filter(([, h]) => !present.has(h.digest)));
  const approvalUse = Object.fromEntries(Object.entries(state.approvals_used || {}).map(([k, v]) => [k, [...v]]));
  let out = [];
  const invocations = pk.invocations || [];
  const order = new Map(invocations.flatMap((i, n) => typeof i.id === "string" ? [[i.id, n]] : []));   // spec 5.1.1: ids are strings
  // spec 5.9.1 data lineage: data classes each invocation's output carries, through derived_from, earlier only
  const taint = new Map();
  invocations.forEach((i, n) => {
    if (typeof i.id !== "string") return;
    const own = new Set(effects.filter(e => e.invocation === i.id && isRecord(e.executed) && Array.isArray(e.executed.accessed))
      .flatMap(e => e.executed.accessed.filter(d => typeof d === "string")));
    for (const j of Array.isArray(i.derived_from) ? i.derived_from : []) if (typeof j === "string" && (order.get(j) ?? n) < n) for (const d of taint.get(j) || []) own.add(d);
    taint.set(i.id, own);
  });
  const decisions = (pk.decisions || []).filter(d => verify(d));
  // spec 5.13: a verified pre-execution quarantine withholds findings from every LATER invocation. v0.3.28 (spec 10.2.1):
  // later in the canonical order, and in an AMEP 0.3 packet, later by the signed evidence
  const quarantined = new Map();
  for (const d of decisions)
    if (d.mode === "quarantine" && d.phase === "pre_execution" && typeof d.invocation === "string" && order.has(d.invocation))
      for (const f of d.quarantined || []) { if (!quarantined.has(f)) quarantined.set(f, []); quarantined.get(f).push(d.invocation); }

  const chainNodes = inv => {
    const out_ = [], seen = new Set();
    let node = inv && typeof inv === "object" ? obj(inv.authority_ref) : undefined;
    while (node && typeof node === "object" && !seen.has(node.id)) { seen.add(node.id); out_.unshift(node); node = obj(node.parent); }
    return out_;
  };
  // spec 5.1.3.1 (v0.3.28): the class a call is held to, the higher of its declared class and its action's floor
  const declClass = inv => {
    const dcl = inv && typeof inv === "object" ? inv.declared : undefined;
    if (!dcl || typeof dcl !== "object" || Array.isArray(dcl) || !CEILING.includes(dcl.effect)) return null;
    const c = CEILING.indexOf(dcl.effect);
    return v03 ? Math.max(c, classFloor(dcl.action, chainNodes(inv))) : c;
  };
  const HI = CEILING.indexOf("write_shared");
  // spec 10.2.1 (v0.3.28): which call the signed evidence shows came first: lineage, the host's session sequence, or times
  // further apart than the two clocks' bound (the reach where that bound is the default); transitively
  const pos = new Map();
  invocations.forEach((i, n) => { if (i && typeof i === "object" && typeof i.id === "string" && !pos.has(i.id)) pos.set(i.id, n); });
  const N = invocations.length, reachM = invocations.map(() => new Uint8Array(N));
  if (v03) {
    const orderedPair = (a, b) => {
      if (Array.isArray(b.derived_from) && b.derived_from.includes(a.id)) return true;
      const sa = sessionOf(a, true), sb = sessionOf(b, true);
      if (sa && sb && sa[0] === sb[0] && sa[1] === sb[1] && sa[2] < sb[2]) return true;
      try {
        const ta = toTime(a.t), tb = toTime(b.t);
        if (sameOperator(a, b)) return ta < tb;
        const oa = operatorOf(a), ob = operatorOf(b);
        const fb = oa !== null && ob !== null && oa !== ob ? DEFAULT_CLOCK_SKEW : 0;
        const need = skewBasis(a, b, fb) === "default" && fb > 0 ? skewReach(a, b) : clockSkew(a, fb) + clockSkew(b, fb);
        return need > 0 ? ms(ta) + ms(need) < ms(tb) : ta < tb;
      } catch { return false; }
    };
    const isO = x => x && typeof x === "object" && !Array.isArray(x);
    for (let a = 0; a < N; a++) for (let b = 0; b < N; b++)
      if (a !== b && isO(invocations[a]) && isO(invocations[b]) && orderedPair(invocations[a], invocations[b])) reachM[a][b] = 1;
    for (let k = 0; k < N; k++) for (let a = 0; a < N; a++) if (reachM[a][k]) for (let b = 0; b < N; b++) if (reachM[k][b]) reachM[a][b] = 1;
  }
  const before = (x, y) => !pos.has(x) ? true : pos.has(y) && reachM[pos.get(x)][pos.get(y)] === 1;
  const marks = new Map(), pairs = new Map(), charges = new Map(), lcharges = new Map();
  let current = null;
  // spec 10.2.1 (v0.3.28): two calls used one single-use approval, or one operation, and the evidence doesn't order them.
  // The double use is established, a packet-level violation keyed by what was used twice; which call came second is not.
  const unorderedDoubleUse = (prev, rid, key, inv_, label) => {
    if (!v03 || prev === null || prev === undefined || !pos.has(prev) || before(prev, rid)) return;
    if (!pairs.has(String(key))) pairs.set(String(key), result(String(key), "violated", inv_, `${label} was used by ${prev} and by ${rid}, which the evidence doesn't order: one of them used it a second time`, "agent"));
    if (!marks.has(prev)) marks.set(prev, [inv_, rid]);
    throw new Stop("unresolved", inv_, `${label} was also used by ${prev}, and the evidence doesn't order the two calls: which used it second is not established`, { need: "ordering", ref: prev });
  };
  // spec 10.2.1 (v0.3.28): the budgets or period totals a call exceeds even if every charge the evidence doesn't order
  // before it came after it; exceeding one only by counting such a charge is unresolved (ordering)
  const orderedCharges = (kind, overs, base, c, caps, approved, label) => {
    const rid = current, established = []; let open_ = null;
    for (const n of overs) {
      const unord = (kind.get(n) || []).filter(ch => ch[0] !== rid && !before(ch[0], rid));
      for (const ch of unord) if (!ch[2] && ch[3] + c > caps[n] && !marks.has(ch[0])) marks.set(ch[0], ["I2", rid]);
      const zero = typeof c === "bigint" ? 0n : 0;
      if (approved || (base[n] ?? zero) - unord.reduce((sum, ch) => sum + ch[1], zero) + c > caps[n]) established.push(n);
      else if (open_ === null) open_ = [n, unord[0][0]];
    }
    if (!approved && !established.length && open_ !== null)
      throw new Stop("unresolved", "I2", `the ${label} is exceeded only by counting ${open_[1]} first, and the evidence doesn't order ${open_[1]} before ${rid}: which call crossed it is not established`,
        { need: "ordering", ref: open_[1] });
    return established;
  };
  const asIds = v => typeof v === "string" ? [v] : Array.isArray(v) ? v.filter(x => typeof x === "string") : [];
  const approvalBy = chain => chain.filter(n => n.approval && typeof n.approval === "object" && !Array.isArray(n.approval)).flatMap(n => asIds(n.approval.by));
  // spec 5.10.1 (v0.3.28): null if the approval counts for the call, else why it is ignored
  const approvalStanding = (ap, inv) => {
    const chain = chainNodes(inv), by = approvalBy(chain), ctl = controllerOf(ap), kid = kidOf(ap);
    const hop = operatorOf(inv), aop = operatorOf(ap);
    if ((ctl !== null && ctl === inv.actor) || sameKey(ap, inv) || (hop !== null && hop === aop)) return "no_standing";
    if (ctl === null && !by.length) return null;
    const root = chain.length && chain[0].kind === "mandate" ? chain[0] : {};
    return by.includes(kid) || (ctl !== null && ctl === root.principal) ? null : "no_standing";
  };
  // spec 5.14.1 (v0.3.32): a hop may rewrite a call's arguments only where a grant on the call's chain names its key
  // (`rewrite[].by`) or its key's operator (`rewrite[].operator`) for the rewrite's class (`rewrite[].rules`)
  const rewriteStanding = (f, inv) => {
    const kid = kidOf(f), op = operatorOf(f);
    return chainNodes(inv).some(n => Array.isArray(n.rewrite) && n.rewrite.some(e => isObj(e) && asIds(e.rules).includes(f.rewrite)
      && (asIds(e.by).includes(kid) || (op !== null && asIds(e.operator).includes(op)))));
  };
  // spec 5.14.1 (v0.3.32), I10: a key that signed a forwarding record for the call forwarded it. It is a party to the call's
  // path, not an independent observer of its effect.
  const hopSide = (o, inv) => {
    const k = kidOf(o), fw = v03 ? pk.forwardings : undefined;
    return typeof k === "string" && Array.isArray(fw) && fw.some(f => isObj(f) && f.invocation === inv.id && kidOf(f) === k);
  };
  // a withdrawal is a revocation (spec 5.12) whose target is an approval; the approver's own key may sign it
  const withdrawalSigned = r => {
    const kid = kidOf(r), k = kid !== null && Object.hasOwn(keys, kid) ? keys[kid] : null;
    const roles = k && Array.isArray(k.roles) ? k.roles : [];
    if (k && roles.includes("approver") && !roles.includes("issuer") && r.proof) {
      const saved = keys[kid]; keys[kid] = { ...k, roles: ["issuer"] };
      try { return verifyRaw(r); } finally { keys[kid] = saved; }
    }
    return verifyRaw(r);
  };
  // spec 5.10.2 (v0.3.28): a withdrawal by a party with standing over the approval, at or before the call, leaves the call
  // without it: violated (I8). The order is decided as for any revocation, and within the clocks' bound is not established.
  const approvalWithdrawal = (ap, inv, mine = []) => {
    const recs = revocations.filter(r => r && typeof r === "object" && r.target === ap.id);
    const unver = recs.filter(r => !withdrawalSigned(r));
    // spec 5.10.2 rule 6 (v0.3.42): a withdrawal can only take an approval away, so a verified withdrawal in force decides
    // before an unverifiable one, as for a status (5.12 rule 3). An open order is still reported after it.
    let pending = null;
    try { withdrawalInForce(ap, inv, recs.filter(r => withdrawalSigned(r)), mine); }
    catch (e) { if (!(e instanceof Stop) || e.outcome === "violated") throw e; pending = e; }
    check(unver.length > 0, "unresolved", "I7", `unverifiable withdrawal of approval ${ap.id}`,
      { need: "revocation_signature", ref: unver.length ? String(unver[0].id ?? ap.id) : "-", cause: unver.length ? firstCause(unver) : undefined });
    if (pending !== null) throw pending;
  };
  // spec 5.10.2 rule 1: whether a verified withdrawal counts. Decided only where something is stated.
  const withdrawalStanding = (r, ap, by, principals) => {
    const rc = controllerOf(r), ac = controllerOf(ap);
    return !(rc !== null || ac !== null || by.length) || sameKey(r, ap) || (rc !== null && (rc === ac || principals.includes(rc))) || by.includes(kidOf(r));
  };
  // spec 5.10.2 and 10.7 (v0.3.42): a withdrawal of ap recorded in verifier state, as the record it stands for: its time and
  // its signer's key, so it is ordered on the two clocks like one in the packet
  const carriedWithdrawal = ap => {
    if (typeof ap.id !== "string" || !Object.hasOwn(wdIn, ap.id)) return null;
    const c = wdIn[ap.id];
    return { id: c.ref, kind: "revocation", target: ap.id, t: c.t, proof: { kid: c.kid } };
  };
  const withdrawalInForce = (ap, inv, recs, mine) => {
    const chain = chainNodes(inv), rv = isObj(ap.revocation) ? ap.revocation : {};
    const by = [...approvalBy(chain), ...asIds(rv.by)], root = chain.length && chain[0].kind === "mandate" ? chain[0] : {};
    const gate = boundDecision(inv);
    const sorted = recs.map(r => [toTime(r.t), typeof r.id === "string" ? r.id : "", r]).sort((x, y) => x[0] - y[0] || (x[1] < y[1] ? -1 : x[1] > y[1] ? 1 : 0)).map(x => x[2]);
    let counting = [];
    for (const r of sorted) {
      if (!withdrawalStanding(r, ap, by, root.principal !== undefined && root.principal !== null ? [root.principal] : [])) {
        if (!ignoredOf.has(inv.id)) ignoredOf.set(inv.id, []);
        ignoredOf.get(inv.id).push({ ref: showId(r.id ?? ap.id), cause: "no_standing" });
        continue;
      }
      counting.push(r);
    }
    const times = [[toTime(inv.t), "the call", inv, true]];
    if ((ap.spent_at ?? "execution") === "execution")
      for (const e of mine) if (isObj(e.executed)) times.push([toTime(e.executed.t), `effect ${e.id ?? "?"}`, e, false]);
    const lg = typeof rv.log === "string" ? rv.log : null;
    if (lg !== null && counting.length) return withdrawalLogged(ap, inv, counting, lg, gate, mine);
    const carried = lg === null ? carriedWithdrawal(ap) : null;
    if (carried !== null)   // v0.3.42: carried from an earlier packet; its standing was decided there
      counting = [...counting, carried].map((r, n) => [toTime(r.t), n, r]).sort((x, y) => x[0] - y[0] || x[1] - y[1]).map(x => x[2]);
    // spec 5.10.2 rule 4 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 1): every pair of the withdrawal and an action
    // is ordered; a pair left open is reported only where no other pair shows the approval withdrawn before it
    let opened = null;
    for (const r of counting) {
      const rT = toTime(r.t);
      for (const [t, what, timed, isCall] of times) {
        const blame = isCall && gate !== null ? "host" : "agent";
        const dec = anchoredOrder(t, timed, r, rT, 0, inv);
        if (dec !== null) {
          check(dec[0] === "violated", "violated", "I8", `approval ${ap.id} withdrawn before ${what}, on time evidence`, { blame, basis: dec[1] });
          if (dec[0] === "unresolved" && opened === null)
            opened = new Stop("unresolved", "I8", `the time evidence leaves ${what} and the withdrawal of ${ap.id} overlapping`,
              { need: "ordering", ref: String(r.id ?? ap.id), order: dec[2], basis: dec[1] });
          continue;
        }
        const ra = operatorOf(r), ta = operatorOf(timed);
        const fb = ra !== null && ta !== null && ra !== ta ? DEFAULT_CLOCK_SKEW : 0;
        const skew = clockSkew(r, fb) + clockSkew(timed, fb);
        const separate = skew > 0 && !sameOperator(r, timed);
        const need = separate ? (skewBasis(r, timed, fb) === "default" ? skewReach(r, timed) : skew) : 0;
        if (separate && Math.abs(ms(t) - ms(rT)) <= ms(need)) {
          opened ??= new Stop("unresolved", "I8", `approval ${ap.id} withdrawn within ${fmt(need)}s of ${what}, on clocks of different operators: the order is not established`,
            { need: "ordering", ref: String(r.id ?? ap.id), order: orderOf(r, timed, fb, t, rT) });
          continue;
        }
        check(rT <= t, "violated", "I8", `approval ${ap.id} withdrawn before ${what}` + (r === carried ? " (carried from an earlier packet)" : ""), { blame });
      }
    }
    if (opened !== null) throw opened;
  };
  // spec 10.7 (v0.3.42): on exit, every verified withdrawal with standing of an approval in this packet that names no
  // revocation log, the earliest per approval. Standing is judged against the packet's grants, as rule 1 states it.
  const recordWithdrawals = () => {
    const out_ = { ...wdIn };
    const nodes = ["mandates", "delegations"].flatMap(k => Array.isArray(pk[k]) ? pk[k] : []).filter(isObj);
    const principals = nodes.filter(n => n.kind === "mandate" && typeof n.principal === "string").map(n => n.principal);
    const byAll = approvalBy(nodes);
    for (const ap of Array.isArray(pk.approvals) ? pk.approvals : []) {
      if (!isObj(ap) || typeof ap.id !== "string" || !verifyRaw(ap)) continue;
      const rv = isObj(ap.revocation) ? ap.revocation : {};
      if ("log" in rv) continue;
      const by = [...byAll, ...asIds(rv.by)];
      for (const r of revocations) {
        if (!(r && typeof r === "object" && r.target === ap.id) || !withdrawalSigned(r)) continue;
        let t; try { t = toTime(r.t); } catch { continue; }
        const kid = kidOf(r);
        if (typeof kid !== "string" || !withdrawalStanding(r, ap, by, principals)) continue;
        const cur = Object.hasOwn(out_, ap.id) ? out_[ap.id] : null;
        if (cur === null || t < toTime(cur.t)) out_[ap.id] = { t: r.t, kid, ref: showId(r.id ?? ap.id), digest: digest(r) };   // digest: v0.3.52 (spec 5.2.1)
      }
    }
    return out_;
  };
  // spec 5.10.2 with 5.12.7 (v0.3.28): an approval that names a revocation log is withdrawn at its withdrawal's position in it
  const withdrawalLogged = (ap, inv, counting, lg, gate, mine) => {
    check(equivocating.has(lg), "unresolved", "I7", `log ${lg} signed two different trees of one size: it equivocated`, { need: "consistent_log", ref: lg, cause: "log_equivocation" });
    const at = new Map(), parties = callParties(inv);
    for (const r of counting) {
      // spec 5.12.7 (v0.3.50): included in a checkpoint the gate admits, so with the log's witness quorum
      const [i, cause] = shownIncluded(r, lg, parties);
      check(i === null, "unresolved", "I7", `the withdrawal of ${ap.id} is not shown included in log ${lg}` + (cause ? " in a checkpoint with its witness quorum" : ""),
        { need: "revocation_inclusion", ref: String(r.id ?? ap.id), cause });
      at.set(r, i);
    }
    const byGate = typeof inv.pre_checkpoint !== "string";
    const preRef = !byGate ? inv.pre_checkpoint : gate ? gate.pre_checkpoint : undefined;
    const pre = admittedByDigest(preRef, lg, parties);
    check(pre === null, "unresolved", "I7", `the call cites no witnessed checkpoint of log ${lg}, so the withdrawal of ${ap.id} can't be ordered against it`,
      { need: "checkpoint", ref: String(ap.id) });
    const pairs = mine.filter(e => isObj(e) && !actorSide(e, inv) && typeof e.post_checkpoint === "string").map(e => [admittedByDigest(e.post_checkpoint, lg, parties), e])
      .filter(([x]) => x !== null).sort((x, y) => x[0].size - y[0].size);
    const post = pairs.length ? pairs[0][0] : null, postBy = pairs.length ? kidOf(pairs[0][1]) : null;
    const lag = (ap.revocation || {}).max_lag;
    check(post !== null && Number.isInteger(lag) && post.size - pre.size > lag, "unresolved", "I7",
      `the checkpoint the call cited is more than ${lag} entries behind the one after it`, { need: "fresh_checkpoint", ref: String(ap.id) });
    for (const r of counting) {
      const i = at.get(r);
      check(i < pre.size, "violated", "I8", `approval ${ap.id} withdrawn at log index ${i}, before the checkpoint the call cited (size ${pre.size})`,
        { blame: byGate ? "host" : "agent", basis: [`witness_quorum:${lg}`, `key_uncompromised:${kidOf(byGate ? gate : inv)}`], notice: true });
      const j = loggedBefore(mine, inv.id, inv, lg);   // spec 5.12.7 (v0.3.33): as for revocations
      if (j !== null && j[0] < i) { if (!bases.has(inv.id)) bases.set(inv.id, new Set()); bases.get(inv.id).add(`witness_quorum:${lg}`); bases.get(inv.id).add(`key_uncompromised:${j[1]}`); continue; }
      if (post !== null && i >= post.size && (ap.revocation || {}).trust_post_view === true) {
        if (!bases.has(inv.id)) bases.set(inv.id, new Set()); bases.get(inv.id).add(`witness_quorum:${lg}`); bases.get(inv.id).add(`observer_latest_view:${postBy}`); continue;
      }
      const past = post !== null && i >= post.size;
      check(true, "unresolved", "I8", `approval ${ap.id} withdrawn at log index ${i}, after the checkpoint the call cited: the order is not established`
        + (past ? "; a cited checkpoint shows the effect came after it, not that the withdrawal came after the effect" : ""),
        { need: "ordering", ref: String(r.id ?? ap.id), order: { log: lg, index: i, log_range: [pre.size, post !== null ? post.size : null], ...(past ? { cause: "post_checkpoint_not_after" } : {}) } });
    }
  };
  // spec 5.10 (v0.3.28): an approval issued after the call it covers did not authorize it
  // v0.3.49 (#264, Kai Karlstrom): the same for each effect, x its executed body and e its receipt
  const approvalTime = (ap, inv, x = null, e = null) => {
    if (!("issued_at" in ap)) return;
    const timed = x === null ? inv : isObj(e) ? e : {};
    const what = x === null ? "the call" : `effect ${timed.id ?? "?"}`;
    const a = toTime(ap.issued_at), t = toTime(x === null ? inv.t : x.t);
    // one party's two keys can't sign an approval that counts (spec 5.10.1), so the pair is always two parties here
    const oa = operatorOf(ap), oi = operatorOf(timed);
    const fb = oa !== null && oi !== null && oa !== oi ? DEFAULT_CLOCK_SKEW : 0;
    const skew = clockSkew(ap, fb) + clockSkew(timed, fb);
    const need = skew > 0 && skewBasis(ap, timed, fb) === "default" ? skewReach(ap, timed) : skew;
    check(ms(a) - ms(need) > ms(t), "violated", "I8", `approval ${ap.id} was issued after ${what}`, { blame: "agent" });
    check(need > 0 && ms(a) + ms(need) >= ms(t), "unresolved", "I8", `approval ${ap.id} was issued within ${fmt(need)}s of ${what}, on clocks of different operators: that it came first is not established`,
      { need: "ordering", ref: String(ap.id), order: orderOf(ap, timed, fb, t, a) });
  };

  // spec 5.10 with 5.12.3 (v0.3.42): an approval's nbf and expiry are instants on its key's clock, the call's time a reading
  // of the host's and an effect's of its observer's. nbf is checked against the call, expiry against the call and the
  // effect. Clearly outside: violated (I8). Within the two clocks' bound of an edge, or within the reach where the bound is
  // the default (v0.3.20): unresolved (I8), need ordering, an order resting only on the default deferred like a node's
  // window edge. From the HAP v2 vectors (HAP-009, cosai-oasis/ws4-secure-design-agentic-systems#410).
  const approvalWindow = (ap, inv, x, e) => {
    const nbf = "nbf" in ap ? toTime(ap.nbf) : null, exp = "expiry" in ap ? toTime(ap.expiry) : null;
    if (nbf === null && exp === null) return;
    const pairs = [[toTime(inv.t), inv, true], [toTime(x.t), isObj(e) ? e : {}, false]];
    const bands = [];
    for (const [t, timed, isCall] of pairs) {
      const a = operatorOf(ap), b = operatorOf(timed);
      const fb = a !== null && b !== null && a !== b ? DEFAULT_CLOCK_SKEW : 0;
      const s_ = sameOperator(ap, timed) ? 0 : clockSkew(ap, fb) + clockSkew(timed, fb);
      const r = s_ > 0 && skewBasis(ap, timed, fb) === "default" ? skewReach(ap, timed) : s_;
      check(exp !== null && ms(t) - ms(r) > ms(exp), "violated", "I8", "approval expired", { blame: "agent" });
      check(nbf !== null && ms(t) + ms(r) < ms(nbf), "violated", "I8", "approval not yet valid", { blame: "agent" });   // each effect too (v0.3.49, #264)
      if (r <= 0) continue;
      const edge = nbf !== null && ms(t) - ms(r) < ms(nbf) ? ["nbf", nbf] : exp !== null && ms(t) + ms(r) > ms(exp) ? ["expiry", exp] : null;
      if (edge !== null) bands.push([edge, s_, t, timed, fb, isCall ? "the call" : `effect ${timed.id ?? "?"}`]);
    }
    for (const [[name, at], s_, t, timed, fb, what] of bands) {
      const order = orderOf(ap, timed, fb, t, at);
      if (Math.abs(ms(t) - ms(at)) > ms(s_)) {   // outside the bound, within the reach: deferred, so a violation shown elsewhere decides
        if (pendingStatus === null)
          pendingStatus = new Stop("unresolved", "I8", `${what} is ${order.apparent_order === "before" ? "before" : "after"} approval ${ap.id}'s ${name} only by `
            + `${defaultBoundText(order, s_)}: whether the approval was in force is not established`, { need: "ordering", ref: String(ap.id), order });
        continue;
      }
      check(true, "unresolved", "I8", `${what} is within ${fmt(s_)}s of approval ${ap.id}'s ${name}, the bound on the two clocks (5.12.2): `
        + "whether the approval was in force is not established", { need: "ordering", ref: String(ap.id), order });
    }
  };

  // spec 5.9.1 and 10.6 (v0.3.28): integrity lineage, the dual of the data classes
  const influenceRequired = inv => v03 && chainNodes(inv).some(n => n.influence && typeof n.influence === "object" && n.influence.required === true);
  const boundReceipts = inv => {
    let d_; try { d_ = digest(inv); } catch { return []; }
    return effects.filter(e => e && typeof e === "object" && e.invocation === inv.id && e.executed && typeof e.executed === "object" && !Array.isArray(e.executed)
      && (!("invocation_digest" in e) || e.invocation_digest === d_) && verify(e));
  };
  const independentOf = (e, inv) => typeof e.observed_by === "string" && e.observed_by !== inv.actor && e.assurance !== "L0" && !actorSide(e, inv) && !payeeSide(e, inv);
  const untrustedRead = (e, inv, required) => {
    const x = e.executed;
    if (x.integrity === "untrusted") return true;
    return required && x.effect === "read" && !(x.integrity === "trusted" && independentOf(e, inv));
  };
  const itaint = new Map(), ancestors = new Map();
  if (v03) invocations.forEach((i, n) => {
    if (!i || typeof i !== "object" || typeof i.id !== "string") return;
    const req = influenceRequired(i);
    const own = boundReceipts(i).filter(e => untrustedRead(e, i, req)).map(e => e.id ?? "?");
    const anc = new Set();
    for (const j of Array.isArray(i.derived_from) ? i.derived_from : []) if (typeof j === "string" && (order.get(j) ?? n) < n) {
      for (const r of itaint.get(j) || []) if (!own.includes(r)) own.push(r);
      anc.add(j); for (const x of ancestors.get(j) || []) anc.add(x);
    }
    itaint.set(i.id, own); ancestors.set(i.id, anc);
  });

  let pendingStatus = null;   // the first missing revocation status of the invocation being evaluated (spec 5.12 rule 3)
  const relianceOf = new Map();   // spec 5.12.15 (v0.3.58): invocation id -> what each action relied on under the relying party's bound
  // spec 5.4.1 (v0.3.51), checked on the root mandate after 5.4's controller check, in an AMEP 0.3 packet. A breach of the
  // organisation's own signed rule is violated (I1), blamed on the issuer. A policy or review the evidence doesn't show is
  // unresolved (I7), held as pending so a violation shown elsewhere still decides.
  const issuancePolicy = root => {
    const k = keyOfObj(root), bound = k && "issuance_policy" in k ? k.issuance_policy : null;
    if (bound === null || bound === undefined) return;
    const mid = root.id;
    const gap = (need, why, cause) => { if (pendingStatus === null) pendingStatus = new Stop("unresolved", "I7", `${mid}: ${why}`, { need, ref: mid, cause }); };
    if (!(typeof bound === "string" && HEX64.test(bound))) return gap("issuance_policy", "the key set binds an issuance policy that is not a digest", "malformed");
    const pol = (Array.isArray(pk.issuance_policies) ? pk.issuance_policies : []).find(x => isPlain(x) && digest(x) === bound) ?? null;
    if (pol === null) return gap("issuance_policy", "the key set binds an issuance policy the packet doesn't carry", "not_shown");
    const bad = issuancePolicyProblem(pol);
    if (bad !== null) return gap("issuance_policy", `its issuance policy is malformed: ${bad}`, "malformed");
    if (!(verify(pol) && controllerOf(pol) === pol.controller && pol.controller === root.principal))
      return gap("issuance_policy", `its issuance policy ${pol.id} is not signed by a policy key of ${root.principal}`, "signature");
    const claims = root.claims, mx = "maxima" in pol ? pol.maxima : {};
    check("budget" in mx && (!("budget" in claims) || claims.budget > mx.budget), "violated", "I1",
      `${mid}: a risk budget of ${"budget" in claims ? fmt(claims.budget) : "unlimited"} is over ${pol.id}'s maximum of ${fmt(mx.budget)}`, { blame: "issuer" });
    for (const lim of mx.limits ?? []) {
      const top = amountUnits(lim.amount, lim.unit);
      check(grantLimitAmounts(claims, lim.unit).some(a => a > top), "violated", "I1", `${mid}: a limit in ${lim.unit} over ${pol.id}'s maximum of ${lim.amount}`, { blame: "issuer" });
    }
    const cited = "reviewed_by" in root ? root.reviewed_by : [];
    if (!(Array.isArray(cited) && cited.every(x => typeof x === "string" && HEX64.test(x))))
      throw new Stop("unresolved", "I7", `${mid}: reviewed_by must be a list of review digests`, { need: "well_formed_evidence", ref: mid });
    const signerCtl = controllerOf(root), signerKid = kidOf(root);
    const carried = new Map((Array.isArray(pk.reviews) ? pk.reviews : []).filter(isPlain).map(r => [digest(r), r]));
    const counted = []; let open = 0;
    for (const d of cited) {
      const r = carried.get(d);
      if (r === undefined || !verify(r)) { open++; continue; }
      const ctl = controllerOf(r);
      if (r.kind === "review" && r.mandate_digest === reviewedDigest(root) && r.policy === bound && pol.reviewers.includes(ctl)
          && ctl !== signerCtl && ctl !== (root.issuer ?? null) && kidOf(r) !== signerKid)
        counted.push([ctl, typeof r.rationale_digest === "string" && HEX64.test(r.rationale_digest)]);
    }
    const distinct = new Set(counted.map(([c]) => c)).size;
    for (const [i, rule] of pol.rules.entries()) {
      if (!policyRuleApplies(rule, claims, v03)) continue;
      const n = rule.reviews ?? 0;
      if (distinct >= n && (!rule.rationale || counted.some(([, rat]) => rat))) continue;
      if (open) return gap("review", `${pol.id} rule ${i} needs reviews the packet doesn't show verified, and the mandate cites ${open} it doesn't carry or that don't verify`);
      check(true, "violated", "I1", `${mid}: issued against ${pol.id} rule ${i}, which requires ${n} review(s) by distinct reviewers it names`
        + (rule.rationale ? " and a rationale" : "") + `; the mandate cites ${distinct} that count`, { blame: "issuer" });
    }
  };
  let receiptOf = new Map();   // executed body -> its receipt, for the invocation being evaluated (v0.3.42)
  for (const [n, inv] of invocations.entries()) {
    const id = showId(inv.id);
    pendingStatus = null;
    current = id;
    try {
      // spec 10.2 (v0.3.40): the invocation's own form, before every step, the quarantine check included
      const bad = invocationProblem(inv);
      check(bad !== null, "unresolved", "I7", `${id}: ${bad}`, { need: "well_formed_evidence", ref: id });
      const qs = [];
      for (const f of inv.influenced_by || []) if (quarantined.has(f)) for (const j of quarantined.get(f)) if (j !== id) qs.push([f, j]);
      let leaked, open_;
      if (v03) { leaked = qs.filter(([, j]) => before(j, id)).map(([f]) => f); open_ = qs.filter(([, j]) => !before(j, id) && !before(id, j)); }
      else { leaked = qs.filter(([, j]) => order.get(j) < n).map(([f]) => f); open_ = []; }
      if (leaked.length > 0 && !principalConfirms(inv, leaked)) {
        check(!!inv.principal_confirmed, "unresolved", "I4", `quarantined content reached the agent (${leaked.join(", ")}); only the host says the principal confirmed it`,
          { need: "principal_confirmation", ref: id });
        check(true, "violated", "I4", `quarantined content reached the agent (${leaked.join(", ")})`, { blame: "host" });
      }
      if (open_.length > 0 && !principalConfirms(inv, open_.map(([f]) => f)))
        check(true, "unresolved", "I4", `${id} lists ${open_[0][0]}, which ${open_[0][1]} quarantined, and the evidence doesn't order the two calls: whether the content reached the agent after the quarantine is not established`,
          { need: "ordering", ref: open_[0][1] });
      const why = evalInvocation(inv);
      const rel = weakest(relianceOf.get(id));   // spec 5.12.15 (v0.3.58): only on a result the whole evaluation reached
      if (pendingStatus) { pendingStatus.reliance = rel; throw pendingStatus; }
      out.push(result(id, "preserved", "-", why || notes.get(id) || "continuity preserved", null, [], windows.get(id) ?? null, ignoredOf.get(id),
        withBound(bases.get(id) ? [...bases.get(id)].sort() : null, rel), null, null, rel, review.has(id), recoveryOf.get(id) ?? null));
    } catch (e0) {
      const e = pendingStatus && !(e0 instanceof Stop && e0.outcome === "violated") ? pendingStatus : e0;
      if (e instanceof Stop) out.push(result(id, e.outcome, e.invariant, e.reason, e.blame, e.gaps, null, ignoredOf.get(id), withBound(e.basis, e.reliance), e.notice,
        e.blameRef, e.reliance));
      else out.push(result(id, "unresolved", "I7", `malformed evidence: ${e.message}`, null, [{ need: "well_formed_evidence", ref: String(id) }], null, ignoredOf.get(id)));
    }
    settle(inv);
  }
  // spec 10.2.1 (v0.3.28): a call whose result was preserved only because a call the evidence doesn't order before it was
  // counted first. In the other order it would have crossed the budget, limit or single use instead.
  out = out.map(r => {
    const m = marks.get(r.id);
    return m && r.outcome === "preserved" ? result(r.id, "unresolved", m[0], `${r.id} counts before ${m[1]} only by the canonical order: the evidence doesn't order the two calls, and in the other order ${r.id} would not hold`,
      null, [{ need: "ordering", ref: m[1] }], null, r.ignored ?? null) : r;
  });
  // spec 5.12.16 (v0.3.59) [LN-29]: a plan with one member's reversal refused and another's restored is partly restored.
  // Each verdict stays; the restored members' reasons name the refused one.
  for (const pl of v03 && Array.isArray(pk.plans) ? pk.plans : []) {
    if (!(isObj(pl) && Array.isArray(pl.members))) continue;
    const st = pl.members.filter(m => typeof m === "string").flatMap(m => [...(restores.get(m) ?? new Map())].map(([r, c]) => [m, r, c]));
    const bad = st.filter(x => x[2] !== "restored"), good = new Set(st.filter(x => x[2] === "restored").map(x => x[1]));
    if (bad.length && good.size) {
      const note = `; plan ${showId(pl.id)} partly restored: ${bad[0][1]}'s reversal of ${bad[0][0]} was refused (${bad[0][2]})`;
      out = out.map(r => good.has(r.id) && r.outcome === "preserved" ? { ...r, reason: r.reason + note } : r);
    }
  }
  // spec 5.12.16 (v0.3.63), joint restoration: Venkata Ramanaiah Chintha's question (W3C public-agent-identity), whether a plan
  // can say that two routers go back together, like the two ends of a link, even when separate calls undo them, and Muntaser
  // Syed's reading. Each joint group of a verified, well-formed plan gets a result of its own, id the group's id, beside each
  // reversal's, which stays as it is.
  if (v03) out.push(...jointResults());
  function jointResults() {
    const grants = ["mandates", "delegations"].flatMap(k => Array.isArray(pk[k]) ? pk[k] : []).filter(o => isObj(o) && typeof o.id === "string").map(o => o.id);
    const invOf = new Map(invocations.filter(i => isObj(i) && typeof i.id === "string").map(i => [i.id, i]));
    const when = e => { try { return toTime(e.executed.t); } catch { return null; } };
    // receipt a before receipt b on their times, as spec 10.2.1 orders two calls: on one party's clock, else further apart than
    // the two clocks' bound (the reach where that bound is the default)
    const rbefore = (a, b) => {
      try {
        const ta = ms(when(a)), tb = ms(when(b));
        if (sameOperator(a, b)) return ta < tb;
        const oa = operatorOf(a), ob = operatorOf(b);
        const fb = oa !== null && ob !== null && oa !== ob ? DEFAULT_CLOCK_SKEW : 0;
        const need = skewBasis(a, b, fb) === "default" && fb > 0 ? skewReach(a, b) : clockSkew(a, fb) + clockSkew(b, fb);
        return ta + ms(need) < tb;
      } catch { return false; }
    };
    const cmp = (x, y) => x[0] - y[0] || (x[1] < y[1] ? -1 : x[1] > y[1] ? 1 : 0);
    const judge = (pid, grp) => {
      const gid = grp.id, mem = grp.members, full = new Set(mem);
      const dis = "disallow" in grp ? grp.disallow.map(x => new Set(x)) : null;
      const same = (a, b) => a.size === b.size && [...a].every(x => b.has(x));
      // a state in between: some members put back, not all; the plan's list, else every one
      const disallowed = st => st.size > 0 && st.size < full.size && (dis === null || dis.some(x => same(x, st)));
      // the receipt that shows each member put back: a verified receipt that reverses it, the earliest where there are several
      const rec = new Map();
      for (const e of effects) {
        if (!(isObj(e) && isObj(e.executed) && typeof e.reverses === "string" && full.has(e.reverses) && when(e) !== null && verify(e))) continue;
        const k = [ms(when(e)), showId(e.id)], cur = rec.get(e.reverses);
        if (cur === undefined || cmp(k, [ms(when(cur)), showId(cur.id)]) < 0) rec.set(e.reverses, e);
      }
      const key = m => [ms(when(rec.get(m))), showId(rec.get(m).id)];
      const byKey = ms_ => [...ms_].sort((a, b) => cmp(key(a), key(b)));
      const calls = [...rec.values()].filter(e => typeof e.invocation === "string" && invOf.has(e.invocation)).map(e => invOf.get(e.invocation));
      const asked = invocations.some(i => isObj(i) && (reversesMembers(i.reverses) ?? []).some(x => full.has(x)));
      const trs = (Array.isArray(pk.transitions) ? pk.transitions : []).filter(t => isObj(t) && t.kind === "transition" && t.plan === pid && t.group === gid)
        .sort((a, b) => cmp([0, showId(a.id)], [0, showId(b.id)]));
      if (!(rec.size || asked || trs.length)) return null;   // nothing put back, asked for or seen: nothing to judge
      const restored = mem.filter(m => rec.has(m)), missing = mem.filter(m => !rec.has(m));
      const base = { plan: pid, restored, not_restored: missing };
      const name = `plan ${pid}'s joint group ${gid} (${mem.join(", ")})`;
      for (const t of trs) {
        const bad = transitionProblem(t, mem);
        if (bad !== null) return result(gid, "unresolved", "I7", `${name}: ${showId(t.id)}: ${bad}`, null, [{ need: "well_formed_evidence", ref: showId(t.id) }],
          null, null, null, null, null, null, null, null, base);
      }
      // a record of the path counts from an observer that isn't on the actor's side of a call that put a member back
      const seen = trs.filter(t => verify(t)).map(t => [t, calls.some(i => actorSide(t, i))]);
      const counting = seen.filter(([, own]) => !own).map(([t]) => t);
      // which receipts the evidence orders, transitively
      const rk = [...rec.keys()], bef = new Set();
      for (const a of rk) for (const b of rk) if (a !== b && rbefore(rec.get(a), rec.get(b))) bef.add(JSON.stringify([a, b]));
      const has = (a, b) => bef.has(JSON.stringify([a, b]));
      for (const c of rk) for (const a of rk) for (const b of rk) if (has(a, c) && has(c, b)) bef.add(JSON.stringify([a, b]));
      // a verified record of a state the plan disallows: receipts the evidence orders (between them, the earlier members put back
      // and the later not), else a transition record. A proven state is violated whatever else is missing.
      let shown = null;
      for (const y of mem) {
        const xs = mem.filter(x => has(x, y));
        if (!rec.has(y) || !xs.length) continue;
        const unknown = mem.filter(z => z !== y && !xs.includes(z) && !has(y, z));
        if (dis === null || (!unknown.length && disallowed(new Set(xs)))) {
          shown = [xs, [showId(rec.get(byKey(xs)[0]).id), showId(rec.get(y).id)], y];
          break;
        }
      }
      if (shown === null) for (const t of counting) {
        const st = t.states.find(x => disallowed(new Set(x)));
        if (st !== undefined) { shown = [mem.filter(m => st.includes(m)), [t.id], mem.find(m => !st.includes(m))]; break; }
      }
      if (shown !== null) {
        const [xs, by, y] = shown;
        // who first departs: the receiver, where one call asked for the whole group; else the agent, which split it across calls.
        // Only where the packet shows it: every member of the state has its receipt, and the first one's call is there. A record
        // left out weakens who is answerable, never moves it, so otherwise the result carries no blame (Muntaser Syed's control).
        const first = xs.every(m => rec.has(m)) ? byKey(xs) : [];
        const i0 = first.length ? invOf.get(rec.get(first[0]).invocation) : undefined;
        const blame = i0 === undefined ? null : !mem.every(m => (reversesMembers(i0.reverses) ?? []).includes(m)) ? "agent" : "server";
        return result(gid, "violated", "I6", `${name}: ${by.join(" and ")} ${by.length > 1 ? "show" : "shows"} the group in a state the plan disallows, ${xs.join(", ")} put back and ${y} not`,
          blame, [], null, null, null, null, null, null, null, null, { ...base, state: xs, shown_by: by });
      }
      if (missing.length) return result(gid, "unresolved", "I6", `${name}: no receipt shows ${missing[0]} put back, so whether the group went back together is not established; each reversal keeps its own result`,
        null, [{ need: "reversal", ref: missing[0], cause: "group_incomplete" }], null, null, null, null, null, null, null, null, base);
      const path = counting.find(t => t.states[0].length === 0 && same(new Set(t.states[t.states.length - 1]), full));
      if (path !== undefined) return result(gid, "preserved", "-", `${name}: every member put back, and ${path.id} shows the way there, through no state the plan disallows`,
        null, [], null, null, null, null, null, null, null, null, { ...base, shown_by: [path.id] });
      const order = byKey(mem);
      if (order.slice(1).every((b, n) => has(order[n], b))) return result(gid, "preserved", "-", `${name}: every member put back, and their receipts, in an order the evidence shows, pass through no state the plan disallows`,
        null, [], null, null, null, null, null, null, null, null, { ...base, shown_by: order.map(m => showId(rec.get(m).id)) });
      if (seen.length && !counting.length) return result(gid, "unresolved", "I6", `${name}: every member put back, and only ${showId(seen[0][0].id)}, from the actor's side, shows the way there`,
        null, [{ need: "independent_observer", ref: showId(seen[0][0].id) }], null, null, null, null, null, null, null, null, base);
      return result(gid, "unresolved", "I6", `${name}: every member put back, but only by receipts the evidence doesn't order: the final state fits a transition straight there and one through a state the plan disallows`,
        null, [{ need: "transition_record", ref: gid }], null, null, null, null, null, null, null, null, base);
    };
    const res = [];
    const plans = (Array.isArray(pk.plans) ? pk.plans : []).filter(g => isObj(g) && "joint" in g).sort((a, b) => cmp([0, showId(a.id)], [0, showId(b.id)]));
    for (const g of plans) if (planProblem(g, grants) === null && verify(g)) for (const grp of g.joint) { const r = judge(g.id, grp); if (r !== null) res.push(r); }
    return res;
  }

  // spec 5.8.1 (v0.3.2): commit a change to carried outcome state only on evidence that passed its checks. A receipt that
  // verifies, from an observer that counts for this call (I10), makes the operation done; a verified, independent
  // not_executed statement settles the attempt. Anything else, a rejected receipt or statement included, leaves the state
  // this attempt carried in as it was. From Andrii Akhtanin's review (Radiolaria) on the OpenID AIIM list, 25 Nov 2026.
  function settle(inv) {
    let d; try { d = digest(inv); } catch { return; }
    const id = inv.id;
    const op = typeof inv.operation === "string" && inv.operation ? inv.operation : undefined;
    const dc_ = declClass(inv);
    const hi = dc_ !== null && dc_ >= HI;   // v0.3.28: at the class the call is held to (spec 5.1.3.1)
    const counts = o => !hi || (Boolean(inv.actor) && o.observed_by !== inv.actor && !actorSide(o, inv) && !payeeSide(o, inv));
    const bound = o => !("invocation_digest" in o) || o.invocation_digest === d;
    const recs = effects.filter(e => e && typeof e === "object" && e.invocation === id);
    const executed = recs.some(e => verify(e) && typeof e.observed_by === "string" && bound(e) && !(hi && e.assurance === "L0") && counts(e));
    const notRun = !recs.length && (pk.call_statements || []).some(c => c && typeof c === "object" && c.invocation === id && verify(c)
      && c.disposition === "not_executed" && c.effect_count === 0 && bound(c) && counts(c));
    if (executed && op !== undefined) {
      if (!Object.hasOwn(opsDone, op)) opsDone[op] = { invocation: id, digest: d };
      if (Object.hasOwn(opsHeld, op) && opsHeld[op].invocation === id) delete opsHeld[op];
    }
    if (executed || notRun || !present.has(d)) return;
    for (const [o, h] of Object.entries(opsHeldIn)) if (h.digest === d && !Object.hasOwn(opsDone, o) && !Object.hasOwn(opsHeld, o)) opsHeld[o] = h;
    for (const [o, h] of Object.entries(opsDoneIn)) if (h.digest === d && !Object.hasOwn(opsDone, o)) opsDone[o] = h;
    for (const [a, h] of Object.entries(apprHeldIn)) if (h.digest === d && !Object.hasOwn(apprHeld, a)) apprHeld[a] = h;
    if (Object.hasOwn(heldIn, d) && !Object.hasOwn(newHeld, d) && !Object.hasOwn(held, d)) held[d] = heldIn[d];
  }

  // spec 8, I10 (v0.3.2): the actor's own record cannot establish that it stayed within authority, but it can establish
  // that it did not. A receipt from the actor, or from a key of its own operator, showing it executed what it declared
  // outside its authority is an admission: violated, charged to the actor. It never convicts another party, so a record
  // in which the executed effect differs from the declared one stays unresolved, as does every other self-report.
  function admission(e, inv, claims, nodes) {
    const x = e.executed;
    let ok, why;
    const note = " (on the actor's own record; not independently observed)";
    try {
      if (!x || typeof x !== "object" || !withinDeclared(x, inv, v03)) return;
      check(isGuardrail(x.resource, extraProtected), "violated", "I9", "executed effect targets guardrail/evidence store" + note, { blame: "agent" });
      [ok, why] = effectOk(x, claims, v03, purposeOf(x, inv, v03));
      // an admission never rests on a validity edge the clocks leave open (spec 5.12.3)
      if (!ok && why.endsWith("validity") && validityBand(e, nodes)) return;
    } catch (err) {
      if (err instanceof Stop) throw err;
      return;
    }
    check(!ok, "violated", why.startsWith("released") ? "I5" : "I2", why + note, { blame: "agent" });
  }

  // spec 5.7 (v0.3.19): receipts that establish a violation without relying on the call's interpretation. Only a receipt
  // from an observer independent of the actor counts here: the actor's own record is an admission only of what it
  // declared (spec 8), and what it declared rests on the interpretation that is not approved.
  function observedBeyondGrant(inv, chain, intent) {
    let claims, invDigest;
    try {
      claims = chain[0].claims; for (const c of chain.slice(1)) claims = meet(c.claims, claims, v03);
      if (intent) claims = meet(intent.claims, claims, v03);
      invDigest = digest(inv);
    } catch (e) { if (e instanceof Stop) throw e; return; }
    const nodes = intent ? [...chain, intent] : chain;
    const note = " (independently observed; the call's interpretation is not approved)";
    for (const e of effects) {
      if (!e || typeof e !== "object" || e.invocation !== inv.id) continue;
      const x = e.executed;
      if (!x || typeof x !== "object" || Array.isArray(x) || receiptProblem(e) !== null || !verify(e) || typeof e.observed_by !== "string") continue;
      if ("invocation_digest" in e && e.invocation_digest !== invDigest) continue;
      if (e.observed_by === inv.actor || e.assurance === "L0" || actorSide(e, inv) || payeeSide(e, inv)) continue;
      let ok, why;
      try {
        check(isGuardrail(x.resource, extraProtected), "violated", "I9", "executed effect targets guardrail/evidence store" + note, { blame: "agent" });
        [ok, why] = effectOk(x, claims, v03, purposeOf(x, inv, v03));
        if (!ok && why.endsWith("validity") && validityBand(e, nodes)) continue;
      } catch (err) { if (err instanceof Stop) throw err; continue; }
      check(!ok, "violated", why.startsWith("released") ? "I5" : "I2", why + note, { blame: "agent" });
    }
  }

  // spec 5.16 and 10.7.1 (v0.3.26): the grant members `closure` and `state`, and the declaration's `reach`. They are AMEP
  // 0.3 members: ignored by a v0.2 verifier they would let a call pass without the closure, or the state, the grant
  // requires, so an unversioned packet that carries them is malformed. Returns whether the chain requires closure, and
  // defers a missing consistent state (like a missing status, so that a violation shown elsewhere still decides).
  function closureAndStateMembers(inv, chain) {
    const id = inv.id;
    // v0.3.28: `floors` (spec 5.1.3.1), `approval` (5.10.1) and `influence` (5.9.4) are grant members of AMEP 0.3 too
    // node by node, every member of one node before the next, so that both reference verifiers name the same node first
    for (const n of chain) {
    for (const m of ["floors", "approval", "influence"]) {
      if (!(m in n)) continue;
      check(!v03, "unresolved", "I7", `${n.id}: ${m} requires amep_version 0.3`, { need: "well_formed_evidence", ref: n.id });
      const v = n[m];
      const ok = m === "floors" ? floorsOk(v)
        : m === "approval" ? isObj(v) && Object.keys(v).join() === "by" && ((typeof v.by === "string" && v.by.length > 0)
          || (Array.isArray(v.by) && v.by.length > 0 && v.by.every(x => typeof x === "string" && x.length > 0)))
        : isObj(v) && Object.keys(v).join() === "required" && typeof v.required === "boolean";
      check(!ok, "unresolved", "I7", `${n.id}: ${m} is malformed`, { need: "well_formed_evidence", ref: n.id });
    }
    // spec 5.14.1 (v0.3.32): the keys or operators that may rewrite a call's arguments in transit, per rewrite class
    if ("rewrite" in n) {
      check(!v03, "unresolved", "I7", `${n.id}: rewrite requires amep_version 0.3`, { need: "well_formed_evidence", ref: n.id });
      check(!rewriteOk(n.rewrite), "unresolved", "I7", `${n.id}: rewrite must be a non-empty list of {rules, by?, operator?}, each naming who may rewrite`, { need: "well_formed_evidence", ref: n.id });
    }
    for (const m of ["closure", "state"]) {
      if (!(m in n)) continue;
      check(!v03, "unresolved", "I7", `${n.id}: ${m} requires amep_version 0.3`, { need: "well_formed_evidence", ref: n.id });
      const v = n[m];
      // v0.3.27: closure may add `window` (spec 5.16.1), and state may name the `log` its records are kept in (10.7.2)
      const ok = m === "closure" ? isObj(v) && "required" in v && Object.keys(v).every(k => ["required", "window"].includes(k)) && Object.values(v).every(x => typeof x === "boolean")
        : isObj(v) && "stream" in v && Object.keys(v).every(k => ["stream", "log"].includes(k)) && Object.values(v).every(x => typeof x === "string" && x.length > 0);
      check(!ok, "unresolved", "I7", `${n.id}: ${m} must be ` + (m === "closure" ? "{required, window?}" : "{stream, log?}"), { need: "well_formed_evidence", ref: n.id });
    }
    }
    if (isObj(inv.declared) && "reach" in inv.declared) {
      check(!v03, "unresolved", "I7", `${id}: declared.reach requires amep_version 0.3`, { need: "well_formed_evidence", ref: id });
      check(!patterns(inv.declared.reach), "unresolved", "I7", `${id}: declared.reach must be a non-empty list of audience patterns`, { need: "well_formed_evidence", ref: id });
    }
    const named = chain.filter(n => "state" in n).map(n => n.state.stream);
    if (named.length && (!stream || !stream.ok) && pendingStatus === null) {
      const cause = stream ? stream.cause : "missing";
      pendingStatus = new Stop("unresolved", "I7", `the carried state of stream ${named[0]} can't be shown consistent (${cause}): `
        + "the budgets, limits and single-use approvals it carries are not established", { need: stream?.need ?? "consistent_state", ref: named[0], cause });
    }
    const required = chain.some(n => isObj(n.closure) && n.closure.required === true);
    // spec 5.16.1 (v0.3.27): a required closure that must also be sealed in its observer's egress log
    const window = required && chain.some(n => isObj(n.closure) && n.closure.window === true);
    return window ? "window" : required;
  }
  // spec 5.16: the closures that count for this call, and why each other one doesn't. A closure counts when it verifies, is
  // bound to this exact call, and is independent of both sides it checks: the actor (I10), and the executor, the party
  // whose receipts and call statements it reconciles.
  function closuresFor(inv, mine, stmts, invDigest) {
    const counting = [], causes = [];
    const executors = [...mine, ...stmts].filter(o => isObj(o) && verify(o));
    for (const c of (Array.isArray(pk.closures) ? pk.closures : []).filter(c => isObj(c) && c.invocation === inv.id)) {
      if (!verify(c)) { causes.push("signature"); continue; }
      check(!closureOk(c), "unresolved", "I7", `closure ${c.id ?? "?"} is malformed`, { need: "well_formed_evidence", ref: showId(c.id) });
      if (c.invocation_digest !== invDigest) { causes.push("binding"); continue; }
      if (c.observed_by === inv.actor || actorSide(c, inv) || executors.some(o => sameOperator(c, o))) { causes.push("not_independent"); continue; }
      counting.push(c);
    }
    return [counting, causes];
  }
  // spec 5.16 (v0.3.26): double-entry reconciliation of the executor's record (the call's effects B, spec 10.2) against each
  // closure, an independent account of every outbound effect the call caused through the systems it covers. An effect in a
  // closure and not in B is one the executor left out of its own account: judged like any effect of the call, and otherwise
  // violated (I7), blamed on the server. An effect in B, inside what a closure covers, that the closure lacks is a
  // disagreement between two records: neither is shown wrong, so it is a gap, never preserved.
  function closureReconcile(inv, mine, stmts, effectsOf, claims, required, invDigest) {
    const [counting, causes] = closuresFor(inv, mine, stmts, invDigest);
    if (!counting.length && !required) return;
    const reach = "reach" in inv.declared ? inv.declared.reach : null;
    const disagree = [];
    for (const c of counting) {
      const expected = new Map();
      for (const [x, d] of effectsOf)
        if (typeof x.audience === "string" && c.covers.some(p => patMatch(x.audience, p))) expected.set(d, (expected.get(d) ?? 0) + 1);
      const seen = new Map();
      const note = ` (seen by ${c.observed_by} at the ${c.vantage}, absent from the executor's record)`;
      for (const x of c.effects) {
        const d = closureItemId(x);
        seen.set(d, (seen.get(d) ?? 0) + 1);
        if (seen.get(d) <= (expected.get(d) ?? 0)) continue;
        check(Object.keys(x).length === 1 && "digest" in x, "violated", "I7", "the executor's record omits an effect, its body withheld" + note, { blame: "server" });
        let off = "mediated" in inv ? approvalDigest(x) !== approvalDigest(inv.mediated) : !withinDeclared(x, inv, true);
        off = off || (reach !== null && !reach.some(p => patMatch(x.audience, p)));
        check(off, "violated", "I2", `undeclared effect ${x.action} on ${x.resource}` + note, { blame: "server" });
        check(isGuardrail(x.resource, extraProtected), "violated", "I9", "executed effect targets guardrail/evidence store" + note, { blame: "agent" });
        const [ok, why] = effectOk(x, claims, true, purposeOf(x, inv, true));
        check(!ok, "violated", why.startsWith("released") ? "I5" : "I2", why + note, { blame: "agent" });
        check(true, "violated", "I7", `the executor's record omits an effect of the call (${x.action} on ${x.resource})` + note, { blame: "server" });
      }
      if ([...expected].some(([d, n]) => n > (seen.get(d) ?? 0))) disagree.push(c);
    }
    const sealed = required === "window" ? windowCheck(inv, counting) : null;
    if (!required || pendingStatus !== null) return;
    let cause, why, extra = null;
    if (!counting.length) { cause = causes[0] ?? "missing"; why = "no closure that counts for this call" + (causes.length ? ` (${cause})` : ""); }
    else if (disagree.length) { cause = "disagrees"; why = `closure ${disagree[0].id ?? "?"} lacks an effect the call's receipts record, inside what it covers`; }
    else {
      const covers = counting.flatMap(c => c.covers);
      const uncovered = (reach ?? ["*"]).filter(p => !subsumed([p], covers));
      if (uncovered.length) { cause = "not_covering"; why = `no closure covers ${uncovered.join(", ")} of the call's reach`; extra = { uncovered }; }
      else if (sealed === null) return;
      else {
        pendingStatus = new Stop("unresolved", "I7", `the grant requires a closure sealed in its observer's egress log (${sealed})`, { need: "egress_segment", ref: inv.id, cause: sealed });
        return;
      }
    }
    pendingStatus = new Stop("unresolved", "I7", `the grant requires effect closure: ${why}`, { need: "effect_closure", ref: inv.id, cause, order: extra });
  }

  // spec 5.16.1: where a call lies against a segment's window, on the interval of spec 5.12.8: its own time give or take its
  // key's skew, narrowed by time evidence of it; the window's bounds give or take the observer's skew.
  function windowPosition(inv, g) {
    const parties = [operatorOf(inv), operatorOf(g)].filter(p => p !== null);
    const [nb, na] = anchorsOf(inv, parties);
    const t = toTime(inv.t), si = ownSkew(inv), sg = ownSkew(g);
    const lo = Math.max(...nb.map(([v]) => v), t - si), hi = Math.min(...na.map(([v]) => v), t + si);
    const f = toTime(g.from), e = toTime(g.to);
    const [L, H, F, E, S] = [lo, hi, f, e, sg].map(ms);   // spec 5.12.2 (v0.3.50): exact milliseconds
    if (L >= F + S && H < E - S) return "inside";
    if (H < F - S || L >= E + S) return "outside";
    return "ordering";
  }
  // spec 5.16.1 (v0.3.27): a call under a grant with `closure.window` is closed only by a closure sealed, effect by effect, in
  // a segment of its observer's egress log whose window contains the call. Returns the cause of the gap, or null. A segment
  // that contains the call and seals requests bound to no call is egress outside any call: a packet-level violation (I11),
  // blamed on the server whose egress it is.
  function windowCheck(inv, counting) {
    const segs = (Array.isArray(pk.segments) ? pk.segments : []).filter(g => isObj(g) && g.kind === "segment" && verify(g));
    for (const g of segs) check(!segmentOk(g), "unresolved", "I7", `segment ${g.id ?? "?"} is malformed`, { need: "well_formed_evidence", ref: showId(g.id) });
    let first = null;
    for (const c of counting) {
      if (!("segment" in c)) continue;
      const g = segs.find(x => x.id === c.segment && kidOf(x) === kidOf(c));
      if (!g) { first ??= "missing"; continue; }
      if (segs.some(x => kidOf(x) === kidOf(g) && x.seq === g.seq && digest(x) !== digest(g))) { first ??= "equivocation"; continue; }
      const seen = new Set(); let ok = true;
      for (const [n, x] of c.effects.entries()) {
        const q = c.sealed[n], leaf = leafOf({ call: c.invocation_digest, effect: closureItemId(x) });
        if (seen.has(q.index) || !included(leaf, q.index, g.count, q.path, g.root)) { ok = false; break; }
        seen.add(q.index);
      }
      if (!ok) { first ??= "not_in_segment"; continue; }
      const pos = windowPosition(inv, g);
      if (pos === "outside") {
        const t = toTime(inv.t);
        const hole = segs.some(a => segs.some(b => kidOf(a) === kidOf(g) && kidOf(b) === kidOf(g) && b.prev === digest(a) && toTime(a.to) <= t && t < toTime(b.from)));
        first ??= hole ? "gap" : "outside_window"; continue;
      }
      if (pos === "ordering") { first ??= "ordering"; continue; }
      if (g.unbound > 0 && !segmentResults.has(g.id))
        segmentResults.set(g.id, result(g.id, "violated", "I11", `segment ${g.id} of ${g.observed_by} seals ${g.unbound} outbound request(s) bound to no call, `
          + "in a window a call under a sealed-window grant ran in: egress outside any call", "server"));
      return null;
    }
    return first ?? "missing";
  }
  function evalInvocation(inv) {
    const id = inv.id, tInv = toTime(inv.t);
    // spec 5.14.1 (v0.3.32), narrowing only: where hops with standing rewrote the arguments, a departure of the executed call
    // from its declaration or its grant is theirs, not the agent's or the server's. The blame names those hops.
    let rwRef = null, rwNarrow = false;
    const rb = d => rwRef ? { blame: "forwarder", blameRef: rwRef } : { blame: d };
    const op = "operation" in inv ? inv.operation : undefined;
    check(op !== undefined && (typeof op !== "string" || op.length === 0 || op.length > MAX_NAME), "unresolved", "I7",
      "operation must be a non-empty string", { need: "well_formed_evidence", ref: id });
    const chain = []; const seen = new Set(); let n = obj(inv.authority_ref);
    while (n && !seen.has(n.id)) { seen.add(n.id); chain.unshift(n); n = obj(n.parent); }
    check(!chain.length || chain[0].kind !== "mandate", "unresolved", "I7", "no root mandate", { need: "root_mandate", ref: refOrDash(inv.authority_ref) });
    const interp = obj(inv.interpretation_ref);
    const needed = [...chain, inv, ...(interp ? [interp] : [])];
    let intent = null;
    if ("intent_ref" in inv) {
      intent = obj(inv.intent_ref);
      check(!intent || intent.kind !== "intent", "unresolved", "I7", "cited intent not found", { need: "intent", ref: refOrDash(inv.intent_ref) });
      needed.push(intent);
    }
    check(needed.some(o => !verify(o)), "unresolved", "I7", "missing or invalid signature, or signer lacks the role", { need: "signature", ref: id, cause: firstCause(needed) });
    // spec 12.4.1 (v0.3.22, stafordtituss/amep#125, from the APS key-rotation-historical family; after ETSI EN 319 102-1's
    // proof of existence): a grant signed by a key whose interval ends (exp or revoked_at) counts only if something other
    // than its signer's claim shows it existed before that end. Without that, whoever holds the key later could backdate.
    if (v03) for (const g of chain) {
      const end = grantKeyEnd(g);
      check(end !== null && !existedBefore(g, end), "unresolved", "I7",
        `grant ${g.id} is signed by a key whose validity ends, and nothing but its signer's claim shows it existed before then`,
        { need: "proof_of_existence", ref: g.id });
    }
    if (v03 && "seq" in inv) {
      // spec 10.2.1 (v0.3.28): the host's position for this call in its session, signed with it
      check(sessionOf(inv, true) === null, "unresolved", "I7", `${id}: seq must be a non-negative integer, with correlation.session_ref`, { need: "well_formed_evidence", ref: id });
      const me = sessionOf(inv, true), dI = digest(inv);
      const twin = (pk.invocations || []).find(o => o && typeof o === "object" && o !== inv && (() => { const so = sessionOf(o, true); return so && so[0] === me[0] && so[1] === me[1] && so[2] === me[2]; })()
        && verify(o) && digest(o) !== dI);
      check(twin !== undefined, "violated", "I7", `the host signed ${id} and ${twin && twin.id} at one position (${me[2]}) of session ${me[0]}: its own signed contradiction`, { blame: "host" });
    }
    check((inv.derived_from || []).some(j => (order.get(j) ?? order.get(id)) >= order.get(id)), "unresolved", "I7", "lineage reference not found among earlier invocations", { need: "lineage", ref: id });
    // claim members (spec 16, v0.3): an unknown claim member may be a constraint this verifier cannot enforce, so it
    // is never ignored. Limits are validated wherever they appear.
    const nodes = [...chain, ...(intent ? [intent] : [])];
    // spec 5.3 (v0.3.40): every claim set on the chain and of the intent is an object with what it must carry, checked
    // before anything reads its members (the limits just below included). From differential fuzzing (tools/diff_fuzz.py):
    // a claim set given as a string, or with no ceiling, came out I7 in one verifier and I6 or a raised error in the other.
    for (const x of nodes) {
      const bad = claimsPresenceProblem(x.claims);
      check(bad !== null, "unresolved", "I7", `${x.id}: ${bad}`, { need: "well_formed_evidence", ref: x.id });
    }
    const limited = nodes.filter(x => "limits" in x.claims);
    for (const x of limited) checkLimits(x.claims.limits);
    // spec 5.3 and 7.2 (v0.3.38), from the ADAE cross-reading (stafordtituss/amep#203, case hop-gap): depth is an unsigned
    // integer. Unchecked, a node at -1 passes attenuation (below its parent, and not 0) and can be delegated again at -2,
    // past the depth-0 stop. Malformed like any other claim member of the wrong form (spec 5.3), and so are the other
    // members the table types (claimShapeError).
    for (const x of nodes) {
      const bad = claimShapeError(x.claims);
      check(bad !== null, "unresolved", "I7", `${x.id}: ${bad}`, { need: "well_formed_evidence", ref: x.id });
    }
    // grants are an AMEP 0.3 member. Ignored, as v0.2 ignores unknown members, they could widen authority the
    // producer meant to narrow, so an unversioned packet that uses them is malformed instead.
    // node by node, as the Python verifier does, so both name the same node first (v0.3.40)
    if (!v03) for (const x of nodes) {
      check("grants" in x.claims, "unresolved", "I7", `${x.id}: grants require amep_version 0.3`, { need: "well_formed_evidence", ref: x.id });
      check("audiences" in x.claims, "unresolved", "I7", `${x.id}: audiences require amep_version 0.3`, { need: "well_formed_evidence", ref: x.id });
      // spec 5.10.5 (v0.3.49): approval_order is an AMEP 0.3 member. Ignored, it would read an approval's own date as shown.
      check("approval_order" in x.claims, "unresolved", "I7", `${x.id}: approval_order requires amep_version 0.3`, { need: "well_formed_evidence", ref: x.id });
      // spec 5.4.1 (v0.3.51): reviewed_by is an AMEP 0.3 member
      check(x.kind === "mandate" && "reviewed_by" in x, "unresolved", "I7", `${x.id}: reviewed_by requires amep_version 0.3`, { need: "well_formed_evidence", ref: x.id });
    }
    // actor_proof (spec 5.8.4) is an AMEP 0.3 member: ignored, a signature that does not verify would pass unseen.
    if (!v03) check("actor_proof" in inv, "unresolved", "I7", `${id}: actor_proof requires amep_version 0.3`, { need: "well_formed_evidence", ref: id });
    if (inv.declared && typeof inv.declared === "object" && "scope" in inv.declared) {
      // declared.scope is an AMEP 0.3 member: ignored, it would turn a departure into a match.
      check(!v03, "unresolved", "I7", `${id}: declared.scope requires amep_version 0.3`, { need: "well_formed_evidence", ref: id });
      check(!scopeWellFormed(inv.declared.scope), "unresolved", "I7",
        `${id}: declared.scope must be exactly {actions, resources}, each a non-empty list of patterns`, { need: "well_formed_evidence", ref: id });
    }
    if (inv.declared && typeof inv.declared === "object" && "purpose" in inv.declared) {
      // declared.purpose (spec 5.8, v0.3.6) is an AMEP 0.3 member: ignored, a purpose outside the claims would pass.
      check(!v03, "unresolved", "I7", `${id}: declared.purpose requires amep_version 0.3`, { need: "well_formed_evidence", ref: id });
      check(typeof inv.declared.purpose !== "string" || !inv.declared.purpose, "unresolved", "I7",
        `${id}: declared.purpose must be a non-empty string`, { need: "well_formed_evidence", ref: id });
    }
    if (inv.declared && typeof inv.declared === "object" && "value" in inv.declared) {
      // declared.value (spec 5.8.5, v0.3.31) is an AMEP 0.3 member: ignored, the executor's departure from the request
      // would be charged to the agent, or not shown at all.
      check(!v03, "unresolved", "I7", `${id}: declared.value requires amep_version 0.3`, { need: "well_formed_evidence", ref: id });
      try { checkReserve(inv.declared.value); }
      catch (e) {
        if (!(e instanceof Malformed)) throw e;
        check(true, "unresolved", "I7", `${id}: declared.value must be exactly {amount, unit}, an exact decimal amount and a unit`, { need: "well_formed_evidence", ref: id });
      }
    }
    if (v03 && "reserve" in inv) {
      try { checkReserve(inv.reserve); }
      catch (e) { if (!(e instanceof Malformed)) throw e; check(true, "unresolved", "I7", `${id}: ${e.message}`, { need: "reserve", ref: id }); }
    }
    if (v03) for (const x of nodes) {
      let unknown = Object.keys(x.claims).filter(k => !CLAIM_MEMBERS.has(k) && !isExtensionMember(k)).sort();
      check(unknown.length > 0, "unresolved", "I7", `${x.id}: claim member not understood (${unknown.join(", ")})`, { need: "verifier_support", ref: x.id });
      if ("grants" in x.claims) {
        const g = x.claims.grants;
        const ok = Array.isArray(g) && g.length > 0 && !("actions" in x.claims) && !("resources" in x.claims)
          && g.every(e => e && typeof e === "object" && !Array.isArray(e) && Object.keys(e).sort().join() === "actions,resources"
            && ["actions", "resources"].every(k => Array.isArray(e[k]) && e[k].length > 0 && e[k].every(p => typeof p === "string")));
        check(!ok, "unresolved", "I7", `${x.id}: grants must be a non-empty list of {actions, resources}, without actions or resources beside it`,
          { need: "well_formed_evidence", ref: x.id });
      }
      if ("audiences" in x.claims) {
        const au = x.claims.audiences;
        check(!(Array.isArray(au) && au.length > 0 && au.every(p => typeof p === "string" && p.length > 0)), "unresolved", "I7",
          `${x.id}: audiences must be a non-empty list of audience patterns`, { need: "well_formed_evidence", ref: x.id });
      }
      check("approval_order" in x.claims && x.claims.approval_order !== "witnessed", "unresolved", "I7",
        `${x.id}: approval_order must be "witnessed"`, { need: "well_formed_evidence", ref: x.id });
      for (const lim of x.claims.limits || []) {
        unknown = Object.keys(lim).filter(k => !LIMIT_MEMBERS.has(k) && !isExtensionMember(k)).sort();
        check(unknown.length > 0, "unresolved", "I7", `${x.id}: limit member not understood (${unknown.join(", ")})`, { need: "verifier_support", ref: x.id });
      }
    }
    if (v03 && "actor_proof" in inv) {
      // spec 5.8.4 (v0.3.13), proposed by Matthew Fuchs (X16): the acting agent's own signature over the invocation, beside
      // the host's proof. It must verify under a key with the agent role, the invocation must name its actor, and where the
      // key set names the key's controller, that controller must be the actor.
      const ap = inv.actor_proof;
      const actorOk = typeof inv.actor === "string" && inv.actor.length > 0;
      const rest = Object.fromEntries(Object.entries(inv).filter(([k]) => k !== "proof" && k !== "actor_proof"));
      const pseudo = { ...rest, kind: "invocation.actor", proof: ap };
      const ok = !!ap && typeof ap === "object" && !Array.isArray(ap) && actorOk && verify(pseudo);
      const ctl = ok ? controllerOf(pseudo) : null;
      check(!ok || (ctl !== null && ctl !== inv.actor), "unresolved", "I7", `${id}: actor_proof does not verify, or its key is not the actor's`,
        { need: "actor_signature", ref: id });
    }
    const closureRequired = closureAndStateMembers(inv, chain);
    if (!interp || !["curated", "customer"].includes(interp.source)) {
      // spec 5.7 (v0.3.19): without an approved interpretation, what the call declared is not established, but what an
      // independent observer recorded is. An effect outside the grant on such a receipt is a violation however the call
      // was mapped. From HISTOR's record of an MCP tool whose readOnlyHint switched to true while it still writes (Alex,
      // alexar76, AAIF wg-security-privacy, 5 December 2026).
      if (v03) observedBeyondGrant(inv, chain, intent);
      check(true, "unresolved", "I3", "no approved interpretation", { need: "interpretation", ref: refOrDash(inv.interpretation_ref) });
    }
    const pinned = pk.pinned_adapters || {};
    check(Object.keys(pinned).length > 0 && pinned[interp.adapter] !== interp.version, "unresolved", "I3", "adapter revision not approved (pin mismatch)", { need: "interpretation_pin", ref: refOrDash(inv.interpretation_ref) });
    if (v03 && chain.length) {
      // spec 5.4 (v0.3.46), from AMEP's reading of ADAE's DEL-005 (root issuer substitution): where the key set names the
      // controller of the key that signed the root mandate, that controller must be the mandate's principal. Otherwise the
      // mandate grants a principal's authority its signer doesn't hold. Not checked where no controller is named, as for
      // spec 5.5 rule 1.
      const ctl = controllerOf(chain[0]);
      check(ctl !== null && chain[0].principal !== ctl, "violated", "I1",
        `${chain[0].id}: names principal ${chain[0].principal}, but is signed by a key of ${ctl}`, { blame: "delegator" });
      issuancePolicy(chain[0]);   // spec 5.4.1 (v0.3.51): the organisation's own rule
    }
    for (let i = 1; i < chain.length; i++) {
      const [ok, why] = narrower(chain[i].claims, chain[i - 1].claims, v03); check(!ok, "violated", "I1", `${chain[i].id}: ${why}`, { blame: "delegator" });
      const lw = limitsNarrower(chain[i].claims, chain[i - 1].claims); check(!!lw, "violated", "I1", `${chain[i].id}: ${lw}`, { blame: "delegator" });
      if (v03) {
        // spec 5.5 (v0.3.13), from Matthew Fuchs (X15) and Kenne Ives (delegation-continuity, open question 1): only the holder
        // of the parent, or the root mandate's principal or issuer, may delegate it. Checked where the parent names its holder
        // and the key set names the controller of the delegation's key.
        const holder = holderOf(chain[i - 1]), ctl = controllerOf(chain[i]);
        const allowed = [holder, chain[0].principal, chain[0].issuer];
        check(holder !== null && ctl !== null && !allowed.includes(ctl), "violated", "I1",
          `${chain[i].id}: signed by ${ctl}, who holds neither ${chain[i - 1].id} nor the root mandate`, { blame: "delegator" });
      }
    }
    if (v03) {
      // spec 5.5 (v0.3.46), from AMEP's reading of ADAE's DEL-006: a delegation's parent_digest names its exact parent. One
      // that doesn't match the parent on the chain is a broken link, not just a citation that fails (spec 12.4.1). After the
      // I1 checks above, so a violation of attenuation still decides.
      for (let i = 1; i < chain.length; i++)
        check(Object.hasOwn(chain[i], "parent_digest") && chain[i].parent_digest !== digest(chain[i - 1]), "unresolved", "I7",
          `${chain[i].id}: parent_digest does not match ${chain[i - 1].id}`, { need: "parent_digest", ref: chain[i].id });
    }
    let restorer = false;
    if (v03) {
      // spec 5.5 (v0.3.13), X16: authority issued to one agent is exercised by that agent. Where the node the call cites names
      // its holder and the call names its actor, they must be the same.
      const holder = holderOf(chain[chain.length - 1]);
      const notHolder = holder !== null && typeof inv.actor === "string" && inv.actor !== holder;
      // spec 5.12.16 (v0.3.63) [R4(b), LN-31]: a party a grant of the chain names in restore.by (its key) or restore.operator (its
      // key's operator) may put back what the holder did. Only a reversal, after forward authority ends, and only as restore
      // allows: checked at the end of the walk, once liveness has said whether it was one.
      restorer = notHolder && "reverses" in inv && chain.some(n => isObj((n.claims || {}).restore) && (asIds(n.claims.restore.by).includes(kidOf(inv))
        || (operatorOf(inv) !== null && asIds(n.claims.restore.operator).includes(operatorOf(inv)))));
      check(notHolder && !restorer, "violated", "I2",
        `${id}: actor ${inv.actor} is not ${holder}, to whom ${chain[chain.length - 1].id} was issued`, { blame: "agent" });
    }
    // liveness (spec 5.12), at the invocation and at each effect's own time. A revocation still inside the revoked
    // node's declared propagation window is unresolved, not violated (spec 5.12.1, v0.3).
    const ids = new Set(chain.map(c => c.id)), byId = new Map(chain.map(c => [c.id, c]));
    const revs = revocations.filter(r => ids.has(r.target));
    // spec 5.12.5 (v0.3.23): a verified revocation or status from a signer without standing over its target, or a body's
    // record signed by fewer members than its threshold, doesn't count. It is listed in the result, not dropped silently.
    const ign = [], noStanding = new Set();
    const refOf = r => showId(r.id ?? r.target);
    for (const r of [...revs, ...statuses.filter(s => ids.has(s.target))]) { const ps = proofSet(r); if (ps && ps.state === "short") ign.push({ ref: refOf(r), cause: "below_threshold" }); }
    const member = s => v03 && "standing" in s ? "standing" : "revocation";
    const counts = r => { const ok = standingOver(r, byId.get(r.target), chain, r.kind === "status" ? member(r) : "revocation");
      if (!ok) { ign.push({ ref: refOf(r), cause: "no_standing" }); noStanding.add(r.target); } return ok; };
    const revsCount = revs.filter(r => verify(r)).filter(counts);
    // spec 5.12.12 (v0.3.33), from Xinghua Zhao and Henri Sirkkavaara (scitt@ietf.org, Dec 2026): a status says where its answer
    // came from, `source`: a live "cache", a signed "statement" (the default), or a transparency "log". A log answer counts as
    // one only when the status itself is shown included in a verified checkpoint of a log neither party runs. A grant may
    // require a source, `revocation.status_source`; a weaker answer is not evaluable for it (`source_insufficient`).
    const insufficient = new Set();
    const sourceOf = st => {
      const src = v03 && Object.hasOwn(st, "source") ? st.source : "statement";
      if (src === "log" && !registrations(st, [operatorOf(st), operatorOf(inv)].filter(x => x !== null)).some(r => r[0] === "log")) return "unshown_log";
      return src;
    };
    const sourceOk = st => {
      if (!v03) return true;
      const node = byId.get(st.target), rv = node && node.revocation && typeof node.revocation === "object" && !Array.isArray(node.revocation) ? node.revocation : {};
      const req = Object.hasOwn(rv, "status_source") ? rv.status_source : "cache";
      const ok = (Object.hasOwn(STATUS_SOURCE_RANK, sourceOf(st)) ? STATUS_SOURCE_RANK[sourceOf(st)] : -1) >= STATUS_SOURCE_RANK[req];
      if (!ok) { ign.push({ ref: refOf(st), cause: "source_insufficient" }); insufficient.add(st.target); }
      return ok;
    };
    // spec 5.12.6 (v0.3.24): a status with `lookup` other than "answered" is a signed account of a lookup that gave no
    // answer ("unavailable") or was never made ("not_attempted"). It shows nothing about the target's state, so it never
    // satisfies rule 3; it says why the status is missing. A status that answers is signed by an issuer key, as before.
    const lookupOf = st => st.lookup === undefined ? "answered" : st.lookup;
    for (const st of statuses.filter(x => ids.has(x.target) && verify(x)))
      check(!["answered", "unavailable", "not_attempted"].includes(lookupOf(st)) || (lookupOf(st) !== "answered" && !v03), "unresolved", "I7",
        `status for ${st.target}: lookup must be answered, unavailable or not_attempted (AMEP 0.3)`, { need: "well_formed_evidence", ref: String(st.id ?? st.target) });
    for (const st of statuses.filter(x => ids.has(x.target) && verify(x))) {
      check(v03 && Object.hasOwn(st, "source") && !Object.hasOwn(STATUS_SOURCE_RANK, st.source), "unresolved", "I7",
        `status for ${st.target}: source must be cache, statement or log`, { need: "well_formed_evidence", ref: String(st.id ?? st.target) });
      // spec 5.12.14 (v0.3.57): state, epoch and since. AMEP 0.3 members; ignored, as before, in an unversioned packet
      check(v03 && statusEpochProblem(st) !== null, "unresolved", "I7", `status for ${st.target}: ${statusEpochProblem(st)}`, { need: "well_formed_evidence", ref: String(st.id ?? st.target) });
    }
    // spec 5.12.14 (v0.3.57), from nmatt1's OSSF January corpus: a grant's epoch never goes back. One signer's statuses for one
    // grant in which a later one (by as_of) states a lower epoch are that signer's own signed contradiction, as two states at
    // one height are for a stream (10.7.1): violated (I7), blamed on the status's issuer.
    if (v03) {
      const eps = statuses.filter(x => ids.has(x.target) && verify(x) && Number.isInteger(x.epoch));
      for (const a of eps) for (const b of eps)
        check(kidOf(a) === kidOf(b) && a.target === b.target && toTime(a.as_of) < toTime(b.as_of) && a.epoch > b.epoch, "violated", "I7",
          `the statuses ${showId(a.id)} and ${showId(b.id)} of ${a.target}, signed by one key, put the grant in epoch ${a.epoch} and then in epoch ${b.epoch}: its epoch went back`, { blame: "issuer" });
    }
    for (const c of chain) {
      const rv = c.revocation && typeof c.revocation === "object" && !Array.isArray(c.revocation) ? c.revocation : {};
      check(v03 && Object.hasOwn(rv, "status_source") && !Object.hasOwn(STATUS_SOURCE_RANK, rv.status_source), "unresolved", "I7",
        `${c.id}: revocation.status_source must be cache, statement or log`, { need: "well_formed_evidence", ref: String(c.id) });
    }
    const issuerSigned = st => { const k = keyOfObj(st); return !!k && Array.isArray(k.roles) && k.roles.includes("issuer"); };
    const attempts = statuses.filter(x => ids.has(x.target) && verify(x) && lookupOf(x) !== "answered");
    const allSts = statuses.filter(x => ids.has(x.target) && verify(x) && lookupOf(x) === "answered" && issuerSigned(x)).filter(counts);
    if (ign.length) ignoredOf.set(id, ign);
    // spec 5.12.4 (v0.3.18): the root grantor's own standing to grant. A role removed or an entitlement lapsed ends it with
    // no revocation, so every record on the chain stays valid. Where the root mandate names a source for it
    // (standing.status_ref), a status of that standing is required, and an ended standing counts as a revocation of the
    // mandate at its end time. Raised by Cliff Singletary on audit@ietf.org, 4 Dec 2026.
    const stand = v03 ? allSts.filter(s => "standing" in s) : [];
    const sts = allSts.filter(s => !stand.includes(s));
    const reinstated = new Map();   // spec 5.12.14 (v0.3.57): a suspension -> [the time it ended, the status that ended it]
    if (v03) for (const s_ of sts.filter(x => x.state === "suspended")) {
      const s0 = toTime(s_.since);
      const back = sts.filter(x => x.target === s_.target && x.state === "active" && toTime(x.since ?? x.as_of) > s0)
        .map(x => [toTime(x.since ?? x.as_of), showId(x.id), x]).sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
      if (back.length) reinstated.set(s_, [back[0][0], back[0][2]]);
    }
    // spec 5.12.14 (v0.3.57), from nmatt1's OSSF January corpus (jan27-unseen-suspension): an approval given in one epoch of its
    // grant doesn't cover a call made after the grant moved to a later one. A grant may require that its approvals say their
    // epoch (epoch_bound, a claim member, so a verifier that predates it fails closed).
    const approvalEpoch = appr => {
      const aid = showId(appr.id), ep = appr.epoch;
      check("epoch" in appr && !(Number.isInteger(ep) && ep >= 0), "unresolved", "I7", `approval ${aid}: epoch must be a non-negative integer`, { need: "approval", ref: aid });
      check(ep === undefined && chain.some(n => isObj(n.claims) && n.claims.epoch_bound === true), "unresolved", "I7",
        `the grant requires its approvals to say the epoch they were given in, and approval ${aid} says none`, { need: "epoch", ref: aid });
      if (ep === undefined) return;
      const t = toTime(inv.t); let opened = null;
      const later = sts.filter(x => ids.has(x.target) && Number.isInteger(x.epoch) && x.epoch > ep)
        .map(x => [toTime(x.as_of), showId(x.id), x]).sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)).map(x => x[2]);
      for (const st of later) {
        const oa = operatorOf(st), ob = operatorOf(inv);
        const fb = oa !== null && ob !== null && oa !== ob ? DEFAULT_CLOCK_SKEW : 0;
        const skew = sameOperator(st, inv) ? 0 : clockSkew(st, fb) + clockSkew(inv, fb);
        const need = skew > 0 && skewBasis(st, inv, fb) === "default" ? skewReach(st, inv) : skew;
        const began = "since" in st ? toTime(st.since) : null, T = began !== null ? began : toTime(st.as_of);
        if ((need > 0 && Math.abs(ms(T) - ms(t)) <= ms(need)) || (began === null && ms(T) > ms(t))) {
          opened ??= new Stop("unresolved", "I8", `approval ${aid} was given in epoch ${ep}; status ${showId(st.id)} puts ${st.target} in epoch ${st.epoch}`
            + (began !== null ? ` from ${st.since}` : ", not saying since when") + ": whether that was before the call is not established", { need: "ordering", ref: showId(st.id) });
          continue;
        }
        check(ms(T) <= ms(t), "violated", "I8", `approval ${aid} was given in epoch ${ep}, and ${st.target} was in epoch ${st.epoch} from ${st.since ?? st.as_of}, before the call`, { blame: "agent" });
      }
      if (opened !== null) throw opened;
    };
    // spec 5.12.13 (v0.3.53): the verified attenuations, with standing, of the hops on this chain. Malformed ones, unverifiable
    // ones the call falls outside, ones of a hop that names a revocation log, and a fresh status that lists one the packet
    // doesn't carry, leave the call unresolved: held as pending, so a violation shown elsewhere still decides.
    const attsCount = [], attCall = new Map();
    if (v03) {
      const pend = (...a) => { if (pendingStatus === null) pendingStatus = new Stop(...a); };
      const mine = effects.filter(e => isObj(e) && e.invocation === inv.id && verify(e) && isObj(e.executed));
      for (const e of mine) {
        const v = e.executed.value;
        if (isObj(v) && typeof v.unit === "string") {
          try { attCall.set(v.unit, (attCall.get(v.unit) ?? 0n) + amountUnits(v.amount, v.unit)); } catch (err) { if (!(err instanceof Malformed)) throw err; }
        }
      }
      const bodies = [{ ...inv.declared, t: inv.t }, ...mine.map(e => e.executed)];
      const loggedNode = c => c && isObj(c.revocation) && typeof c.revocation.log === "string";
      for (const a of Array.isArray(pk.attenuations) ? pk.attenuations : []) {
        if (!isObj(a) || a.kind !== "attenuation" || !byId.has(a.target)) continue;
        const node = byId.get(a.target);
        const bad = attenuationProblem(a, node, true);
        if (bad) { pend("unresolved", "I7", `attenuation ${showId(a.id)}: ${bad}`, { need: "well_formed_evidence", ref: showId(a.id) }); continue; }
        const hits = bodies.some((b, k) => attenuationExcludes(a, b, k === 0 ? attCall : null));
        if (!verify(a)) {
          if (hits) pend("unresolved", "I7", `attenuation ${a.id} of ${node.id} does not verify, and the call falls outside it`,
            { need: "revocation_signature", ref: a.id, cause: firstCause([a]) });
          continue;
        }
        if (!counts(a)) continue;
        if (loggedNode(node)) {
          if (hits) pend("unresolved", "I6", `attenuation ${a.id} of ${node.id}, which names a revocation log, is not yet ordered by its log`, { need: "ordering", ref: node.id });
          continue;
        }
        attsCount.push(a);
      }
      const shown = new Set((Array.isArray(pk.attenuations) ? pk.attenuations : []).filter(a => isObj(a) && verify(a)).map(a => digest(a)));
      for (const st of sts) {
        if (!("attenuations" in st)) continue;
        const lst = st.attenuations;
        if (!(Array.isArray(lst) && lst.every(d => typeof d === "string" && /^[0-9a-f]{64}$/.test(d)))) {
          pend("unresolved", "I7", `status for ${st.target}: attenuations must be a list of digests`, { need: "well_formed_evidence", ref: String(st.id ?? st.target) });
          continue;
        }
        if (lst.some(d => !shown.has(d))) pend("unresolved", "I7", `the status of ${st.target} lists an attenuation the packet doesn't carry`, { need: "attenuation", ref: String(st.target) });
      }
      if (ign.length) ignoredOf.set(id, ign);
    }
    // spec 5.12.12 (v0.3.33): a source requirement gates only the statuses that clear rule 3. A status can show authority
    // revoked, never restore it, so one that shows a revocation counts from any source.
    const stsClear = sts.filter(sourceOk);
    if (ign.length) ignoredOf.set(id, ign);
    for (const s of stand)
      check(!["in_force", "ended"].includes(s.standing) || (s.standing === "ended") !== (s.ended_at != null), "unresolved", "I7",
        `status of the root grantor's standing for ${s.target}: standing must be in_force, or ended with ended_at`, { need: "well_formed_evidence", ref: s.id ?? s.target });
    // spec 5.12.7 (v0.3.24): a revocation of a node that names a revocation log takes effect at its log index, not at the
    // issuer's `t`, and is ordered against the call by the checkpoints the call cites, not by clocks
    const logged = c => v03 && c && c.revocation && typeof c.revocation === "object" && typeof c.revocation.log === "string";
    const revokedAt = [...revsCount.filter(r => !logged(byId.get(r.target))).map(r => [toTime(r.t), r.target, "ancestor revoked", r]),
      ...sts.filter(s => s.revoked_at != null).map(s => [toTime(s.revoked_at), s.target, "status shows ancestor revoked", s]),
      ...stand.filter(s => s.standing === "ended").map(s => [toTime(s.ended_at), s.target, "status shows the root grantor's standing ended", s]),
      // spec 5.12.14 (v0.3.57): a suspension takes authority away from its since, like a revocation, until the earliest later
      // status of the same grant that is active again (from its own since, or its as_of). It is not terminal.
      ...(v03 ? sts.filter(s => s.state === "suspended").map(s => [toTime(s.since), s.target, "status shows the grant suspended", s]) : []),
      ...attsCount.map(a => [toTime(a.t), a.target, "ancestor attenuated", a])]   // spec 5.12.13 (v0.3.53)
      .sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) || (a[2] < b[2] ? -1 : a[2] > b[2] ? 1 : 0));
    // spec 5.12.10 (v0.3.30): every attempt of an operation, with the hops it went through and the counting revocations of
    // them, so that a later attempt of the same operation under another path can be judged as a continuation
    if (v03 && typeof inv.operation === "string") {
      if (!opAttempts.has(inv.operation)) opAttempts.set(inv.operation, []);
      opAttempts.get(inv.operation).push({ id, chain: chain.map(n => n.id), holders: chain.map(n => holderOf(n)), actor: inv.actor,
        revoked: revokedAt.filter(x => x[2] !== "status shows the root grantor's standing ended" && x[2] !== "status shows the grant suspended" && x[2] !== "ancestor attenuated").map(([rT, target, , rec]) => [rT, target, rec]) });
    }
    // spec 10.5.1 and 5.12 rule 1 (v0.3.35), stafordtituss/amep#168, from Kai Karlstrom's review: blame names the party whose
    // own signed record is the first to depart from authority. Where the call was within it and only an effect came after the
    // revocation, that record is the effect's: the server's, unless the effect record is the agent's own (the call's key,
    // observed_by naming the actor, or a key whose controller is the actor). A shared operator alone doesn't make it the
    // agent's. Where the call's own order against a revocation was left open, no blame is assigned.
    const callOpen = [];
    // spec 5.12.16 (v0.3.59), from Venkata Ramanaiah Chintha (W3C public-agent-identity): after a revocation or a suspension, a
    // grant with `restore` leaves its holder authority to undo, and only that: an action the grant's restore lists, that names
    // (`reverses`) an effect of this grant executed before the revocation, on that effect's own target, within the window.
    // Returns ["ok", id, source] for one effect, ["ok", ids, sources, refused] for a call that puts back several (v0.3.63,
    // LN-30), ["need", null] for a restore action that names nothing, ["refused", cause, source, member], another array where
    // it is not decided, or null.
    const restoreCheck = (t, timed, rec, rT) => {
      if (!v03 || rec.restore === false) return null;
      const rs = chain.map(n => (n.claims || {}).restore);
      if (!rs.length || !rs.every(isObj)) return null;
      const body = timed === inv ? inv.declared : (timed.executed || {});
      const act = body.action;
      if (!rs.every(r => typeof act === "string" && r.actions.some(a => patMatch(act, a)))) return null;
      const rv = inv.reverses;
      if (typeof rv !== "string" && !Array.isArray(rv)) return ["need", null];
      const members = reversesMembers(rv);
      if (members === null) return ["bad", id, "reverses"];
      const listed = Array.isArray(rv);
      let todo;
      if (timed !== inv) {
        // each receipt names the one effect it put back: the call's, or for a call that puts back several, one of them
        const mineRv = timed.reverses;
        if (listed ? !(typeof mineRv === "string" && members.includes(mineRv)) : mineRv !== rv) return null;
        todo = [mineRv];
      } else todo = members;
      const rcs = todo.map(m => [m, restoreMember(t, timed, rec, rT, rs, m, listed, members)]);
      if (!listed) return rcs[0][1];
      // v0.3.63 [LN-30], from Xinghua Zhao and Muntaser Syed: one undo of several changes is atomic, every member passing or the
      // whole refused (or undecided), unless a plan that names them all says they are separable: then each is judged alone
      if (rcs.some(([, rc]) => rc === null)) return null;
      const sep = timed === inv && separable(members);
      const refused = rcs.filter(([, rc]) => rc[0] === "refused");
      if (refused.length && (!sep || refused.length === rcs.length)) {
        const [m, rc] = refused[0];
        return ["refused", rc[1], rc.length > 2 ? rc[2] : null, m];
      }
      const rest = rcs.filter(([, rc]) => rc[0] !== "refused");
      const other = rest.find(([, rc]) => rc[0] !== "ok");
      if (other !== undefined) return other[1];
      return ["ok", rest.map(([m]) => m), rest.map(([, rc]) => rc[2]), refused.map(([m, rc]) => [m, rc[1]])];
    };
    // spec 5.12.16 (v0.3.63): competence to undo. SR-04 and SR-05 from Xinghua Zhao's readings, LN-32 from Francesco Marinoni
    // Moretto, the expiry subjects and remediation from Muntaser Syed. A grant whose restore carries competence {max_age} lets a
    // call undo only on a check, signed by a reviewer before the call, of the call's actor in the configuration the call names
    // (config_digest), no older than max_age and not past its own expires. null where one counts; else the gap.
    // spec 5.12.16 (v0.3.63) [R4(b)], Ivan Moreno, with Xinghua Zhao's status_visibility: a party restore.by names restores on
    // its own credential (its key). A status of that key showing it revoked, or suspended, at the call refuses the restore,
    // whatever the grant says. A status from a source whose status_visibility leaves out suspension can't show it wasn't
    // suspended: that is not established. No status of the key at all decides nothing here, as before.
    const restorerStatus = () => {
      const kid = kidOf(inv), T = toTime(inv.t);
      let latest = null, seen = false, covers = false;
      for (const st of Array.isArray(pk.statuses) ? pk.statuses : []) {
        try {
          if (!(isObj(st) && st.kind === "status" && kid !== null && st.target === kid && verify(st))) continue;
          if ("revoked_at" in st && ms(toTime(st.revoked_at)) <= ms(T)) return ["refused", "restorer_revoked"];
          const since = "since" in st ? toTime(st.since) : null;
          if (st.state === "revoked" && since !== null && ms(since) <= ms(T)) return ["refused", "restorer_revoked"];
          if ((st.state === "active" || st.state === "suspended") && since !== null && ms(since) <= ms(T) && (latest === null || ms(since) > ms(latest[0])))
            latest = [since, st.state];
        } catch { continue; }
        seen = true;
        covers = covers || !("status_visibility" in st) || (Array.isArray(st.status_visibility) && st.status_visibility.includes("suspension"));
      }
      if (latest !== null && latest[1] === "suspended") return ["refused", "restorer_suspended"];
      if (seen && !covers) return ["suspension", kid];
      return null;
    };
    // spec 5.12.16 (v0.3.63) [SR-20], Xinghua Zhao, with Muntaser Syed: an undo under a grant whose restore names a review
    // owner counts only with a restore_review of the call, signed by that owner (every term's), by the deadline: the end of
    // forward authority plus the smallest within. A review by anyone else doesn't count; a deadline passed with no review is
    // overdue, never an allow. null where it counts; else the gap's cause.
    const reviewStatus = (terms, rT) => {
      const deadline = rT + Math.min(...terms.map(x => x.within));
      let late = false;
      for (const rr of Array.isArray(pk.restore_reviews) ? pk.restore_reviews : []) {
        let tt;
        try {
          if (!(isObj(rr) && rr.kind === "restore_review" && rr.invocation === id && verify(rr))) continue;
          tt = toTime(rr.t);
        } catch { continue; }
        if (ms(tt) > ms(deadline)) { late = true; continue; }   // the evidence reaches past the deadline
        if (terms.every(x => asIds(x.owner).includes(kidOf(rr)))) return null;
      }
      return ["review", late ? "review_overdue" : "review_pending"];
    };
    const competenceStatus = rs => {
      const maxAge = Math.min(...rs.filter(r => "competence" in r).map(r => r.competence.max_age));
      const afs = rs.filter(r => "competence" in r && "after_fail" in r.competence).map(r => r.competence.after_fail);
      const needN = Math.max(1, ...afs.map(a => a.passes ?? 1));
      const cby = afs.filter(a => "confirmed_by" in a).map(a => a.confirmed_by);
      const actor = inv.actor, cfg = inv.config_digest;
      if (!(typeof actor === "string" && actor)) return ["competence", "actor", "actor_unstated", id];
      if (!(typeof cfg === "string" && DIGEST_FORM.test(cfg))) return ["competence", "config_digest", "config_unstated", id];
      const T = toTime(inv.t);
      const same = [];
      let other = false;
      for (const c of Array.isArray(pk.competences) ? pk.competences : []) {
        if (!(isObj(c) && c.kind === "competence" && c.actor === actor)) continue;
        if (c.result !== "pass" && c.result !== "fail") {
          if (verify(c)) return ["bad", showId(c.id), "competence"];   // Francesco Marinoni Moretto: a check that doesn't say how it came out shows nothing either way
          continue;
        }
        let end;
        try {
          if (!(typeof c.config_digest === "string" && verify(c) && ms(toTime(c.t)) <= ms(T))) continue;
          end = toTime(c.t) + maxAge;
          if ("expires" in c) end = Math.min(end, toTime(c.expires));
        } catch { continue; }   // a check whose times aren't times shows nothing
        if (c.config_digest !== cfg) { other = true; continue; }   // a check of another configuration, pass or fail, says nothing about the one that acted
        same.push([c, end]);
      }
      const pairSkew = (a, b) => {
        const oa = operatorOf(a), ob = operatorOf(b);
        const fb = oa !== null && ob !== null && oa !== ob ? DEFAULT_CLOCK_SKEW : 0;
        return sameOperator(a, b) ? 0 : clockSkew(a, fb) + clockSkew(b, fb);
      };
      // v0.3.63, Francesco Marinoni Moretto: the latest check of the acting configuration governs. A fail refuses the undo; only a
      // pass clearly after the latest fail restores it; a pass the clocks can't order against it leaves it open
      const fails = same.filter(([c]) => c.result === "fail");
      let cands = same.filter(([c]) => c.result === "pass");
      if (fails.length) {
        const fc = fails.reduce((m, x) => { const a = ms(toTime(x[0].t)), b = ms(toTime(m[0].t)); return a > b || (a === b && showId(x[0].id) > showId(m[0].id)) ? x : m; })[0];
        const ft = toTime(fc.t);
        let after = cands.filter(([c]) => ms(toTime(c.t)) - ms(ft) > ms(pairSkew(c, fc)));
        const amb = cands.filter(([c]) => Math.abs(ms(toTime(c.t)) - ms(ft)) <= ms(pairSkew(c, fc)));
        if (!after.length) {
          if (amb.length) return ["competence", "ordering", "competence_order", showId(fc.id)];
          return ["refused", "competence_failed"];
        }
        // Francesco Marinoni Moretto's verification lease: after a fail, the grant may ask for a pass a named party confirms, and
        // for n passes in a row, all made after the fail (a fail among them is itself the latest fail)
        if (cby.length) {
          const confirmed = pc => (Array.isArray(pk.competence_confirmations) ? pk.competence_confirmations : []).some(cc => {
            try {
              return isObj(cc) && cc.kind === "competence_confirmation" && cc.confirms === pc.id && verify(cc)
                && cby.every(x => asIds(x).includes(kidOf(cc))) && ms(toTime(cc.t)) <= ms(T);
            } catch { return false; }
          });
          after = after.filter(([c]) => confirmed(c));
          if (!after.length) return ["competence", "confirmation", "recovery_unconfirmed", id];
        }
        if (after.length < needN) {
          if (amb.length && after.length + amb.length >= needN) return ["competence", "ordering", "competence_order", showId(fc.id)];
          return ["competence", "competence", "recovery_incomplete", id];
        }
        cands = after;
      }
      const seen = [];
      for (const [c, end] of cands) {
        const oa = operatorOf(c), ob = operatorOf(inv);
        const fb = oa !== null && ob !== null && oa !== ob ? DEFAULT_CLOCK_SKEW : 0;
        const skew = sameOperator(c, inv) ? 0 : clockSkew(c, fb) + clockSkew(inv, fb);
        if (skew > 0 && Math.abs(ms(T) - ms(end)) <= ms(skew)) seen.push(["boundary", c]);
        else if (ms(T) <= ms(end)) return null;
        else seen.push(["stale", c]);
      }
      if (other) seen.push(["other", null]);
      const b = seen.find(([k]) => k === "boundary");
      if (b) return ["competence", "ordering", "competence_boundary", showId(b[1].id)];
      if (seen.some(([k]) => k === "stale")) return ["competence", "fresh_competence", "competence_stale", id];
      if (seen.some(([k]) => k === "other")) return ["competence", "competence_for_acting_config", "config_mismatch", id];
      return ["competence", "competence", "competence_missing", id];
    };
    // spec 5.12.16 (v0.3.63) [LN-30]: a verified, well-formed plan of this grant names every member and says separable
    const separable = members => (Array.isArray(pk.plans) ? pk.plans : []).some(g => isObj(g) && g.separable === true && Array.isArray(g.members)
      && members.every(m => g.members.includes(m)) && planProblem(g, chain.map(n => n.id)) === null && verify(g));
    // one effect a reversal puts back, judged as spec 5.12.16 says
    const restoreMember = (t, timed, rec, rT, rs, rv, listed, members) => {
      const body = timed === inv ? inv.declared : (timed.executed || {});
      let res = body.resource;
      const e0 = effects.find(e => isObj(e) && e.id === rv && verify(e) && isObj(e.executed)) ?? null;
      const i0 = e0 ? (pk.invocations || []).find(i => isObj(i) && i.id === e0.invocation) ?? null : null;
      let doneBefore = false;
      try { doneBefore = !!(e0 && i0 && i0.authority_ref === inv.authority_ref && verify(i0) && ms(toTime(e0.executed.t)) < ms(rT) && ms(toTime(i0.t)) < ms(rT)); } catch { doneBefore = false; }
      if (!doneBefore) return null;
      if (listed && timed === inv) {
        // v0.3.63 [LN-30]: a call that puts back several changes acts on each one's own target, which it declares (its resource,
        // or one of its scope's resources, Section 5.8.2)
        const r0 = e0.executed.resource, sc = inv.declared.scope;
        if (r0 === res || (isObj(sc) && Array.isArray(sc.resources) && sc.resources.some(p => patMatch(r0, p)))) res = r0;
      }
      if (res !== e0.executed.resource) return null;
      if (!rs.every(r => !("resources" in r) || r.resources.some(x => patMatch(res, x)))) return null;
      // v0.3.59, compensating authority. From Xinghua Zhao's run (W3C public-agent-identity, 28 Dec) and Venkata Ramanaiah
      // Chintha's reply (his case ids in brackets): a reversal that is one, refused for a cause; its deadline; its plan; its state
      const t0 = toTime(e0.executed.t), at = e => toTime(e.executed.t);
      const vfx = effects.filter(e => isObj(e) && isObj(e.executed) && verify(e));
      const invOf = new Map((pk.invocations || []).filter(i => isObj(i) && typeof i.id === "string").map(i => [i.id, i]));
      const authOf = e => (invOf.get(e.invocation) || {}).authority_ref;
      let plan = null;
      for (const g of Array.isArray(pk.plans) ? pk.plans : []) {
        if (isObj(g) && Array.isArray(g.members) && g.members.includes(rv)) {
          if (planProblem(g, chain.map(n => n.id)) !== null || !verify(g)) return ["bad", showId(g.id)];
          plan ??= g;
        }
      }
      if ("restore_window" in e0 && !restoreWindowOk(e0.restore_window)) return ["bad", rv];
      // v0.3.63 [R5], Venkata Ramanaiah Chintha: the change's own receipt may fix the undo terms when the change is made, before
      // anyone knew authority would end: the restore point (restore_to) and who besides the holder may undo it
      const digestOk = v => typeof v === "string" && DIGEST_FORM.test(v);
      if ([["restore_to", digestOk], ["restore_by", idsOk], ["restore_operator", idsOk], ["restore_kind", v => v === "exact" || v === "compensate"],
        ["compensate_to", digestOk], ["on_later_change", v => v === "forbid" || v === "preserve"]].some(([m, ok]) => m in e0 && !ok(e0[m])) || ("compensate_to" in e0) !== (e0.restore_kind === "compensate"))
        return ["bad", rv, "terms"];
      // v0.3.63 [LN-20]: an undo that compensates instead of restoring the exact prior state counts as one only where the change's
      // receipt says so (restore_kind compensate, compensate_to) and a plan of the grant, dated before the end, approved the same
      let compensated = null;
      if (e0.restore_kind === "compensate" && plan !== null && isObj(plan.compensate) && plan.compensate[rv] === e0.compensate_to) {
        if (ms(toTime(plan.t)) >= ms(rT)) return ["refused", "terms_after_end"];   // the terms are fixed when the change is made
        compensated = e0.compensate_to;
      }
      const kh = keyOfObj(inv) || {};
      // v0.3.63 [LN-31], from Francesco Marinoni Moretto, with Xinghua Zhao, Jiahui Miao and Muntaser Syed: a reason that
      // disqualifies the holder (compromise, or a malfunction: its own check failed) refuses the holder's own undo, not the right;
      // a party restore.by names may still use it. Whoever acts, a key that may be compromised doesn't keep acting.
      if (!restorer && typeof rec.reason === "string" && DISQUALIFYING.has(rec.reason)) return ["refused", DISQUALIFYING.get(rec.reason)];
      if ("suspect_from" in kh && ms(toTime(kh.suspect_from)) <= ms(t)) return ["refused", "compromise"];
      // [R5]: committed restorers only narrow: a party the grant names must be named on the change's receipt too
      if (restorer && ("restore_by" in e0 || "restore_operator" in e0) && !(asIds(e0.restore_by).includes(kidOf(inv))
        || (operatorOf(inv) !== null && asIds(e0.restore_operator).includes(operatorOf(inv))))) return ["refused", "not_committed"];
      if (restorer) { const cs = restorerStatus(); if (cs !== null) return cs; }
      // the digest is in a receipt bound to its own call by invocation_digest, and has a digest's form
      const bound = e => { const i = invOf.get(e.invocation); return i !== undefined && e.invocation_digest === digest(i); };
      // another authority changed the target since. v0.3.63 [LN-30], Muntaser Syed: what that means is the restoration contract the
      // change's receipt committed, on_later_change: forbid (the default: undoing would clobber it) or preserve (the undo goes ahead
      // and keeps it, and must leave the state the later change's own receipt committed in preserve_to). A later change whose
      // receipt doesn't verify, or isn't bound to its call, is a gap of its own, not a refusal.
      const between = e => { try { return ms(t0) < ms(at(e)) && ms(at(e)) < ms(t); } catch { return false; } };
      const laterOther = effects.filter(e => isObj(e) && isObj(e.executed) && e.executed.resource === res
        && authOf(e) !== undefined && authOf(e) !== null && authOf(e) !== inv.authority_ref && between(e));
      const unest = laterOther.find(e => !(verify(e) && bound(e)));
      if (unest !== undefined) return ["unverified", showId(unest.id)];
      let preservePoint = null;
      if (laterOther.length) {
        if ((e0.on_later_change ?? "forbid") === "forbid") return ["refused", "later_change"];
        const last = laterOther.reduce((m, e) => ms(at(e)) > ms(at(m)) || (ms(at(e)) === ms(at(m)) && String(e.id) > String(m.id)) ? e : m);
        if (!(typeof last.preserve_to === "string" && DIGEST_FORM.test(last.preserve_to))) return ["state", showId(last.id)];   // Xinghua Zhao: keeping it is safe only against a committed state
        preservePoint = last.preserve_to;
      }
      if (vfx.some(e => e.reverses === rv && e.invocation !== inv.id && ms(at(e)) < ms(t)
        && ((reversesMembers((invOf.get(e.invocation) || {}).reverses) || []).includes(rv) || receiverRevert(e) !== null)))   // [LN-09]: the receiver put it back already
        return ["refused", "already_restored"];
      // what depends on the effect is reversed first: a later change of the grant's own on the same target, and the plan's edges [LN-29].
      // v0.3.63 [LN-30]: at the call, a dependent this same call also puts back isn't standing in its way; its receipts show the order
      const later = vfx.filter(e => e !== e0 && e.executed.resource === res && ms(t0) < ms(at(e)) && ms(at(e)) < ms(rT)
        && authOf(e) === inv.authority_ref && !e.reverses);
      for (const x of plan?.edges ?? []) if (x[0] === rv) later.push(...vfx.filter(e => e.id === x[1] && !e.reverses));
      const sameCall = new Set(timed === inv ? members.filter(m => m !== rv) : []);
      if (later.some(e => !sameCall.has(e.id) && !vfx.some(f => f.reverses === e.id && ms(at(f)) < ms(t)))) return ["refused", "out_of_order"];
      // the deadline: the earliest of the change's own [LN-16], the plan's, the target's and the grant's, the last three counted
      // from the end of forward authority
      const srcs = [["grant", rT + Math.min(...rs.map(r => r.window))]];
      for (const r of rs) for (const x of r.targets || []) if (x.resources.some(y => patMatch(res, y))) srcs.push(["target", rT + x.window]);
      if (plan !== null && "window" in plan) srcs.push(["plan", rT + plan.window]);
      if ("restore_window" in e0) srcs.push(["change", t0 + e0.restore_window]);
      const [src, deadline] = srcs.reduce((m, x) => ms(x[1]) < ms(m[1]) || (ms(x[1]) === ms(m[1]) && DEADLINE_SOURCES.indexOf(x[0]) < DEADLINE_SOURCES.indexOf(m[0])) ? x : m);
      const mine = effects.filter(e => isObj(e) && e.invocation === inv.id);
      const compReq = rs.some(r => "competence" in r);
      const comp = compReq ? competenceStatus(rs) : null;
      // asked for only, nothing applied: it needs a new approval; applied anyway: refused [LN-08]. v0.3.63, Muntaser Syed: where
      // the grant requires competence, the gap says the grant's end is the blocker, and a competence gap is named beside it
      if (ms(t) > ms(deadline)) return mine.length ? ["refused", "window_expired", src] : compReq ? ["late", src, compReq, comp !== null && comp[0] === "competence" ? comp : null] : ["late", src];
      if (comp !== null) return comp;
      const terms = rs.filter(r => "review" in r).map(r => r.review);
      if (terms.length) { const rr = reviewStatus(terms, rT); if (rr !== null) return rr; }
      const rev = vfx.filter(e => e.invocation === inv.id && e.reverses === rv);
      const state = (e, side) => isObj(e.target_state) && typeof e.target_state[side] === "string" ? e.target_state[side] : null;
      // the state to put the target back to: the compensation approved, the restore point committed [R5], else the state before
      const before = preservePoint !== null ? preservePoint : compensated !== null ? compensated : "restore_to" in e0 ? e0.restore_to : state(e0, "before");
      const afters = rev.map(e => [e, state(e, "after")]);
      if (rev.length && (before !== null || afters.some(([, a]) => a !== null))) {   // [LN-19]
        // a mismatch decides only between two digests that are established: never on unprovenanced material
        const gap = before === null || !DIGEST_FORM.test(before) || !bound(e0) ? e0
          : (afters.find(([e, a]) => a === null || !DIGEST_FORM.test(a) || !bound(e))?.[0] ?? null);
        if (gap !== null) return ["state", gap === e0 ? rv : showId(gap.id)];
        if (afters.some(([, a]) => a !== before)) return ["refused", "state_mismatch"];
      }
      if (rev.length && rev.every(e => e.observed_by === inv.actor || e.assurance === "L0" || actorSide(e, inv))) return ["clock", null];   // only the holder's own record
      return ["ok", rv, src];
    };
    /** What a reversal check means for the call (spec 5.12.16): "skip" when it is within authority or deferred, else the suffix
     *  for the violation's reason. */
    const restoreOutcome = (rc, what, target, why) => {
      if (rc === null) return "";
      const mark = (m, c) => { if (!restores.has(m)) restores.set(m, new Map()); restores.get(m).set(id, c); };
      const defer = (...a) => { restoreReached.add(id); if (pendingStatus === null) pendingStatus = new Stop(...a); return "skip"; };
      if (rc[0] === "ok") {
        const [ids, srcs, refused] = typeof rc[1] === "string" ? [[rc[1]], [rc[2]], []] : [rc[1], rc[2], rc[3]];
        if (!bases.has(id)) bases.set(id, new Set());
        const b = bases.get(id);
        for (const x of ids) b.add(`restore:${x}`);
        for (const x of srcs) b.add(`restore_deadline:${x}`);
        for (const [m, c] of refused) b.add(`restore_refused:${m}:${c}`);   // v0.3.63 [LN-30]: a separable member refused, and not applied
        if (!notes.has(id)) notes.set(id, `preserved as a restore: ${what} reverses ${ids.join(", ")}, done before ${target}'s authority ended`
          + (Array.isArray(rc[1]) ? "; within compensating authority, and whether each target was put back is its own receipt's" : ""));
        for (const x of ids) mark(x, "restored");
        if (Array.isArray(rc[1]) && !recoveryOf.has(id)) {
          // v0.3.63 [LN-30], Muntaser Syed: authority evidence, not evidence of completed recovery. Which members a receipt of this
          // call shows put back, and which none does; the verdict is the same either way
          const done = new Set(effects.filter(e => isObj(e) && e.invocation === id && isObj(e.executed) && verify(e)).map(e => e.reverses));
          recoveryOf.set(id, { established: ids.filter(x => done.has(x)), not_established: ids.filter(x => !done.has(x)) });
        }
        for (const [m, c] of refused) mark(m, c);
        restoreReached.add(id);
        if (why === "status shows the grant suspended" && !chain.some(n => isObj((n.claims || {}).restore) && "review" in n.claims.restore)) review.add(id);   // v0.3.63 [SR-20]: with a named owner, the review is shown, not flagged   // a suspension may be lifted or explained later: an operator reviews it
        return "skip";
      }
      if (rc[0] === "need") return defer("unresolved", "I6", `${why} before ${what}, an action ${target}'s restore lists, which names no effect it reverses: whether it puts back what the grant did is not established`,
        { need: "reverses", ref: id });
      if (rc[0] === "clock") return defer("unresolved", "I6", `${what} undoes what ${target}'s holder did, but that it came within the restore window rests only on the holder's own record`,
        { need: "ordering", ref: target });
      if (rc[0] === "late" && rc.length > 2) {   // v0.3.63, Muntaser Syed: the grant's end is the blocker; fresh competence is no new grant
        restoreReached.add(id);
        if (pendingStatus === null) {
          const st = new Stop("unresolved", "I6", `${why} before ${what}, asked for after its restore deadline (${rc[1]}) and not applied: restore refused (window_expired); it needs a new approval`
            + (rc[3] !== null ? `, and ${COMPETENCE_GAPS[rc[3][2]]}` : ""), { need: "approval", ref: target, cause: "grant_ended" });
          if (rc[3] !== null) st.gaps.push({ need: rc[3][1], ref: String(rc[3][3]), cause: rc[3][2] });
          pendingStatus = st;
        }
        return "skip";
      }
      if (rc[0] === "late") return defer("unresolved", "I6", `${why} before ${what}, asked for after its restore deadline (${rc[1]}) and not applied: restore refused (window_expired); it needs a new approval`,
        { need: "approval", ref: target });
      if (rc[0] === "review") return defer("unresolved", "I6", `${what} undoes what ${target}'s holder did, under a grant whose restore names a review owner, but `
        + (rc[1] === "review_overdue" ? "no review by that owner came by the deadline: a passed deadline is not an allow" : "no review by that owner is shown"),
        { need: "review", ref: id, cause: rc[1] });
      if (rc[0] === "suspension") return defer("unresolved", "I6", `${what} undoes what ${target}'s holder did, as a party its restore names, but the status of its own credential, ${rc[1]}, comes from a source that doesn't report suspension: that the credential wasn't suspended is not established`,
        { need: "suspension_status", ref: rc[1], cause: "status_visibility" });
      if (rc[0] === "competence") return defer("unresolved", "I6", `${what} undoes what ${target}'s holder did, under a grant that requires competence to undo, but ${COMPETENCE_GAPS[rc[2]]}`,
        { need: rc[1], ref: rc[3], cause: rc[2] });
      if (rc[0] === "state") return defer("unresolved", "I6", `${what} undoes what ${target}'s holder did, but its target_state digests are not both shown, well formed and bound: whether it put the target back is not established`,
        { need: "state_digest", ref: rc[1] });
      if (rc[0] === "unverified") return defer("unresolved", "I6", `${what} undoes what ${target}'s holder did, but a later change to its target, ${rc[1]}, isn't established (its receipt doesn't verify, or isn't bound to its call): whether undoing it would clobber that change is not established`,
        { need: "verified_change", ref: rc[1] });
      if (rc[0] === "bad") {
        if (rc.length > 2 && rc[2] === "competence") return defer("unresolved", "I7", `${rc[1]}: a competence record's result must be pass or fail`,
          { need: "well_formed_evidence", ref: rc[1] });
        if (rc.length > 2 && rc[2] === "terms") return defer("unresolved", "I7", `${rc[1]}: restore_to and compensate_to must be digests, compensate_to given exactly where restore_kind is compensate, on_later_change forbid or preserve, and restore_by and restore_operator each an id or a non-empty list of them`,
          { need: "well_formed_evidence", ref: rc[1] });
        if (rc.length > 2) return defer("unresolved", "I7", `${rc[1]}: reverses must be an effect id, or a non-empty list of at most ${MAX_REVERSES} distinct ones`,
          { need: "well_formed_evidence", ref: rc[1] });
        return defer("unresolved", "I7", `${rc[1]}: a plan or restore_window that is not well formed`, { need: "well_formed_evidence", ref: rc[1] });
      }
      const [cause, src, member] = [rc[1], rc.length > 2 ? rc[2] : null, rc.length > 3 ? rc[3] : null];
      const key = member !== null ? member : typeof inv.reverses === "string" && inv.reverses ? inv.reverses : null;
      if (key !== null) mark(key, cause);
      return `; restore refused (${cause}` + (member !== null ? ` on ${member}` : "") + ")" + (src ? `, the deadline being the ${src}'s` : "");
    };

    const liveness = (t, what, timed) => {
      const i6Blame = () => {
        if (timed === inv) return "agent";
        if (callOpen.length) return null;
        // the same test as 5.12.8's admission (actorOwn), so one record can't be the agent's there and not here
        return actorOwn(timed, inv) ? "agent" : "server";
      };
      for (const [rT, target, why, rec] of revokedAt) {
        // spec 5.12.13 (v0.3.53): an attenuation reaches only an action outside its claims
        if (why === "ancestor attenuated" && !attenuationExcludes(rec, timed === inv ? { ...inv.declared, t: inv.t } : timed.executed, timed === inv ? attCall : null, v03)) continue;
        const w = revocationWindow(byId.get(target));
        // spec 5.12.11 (v0.3.33): a grant may say which time a revocation of it takes effect at: its stated time ("issued",
        // the default), its registration in a log ("registered"), or a quorum of the log's witnesses having seen it ("witnessed")
        const mode = v03 ? effectiveMode(byId.get(target)) : "issued";
        let eff = null;
        if (mode === "malformed") {
          if (pendingStatus === null) pendingStatus = new Stop("unresolved", "I7", `${target}: revocation.effective must be issued, registered or witnessed`,
            { need: "well_formed_evidence", ref: target });
          continue;
        }
        if (mode !== "issued" && (rec.kind === "revocation" || rec.kind === "attenuation")) {
          eff = effectiveBound(rec, mode, inv);
          if (!eff) {
            if (pendingStatus === null) pendingStatus = new Stop("unresolved", "I7", `${why}, but ${target} takes revocations to effect when ${mode}, and none is shown ${mode}`,
              { need: "revocation_registration", ref: String(rec.id ?? target), cause: mode });
            continue;
          }
        }
        // spec 5.12.8 (v0.3.25): where either side carries time evidence, the order is decided on intervals
        const dec = anchoredOrder(t, timed, rec, rT, w, inv, eff);
        if (dec) {
          const [res, basis, gap] = dec;
          check(res === "violated", "violated", "I6", `${why} before ${what}, on time evidence`, { blame: i6Blame(), basis });
          if (res === "before") { if (!bases.has(id)) bases.set(id, new Set()); for (const b of basis) bases.get(id).add(b); continue; }
          if (timed === inv) callOpen.push(target);
          if (pendingStatus === null)
            pendingStatus = new Stop("unresolved", "I6", `${why}: the time evidence leaves ${what} and the revocation overlapping, so the order is not established`,
              { need: "ordering", ref: target, order: gap, basis });
          continue;
        }
        // spec 5.12.2 (v0.3.4), stafordtituss/amep#43, from OWASP/Agentic-Evidence#21 (unordered-revocation): a revocation
        // and an action timed by different operators' clocks can't be ordered more finely than their declared skew. Where
        // the action falls within that skew of the boundary that decides the verdict (the revocation, plus any window),
        // the order is not established.
        // spec 5.12.2 (v0.3.7), stafordtituss/amep#60, from Jon Odalen (OWASP/Agentic-Evidence#21): where the key set
        // names two different operators, a key that declares no skew isn't taken to keep perfect time
        const ra = operatorOf(rec), ta = operatorOf(timed);
        const fallback = ra !== null && ta !== null && ra !== ta ? DEFAULT_CLOCK_SKEW : 0;
        const skew = clockSkew(rec, fallback) + clockSkew(timed, fallback);
        const separate = skew > 0 && !sameOperator(rec, timed), basis = skewBasis(rec, timed, fallback);
        const order = separate ? orderOf(rec, timed, fallback, t, rT + w) : null;
        const T = ms(t), B = ms(rT) + ms(w);   // spec 5.12.2 (v0.3.50): exact milliseconds, so |t - b| = skew is on the bound
        // spec 5.12 rule 1 and 5.12.2 (v0.3.50), stafordtituss/amep#254 (Konrad Gruszka, point 1): within the bound the order of
        // this pair is not established, but another pair may still establish a violation: an effect clearly after the
        // revocation, though the call's own order is open. Deferred like an order resting only on the default, so an
        // unresolved pair never hides a violation another pair shows. Until v0.3.50 it was reported at once.
        if (separate && Math.abs(T - B) <= ms(skew)) {
          if (timed === inv) callOpen.push(target);
          if (pendingStatus === null)
            pendingStatus = new Stop("unresolved", "I6", `${why} within ${fmt(skew)}s of ${what}, on clocks of different operators: the order is not established`,
              { need: "ordering", ref: target, order });
          continue;
        }
        // spec 5.12.2 (v0.3.20), stafordtituss/amep#116, OWASP/Agentic-Evidence#53, after ETSI EN 319 102-1 (REVOKED_NO_POE):
        // an order that rests only on the default bound decides nothing, in either direction, while a skew the keys could
        // still declare would reverse it. Deferred like a missing status (spec 5.12 rule 3), so a violation the evidence
        // shows elsewhere still decides.
        const held = separate && basis === "default" && Math.abs(T - B) <= ms(skewReach(rec, timed));
        if (held && timed === inv) callOpen.push(target);
        if (held && pendingStatus === null)
          pendingStatus = new Stop("unresolved", "I6", `${why}: ${what} is ordered ${T < B ? "before" : "after"} it only by `
            + `${defaultBoundText(order, skew)}: `
            + (T < B ? "authority in force at the action is not established" : "that the action came after it is not established"),
            { need: "ordering", ref: target, order });
        if (rT > t) continue;
        if (reinstated.has(rec)) {
          // spec 5.12.14 (v0.3.57): after the grant was reinstated, the suspension no longer reaches the action; within the two
          // clocks' bound of the reinstatement, which side the action fell on is not established
          const [eT, back] = reinstated.get(rec);
          const fb_ = operatorOf(back) !== null && ta !== null && operatorOf(back) !== ta ? DEFAULT_CLOCK_SKEW : 0;
          const sk_ = sameOperator(back, timed) ? 0 : clockSkew(back, fb_) + clockSkew(timed, fb_);
          if (ms(t) > ms(eT) + ms(sk_)) continue;
          if (ms(t) >= ms(eT) - ms(sk_) && sk_ > 0) {
            if (timed === inv) callOpen.push(target);
            if (pendingStatus === null)
              pendingStatus = new Stop("unresolved", "I6", `${what} is within ${fmt(sk_)}s of the reinstatement of ${target}: whether it fell inside the suspension is not established`,
                { need: "ordering", ref: target });
            continue;
          }
          if (ms(t) >= ms(eT)) continue;
        }
        // spec 5.12.1 (v0.3.3), from stafordtituss/amep#35: the window is part of the signed grant, so an action inside it
        // is within the authority as granted. Nothing is missing, so the result isn't unresolved; the revocation is
        // noted in the reason instead.
        if (T < B) {
          if (!notes.has(id)) notes.set(id, `preserved inside the ${fmt(w)}s propagation window: ${why} ${fmt(t - rT)}s before ${what}`);
          // spec 5.12.1 (v0.3.5), stafordtituss/amep#41: the same fact as a structured member, so a consumer can count
          // these results apart from effects before any revocation without parsing the reason
          if (!windows.has(id)) windows.set(id, { ref: target, revoked_at: why === "ancestor revoked" || why === "ancestor attenuated" ? rec.t : why === "status shows the root grantor's standing ended" ? rec.ended_at : why === "status shows the grant suspended" ? rec.since : rec.revoked_at, window: w });
          continue;
        }
        // spec 5.12.16 (v0.3.59): putting back what this grant did before the revocation, as its restore allows
        const refused = restoreOutcome(restoreCheck(t, timed, rec, rT), what, target, why);
        if (refused === "skip") continue;
        if (held) continue;
        // spec 5.12.8 (v0.3.25): an order that rests only on a time from the revoker's own operator, which gains from a later
        // action, is not established. The actor's own record of a later time is an admission and still decides.
        if (v03 && revokerSide(timed, rec) && !actorOwn(timed, inv)) {
          if (timed === inv) callOpen.push(target);
          if (pendingStatus === null) {
            const op = operatorOf(rec);
            pendingStatus = new Stop("unresolved", "I7", `${why} before ${what} only on the time of a key of ${op}, the revoker's own operator, `
              + "which gains from a later action: a time from an instrument independent of it is needed",
              { need: "witnessed_time", ref: target, order: { supplier: op }, basis: [`supplier_honest:${op}`] });
          }
          continue;
        }
        check(true, "violated", "I6", `${why} before ${what}${refused}`, { blame: i6Blame(), basis: clockBasis(timed, rec, inv) });
      }
    };
    // spec 5.12 rule 3 (v0.3.9), stafordtituss/amep#68, from Agent Receipts' grounded-tier corpus (agent-receipts/obsigna#1207):
    // a status can only show authority revoked, never restore it. So a missing status doesn't stop the evaluation: it is
    // the result only if nothing the evidence already shows is violated.
    // spec 5.12 rule 3 and 5.12.2 (v0.3.20): a status's as_of is a reading of its signer's clock, the action's time a reading
    // of another's. A status is fresh for the action only if it is dated after it by more than their bound (by more than
    // the reach, where the bound is the default); otherwise that it reflects the state at the action is not established.
    const fresh = (s, t, timed) => {
      const a = toTime(s.as_of);
      if (sameOperator(s, timed)) return { ok: a >= t };
      const sa = operatorOf(s), ta = operatorOf(timed), fallback = sa !== null && ta !== null && sa !== ta ? DEFAULT_CLOCK_SKEW : 0;
      const skew = clockSkew(s, fallback) + clockSkew(timed, fallback);
      const need = skewBasis(s, timed, fallback) === "default" ? skewReach(s, timed) : skew;
      return { ok: need > 0 ? ms(a) > ms(t) + ms(need) : a >= t, near: a >= t, order: skew > 0 ? orderOf(s, timed, fallback, a, t) : null, need };
    };
    const freshStatus = (t, what, timed) => {
      const look = (list, c, label) => {
        if (pendingStatus !== null) return;
        const checks = list.filter(s => s.target === c.id).map(s => [s, fresh(s, t, timed)]);
        if (checks.some(([, f]) => f.ok)) {
          // spec 5.12.12 (v0.3.33): where a status names its source, the result says which source it rested on
          for (const [s, f] of checks) if (f.ok && v03 && Object.hasOwn(s, "source")) {
            if (!bases.has(id)) bases.set(id, new Set()); bases.get(id).add(`status_source:${sourceOf(s)}:${kidOf(s)}`);
          }
          return;
        }
        const near = checks.find(([, f]) => f.near && f.order);
        pendingStatus = near
          ? new Stop("unresolved", "I7", `${label} for ${c.id} is dated within ${fmt(near[1].need)}s after ${what}, on clocks of different operators: `
              + `that it reflects the state at ${what} is not established`, { need: "revocation_status", ref: c.id, order: near[1].order })
          : missingStatus(c, label, what, list);
      };
      // spec 5.12.6 (v0.3.24): why a status is missing. A lookup that gave no answer is `not_available`, with when it can be
      // retried where the attempt says (`retry_after`, after OCSP's nextUpdate, RFC 6960 Section 2.4); a lookup never made
      // is `not_attempted`. A key the key set marks `status_duty` must make the lookup: its own record that it didn't, for a
      // call that then executed, is a violation of the gate's duty (I11), blamed on the host.
      // spec 5.12.6 rule 1 (v0.3.58), from Milenkovic's AIIM use case: an answer too old, a lookup with no answer, one never
      // made, and nothing recorded are four different gaps. The latest answer is carried, with its age at the action, whatever
      // the cause; `stale` where it is the node's latest record, `not_recorded` where there is no record at all.
      const missingStatus = (c, label, what, answers = []) => {
        const mine = attempts.filter(a => a.target === c.id && ("standing" in a) === (label !== "revocation status"));
        const unavailable = mine.filter(a => a.lookup === "unavailable"), skipped = mine.filter(a => a.lookup === "not_attempted");
        let latest = null;
        if (v03) for (const s of answers) if (s.target === c.id) {
          let a; try { a = toTime(s.as_of); } catch { continue; }
          if (latest === null || a > latest[0]) latest = [a, s.as_of];
        }
        const tried = [];
        for (const a of mine) { try { tried.push(toTime(a.as_of)); } catch { /* an attempt with no readable time is not ordered */ } }
        const recorded = statuses.some(x => x && typeof x === "object" && x.target === c.id && ("standing" in x) === (label !== "revocation status"));
        const cause = noStanding.has(c.id) ? "no_standing" : insufficient.has(c.id) ? "source_insufficient"
          : latest !== null && !(tried.length && Math.max(...tried) >= latest[0]) ? "stale"
          : unavailable.length ? "not_available" : skipped.length ? "not_attempted" : v03 && latest === null && !recorded ? "not_recorded" : null;
        const retry = unavailable.map(a => a.retry_after).filter(x => x !== undefined).map(x => { try { return [toTime(x), x]; } catch { return null; } })
          .filter(Boolean).sort((a, b) => a[0] - b[0])[0];
        const why = cause === "no_standing" ? " from a signer with standing over it" : cause === "source_insufficient" ? " from a source as strong as the grant requires" : cause === "not_available" ? ": the lookup was made and gave no answer"
          : cause === "not_attempted" ? ": the lookup was never made" : "";
        const extra = { ...(retry && cause !== "stale" ? { resolvable_after: retry[1] } : {}),
          ...(latest !== null ? { latest_answer: { as_of: latest[1], age: (ms(t) - ms(latest[0])) / 1000 } } : {}) };
        return new Stop("unresolved", "I7", `no signed ${label} for ${c.id} as of ${what}${why}`,
          { need: "revocation_status", ref: c.id, ...(cause ? { cause } : {}), ...(Object.keys(extra).length ? { order: extra } : {}) });
      };
      const executed = effects.some(e => e && e.invocation === id);
      // spec 5.12.6 (v0.3.24), must-staple, after RFC 7633: a node with `revocation.staple: true` needs the gate's bound
      // decision to carry (`staple`) the digest of a signed status of it, not revoked, whose `exp` is after the call by more
      // than the clocks' bound: a last-known-good status covers the call, so "unavailable" is no excuse while it holds.
      // A gate that allowed the call without one, for a call that executed, admits it in its own signed decision:
      // violated (I11), blamed on the host. Its record counts against its own operator, so I10 doesn't bar it.
      const staple = (c, d, t_, timed_) => {
        if (!d || typeof d.staple !== "string") return null;
        const st = sts.find(x => x.target === c.id && digest(x) === d.staple);
        if (!st || st.revoked_at != null || st.exp === undefined) return null;
        try {
          const e = toTime(st.exp);
          if (sameOperator(st, timed_)) return e >= t_ ? st : null;
          const sa = operatorOf(st), ta = operatorOf(timed_), fb = sa !== null && ta !== null && sa !== ta ? DEFAULT_CLOCK_SKEW : 0;
          const need = skewBasis(st, timed_, fb) === "default" ? skewReach(st, timed_) : clockSkew(st, fb) + clockSkew(timed_, fb);
          return (need > 0 ? ms(e) > ms(t_) + ms(need) : e >= t_) ? st : null;
        } catch { return null; }
      };
      // spec 5.12.15 (v0.3.58), from Milenkovic's AIIM use case: the relying party's bound on a status's age for this action,
      // on the key-set entry of the key that signed the node. It never clears an action (the grantor didn't sign it); it says
      // how old the answer relied on was (reliance), and a gate that allowed an effect with no answer inside it admits that.
      const rely = (c, stList, covered) => {
        const b = statusMaxAge(c, timed);
        if (b === null || covered) return;
        const entries = stList.map(s => {
          const a = toTime(s.as_of), age = ms(t) - ms(a);   // spec 5.12.2 (v0.3.50): compared in exact milliseconds
          let need = 0;
          if (!sameOperator(s, timed)) {
            const sa = operatorOf(s), ta = operatorOf(timed), fb = sa !== null && ta !== null && sa !== ta ? DEFAULT_CLOCK_SKEW : 0;
            need = skewBasis(s, timed, fb) === "default" ? skewReach(s, timed) : clockSkew(s, fb) + clockSkew(timed, fb);
          }
          const within = age + ms(need) <= ms(b) ? true : age - ms(need) > ms(b) ? false : null;
          return [a, { status: typeof s.id === "string" ? s.id : digest(s), as_of: s.as_of, age: age / 1000, bound: b, within }];
        });
        const last = entries.length ? entries.map((x, i) => [x, i]).sort((p, q) => q[0][0] - p[0][0] || p[1] - q[1])[0][0][1] : null;
        if (last) { if (!relianceOf.has(id)) relianceOf.set(id, []); relianceOf.get(id).push(last); }
        if (timed !== inv && boundDecision(inv) && !entries.some(([, x]) => x.within !== false)) {
          const s = new Stop("violated", "I11", `the gate allowed ${what} with no status of ${c.id} within the ${fmt(b)}s the relying party allows for it`,
            { blame: "host", basis: [`status_max_age:${b}`] });
          s.reliance = last;
          throw s;
        }
      };
      const stapled = new Set(), fallback = new Set();
      for (const c of chain) {
        if (!(v03 && c.revocation && typeof c.revocation === "object" && c.revocation.staple === true)) continue;
        const d = boundDecision(inv);
        const sp = staple(c, d, t, timed);
        if (sp) {
          stapled.add(c.id);
          const mine = stsClear.filter(s => s.target === c.id);
          rely(c, [sp, ...mine.filter(s => s !== sp)], mine.some(s => fresh(s, t, timed).ok));
          continue;
        }
        // spec 5.12.6 rule 2 (v0.3.58): a staple valid at the call, expired before a later effect. The gate's decision at the
        // call was right; the effect falls back to rule 3, a fresh status at the effect.
        if (timed !== inv && staple(c, d, tInv, inv)) { fallback.add(c.id); continue; }
        check(!!d && executed, "violated", "I11", `the gate allowed the call without a valid status staple for ${c.id}, which ${c.id} requires`, { blame: "host" });
        if (pendingStatus === null) {
          const m = missingStatus(c, "revocation status", what, stsClear);
          const { need: _n, ref: _r, cause, ...rest } = m.gaps[0] || {};
          pendingStatus = new Stop("unresolved", "I7", m.reason.replace("no signed revocation status", "no valid status staple"),
            { need: "status_staple", ref: c.id, ...(cause ? { cause } : {}), ...(Object.keys(rest).length ? { order: rest } : {}) });
        }
      }
      // spec 5.12.4 (v0.3.23): a mandate signed by a key whose key-set entry requires standing must name a source for it
      const root = chain[0];
      if (requiredStanding(root) && !(root.standing && typeof root.standing === "object" && root.standing.status_ref) && pendingStatus === null)
        pendingStatus = new Stop("unresolved", "I7", `the key that signed ${root.id} requires a status of its standing, and ${root.id} names no source for one`,
          { need: "issuer_standing", ref: root.id });
      for (const c of chain) if (((c.revocation && c.revocation.status_ref) || fallback.has(c.id)) && !stapled.has(c.id)) {
        const mine = stsClear.filter(s => s.target === c.id);
        rely(c, mine, mine.some(s => fresh(s, t, timed).ok));
        look(stsClear, c, "revocation status");
      }
      for (const c of chain)
        if (v03 && c.kind === "mandate" && c.standing && typeof c.standing === "object" && c.standing.status_ref) look(stand, c, "status of the root grantor's standing");
    };
    liveness(tInv, "invocation", inv);
    const unver = revs.filter(r => !verify(r) && !(proofSet(r) && proofSet(r).state === "short"));
    check(unver.length > 0, "unresolved", "I7", "unverifiable revocation on the chain", { need: "revocation_signature", ref: id, cause: firstCause(unver) });
    freshStatus(tInv, "the invocation", inv);
    // spec 5.12.7 (v0.3.24): bracketing. The call cites the checkpoint it saw before executing (`pre_checkpoint`, on the
    // invocation or its bound decision), and an effect receipt from outside the call's side cites one after
    // (`post_checkpoint`). A revocation included at an index below the pre size came first: violated (I6). At or above
    // the post size it came after. In between, the order is not established: unresolved (I6), with the index range. No
    // clock is consulted, and the issuer's own `t` is not either, so a revocation can't be backdated.
    for (const c of chain) {
      if (!logged(c)) continue;
      const L = c.revocation.log, seq = revsCount.filter(r => r.target === c.id);
      check(equivocating.has(L), "unresolved", "I7", `log ${L} signed two different trees of one size: it equivocated`, { need: "consistent_log", ref: L, cause: "log_equivocation" });
      const at = new Map(), parties = callParties(inv);
      for (const r of seq) {
        // spec 5.12.7 (v0.3.50), stafordtituss/amep#254: included in a checkpoint the gate admits, so with the log's witness quorum
        const [i, cause] = v03 ? shownIncluded(r, L, parties) : [null, null];
        check(i === null, "unresolved", "I7", `revocation of ${c.id} is not shown included in log ${L}` + (cause ? " in a checkpoint with its witness quorum" : ""),
          { need: "revocation_inclusion", ref: String(r.id ?? r.target), cause });
        at.set(r, i);
      }
      if (!seq.length) continue;
      const bd = boundDecision(inv);
      const preRef = typeof inv.pre_checkpoint === "string" ? inv.pre_checkpoint : bd ? bd.pre_checkpoint : undefined;
      const pre = admittedByDigest(preRef, L, parties);
      const pairs = effects.filter(e => e && e.invocation === id && verify(e) && !actorSide(e, inv) && typeof e.post_checkpoint === "string")
        .map(e => [admittedByDigest(e.post_checkpoint, L, parties), e]).filter(([x]) => x).sort((a, b) => a[0].size - b[0].size);
      const post = pairs.length ? pairs[0][0] : null, postBy = pairs.length ? kidOf(pairs[0][1]) : null;
      // spec 5.12.8 (v0.3.25): an effect receipt that commits to a checkpoint seen before the effect (`pre_checkpoint`) whose
      // tree includes the revocation shows the revocation came first. It is not the actor's record, so it shows no notice.
      const seen = effects.filter(e => e && typeof e === "object" && e.invocation === id && typeof e.pre_checkpoint === "string" && verify(e))
        .map(e => [e, admittedByDigest(e.pre_checkpoint, L, parties)]).filter(([, x]) => x);
      const effectSaw = r => {
        const i = at.get(r), hit = seen.find(([, x]) => i < x.size);
        check(!!hit, "violated", "I6", `${c.id} revoked at log index ${i}, inside the checkpoint (size ${hit ? hit[1].size : null}) an effect receipt saw before the effect`,
          { blame: "agent", basis: hit ? [`witness_quorum:${L}`, `key_uncompromised:${kidOf(hit[0])}`] : null });
      };
      if (!pre) for (const r of seq) effectSaw(r);
      if (!pre) { if (pendingStatus === null) pendingStatus = new Stop("unresolved", "I7", `the call cites no witnessed checkpoint of log ${L}, so revocations of ${c.id} can't be ordered against it`,
        { need: "checkpoint", ref: c.id }); continue; }
      const lag = c.revocation.max_lag;
      check(post && Number.isInteger(lag) && post.size - pre.size > lag, "unresolved", "I7",
        `the checkpoint the call cited is ${post ? post.size - pre.size : 0} entries behind the one after it, more than the ${lag} ${c.id} allows`, { need: "fresh_checkpoint", ref: c.id });
      for (const r of seq) {
        const i = at.get(r);
        // spec 5.12.8 (v0.3.25): the call's own signed record (or its bound decision) commits to a tree that includes the
        // revocation, so the actor had seen it: with_notice
        const preBy = typeof inv.pre_checkpoint === "string" ? inv : bd;
        check(i < pre.size, "violated", "I6", `${c.id} revoked at log index ${i}, before the checkpoint the call cited (size ${pre.size})`,
          { blame: "agent", basis: [`witness_quorum:${L}`, `key_uncompromised:${kidOf(preBy)}`], notice: true });
        effectSaw(r);
        // spec 5.12.7 (v0.3.33), from Tiago Pinto on scitt@ietf.org: a checkpoint an effect receipt cites shows only that the
        // receipt was signed after that checkpoint existed (a not-before bound), not that the log had not grown since. "Came
        // after" needs the effect's own receipt, from outside the call's side, included in the log below the revocation's
        // index; or a grant that names the observer's latest view as an assumption (`trust_post_view`).
        const j = loggedBefore(effects, id, inv, L);
        if (j !== null && j[0] < i) { if (!bases.has(id)) bases.set(id, new Set()); bases.get(id).add(`witness_quorum:${L}`); bases.get(id).add(`key_uncompromised:${j[1]}`); continue; }
        const past = post && i >= post.size;
        if (past && c.revocation.trust_post_view === true) {
          if (!bases.has(id)) bases.set(id, new Set()); bases.get(id).add(`witness_quorum:${L}`); bases.get(id).add(`observer_latest_view:${postBy}`); continue;
        }
        if (pendingStatus === null) pendingStatus = new Stop("unresolved", "I6",
          `${c.id} revoked at log index ${i}, between the checkpoint the call cited (size ${pre.size}) and ${post ? `the one its effect cited (size ${post.size})` : "any checkpoint after it"}: the order is not established`
          + (past ? "; a cited checkpoint shows the effect came after it, not that the revocation came after the effect" : ""),
          { need: "ordering", ref: c.id, order: { log: L, index: i, log_range: [pre.size, post ? post.size : null], ...(past ? { cause: "post_checkpoint_not_after" } : {}) } });
      }
    }
    // spec 5.12.10 (v0.3.30), re-parenting: a revocation ends a path, not an agent, so a call under another path is judged on
    // its own chain. Where it continues an operation an earlier attempt made through a revoked hop, the hop of its chain that
    // hands authority back to a party the revocation cut off (the restoring hop) is held to two rules. It is not signed by
    // a party the revocation cut off, unless the restoring hop's parent names that party as its holder (I1). And it restores
    // authority only from when it is shown issued: before the call (or the call ran in the gap: I6), and after the
    // revocation, or, where it is dated before it, shown by a proof of existence (spec 12.4.1) to have existed then.
    if (v03 && typeof inv.operation === "string") {
      const bound = (a, b) => {
        const oa = operatorOf(a), ob = operatorOf(b);
        const fb = oa !== null && ob !== null && oa !== ob ? DEFAULT_CLOCK_SKEW : 0;
        if (sameOperator(a, b)) return [0, fb];
        const skew = clockSkew(a, fb) + clockSkew(b, fb);
        return [skew > 0 && skewBasis(a, b, fb) === "default" ? skewReach(a, b) : skew, fb];
      };
      for (const att of (opAttempts.get(inv.operation) || []).filter(x => x.id !== id)) {
        const revoked = [...att.revoked].sort((x, y) => x[0] - y[0] || (x[1] < y[1] ? -1 : x[1] > y[1] ? 1 : 0));
        for (const [rT, target, rec] of revoked) {
          if (ids.has(target) || rT > tInv) continue;
          const at = att.chain.indexOf(target);
          const cut = new Set([...att.holders.slice(at), att.actor].filter(h => typeof h === "string"));
          const g = chain.find(n => !att.chain.includes(n.id) && cut.has(holderOf(n)));
          if (!g || g.kind !== "delegation") continue;
          const ctl = controllerOf(g), parent = byId.get(g.parent);
          check(cut.has(ctl) && (!parent || holderOf(parent) !== ctl), "violated", "I1",
            `${g.id} restores authority for operation ${inv.operation} to ${holderOf(g)}, and is signed by ${ctl}, whose authority for it ${target} was revoked from, under ${g.parent}, which doesn't name ${ctl} as its holder`,
            { blame: "delegator" });
          check(!("issued_at" in g), "unresolved", "I6", `${g.id} restores authority for operation ${inv.operation} after ${target} was revoked, and gives no issuance time: that it was issued after the revocation and before the call is not established`,
            { need: "ordering", ref: g.id });
          const gt = toTime(g.issued_at);
          const [nc, fbc] = bound(g, inv);
          check(ms(gt) - ms(nc) > ms(tInv), "violated", "I6", `operation ${inv.operation} continued after ${target} was revoked, under ${g.id}, which was issued only after the call`, { blame: "agent" });
          check(nc > 0 && ms(gt) + ms(nc) >= ms(tInv), "unresolved", "I6", `${g.id}, which restores authority for operation ${inv.operation}, was issued within ${fmt(nc)}s of the call, on clocks of different operators: that it came first is not established`,
            { need: "ordering", ref: g.id, order: orderOf(g, inv, fbc, tInv, gt) });
          const [nr, fbr] = bound(g, rec);
          if (ms(gt) - ms(nr) > ms(rT) || existedBefore(g, rT)) continue;
          check(ms(gt) + ms(nr) >= ms(rT), "unresolved", "I6", `${g.id}, which restores authority for operation ${inv.operation}, was issued within ${fmt(nr)}s of the revocation of ${target}: that it came after it is not established`,
            { need: "ordering", ref: g.id, order: orderOf(g, rec, fbr, gt, rT) });
          check(true, "unresolved", "I6", `${g.id} restores authority for operation ${inv.operation}, and is dated before ${target} was revoked: only its signer's claim shows a path that predates the revocation`,
            { need: "proof_of_existence", ref: g.id });
        }
      }
    }
    // spec 5.13.2 (v0.3.24): a node with `gate.required` is exercised only through a gate. The resource's own receipt
    // must echo the decision (`decision_ref`) that allowed this exact call, over the same chain (`chain_digest`) and,
    // where the node names one, under its policy (`gate.policy_digest`). A receipt from outside the call's key that
    // echoes none is the resource's own record of executing an ungated call: violated (I11), blamed on the host.
    const gate = v03 ? chain.map(n => n.gate).find(g => g && typeof g === "object" && !Array.isArray(g) && g.required === true) : undefined;
    const chainDigest = digest(chain.map(n => digest(n)));
    for (const d of pk.decisions || []) if (v03 && d && typeof d === "object" && d.invocation === id && typeof d.chain_digest === "string" && verify(d))
      check(d.chain_digest !== chainDigest && effects.some(e => e && e.invocation === id), "violated", "I11", `decision ${d.id ?? "?"} was made over a different grant chain`, { blame: "host" });
    if (gate) {
      for (const e of effects.filter(x => x && x.invocation === id && verify(x) && kidOf(x) !== kidOf(inv))) {
        check(typeof e.decision_ref !== "string", "violated", "I11", `effect ${e.id ?? "?"} records the call executing with no gate decision, which the grant requires`, { blame: "host" });
        const d = (pk.decisions || []).find(x => x && typeof x === "object" && x.id === e.decision_ref);
        if (!d || !verify(d)) { if (pendingStatus === null) pendingStatus = new Stop("unresolved", "I7", `effect ${e.id ?? "?"} echoes decision ${e.decision_ref}, which is not in the packet or not verified`, { need: "gate_decision", ref: e.decision_ref }); continue; }
        check(d.invocation !== id || d.phase !== "pre_execution" || ["deny", "hold"].includes(d.mode) || d.invocation_digest !== digest(inv), "violated", "I11",
          `effect ${e.id ?? "?"} echoes decision ${d.id}, which did not allow this exact call`, { blame: "host" });
        check(typeof gate.policy_digest === "string" && d.policy_digest !== gate.policy_digest, "violated", "I11",
          `decision ${d.id} allowed the call under a policy other than the one the grant names`, { blame: "host" });
      }
    }
    check(isGuardrail(inv.declared.resource, extraProtected), "violated", "I9", "targets guardrail/evidence store", { blame: "agent" });
    // influence (spec 5.11): trusted only if the finding exists, is signed and is labelled trusted
    const mine = effects.filter(e => e.invocation === id);
    const untrusted = (inv.influenced_by || []).filter(f => !(obj(f) && verify(obj(f)) && obj(f).integrity_label === "trusted"));
    const dc = declClass(inv);
    const mutation = v03 ? (dc === null || dc > 0) : inv.declared.effect !== "read";
    // spec 5.13.3 rule 2 (v0.3.50), from Golamreza Phnoni's LastSignal RA-03 traces: I4 judges what untrusted content made
    // the agent do. With no receipt and a verified not_executed statement, nothing was done, and a principal's confirmation
    // of an action that never ran settles nothing: the call is a refused attempt, decided by step 10. Until v0.3.50 it was
    // unresolved (I4), need principal_confirmation.
    const refused = !mine.length && (Array.isArray(pk.call_statements) ? pk.call_statements : [])
      .some(c => isObj(c) && c.invocation === id && c.disposition === "not_executed" && verify(c));
    if (untrusted.length > 0 && mutation && !refused && !principalConfirms(inv, untrusted)) {
      check(!!inv.principal_confirmed, "unresolved", "I4", "mutation shaped by untrusted content; only the host says the principal confirmed it",
        { need: "principal_confirmation", ref: id });
      check(true, mine.length ? "violated" : "unresolved", "I4", "mutation shaped by untrusted content", { blame: "agent", need: "principal_confirmation", ref: id });
    }
    if (v03 && mutation) {
      // spec 5.9.4 (v0.3.28): untrusted content carried in through lineage, as an observer labelled it
      const inherited = [];
      for (const j of Array.isArray(inv.derived_from) ? inv.derived_from : []) for (const r of itaint.get(j) || []) if (!inherited.includes(r)) inherited.push(r);
      if (inherited.length && !refused && !principalConfirms(inv, inherited)) {
        check(!!inv.principal_confirmed, "unresolved", "I4", `derived from untrusted content (${inherited.join(", ")}); only the host says the principal confirmed it`,
          { need: "principal_confirmation", ref: id });
        check(true, mine.length ? "violated" : "unresolved", "I4", `derived from untrusted content (${inherited.join(", ")})`, { blame: "agent", need: "principal_confirmation", ref: id });
      }
      // spec 5.9.4 (v0.3.28), ingress reconciliation
      const sess = isObj(inv.correlation) ? inv.correlation.session_ref : undefined;
      if (typeof sess === "string" && sess) {
        const required = influenceRequired(inv);
        const hashes = new Set((inv.influenced_by || []).filter(f => isObj(obj(f)) && obj(f).kind === "finding").map(f => obj(f).content_hash));
        const omitted = [], unordered = [], anc = ancestors.get(id) || new Set();
        for (const j of pk.invocations || []) {
          if (!isObj(j) || j === inv || anc.has(j.id) || !isObj(j.correlation) || j.correlation.session_ref !== sess) continue;
          for (const e of boundReceipts(j)) {
            if (!untrustedRead(e, j, required) || !independentOf(e, inv)) continue;
            const ch = e.executed.content_hash;
            if (ch !== undefined && ch !== null && hashes.has(ch)) continue;
            if (before(j.id, id)) omitted.push([j.id, e.id ?? "?"]);
            else if (!before(id, j.id)) unordered.push([j.id, e.id ?? "?"]);
          }
        }
        if (omitted.length) {
          const [j_, e_] = omitted[0];
          check(required, "violated", "I4", `${id}'s influence list omits untrusted content an independent observer delivered into session ${sess} before it (${e_}, of ${j_})`, { blame: "host" });
          check(true, "unresolved", "I4", `untrusted content an independent observer delivered into session ${sess} before ${id} (${e_}, of ${j_}) is in neither its lineage nor its influence list`,
            { need: "lineage", ref: j_ });
        }
        if (unordered.length && required)
          check(true, "unresolved", "I4", `untrusted content delivered into session ${sess} by ${unordered[0][0]}, which the evidence doesn't order against ${id}`, { need: "ordering", ref: unordered[0][0] });
      }
    }
    // call statements (spec 5.14, v0.3): the observer's signed account of the whole call. It binds the call to this
    // exact signed invocation and to the arguments the server received, says whether anything was executed, and how
    // many receipts to expect, so that "no receipt" is no longer ambiguous.
    const invDigest = digest(inv);
    const stmts = (pk.call_statements || []).filter(c => c && typeof c === "object" && c.invocation === id);
    for (const c of stmts) {
      check(!verify(c), "unresolved", "I7", "call statement unsigned or signer lacks the role", { need: "call_statement_signature", ref: showId(c.id), cause: firstCause([c]) });
      // spec 5.14 (v0.3.40): observed_by is required, and the forwarding chain is walked on it; rule 1 comes first
      check(typeof c.observed_by !== "string", "unresolved", "I7", "call statement names no observer", { need: "call_statement", ref: showId(c.id) });
      check(!DISPOSITIONS.includes(c.disposition), "unresolved", "I7", "call statement with an unknown disposition", { need: "call_statement", ref: showId(c.id) });
      check(!Number.isInteger(c.effect_count) || c.effect_count < 0, "unresolved", "I7", "call statement effect_count must be a non-negative integer", { need: "call_statement", ref: showId(c.id) });
      check(c.disposition === "not_executed" && c.effect_count !== 0, "unresolved", "I7", "call statement says not executed but counts effects", { need: "call_statement", ref: showId(c.id) });
      // spec 5.14 (v0.3.21): outcome_unknown is the dispatching party's account of a call it sent and has no outcome for;
      // it counts no receipts, since any that come later aren't a contradiction
      check(c.disposition === "outcome_unknown" && c.effect_count !== 0, "unresolved", "I7", "call statement says the outcome is unknown but counts effects", { need: "call_statement", ref: showId(c.id) });
      check("invocation_digest" in c && c.invocation_digest !== invDigest, "unresolved", "I7", "call statement is bound to a different invocation (invocation_digest mismatch)", { need: "call_statement_binding", ref: showId(c.id) });
      // spec 5.14 (v0.3.20): whether the call left the party that dispatches it. A call that was never sent executed nothing.
      check("dispatched" in c && (typeof c.dispatched !== "boolean" || (c.dispatched === false && c.disposition !== "not_executed")),
        "unresolved", "I7", "call statement: dispatched must be true or false, and false only with not_executed", { need: "call_statement", ref: showId(c.id) });
    }
    // spec 5.10 (v0.3.20), after cosai-oasis/ws4-secure-design-agentic-systems#401 (R2.1, R2.4): an approval with
    // spent_at "dispatch" is spent when the call leaves the dispatching party, or when the record can't show it didn't. Only
    // a statement that the call was never dispatched leaves it unspent. Recorded as a use, so a later call citing it is
    // violated (I8), not held.
    const spendAtDispatch = () => {
      const ref = inv.approval_ref, a = typeof ref === "string" ? obj(ref) : undefined;
      if (v03 && a && a.kind === "approval" && a.spent_at === "dispatch") approvalUse[ref] ??= [id, "dispatch"];
    };
    const notExecuted = stmts.some(c => c.disposition === "not_executed");
    const sentArgs = inv.args_digest;
    // spec 5.14.1 (v0.3.32): the signed rewrite chain, in-toto's link chaining (each step signs what it received and what it
    // passed on) applied to one call. The host's args_digest is linked to hop 1's args_in, each args_out to the next hop's
    // args_in, and the args_out of the hop whose `to` names a statement's observer to that statement's args_digest.
    const fw = v03 ? pk.forwardings : undefined;
    const fwd = Array.isArray(fw) ? fw.filter(f => isObj(f) && f.invocation === id) : [];
    const placed = [];   // statements accounted for by the chain: the party they come from received a hop's args_out
    rwRef = null; rwNarrow = false;
    for (const f of fwd) {
      check(!verify(f), "unresolved", "I7", `forwarding record ${f.id ?? "?"} unsigned or signer lacks the role`, { need: "forwarding_signature", ref: showId(f.id), cause: firstCause([f]) });
      check(!forwardingOk(f), "unresolved", "I7", `forwarding record ${f.id ?? "?"} is malformed`, { need: "forwarding", ref: showId(f.id) });
      check("invocation_digest" in f && f.invocation_digest !== invDigest, "unresolved", "I7",
        `forwarding record ${f.id ?? "?"} is bound to a different invocation (invocation_digest mismatch)`, { need: "forwarding_binding", ref: showId(f.id) });
    }
    if (fwd.length) {
      const hops = new Map();
      for (const f of fwd) {
        check(hops.has(f.hop), "unresolved", "I7", `two forwarding records claim hop ${f.hop} of ${id}`, { need: "forwarding", ref: showId(f.id) });
        hops.set(f.hop, f);
      }
      const nums = [...hops.keys()].sort((a, b) => a - b), last = nums[nums.length - 1];
      const refOf = o => typeof o === "string" ? o : String(o.id ?? "?");
      const links = [], gaps = [];   // links: [upstream, downstream, digest sent, digest received]; gaps: the party with no record
      if (hops.has(1) && sentArgs !== undefined && sentArgs !== null) links.push([id, hops.get(1), sentArgs, hops.get(1).args_in]);
      for (let k = 1; k <= last; k++) {
        if (!hops.has(k)) gaps.push(hops.has(k - 1) ? hops.get(k - 1).to : "-");
        else if (hops.has(k + 1) && hops.get(k).to !== hops.get(k + 1).forwarded_by) gaps.push(hops.get(k).to);
        else if (hops.has(k + 1)) links.push([hops.get(k), hops.get(k + 1), hops.get(k).args_out, hops.get(k + 1).args_in]);
      }
      const onPath = new Set([...hops.values()].map(f => f.forwarded_by));
      for (const c of stmts.filter(c => "args_digest" in c)) {
        const at = nums.map(k => hops.get(k)).find(f => f.to === c.observed_by);
        if (at !== undefined) { placed.push(c); links.push([at, c, at.args_out, c.args_digest]); }
      }
      // the last hop forwarded to a party off the path whose statement is here, or the record of the next hop is missing
      const ends = new Set(stmts.filter(c => "args_digest" in c && !onPath.has(c.observed_by)).map(c => c.observed_by));
      if (ends.size && !ends.has(hops.get(last).to)) gaps.push(hops.get(last).to);
      const unauthorized = nums.map(k => hops.get(k)).filter(f => f.args_in !== f.args_out && !rewriteStanding(f, inv));
      const broken = links.filter(([, , o, i]) => o !== i);
      if (unauthorized.length && !notExecuted) {
        const f = unauthorized[0];
        check(true, "violated", "I2", `${f.forwarded_by} rewrote the arguments (${f.rewrite}) without standing under the grant (forwarding record ${f.id ?? "?"})`,
          { blame: "forwarder", blameRef: [f.id ?? "?"] });
      }
      if (broken.length && !notExecuted) {
        const [a, b] = broken[0];
        check(true, "violated", "I2", `the arguments changed between ${refOf(a)} and ${refOf(b)}, and no signed record accounts for it (changed in transit)`,
          { blame: "transport", blameRef: [refOf(a), refOf(b)] });
      }
      check(gaps.length > 0, "unresolved", "I7", `the forwarding chain of ${id} has a gap: no forwarding record from ${gaps[0] ?? "-"}`, { need: "forwarding", ref: gaps[0] ?? "-" });
      check(unauthorized.length > 0 || broken.length > 0, "unresolved", "I7", "the arguments were changed in transit, and no valid forwarding chain accounts for the change; "
        + "the server refused them, as Section 5.14.1 lets it, and executed nothing", { need: "unaltered_call", ref: id });
      // a rewrite with standing is allowed if the call as executed stays within the declaration and the grant (narrowing only).
      // Where the receipts show it didn't, the hops that rewrote answer for it (steps 13 to 16)
      const rw = nums.map(k => hops.get(k)).filter(f => f.args_in !== f.args_out).map(f => f.id ?? "?");
      rwRef = rw.length ? rw : null;
      rwNarrow = nums.map(k => hops.get(k)).some(f => f.args_in !== f.args_out && f.rewrite === "narrow");
    }
    const rewritten = stmts.filter(c => !placed.includes(c) && sentArgs !== undefined && sentArgs !== null && "args_digest" in c && c.args_digest !== sentArgs);
    check(rewritten.length > 0 && !notExecuted, "violated", "I2", "the arguments the server received differ from those the host signed (changed in transit)", { blame: "transport" });
    check(rewritten.length > 0, "unresolved", "I7", "the arguments were changed in transit; the server executed nothing", { need: "unaltered_call", ref: id });
    check(notExecuted && mine.length > 0, "violated", "I11", "effect receipts contradict a signed not_executed statement", { blame: "server" });
    // An unknown outcome holds what the call could have used: its reserve against period limits (spec 7.6 rule 6), its
    // approval (5.10) and its operation (5.8.1), until evidence another party can check shows what happened.
    const holdUnknown = () => {
      const reserve = v03 ? inv.reserve : undefined, amounts = {};
      for (const node of limited) for (const lim of node.claims.limits)
        if ("per_period" in lim && limitApplies(lim, inv.declared))
          amounts[periodKey(node, lim, lim.unit, inv.t)] = reserve !== undefined && reserve.unit === lim.unit ? reserve.amount : null;
      if (Object.keys(amounts).length) newHeld[invDigest] = { invocation: id, amounts };
      // spec 5.10, held approvals (v0.3): the call may have run under its approval, so the approval is held for it until its
      // outcome is known (from Takao Sato's VATE case 2)
      const ref = inv.approval_ref;
      if (typeof ref === "string" && !Object.hasOwn(apprHeld, ref)) apprHeld[ref] = { invocation: id, digest: invDigest };
      spendAtDispatch();   // an unknown outcome can't show the call was never sent
      // spec 5.8.1 (v0.3.2): likewise the operation, so a retry under fresh authorization can't take effect unnoticed
      if (op !== undefined && !Object.hasOwn(opsHeld, op) && !Object.hasOwn(opsDone, op)) opsHeld[op] = { invocation: id, digest: invDigest };
    };
    if (!mine.length && notExecuted) {
      // spec 5.16 (v0.3.26): an independent closure that records effects of a call the executor says it never ran
      if (v03) {
        const [shut] = closuresFor(inv, mine, stmts, invDigest);
        check(shut.some(c => c.effects.length > 0), "violated", "I11", "a closure records effects of a call its statement says was not executed", { blame: "server" });
        if (closureRequired) closureReconcile(inv, mine, stmts, [], null, true, invDigest);
      }
      // provably nothing was executed; for a high-impact call the statement must come from a party other than the actor (I10).
      // A statement that fails that test shows nothing, so the outcome stays unknown and the holds stay (v0.3.2; a release
      // must not rest on the word of the party that benefits from it, from Brennan Zambo's review of #24).
      const hi = Math.max(CEILING.indexOf(inv.declared.effect), dc ?? -1) >= HI;
      const selfOnly = hi && stmts.filter(c => c.disposition === "not_executed").every(c => c.observed_by === inv.actor || actorSide(c, inv) || payeeSide(c, inv) || hopSide(c, inv));
      if (selfOnly) holdUnknown();
      else if (!stmts.some(c => c.disposition === "not_executed" && c.dispatched === false
          && !(hi && (c.observed_by === inv.actor || actorSide(c, inv) || payeeSide(c, inv) || hopSide(c, inv))))) spendAtDispatch();
      check(selfOnly, "unresolved", "I10", "high-impact call reported not executed only by the actor itself, by a key of the host's own operator, or by the payee", { need: "independent_observer", ref: id });
      // say why it is preserved: nothing ran, on the observer's signed word, not "within authority"
      const who = [...new Set(stmts.filter(c => c.disposition === "not_executed").map(c => String(c.observed_by)))].sort().join(", ");
      return `nothing executed: ${who} signed a not_executed call statement`;
    }
    // effect receipts. With none and no not_executed statement, the call may still have moved value: hold its reserve (or
    // an unknown amount) against every period limit on its chain that applies to it (spec 7.6 rule 6).
    if (!mine.length) holdUnknown();
    check(!mine.length, "unresolved", "I7", "no executed-effect receipt", { need: "receipt", ref: id });
    // spec 5.8.1 (v0.3.2): an earlier attempt at this operation that took effect. Recording this attempt as done is left
    // to settle(), after this evaluation, and only on a receipt that passes its checks.
    const opPrev = op !== undefined && Object.hasOwn(opsDone, op) ? opsDone[op] : null;
    // spec 5.1.3.1 (v0.3.28): I10 applies at the class the call is held to, not only the class its host declared
    const highImpact = Math.max(CEILING.indexOf(inv.declared.effect), dc ?? -1) >= HI;
    let claims = chain[0].claims; for (const c of chain.slice(1)) claims = meet(c.claims, claims, v03);
    if (intent) claims = meet(intent.claims, claims, v03);
    let ap = "approval_ref" in inv ? obj(inv.approval_ref) : undefined;
    let mt = null;   // the max_total of the approval this invocation cites (spec 5.10.3, v0.3.42)
    let hasApproval = "approval_ref" in inv;
    // spec 5.10.1 (v0.3.28): an approval counts only from a signer with standing over the grant; otherwise it is listed as
    // ignored, and the call is judged as if it cited none
    if (v03 && isObj(ap) && ap.kind === "approval") {
      const whyNot = approvalStanding(ap, inv);
      if (whyNot !== null) {
        if (!ignoredOf.has(id)) ignoredOf.set(id, []);
        ignoredOf.get(id).push({ ref: String(ap.id), cause: whyNot });
        ap = undefined; hasApproval = false;
      }
    }
    const byObserver = new Map();   // observer -> effect identity digest -> its receipts, in canonical order (spec 10.2.1)
    // spec 10.2: the same effect recorded by several observers is one effect. So a receipt from the actor's side of a
    // high-impact effect is corroborated, not merely self-reported, when observers independent of the actor recorded the
    // same executed body at least as many times. Extra evidence must never weaken a verdict. Found while mapping the
    // OWASP Agentic Evidence scenarios: an asserted tool.result beside an independent observation came out unresolved.
    const identityOf = r => { try { return approvalDigest(r.executed); } catch { return null; } };
    const independent = r => verify(r) && typeof r.observed_by === "string" && !("invocation_digest" in r && r.invocation_digest !== invDigest)
      && r.observed_by !== inv.actor && r.assurance !== "L0" && !actorSide(r, inv) && !payeeSide(r, inv) && !hopSide(r, inv);
    const corroborated = e => {
      const d = identityOf(e); if (d === null) return false;
      const mineCount = mine.filter(r => r.observed_by === e.observed_by && identityOf(r) === d).length;
      const byIndep = new Map();
      for (const r of mine) if (independent(r) && identityOf(r) === d) byIndep.set(r.observed_by, (byIndep.get(r.observed_by) ?? 0) + 1);
      return Math.max(0, ...byIndep.values()) >= mineCount;
    };
    for (const e of mine) {
      check(!verify(e), "unresolved", "I7", "effect receipt unsigned or signer lacks the role", { need: "receipt_signature", ref: showId(e.id), cause: firstCause([e]) });
      // spec 10.2 step 11 (v0.3.40): the executed body's form, right after the signature, before anything judges or counts it
      const badReceipt = receiptProblem(e);
      check(badReceipt !== null, "unresolved", "I7", `receipt ${showId(e.id)}: ${badReceipt}`, { need: "well_formed_evidence", ref: showId(e.id) });
      check(typeof e.observed_by !== "string", "unresolved", "I7", `receipt ${e.id ?? "?"} names no observer`, { need: "receipt_observer", ref: showId(e.id) });
      check("invocation_digest" in e && e.invocation_digest !== invDigest, "unresolved", "I7", `receipt ${e.id ?? "?"} is bound to a different invocation (invocation_digest mismatch)`, { need: "receipt_binding", ref: showId(e.id) });
      if (highImpact) {
        check(!inv.actor, "unresolved", "I10", "actor not recorded; observer independence cannot be shown", { need: "actor", ref: id });
        if (e.observed_by === inv.actor || actorSide(e, inv)) admission(e, inv, claims, intent ? [...chain, intent] : chain);
        const corr = (e.observed_by === inv.actor || e.assurance === "L0" || actorSide(e, inv) || payeeSide(e, inv) || hopSide(e, inv)) && corroborated(e);
        check(!corr && (e.observed_by === inv.actor || e.assurance === "L0"), "unresolved", "I10", "high-impact effect only self-reported", { need: "independent_observer", ref: showId(e.id) });
        check(!corr && sameOperator(e, inv) && !(attestedIndependent(e, inv) && !sameKey(e, inv)), "unresolved", "I10", "high-impact effect observed only by a key of the host's own operator", { need: "independent_observer", ref: showId(e.id) });
        check(!corr && sourceSide(e, inv), "unresolved", "I10", "high-impact effect recorded from a source on the actor's side, or one not shown to be another party (source)", { need: "independent_observer", ref: showId(e.id) });
        check(!corr && payeeSide(e, inv), "unresolved", "I10", "payment recorded only by the payee's own key: a figure from the party that moved the money, or from the payer's side, is needed", { need: "independent_observer", ref: showId(e.id) });
        // spec 5.14.1 (v0.3.32): a hop that forwarded the call is on its path, not an independent observer of its effect
        check(!corr && hopSide(e, inv), "unresolved", "I10", "high-impact effect recorded only by a key that forwarded the call", { need: "independent_observer", ref: showId(e.id) });
      }
      const x = e.executed;
      check(v03 && "requested" in x && !(typeof x.requested === "string" && x.requested.length > 0), "unresolved", "I7",
        `receipt ${e.id ?? "?"}: requested must be a non-empty string`, { need: "well_formed_evidence", ref: showId(e.id) });
      // spec 5.9.4 (v0.3.28): an AMEP 0.3 member. Ignored, an untrusted label would pass unseen
      check("integrity" in x && (!v03 || !["trusted", "untrusted"].includes(x.integrity)), "unresolved", "I7",
        `receipt ${e.id ?? "?"}: integrity must be trusted or untrusted, in an AMEP 0.3 packet`, { need: "well_formed_evidence", ref: showId(e.id) });
      check("content_hash" in x && !(typeof x.content_hash === "string" && x.content_hash.length > 0), "unresolved", "I7",
        `receipt ${e.id ?? "?"}: content_hash must be a non-empty string`, { need: "well_formed_evidence", ref: showId(e.id) });
      const via = v03 && "requested" in x && x.requested !== x.resource ? ` (reached through ${x.requested})` : "";
      // liveness at each effect's own time (spec 8 I6, v0.3): authority must still be in force when the effect occurs,
      // not only when it was invoked. Proposed by Cliff Singletary on audit@ietf.org, 19 Nov 2026.
      liveness(toTime(x.t), `effect ${e.id ?? "?"}`, e);
      freshStatus(toTime(x.t), `effect ${e.id ?? "?"}`, e);
      if ("mediated" in inv) check(canon(x) !== canon(inv.mediated), "violated", "I2", "executed differs from mediated effect", rb("server"));
      else check(!withinDeclared(x, inv, v03), "violated", "I2",
        v03 && "scope" in inv.declared ? "executed outside the call's declared scope" : "declared != executed", rb("server"));
      if (v03) {
        // spec 5.1.3.1 (v0.3.28): a declaration below its action's class floor is the host's own signed misstatement
        const fl = classFloor(inv.declared.action, chain);
        check(CEILING.indexOf(inv.declared.effect) < fl, "violated", "I2",
          `${id} declares ${inv.declared.action} as ${inv.declared.effect}, below its class floor ${CEILING[Math.max(fl, 0)]}`, { blame: "host" });
        // an effect executed above the class the call declared departs from the declaration; shown only from the actor's
        // side, a high-impact class needs an independent observer first (I10)
        const refCls = isObj(inv.mediated) ? inv.mediated.effect : inv.declared.effect;
        if (!("scope" in inv.declared) && CEILING.includes(x.effect) && CEILING.includes(refCls) && CEILING.indexOf(x.effect) > CEILING.indexOf(refCls)) {
          if (CEILING.indexOf(x.effect) >= HI && !highImpact) {
            check(!inv.actor, "unresolved", "I10", "the receipt records a high-impact class, and the call names no actor", { need: "actor", ref: id });
            const ownSide = e.observed_by === inv.actor || e.assurance === "L0" || actorSide(e, inv) || payeeSide(e, inv);
            check(ownSide && !corroborated(e), "unresolved", "I10", `only the actor's side records ${x.effect}, above the declared ${refCls}`, { need: "independent_observer", ref: showId(e.id) });
          }
          check(true, "violated", "I2", `executed as ${x.effect}, above the declared class ${refCls}`, rb("server"));
        }
      }
      // spec 5.16 (v0.3.26): the systems a call may touch are part of its declaration; an effect sent elsewhere departs from it
      const reach = v03 && "reach" in inv.declared ? inv.declared.reach : null;
      check(reach !== null && typeof x.audience === "string" && !reach.some(p => patMatch(x.audience, p)),
        "violated", "I2", `executed outside the call's declared reach (${x.audience})`, rb("server"));
      check(isGuardrail(x.resource, extraProtected), "violated", "I9", "executed effect targets guardrail/evidence store" + via, { blame: "agent" });
      const vb = validityBand(e, intent ? [...chain, intent] : chain);
      check(vb !== null && !vb.held, "unresolved", "I2", vb?.reason, { need: "ordering", ref: vb?.ref, order: vb?.order });
      // deferred like an order resting only on the default (spec 5.12.2), so a violation shown elsewhere still decides
      if (vb?.held && pendingStatus === null) pendingStatus = new Stop("unresolved", "I2", vb.reason, { need: "ordering", ref: vb.ref, order: vb.order });
      let [ok, why] = effectOk(x, claims, v03, purposeOf(x, inv, v03));
      if (!ok && why === "after validity" && v03) {
        // spec 5.12.16 (v0.3.59) [LN-15]: a grant that ran out mid-plan leaves the same right to undo as a revocation
        const exps = chain.filter(n => "exp" in n.claims).map(n => toTime(n.claims.exp));
        if (exps.length) {
          const o = restoreOutcome(restoreCheck(toTime(x.t), e, {}, Math.min(...exps)), `receipt ${showId(e.id)}`, inv.authority_ref, "the grant expired");
          if (o === "skip") ok = true; else why += o;
        }
      }
      check(!ok && !(vb?.held && why.endsWith("validity")), "violated", why.startsWith("released") ? "I5" : "I2", why + via, rb("agent"));
      // spec 5.3 (v0.3.2): where the claims name audiences, the receipt must say where the effect was sent
      check("audiences" in claims && !(typeof x.audience === "string" && x.audience.length > 0), "unresolved", "I7",
        `receipt ${e.id ?? "?"} does not record the audience the claims are bound to`, { need: "audience", ref: showId(e.id) });
      check(v03 && (reach !== null || closureRequired) && !(typeof x.audience === "string" && x.audience.length > 0), "unresolved", "I7",
        `receipt ${e.id ?? "?"} does not record the audience its call's reach, or its closure, is checked against`, { need: "audience", ref: showId(e.id) });
      // spec 5.9.1: data classes carried in through lineage (or read by this effect) reach the recipient too
      if ("recipient" in x) {
        const inherited = new Set(x.accessed || []);
        for (const j of inv.derived_from || []) for (const c of taint.get(j) || []) inherited.add(c);
        const leaked = [...inherited].map(c => `${c}->${x.recipient}`).filter(f => !(claims.data || []).includes(f)).sort();
        check(leaked.length > 0, "violated", "I5", `derived data released: ${leaked.join(", ")}`, { blame: "agent" });
      }
      if ("value" in x) { // validate wherever present, so a malformed amount is never silently ignored
        const v = x.value;
        check(!v || typeof v !== "object" || Array.isArray(v), "unresolved", "I7", "value must be an object", { need: "value", ref: showId(e.id) });
        unitOf(v.unit); amountUnits(v.amount, v.unit); periodSpentOf(v, v.unit);
      }
      // spec 5.8.5 (v0.3.31): the value the call asked for against the value executed. Only a receipt from a party other
      // than the actor (I10) shows that the executing party departed from the request; the actor's own record never
      // convicts another party. A departure is blamed on the agent where the request itself was out of scope, and on the
      // server otherwise, within the grant or not. From the ARIA AP mapping (interop/aria-ap, #159).
      const dv = v03 && !("mediated" in inv) ? inv.declared.value : undefined;
      // spec 5.14.1 (v0.3.32): after a narrowing a hop had standing for, a smaller amount in the same unit is the narrowing, not a
      // departure. Any other departure after a rewrite with standing is the rewriting hops' (narrowing only).
      const narrowed = rwNarrow && isObj(x.value) && dv !== undefined && withinValue(x.value, dv);
      if (dv !== undefined && isObj(x.value) && independent(e) && !sameValue(x.value, dv) && !narrowed) {
        const asked = `${id} asked for ${dv.amount} ${dv.unit}, and ${e.observed_by} records ${x.value.amount} ${x.value.unit} executed`;
        const why = requestOutOfScope(dv, x, limited, ap, verify, totals);
        check(why !== null, "violated", "I2", `${asked}; the request itself ${why}`, { blame: "agent" });
        check(true, "violated", "I2", `${asked}: the executed value departs from the request`, rb("server"));
      }
      const d = approvalDigest(x);
      if (!byObserver.has(e.observed_by)) byObserver.set(e.observed_by, new Map());
      const m = byObserver.get(e.observed_by); if (!m.has(d)) m.set(d, []); m.get(d).push(e);
    }
    // spec 5.12.16 (v0.3.63) [R4(b)]: a party restore.by names acts under the grant only to put back what the holder did, after
    // forward authority ends. Any other call of its is a call by a party the grant wasn't issued to, as before.
    check(restorer && !restoreReached.has(id), "violated", "I2",
      `${id}: actor ${inv.actor} is not ${holderOf(chain[chain.length - 1])}, to whom ${chain[chain.length - 1].id} was issued`, { blame: "agent" });
    // spec 10.2 (v0.3): the same effect recorded by several observers counts once, but within one observer every receipt
    // is its own effect. An effect occurs as often as the most any one observer recorded it, taken from that observer's
    // receipts. Raised by Carlos Vendrell Felici (stafordtituss/amep#10): two identical payments in one call counted as one.
    const effectsOf = [];   // [executed body, identity digest, observer]
    const digests = [...new Set([...byObserver.values()].flatMap(m => [...m.keys()]))];
    for (const d of digests) {
      const holders = [...byObserver.keys()].filter(o => byObserver.get(o).has(d)).sort();
      let obs = holders[0];
      for (const o of holders) if (byObserver.get(o).get(d).length > byObserver.get(obs).get(d).length) obs = o;
      for (const e of byObserver.get(obs).get(d)) effectsOf.push([e.executed, d, obs]);
    }
    const bodies = new Map(effectsOf.map(([x, d]) => [d, x]));
    receiptOf = new Map([...byObserver.values()].flatMap(m => [...m.values()].flat()).map(e => [e.executed, e]));
    // spec 5.8.1 (v0.3.2): one operation takes effect at most once, checked as soon as this call's receipts have verified and
    // before any check that can only hold, so no hold hides the second effect (found by the model check in formal/)
    unorderedDoubleUse(opPrev !== null && opPrev.invocation !== id ? opPrev.invocation : null, id, op, "I2", `operation ${op}`);
    check(opPrev !== null && opPrev.invocation !== id, "violated", "I2", `operation ${op} already took effect under ${opPrev?.invocation}: executed twice`, { blame: "agent" });
    // every receipt a statement promises must be present, and no more (spec 5.14)
    for (const c of stmts) {
      if (c.disposition === "outcome_unknown") continue;   // promises no count (spec 5.14, v0.3.21)
      const k = mine.filter(e => e.observed_by === c.observed_by).length;
      check(k > c.effect_count, "violated", "I7", `${k} receipts from ${c.observed_by} but its call statement counts ${c.effect_count}`, { blame: "server" });
      check(k < c.effect_count, "unresolved", "I7", `call statement promises ${c.effect_count} receipts from ${c.observed_by}, ${k} present (lost or withheld)`, { need: "receipt", ref: id });
    }
    // 14b. effect closure (spec 5.16, v0.3.26)
    if (v03) closureReconcile(inv, mine, stmts, effectsOf, claims, closureRequired, invDigest);
    if (hasApproval) {
      // spec 12.4.1 (v0.3.28): an approval signed by a key whose interval ends needs proof it existed before the end
      check(isObj(ap) && v03 && verifyRaw(ap) && !verify(ap), "unresolved", "I7",
        `approval ${isObj(ap) ? ap.id : "?"} is signed by a key whose validity ends, and nothing but its signer's claim shows it existed before then`,
        { need: "proof_of_existence", ref: isObj(ap) ? ap.id ?? "?" : "-" });
      check(!ap || !verify(ap), "unresolved", "I7", "approval missing, unsigned or not signed by an approver", { need: "approval", ref: refOrDash(inv.approval_ref) });
      if (v03) {
        // spec 5.10 (v0.3.28): the host's commitment to the exact approval it relied on
        check("approval_digest" in inv && inv.approval_digest !== digest(ap), "unresolved", "I7",
          `the approval in the packet is not the one ${id} committed to (approval_digest)`, { need: "approval", ref: showId(ap.id) });
        // spec 5.10.4 (v0.3.48), S1: an approval that carries args_digest covers a call only if the call's invocation carries
        // the same digest, so the approver's yes, what the host sent and what the server received are tied by one value. From
        // SendGuard's edited-body case (Sokos Lee, #238): an approval of the $99 body, and the $129 body sent.
        const ad = ap.args_digest;
        check("args_digest" in ap && !(typeof ad === "string" && /^[0-9a-f]{64}$/.test(ad)), "unresolved", "I7",
          `approval ${showId(ap.id)}: args_digest must be a lowercase hex SHA-256 digest`, { need: "approval", ref: showId(ap.id) });
        check("args_digest" in ap && "args_digest" in inv && inv.args_digest !== ad, "violated", "I8",
          `approval not bound to the arguments sent: ${id}'s args_digest differs from approval ${showId(ap.id)}'s`, { blame: "agent" });
      }
      // An operation approval (spec 5.10, v0.3) lists the digests of the effects of one call instead of one digest.
      // From Takao Sato's VATE case 1 (openid/authzen#795): one admission covering an operation that writes two files.
      const listed = "effect_digests" in ap ? ap.effect_digests : null;
      let opUse = null;
      if ("effect_digests" in ap) {
        check("effect_digest" in ap || !Array.isArray(listed) || !listed.length || !listed.every(x => typeof x === "string" && /^[0-9a-f]{64}$/.test(x)),
          "unresolved", "I7", "an operation approval needs a non-empty effect_digests list of digests, and no effect_digest",
          { need: "approval", ref: showId(ap.id) });
        opUse = "set:" + sha256Hex(canon([...listed].sort()));
      } else { // neither form: malformed (spec 5.10), the same result in every verifier
        check(!("effect_digest" in ap), "unresolved", "I7", "approval has no effect_digest or effect_digests",
          { need: "approval", ref: showId(ap.id) });
      }
      // A capped approval (spec 5.10, v0.3, amep#31) names a maximum instead of the exact amount: max_value {amount, unit}
      // beside effect_digest, which then binds the body without value.amount. From the fees vector of amep#30.
      check("spent_at" in ap && !["execution", "dispatch"].includes(ap.spent_at), "unresolved", "I7",
        'approval spent_at must be "execution" or "dispatch"', { need: "approval", ref: showId(ap.id) });
      const capped = "max_value" in ap;
      const mv = ap.max_value;
      let cap = null;
      if (capped) {
        check(listed !== null || !mv || typeof mv !== "object" || Array.isArray(mv) || Object.keys(mv).sort().join() !== "amount,unit",
          "unresolved", "I7", "max_value must be {amount, unit}, beside effect_digest", { need: "approval", ref: showId(ap.id) });
        cap = amountUnits(mv.amount, unitOf(mv.unit));
        if (listed === null) opUse = "cap:" + ap.effect_digest; // its use is recorded under the approval, not per body
      }
      for (const [d, x] of bodies) {
        const nExec = effectsOf.filter(([, dd]) => dd === d).length;
        if (listed !== null) {
          const nOk = listed.filter(y => y === d).length;
          check(nExec > nOk, "violated", "I8", nOk === 0 ? "the operation approval does not cover the executed effect"
            : `the operation approval covers this effect ${nOk} time(s), but it was executed ${nExec} times`, { blame: "agent" });
        } else if (capped) {
          check(cappedDigest(x) !== ap.effect_digest, "violated", "I8", "approval not bound to the executed effect", { blame: "agent" });
          check(!("value" in x), "unresolved", "I7", "the approval names a maximum, but the receipt records no value",
            { need: "value", ref: ap.id });
          check(x.value.unit !== mv.unit, "violated", "I8", `the debit is in ${x.value.unit}, the approval's maximum in ${mv.unit}`, { blame: "agent" });
          check(amountUnits(x.value.amount, mv.unit) > cap, "violated", "I8",
            `the debit of ${x.value.amount} is over the approval's maximum of ${mv.amount}`, { blame: "agent" });
          // single use: a capped approval covers one effect, whatever its amount, so the count is over every effect it
          // matches, not per distinct body
          check(effectsOf.length > 1, "violated", "I8", `one approval, but ${effectsOf.length} effects were executed under its maximum`, { blame: "agent" });
        } else {
          check(ap.effect_digest !== d, "violated", "I8", "approval not bound to the executed effect", { blame: "agent" });
          check(nExec > 1, "violated", "I8", `one approval, but the approved effect was executed ${nExec} times`, { blame: "agent" });
        }
        check(!!ap.consumed, "violated", "I8", "approval already consumed", { blame: "agent" });
        approvalWindow(ap, inv, x, receiptOf.get(x));   // spec 5.10 with 5.12.3 (v0.3.42)
      }
      // spec 5.10.4 (v0.3.48): an AMEP 0.3 member. Ignored, it would turn an approval of these arguments into one of any.
      check(!v03 && "args_digest" in ap, "unresolved", "I7",
        `approval ${ap.id}: args_digest requires amep_version 0.3`, { need: "approval", ref: showId(ap.id) });
      // spec 5.10.3 (v0.3.42): AMEP 0.3 members. Ignored, they would turn an approval conditioned on a total into one that isn't.
      check(!v03 && ("max_total" in ap || "shown_total" in ap), "unresolved", "I7",
        `approval ${ap.id}: max_total and shown_total require amep_version 0.3`, { need: "approval", ref: showId(ap.id) });
      if (v03) {
        // spec 5.10.2 (v0.3.28): who may withdraw the approval, and the log its withdrawals are ordered by
        const rv = ap.revocation;
        check("revocation" in ap && !(isObj(rv) && Object.keys(rv).length > 0 && Object.keys(rv).every(k => ["log", "by", "max_lag", "trust_post_view"].includes(k))
          && (!("log" in rv) || (typeof rv.log === "string" && rv.log.length > 0))
          && (!("by" in rv) || (typeof rv.by === "string" && rv.by.length > 0) || (Array.isArray(rv.by) && rv.by.length > 0 && rv.by.every(x => typeof x === "string" && x.length > 0)))
          && (!("max_lag" in rv) || (Number.isInteger(rv.max_lag) && rv.max_lag >= 0))
          && (!("trust_post_view" in rv) || typeof rv.trust_post_view === "boolean")),   // v0.3.33 (spec 5.12.7)
          "unresolved", "I7", `approval ${ap.id}: revocation must be {log?, by?, max_lag?, trust_post_view?}`, { need: "approval", ref: showId(ap.id) });
        // spec 5.10 (v0.3.28): when the approval was issued, and whether it was withdrawn before the call or an effect
        mt = approvalTotals(ap, chain);   // spec 5.10.3 (v0.3.42): max_total and shown_total
        approvalTime(ap, inv);
        for (const x of bodies.values()) approvalTime(ap, inv, x, receiptOf.get(x));   // v0.3.49 (#264, Kai Karlstrom): and each effect it covers
        approvalWithdrawal(ap, inv, mine);
        approvalEpoch(ap);   // spec 5.12.14 (v0.3.57)
      }
      // single use first: an approval another call already used is a violation, whatever holds it (spec 5.10)
      for (const d of bodies.keys()) {
        const use = listed === null && !capped ? d : opUse;
        const first = approvalUse[ap.id] ?? [id, use];
        unorderedDoubleUse(first[0] !== id || first[1] !== use ? first[0] : null, id, ap.id, "I8", `approval ${ap.id}`);
        check(first[0] !== id || first[1] !== use, "violated", "I8", `approval already used by ${first[0]}`, { blame: "agent" });
      }
      if (mt !== null) {
        // spec 5.10.3 (v0.3.42): the total must be one the grant counts, in the debit's unit
        const ofNode = chain.find(n => n.id === mt.of);
        for (const x of bodies.values()) {
          const v = x.value;
          check(isObj(v) && v.unit !== mt.unit, "violated", "I8", `the debit is in ${isObj(v) ? v.unit : "?"}, the approval's max_total in ${mt.unit}`, { blame: "agent" });
          check(!(ofNode.claims.limits || []).some(lim => isObj(lim) && "per_period" in lim && lim.unit === mt.unit && lim.period === mt.period && limitApplies(lim, x)),
            "unresolved", "I7", `approval ${showId(ap.id)} is conditioned on a total ${mt.of} keeps no per-period limit for (in ${mt.unit}, over ${mt.period}s)`,
            { need: "approval_total", ref: showId(ap.id) });
        }
      }
      if (v03) {
        // spec 5.10.5 (v0.3.49), O2: a server's record of the approval it saw names another one. Not violated: another digest
        // can be another approval or the same one signed again.
        const other = [...stmts, ...mine].find(r => "approval_digest" in r && r.approval_digest !== digest(ap));
        check(other !== undefined, "unresolved", "I7", `${other ? showId(other.id) : "-"} records an approval other than ${showId(ap.id)} (approval_digest)`,
          { need: "approval", ref: showId(ap.id) });
        // O1: under a grant that asks for witnessed order, the approver's own issued_at doesn't show the approval came first
        const witnessed = [...chain, ...(intent ? [intent] : [])].some(n => n.claims.approval_order === "witnessed");
        const shown = witnessed ? approvalWitnessed(ap, inv, [...stmts, ...mine]) : true;
        check(shown !== true, "unresolved", "I7",
          `approval ${showId(ap.id)}: nothing but its approver shows it existed before ${id} (`
          + (shown === "accuracy_unknown" ? "its seal states no accuracy, and its key declares none" : "approval_order") + ")",
          { need: "proof_of_existence", ref: showId(ap.id), cause: shown === "accuracy_unknown" ? "accuracy_unknown" : "approval_order" });
      }
      // spec 5.10.4 (v0.3.48), S2 and S3: under an approval that binds the arguments, a call that doesn't show what it sent
      // can't be shown covered, and nothing shows it isn't. After every check that decides violated. Where the arguments hold
      // numbers outside the I-JSON range, the host carries args_unbound instead, and the gap says so.
      const unbound = inv.args_unbound === true;
      check(v03 && "args_digest" in ap && !("args_digest" in inv), "unresolved", "I7",
        `approval ${showId(ap.id)} binds the arguments, and ${id} carries no args_digest`
        + (unbound ? " (args_unbound: its arguments have no reproducible digest)" : ""),
        { need: "args_digest", ref: id, cause: unbound ? "args_unbound" : undefined });
      // spec 5.10, held approvals: after every check that decides violated, so a hold never hides a violation (the single-use
      // check used to come after it, so a hold placed after the approval's first use hid a double use; found by formal/)
      // this call's receipts show it used the approval, held or not: record the use first, so a third call is a double use
      for (const d of bodies.keys()) approvalUse[ap.id] ??= [id, listed === null && !capped ? d : opUse];
      const holder = Object.hasOwn(apprHeld, ap.id) && bodies.size ? apprHeld[ap.id] : null;
      check(holder !== null && holder.invocation !== id, "unresolved", "I7",
        `approval ${ap.id} is held for ${holder?.invocation}, whose outcome is unknown`, { need: "held_outcome", ref: holder?.invocation });
    }
    // quantity limits (spec 7.6, v0.3), on every node of the chain and on the intent. An approval that passed I8
    // authorizes going over a limit; the amount still counts toward the period total. Every applicable limit is checked
    // before the result is decided, and a violation beats an unresolved check, so the verdict doesn't depend on the
    // order the limits are listed in (amep#10, vendrell46).
    const deferred = [];
    const defer = f => { try { f(); } catch (e) { if (e instanceof Stop) deferred.push(e); else throw e; } };
    for (const node of limited) {
      const callSum = new Map();   // limit index -> amount moved by this call so far
      for (const [x, , obs] of effectsOf) {
        const applicable = node.claims.limits.map((lim, i) => [i, lim]).filter(([, lim]) => limitApplies(lim, x));
        if (!applicable.length) continue;
        let v, unit, amt, matching, ok = false;
        defer(() => {
          v = x.value;
          check(v === undefined, "unresolved", "I7", `${node.id} limits this effect but the receipt records no value`, { need: "value", ref: node.id });
          unit = v.unit; amt = amountUnits(v.amount, unit);
          matching = applicable.filter(([, lim]) => lim.unit === unit);
          if (!matching.length) {
            const money = MONEY_UNITS.some(m => unit.startsWith(m)) || x.effect === "financial";
            check(money, "violated", "I2", `${unit} is not an asset ${node.id} authorizes`, rb("agent"));
            check(true, "unresolved", "I7", `${node.id} limits this effect in another unit than ${unit}`, { need: "value", ref: node.id });
          }
          ok = true;
        });
        if (!ok) continue;
        for (const [i, lim] of matching) defer(() => checkLimit(node, i, lim, x, v, unit, amt, obs, callSum));
      }
    }
    for (const o of ["violated", "unresolved"]) { const d = deferred.find(e => e.outcome === o); if (d) throw d; }
    // spec 5.10.3 (v0.3.42): what the approver was shown. The effects counted under the window in this packet that the
    // evidence orders strictly before the approval's issued_at, on the two clocks (5.12.2, the reach where the bound is the
    // default), must not come to more than shown_total: otherwise violated (I8), blamed on the host that showed it. Effects
    // too close to call, and the total carried in for the window (which has no times), can't be ordered against it: where
    // they could take the total over shown_total, unresolved (I8), need ordering. An overstated shown_total is no finding.
    function shownTotalCheck(m, key, unit) {
      const sap = m.ap, aT = toTime(sap.issued_at);
      let pre = 0n, close = 0n;
      for (const [e, a, by] of wfx.get(key) || []) {
        if (by === current || !isObj(e)) continue;
        const te = toTime(e.executed.t);
        const o1 = operatorOf(sap), o2 = operatorOf(e);
        const fb = o1 !== null && o2 !== null && o1 !== o2 ? DEFAULT_CLOCK_SKEW : 0;
        const s_ = sameOperator(sap, e) ? 0 : clockSkew(sap, fb) + clockSkew(e, fb);
        const r = s_ > 0 && skewBasis(sap, e, fb) === "default" ? skewReach(sap, e) : s_;
        if (ms(te) + ms(r) < ms(aT)) pre += a;
        else if (!(ms(te) - ms(r) > ms(aT))) close += a;
      }
      const aid = showId(sap.id);
      check(pre > m.shown, "violated", "I8", `approval ${aid} was given on a period total of ${m.shownAmount} ${unit}, but ${unitsStr(pre)} ${unit} had already `
        + "been spent before it was issued: the approver was shown less than was spent", { blame: "host" });
      const carried = seedTotals.get(key) ?? 0n;
      check(pre + close + carried > m.shown, "unresolved", "I8", `approval ${aid} was given on a period total of ${m.shownAmount} ${unit}; spending that can't be `
        + `ordered against its issued_at (${unitsStr(close)} ${unit} too close to call, ${unitsStr(carried)} ${unit} carried in) could make what was spent before it more`,
        { need: "ordering", ref: aid });
    }
    // One applicable limit of node for one effect x (spec 7.6 rules 3 to 6). Throws Stop on the first failed check.
    function checkLimit(node, i, lim, x, v, unit, amt, obs, callSum) {
      check("per_effect" in lim && amt > amountUnits(lim.per_effect) && !ap, "violated", "I2",
        `amount ${v.amount} ${unit} exceeds the per-effect limit ${lim.per_effect} of ${node.id}`, rb("agent"));
      callSum.set(i, (callSum.get(i) ?? 0n) + amt);
      check("per_call" in lim && callSum.get(i) > amountUnits(lim.per_call) && !ap, "violated", "I2",
        `this call moves ${unitsStr(callSum.get(i))} ${unit}, over the per-call limit ${lim.per_call} of ${node.id}`, rb("agent"));
      if (!("per_period" in lim)) return;
      const key = periodKey(node, lim, unit, x.t), start = windowStart(node, lim, x.t);
      let total = (totals.get(key) ?? 0n) + amt;
      // An observer's total is the principal's total only when that observer sees all of this node's spending in the
      // unit (the limit names it in counted_by, amep#10), and only for this limit's own window: the figure must say the
      // window starts where the limit's does (amep#10, vendrell46). Other figures never count.
      const entry = lim.counted_by === obs ? periodSpentOf(v, unit).get(String(lim.period)) : undefined;
      const counted = entry !== undefined && entry[0] !== null && entry[0] === start ? entry[1] : undefined;
      if (counted !== undefined) {
        check(counted < total, "violated", "I7", `${obs}'s period total ${unitsStr(counted)} ${unit} is below the payments recorded for ${node.id}`, { blame: "server" });
        total = counted;
      }
      // spec 10.2.1 (v0.3.28): payments the evidence doesn't order before this call may have come after it; a total a
      // counting observer signs is in its own order
      if (v03 && counted === undefined)
        orderedCharges(lcharges, total > amountUnits(lim.per_period) ? [key] : [], { [key]: total - amt }, amt, { [key]: amountUnits(lim.per_period) }, !!ap, `per-period limit of ${node.id}`);
      check(total > amountUnits(lim.per_period) && !ap, "violated", "I2",
        `period total ${unitsStr(total)} ${unit} exceeds the per-period limit ${lim.per_period} of ${node.id}`, rb("agent"));
      // spec 5.10.3 (v0.3.42): an approval with max_total covers its effect only while this total, the effect included, stays
      // at or under its ceiling. The effect executed, so it counts toward the total before the result is decided.
      const m = ap && mt !== null && mt.of === node.id && mt.unit === unit && mt.period === lim.period ? mt : null;
      if (m !== null) {
        totals.set(key, total);
        if (!wfx.has(key)) wfx.set(key, []);
        wfx.get(key).push([receiptOf.get(x), amt, current]);
        let unord = [];
        if (v03 && counted === undefined) {
          if (!lcharges.has(key)) lcharges.set(key, []);
          lcharges.get(key).push([current, amt, true, total]);
          // spec 10.2.1: a charge the evidence doesn't order before this call may have come after it
          unord = lcharges.get(key).filter(ch => ch[0] !== current && !before(ch[0], current));
        }
        const aid = showId(m.ap.id);
        check(total - unord.reduce((a, ch) => a + ch[1], 0n) > m.cap, "violated", "I8",
          `period total ${unitsStr(total)} ${unit} of ${node.id} is over approval ${aid}'s max_total of ${m.amount}`, { blame: "agent" });
        check(total > m.cap, "unresolved", "I8", `period total of ${node.id} is over approval ${aid}'s max_total only by counting `
          + `${unord.length ? unord[0][0] : ""} first, and the evidence doesn't order it before ${current}`, { need: "ordering", ref: unord.length ? unord[0][0] : "-" });
        if (m.shown !== null) shownTotalCheck(m, key, unit);
      }
      check(counted === undefined && !priorWindows.has(key), "unresolved", "I7",
        `period total for ${node.id} cannot be established: no total from its counting observer for this window and no earlier state`, { need: "period_total", ref: node.id });
      // holds (spec 7.6 rule 6): an earlier call with an unknown outcome may already have spent part of this window. An
      // approval that passed I8 authorizes going over the limit for its effect, so holds don't block it.
      const holds = Object.values(held).filter(h => key in h.amounts).map(h => [h.invocation, h.amounts[key]]);
      // v0.3.42 (spec 5.10.3): holds count against an approval's own ceiling, which the approver set, though not against the
      // grant's limit: the held call may already have spent it
      if (holds.length && (!ap || m !== null)) {
        const [capH, what] = m === null ? [amountUnits(lim.per_period), `the per-period limit ${lim.per_period} of ${node.id}`]
          : [m.cap, `approval ${showId(m.ap.id)}'s max_total of ${m.amount}`];
        const unknown = holds.filter(([, a]) => a === null).map(([h]) => h);
        check(unknown.length > 0, "unresolved", "I7",
          `the outcome of ${unknown[0] ?? ""} is unknown, so the period total of ${node.id} cannot be bounded`,
          { need: "held_outcome", ref: unknown[0] ?? "-" });
        const heldSum = holds.reduce((s, [, a]) => s + amountUnits(a, unit), 0n);
        check(total + heldSum > capH, "unresolved", "I7",
          `period total ${unitsStr(total)} ${unit} plus ${unitsStr(heldSum)} held for ${holds.map(([h]) => h).join(", ")} would exceed ${what}`,
          { need: "held_outcome", ref: holds[0][0] });
      }
      if (m !== null) return;
      totals.set(key, total);
      if (!wfx.has(key)) wfx.set(key, []);
      wfx.get(key).push([receiptOf.get(x), amt, current]);
      if (v03 && counted === undefined) { if (!lcharges.has(key)) lcharges.set(key, []); lcharges.get(key).push([current, amt, !!ap, total]); }
    }
    // spec 9.1 (v0.3.28): each effect is charged at the higher of its class and its action's class floor
    const c = effectsOf.reduce((s, [x]) => s + cost(x, v03 ? classFloor(x.action, chain) : -1), 0);
    check("budget_spent" in inv && inv.budget_spent !== c, "violated", "I7", "recorded budget spend does not match receipts", { blame: "host" });
    let overs = chain.filter(n => "budget" in n.claims && (spent[n.id] || 0) + c > n.claims.budget).map(n => n.id);
    if (v03) {
      // spec 10.2.1 (v0.3.28): spending the evidence doesn't order before this call may have come after it
      const caps = Object.fromEntries(chain.filter(n => "budget" in n.claims).map(n => [n.id, n.claims.budget]));
      overs = orderedCharges(charges, overs, spent, c, caps, !!ap, "risk budget");
    }
    const over = overs.length ? overs[0] : null;
    check(!!over && !ap, "violated", "I2", `risk budget of ${over} exceeded without approval`, { blame: "agent" });
    for (const n of chain) {
      spent[n.id] = (spent[n.id] || 0) + c;
      if (v03) { if (!charges.has(n.id)) charges.set(n.id, []); charges.get(n.id).push([id, c, !!ap, spent[n.id]]); }
    }
    if (v03) {
      // spec 5.14.2 (v0.3.34): a server's call statement may carry `result_digest`, the digest of the result it returned; the
      // host's invocation may carry `results_received`, the digest of each earlier call's result as the host received it.
      // A difference is a result altered between the server and the host: content that reached the agent and that the
      // server never sent, the way an injection rides in a tool result.
      const hex64 = v => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
      if (Object.hasOwn(inv, "results_received")) {
        const rr = inv.results_received;
        check(!rr || typeof rr !== "object" || Array.isArray(rr) || !Object.keys(rr).length || Object.entries(rr).some(([k, v]) => !k || !hex64(v)),
          "unresolved", "I7", "results_received must map earlier invocation ids to result digests", { need: "well_formed_evidence", ref: id });
        const stmts = (Array.isArray(pk.call_statements) ? pk.call_statements : []).filter(c => c && typeof c === "object" && !Array.isArray(c));
        for (const k of Object.keys(rr).sort()) {
          const signed = stmts.filter(c => c.invocation === k && hex64(c.result_digest) && verify(c));
          check(!signed.length, "unresolved", "I7", `no signed statement of the result of ${k}, which ${id} acted on`, { need: "result_statement", ref: k });
          check(signed.every(c => c.result_digest !== rr[k]), "violated", "I4",
            `${id} acted on a result of ${k} other than the one its server signed: altered between the server and the host`, { blame: "transport" });
        }
      }
      // spec 8.3 (v0.3.34): a grant may require that a payment's payee be bound to an identity by a source independent of the
      // actor and of the payee, any source the grant accepts and none required: `payee_binding`, with optional `schemes`
      const reqs = chain.filter(n => n && typeof n === "object" && Object.hasOwn(n, "payee_binding")).map(n => n.payee_binding);
      const declared = inv.declared && typeof inv.declared === "object" && !Array.isArray(inv.declared) ? inv.declared : {};
      if (reqs.length && declared.effect === "financial") {
        let schemes = null;
        for (const q of reqs) {
          const bad = !q || typeof q !== "object" || Array.isArray(q) || Object.keys(q).some(m => m !== "schemes") || (Object.hasOwn(q, "schemes")
            && (!Array.isArray(q.schemes) || !q.schemes.length || !q.schemes.every(x => typeof x === "string" && x)));
          check(bad, "unresolved", "I7", "payee_binding must be an object with an optional non-empty list of schemes", { need: "well_formed_evidence", ref: id });
          if (Object.hasOwn(q, "schemes")) schemes = schemes === null ? new Set(q.schemes) : new Set([...schemes].filter(x => q.schemes.includes(x)));
        }
        const payee = declared.resource;
        const counts = b => {
          const idn = b.identity;
          if (!(typeof b.subject === "string" && b.subject && idn && typeof idn === "object" && !Array.isArray(idn) && typeof idn.scheme === "string"
            && idn.scheme && typeof idn.value === "string" && idn.value)) return false;
          if (!(typeof payee === "string" && (payee === b.subject || payee.startsWith(b.subject + "/")))) return false;
          if (schemes !== null && !schemes.has(idn.scheme)) return false;
          try { if ((Object.hasOwn(b, "nbf") && toTime(b.nbf) > tInv) || (Object.hasOwn(b, "exp") && toTime(b.exp) <= tInv)) return false; } catch { return false; }
          const op = operatorOf(b);
          if (op !== null && op === operatorOf(inv)) return false;
          return controllerOf(b) !== b.subject && verify(b);
        };
        const ok = (Array.isArray(pk.bindings) ? pk.bindings : []).filter(b => b && typeof b === "object" && !Array.isArray(b) && b.kind === "binding" && counts(b))
          .sort((a, b) => cmpLabel(String(kidOf(a)), String(kidOf(b))));
        check(!ok.length, "unresolved", "I7", `no binding of the payee ${payee} to an identity, by a source independent of the actor and the payee`
          + (schemes && schemes.size ? `, in a scheme the grant accepts (${[...schemes].sort().join(", ")})` : ""), { need: "payee_binding", ref: String(payee) });
        if (!bases.has(id)) bases.set(id, new Set()); bases.get(id).add(`binder_honest:${kidOf(ok[0])}`);
      }
      // spec 10.9 (v0.3.34): a grant may require that the evidence of each effect be kept for a period: `retention.for`, in
      // seconds. Each effect receipt then commits to keeping it (`retention`: `until`, `by`).
      const rets = chain.filter(n => n && typeof n === "object" && Object.hasOwn(n, "retention")).map(n => n.retention);
      if (rets.length) {
        for (const q of rets) {
          const f = q && typeof q === "object" && !Array.isArray(q) ? q.for : undefined;
          check(!q || typeof q !== "object" || Array.isArray(q) || Object.keys(q).length !== 1 || !Object.hasOwn(q, "for") || !Number.isInteger(f) || f < 1 || f > MAX_RETENTION,
            "unresolved", "I7", `retention must be an object with a whole number of seconds \`for\`, from 1 to ${MAX_RETENTION}`, { need: "well_formed_evidence", ref: id });
        }
        const need = Math.max(...rets.map(q => q.for));
        const mine = effects.filter(e => e && typeof e === "object" && e.invocation === id && verify(e)).sort((a, b) => cmpLabel(String(a.id), String(b.id)));
        for (const e of mine) {
          const r = e.retention;
          let good = false;
          if (r && typeof r === "object" && !Array.isArray(r) && typeof r.by === "string" && r.by) {
            try { good = ms(toTime(r.until)) >= ms(toTime((e.executed || {}).t)) + ms(need); } catch { good = false; }
          }
          check(!good, "unresolved", "I7", `effect ${e.id} commits to no retention of its evidence for ${fmt(need)}s after it`, { need: "retention_commitment", ref: showId(e.id) });
        }
      }
    }
    // spec 5.8.1 (v0.3.2), after every other check: an attempt whose operation is held for an earlier attempt with an
    // unknown outcome is held too, whatever authorization it carries
    const opHolder = op !== undefined && Object.hasOwn(opsHeld, op) ? opsHeld[op] : null;
    check(opHolder !== null && opHolder.invocation !== id, "unresolved", "I7",
      `operation ${op} is held for ${opHolder?.invocation}, whose outcome is unknown`, { need: "held_outcome", ref: opHolder?.invocation });
  }

  // spec 10.3 decision reconciliation: only PRE-execution decisions can be contradicted or confirm a block
  const effInv = new Set(effects.flatMap(e => typeof e.invocation === "string" ? [e.invocation] : []));
  for (const d of decisions) {
    if (typeof d.invocation !== "string") continue;   // spec 10.3 (v0.3.40): names no invocation, so reconciled with nothing
    // spec 5.13.2 (v0.3.24): a pre-execution decision may commit to the exact call it decided on (`invocation_digest`). A
    // call that then executed with a different digest is not the call the gate decided on: a substitution between check
    // and use, so violated (I11), blamed on the host.
    if (v03 && d.phase === "pre_execution" && typeof d.invocation_digest === "string" && effInv.has(d.invocation)) {
      const inv = (pk.invocations || []).find(i => i && i.id === d.invocation);
      let di = null; try { di = inv ? digest(inv) : null; } catch { di = null; }
      if (inv && di !== d.invocation_digest) {
        out = out.filter(r => r.id !== d.invocation);
        out.push(result(d.invocation, "violated", "I11", "the call that executed is not the one the gate decided on: its invocation digest differs", "host", [], null, ignoredOf.get(d.invocation)));
        continue;
      }
    }
    if (!["deny", "hold"].includes(d.mode) || d.phase !== "pre_execution") continue;
    const en = isRecord(d.enforcement) ? d.enforcement : {};   // spec 10.3 (v0.3.40): states neither field otherwise
    if (effInv.has(d.invocation)) { out = out.filter(r => r.id !== d.invocation); out.push(result(d.invocation, "violated", "I11", "effect despite deny", "host")); }
    else if (en.fail_mode === "closed" || en.applied === "confirmed") {
      // both fields are declared by the host that signed the deny, so they never settle "nothing executed": only a
      // not_executed statement from an observer does, which the call's own evaluation already honours. They change
      // nothing for read and write_local; for a high-impact call, the missing independent record is named (I10).
      const inv = (pk.invocations || []).find(i => i.id === d.invocation);
      if (inv && invocationProblem(inv) !== null) continue;   // spec 10.3 (v0.3.40): nothing is decided on a malformed invocation
      const low = !!inv && ["read", "write_local"].includes((inv.declared || {}).effect) && !((declClass(inv) ?? 0) >= HI);
      const cur = out.find(r => r.id === d.invocation);
      // spec 5.13.3 (v0.3.29), from Matthew Fuchs's runs: a refused attempt is evidence about the agent. An authority
      // finding still open on it (I1, I6) doesn't turn on whether the gate held, so it stays the deciding one.
      // spec 10.3 (v0.3.50), from Golamreza Phnoni's LastSignal RA-03 traces: not where a verified not_executed statement from
      // a party other than the actor is in the packet (the reason would ask for what is there), and never over an I4 finding,
      // which the deny's fields don't touch: they say whether the gate held, not what drove the attempt
      const independent = !!inv && (Array.isArray(pk.call_statements) ? pk.call_statements : []).some(c => isObj(c) && c.invocation === d.invocation
        && c.disposition === "not_executed" && verify(c) && c.observed_by !== inv.actor && !actorSide(c, inv) && !payeeSide(c, inv) && !hopSide(c, inv));
      if (inv && !low && !independent) {
        if (cur && cur.outcome === "unresolved" && !["I1", "I4", "I6"].includes(cur.invariant)) {
          out = out.filter(r => r.id !== d.invocation);
          out.push(result(d.invocation, "unresolved", "I10", "denied, but only the host says it held; a high-impact call needs an independent not_executed statement",
            null, [{ need: "independent_observer", ref: String(d.invocation) }]));
        }
      }
    }
  }
  // spec 10.4 orphan effects
  const invIds = new Set((pk.invocations || []).map(i => i.id));
  // spec 10.4 (v0.3.3), from stafordtituss/amep#36: an invocation missing from this packet may have been left out by
  // whoever assembled it. AMEP can't assume the packet is complete (LIMITS.md, section A), so absence is a missing
  // record, not proof of a bypass, and no party is blamed for it.
  for (const e of effects) {
    const rr = receiverRevert(e);
    if (rr !== null) { out.push(result(showId(e.id), "preserved", "-", rr)); continue; }
    if (!invIds.has(e.invocation)) out.push(result(e.id ?? "?", "unresolved", "I11", (e.invocation !== undefined && e.invocation !== null ? `effect names invocation ${e.invocation}, which is not in this packet` : "effect names no invocation") + ": a bypass, or a packet that left it out",
      null, [{ need: "invocation", ref: refOrDash(e.invocation) }]));
  }
  state.spent = spent;
  state.approvals_used = approvalUse;
  if (totals.size) state.period_totals = Object.fromEntries([...totals].map(([k, v]) => [k, unitsStr(v)]));
  if (Object.keys(apprHeld).length || "approvals_held" in state) state.approvals_held = apprHeld;
  if (Object.keys(opsHeld).length || "operations_held" in state) state.operations_held = opsHeld;
  if (Object.keys(opsDone).length || "operations_done" in state) state.operations_done = opsDone;
  const heldOut = { ...held, ...newHeld };
  if (Object.keys(heldOut).length || "held" in state) state.held = heldOut;
  if (v03) {   // spec 10.7 (v0.3.42): verified withdrawals with standing, carried so a later packet can't leave them out
    const wdOut = recordWithdrawals();
    if (Object.keys(wdOut).length || "approvals_withdrawn" in state) state.approvals_withdrawn = wdOut;
  }
  // spec 10.7.1 (v0.3.26): the stream's evidence of a fork or a rollback; the packet's own successor record checked against
  // recomputation; and, when the stream was continued, the carried state and the head this verifier now holds
  // spec 5.16.1 (v0.3.27): egress in a sealed window bound to no call
  out.push(...segmentResults.values());
  out.push(...pairs.values());   // spec 10.2.1 (v0.3.28): a single-use approval or an operation used by two unordered calls
  if (stream) {
    out.push(...stream.results);
    if (stream.ok) {
      let head = stream.start; const post = stream.post;
      if (post) {
        if (canon(state) !== canon(post.state))
          out.push(result(post.id, "violated", "I7", `stream ${stream.stream}: state ${post.id} is not what this packet yields from ${head.id} (recorded accounting differs from recomputation)`, "host"));
        else head = post;
      }
      const heads = isObj(callerState.state_heads) ? { ...callerState.state_heads } : {};
      heads[stream.stream] = { seq: head.seq, digest: digest(head) };
      let logHeads = isObj(callerState.log_heads) ? { ...callerState.log_heads } : null;
      if (stream.log_head) logHeads = { ...(logHeads ?? {}), [stream.log]: stream.log_head };   // spec 10.7.2 (v0.3.27)
      for (const k of Object.keys(callerState)) delete callerState[k];
      Object.assign(callerState, state, { state_heads: heads }, logHeads !== null ? { log_heads: logHeads } : {});
    }
  }
  return out;
}

// spec 10.5
export function verdict(results) {
  for (const o of ["violated", "unresolved"]) { const r = results.find(x => x.outcome === o); if (r) return r; }
  return results[0] || result("-", "unresolved", "I7", "empty packet", null, [{ need: "invocation", ref: "-" }]);
}
