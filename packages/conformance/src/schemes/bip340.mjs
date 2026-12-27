// BIP-340 (Schnorr signatures over secp256k1), VERIFICATION ONLY, in plain JavaScript: Node's built-in SHA-256 and
// BigInt, nothing else. Written from the BIP's text (github.com/bitcoin/bips, bip-0340.mediawiki, "Verification"),
// step for step, with the BIP's names. A matching Python version, tools/schemes/bip340.py, is cross-checked against this
// one on every CI run (tools/scheme_check.py).
//
// Not constant-time, and it doesn't need to be: verification takes only public inputs (a public key, a message and a
// signature), so there is no secret whose timing could leak. Never reuse this arithmetic to sign.
//
// The scheme is accepted only after it passes the BIP's own test vectors (see registry.mjs and vectors/bip340/).
import { createHash } from "node:crypto";

// secp256k1: y^2 = x^3 + 7 over F_p, base point G of prime order n
export const p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
export const n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const G = [0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n];

const mod = (a, m = p) => { const r = a % m; return r >= 0n ? r : r + m; };
function powMod(b, e, m = p) {
  let r = 1n; b = mod(b, m);
  while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; }
  return r;
}
const inv = a => powMod(a, p - 2n);  // p is prime (Fermat)

// Points in Jacobian coordinates [X, Y, Z] (x = X/Z^2, y = Y/Z^3); Z = 0 is the point at infinity.
const INF = [1n, 1n, 0n];
function dbl([X, Y, Z]) {
  if (Z === 0n || Y === 0n) return INF;
  const S = mod(4n * X * Y * Y), M = mod(3n * X * X);  // a = 0 on secp256k1
  const X3 = mod(M * M - 2n * S);
  return [X3, mod(M * (S - X3) - 8n * Y * Y * Y * Y), mod(2n * Y * Z)];
}
function add(P1, P2) {
  if (P1[2] === 0n) return P2;
  if (P2[2] === 0n) return P1;
  const [X1, Y1, Z1] = P1, [X2, Y2, Z2] = P2;
  const Z1Z1 = mod(Z1 * Z1), Z2Z2 = mod(Z2 * Z2);
  const U1 = mod(X1 * Z2Z2), U2 = mod(X2 * Z1Z1), S1 = mod(Y1 * Z2 * Z2Z2), S2 = mod(Y2 * Z1 * Z1Z1);
  if (U1 === U2) return S1 === S2 ? dbl(P1) : INF;
  const H = mod(U2 - U1), R = mod(S2 - S1), HH = mod(H * H), HHH = mod(H * HH), V = mod(U1 * HH);
  const X3 = mod(R * R - HHH - 2n * V);
  return [X3, mod(R * (V - X3) - S1 * HHH), mod(H * Z1 * Z2)];
}
function mul(P, k) {
  let R = INF;
  for (let i = BigInt(k.toString(2).length - 1); i >= 0n; i--) { R = dbl(R); if ((k >> i) & 1n) R = add(R, P); }
  return R;
}
function affine([X, Y, Z]) {
  if (Z === 0n) return null;
  const zi = inv(Z), zi2 = mod(zi * zi);
  return [mod(X * zi2), mod(Y * zi2 * zi)];
}

const intOf = b => BigInt(`0x${Buffer.from(b).toString("hex") || "0"}`);
const bytes32 = x => Buffer.from(x.toString(16).padStart(64, "0"), "hex");
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts.map(x => Buffer.from(x)))).digest();
/** hash_name(x) = SHA256(SHA256(name) || SHA256(name) || x) */
export function taggedHash(name, ...parts) { const t = sha256(Buffer.from(name, "utf8")); return sha256(t, t, ...parts); }

/** lift_x(x): the point with x-coordinate x and an even y, or null (x >= p, or x^3 + 7 not a square mod p). */
export function liftX(x) {
  if (x >= p) return null;
  const c = mod(x * x * x + 7n);
  const y = powMod(c, (p + 1n) / 4n);
  if (mod(y * y) !== c) return null;
  return [x, (y & 1n) === 0n ? y : p - y];
}

/**
 * BIP-340 Verify(pk, m, sig): pk is 32 bytes (an x-only public key), m is a message of any length, sig is 64 bytes.
 * Returns true or false; never throws on well-typed byte input of the wrong length or value (it returns false).
 */
export function verify(pk, m, sig) {
  pk = Buffer.from(pk); m = Buffer.from(m); sig = Buffer.from(sig);
  if (pk.length !== 32 || sig.length !== 64) return false;
  const P = liftX(intOf(pk));  // fail if lift_x(int(pk)) fails
  if (!P) return false;
  const r = intOf(sig.subarray(0, 32));
  if (r >= p) return false;
  const s = intOf(sig.subarray(32, 64));
  if (s >= n) return false;
  const e = mod(intOf(taggedHash("BIP0340/challenge", sig.subarray(0, 32), bytes32(P[0]), m)), n);
  // R = s*G - e*P
  const R = affine(add(mul([...G, 1n], s), mul([P[0], mod(-P[1]), 1n], e)));
  if (!R) return false;                 // fail if is_infinite(R)
  if ((R[1] & 1n) !== 0n) return false; // fail if not has_even_y(R)
  return R[0] === r;                    // fail if x(R) != r
}

/**
 * A Nostr event (NIP-01): its id is SHA-256 over the UTF-8 JSON array [0, pubkey, created_at, kind, tags, content],
 * no whitespace; the signature is BIP-340 over the 32-byte id, by `pubkey`. Returns { ok, id_ok, sig_ok, id, why? }.
 */
export function nostrEventId(ev) {
  return createHash("sha256").update(JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content]), "utf8").digest("hex");
}
const HEX = (s, len) => typeof s === "string" && s.length === len && /^[0-9a-f]+$/.test(s);
export function verifyNostrEvent(ev) {
  if (!ev || typeof ev !== "object" || !HEX(ev.pubkey, 64) || !HEX(ev.id, 64) || !HEX(ev.sig, 128) || !Number.isSafeInteger(ev.created_at)
    || !Number.isSafeInteger(ev.kind) || !Array.isArray(ev.tags) || !ev.tags.every(t => Array.isArray(t) && t.every(x => typeof x === "string"))
    || typeof ev.content !== "string")
    return { ok: false, id_ok: false, sig_ok: false, why: "not a well-formed NIP-01 event (lowercase hex id, pubkey and sig; integer created_at and kind; string tags and content)" };
  const id = nostrEventId(ev);
  if (id !== ev.id) return { ok: false, id_ok: false, sig_ok: false, id, why: "the event id is not the SHA-256 of its NIP-01 serialization" };
  const sigOk = verify(Buffer.from(ev.pubkey, "hex"), Buffer.from(ev.id, "hex"), Buffer.from(ev.sig, "hex"));
  return { ok: sigOk, id_ok: true, sig_ok: sigOk, id, ...(sigOk ? {} : { why: "the BIP-340 signature over the event id doesn't verify for the event's pubkey" }) };
}
