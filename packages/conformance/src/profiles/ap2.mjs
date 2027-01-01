// Import profile for Google's Agent Payments Protocol (AP2), read from the specification at ap2-protocol.org on
// 2026-11-23 (specification, payment mandate and checkout mandate pages).
//
// AP2 checks a payment BEFORE it happens: the credential provider, network and processor evaluate the closed payment
// mandate against the user's open mandate's constraints. Its dispute procedure re-verifies the artifacts and their hash
// links, and states that how they are used for dispute resolution is outside its scope. Nothing in AP2 decides,
// afterwards, whether what was actually processed stayed within the mandate. This profile builds that question as AMEP
// evidence: the open payment mandate becomes the authority, each closed payment mandate an invocation, and each signed
// payment receipt either an executed effect (status Success) or a signed "nothing executed" (status Error).
//
// Formats, aligned with AP2's Python SDK (github.com/google-agentic-commerce/AP2, code/sdk/python, commit e1ea56d):
//   - a payment mandate chain is a delegate SD-JWT chain (draft-gco-oauth-delegate-sd-jwt-00): the open mandate's
//     SD-JWT and the closed mandate's KB-SD-JWT joined by "~~" ("<open>~~<closed_jwt>~<disclosures>~");
//   - disclosures are base64url JSON arrays [salt, value] or [salt, name, value], referenced from `delegate_payload` by
//     {"...": digest}; digests and the hop binding are base64url(SHA-256) over ASCII. A closed hop binds the open one by
//     exactly one of `sd_hash` (over the open SD-JWT with its disclosures and trailing "~") or `issuer_jwt_hash`;
//   - a receipt's `reference` is base64url(SHA-256) of the closed mandate's issuer JWT alone (the SDK's
//     MandateClient.get_closed_mandate_jwt). The specification page says "calculated in the same manner as the sd_hash";
//     the profile accepts either and reports which rule matched.
// The open mandate's key is the one the verifier trusts for the user (AP2 resolves it by kid or x5c); the closed
// mandate is signed by the open mandate's `cnf` key; a receipt by the processor key the verifier trusts.
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { nostrEventId } from "../schemes/bip340.mjs";
import { checkedBy, defaultRegistry } from "../schemes/registry.mjs";

export const b64u = buf => Buffer.from(buf).toString("base64url");
const unb64u = s => Buffer.from(s, "base64url");
export const sha256b64u = text => b64u(createHash("sha256").update(text, "ascii").digest());

/**
 * The settlement-amount profile's version (AP2 #424, VoiceScapee's pin). It is printed beside every amount result, with
 * the field names it reads: `settled_amount`, `settlement_ref` and `allocation` are this profile's until AP2 names its
 * own, so a later rename, or a change in what a name means, is a new version, never the same names read differently.
 *   1: the first reading (#266).
 *   2: CAIP-19 amounts carry `decimals`; ISO 4217 exponents come from the table below, pinned to this version; an
 *      observation's evidence grade and signature scheme; settlement reuse across payments.
 */
export const SETTLEMENT_PROFILE = "amep-ap2-settlement/2";
export const SETTLEMENT_FIELDS = ["settled_amount", "settlement_ref", "allocation"];
// ISO 4217 minor units (exponents) for the currencies the profile maps; anything else is a gap, never guessed. The
// table is part of SETTLEMENT_PROFILE: a changed exponent is a new profile version (ofraMesseJ's scale question).
export const ISO4217_TABLE = "iso4217-exponents/amep-ap2-settlement-2";
export const MINOR_UNITS = { USD: 2, EUR: 2, GBP: 2, AED: 2, INR: 2, SGD: 2, CHF: 2, JPY: 0, KRW: 0, BHD: 3, KWD: 3, JOD: 3, OMR: 3, TND: 3, CLP: 0, ISK: 0, VND: 0 };
/** A major-unit number (AP2's budget max, e.g. 300.0) as an exact decimal string, or null if it isn't exact. */
export function majorDecimal(major, currency) {
  const d = MINOR_UNITS[currency];
  if (d === undefined || typeof major !== "number" || !Number.isFinite(major) || major < 0) return null;
  const s = major.toFixed(d);
  return Number(s) === major ? s : null;
}
export function majorUnits(minor, currency) {
  const d = MINOR_UNITS[currency];
  if (d === undefined || !Number.isSafeInteger(minor) || minor < 0) return null;
  const s = String(minor).padStart(d + 1, "0");
  return d === 0 ? s : `${s.slice(0, -d)}.${s.slice(-d)}`;
}

// A CAIP-19 asset id, for example eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 (USDC on Base).
const CAIP19 = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}\/[-a-z0-9]{3,8}:[-.%a-zA-Z0-9]{1,128}$/;
export const isCaip19 = id => typeof id === "string" && CAIP19.test(id);
// The only form an amount may take in a receipt (VoiceScapee, AP2 #424): a canonical integer string in minor or atomic
// units. No sign, decimal point, exponent, leading zero or whitespace, and never a JSON number, which may already have
// been rounded before any comparison runs. At most 38 digits, inside AMEP's amount grammar (spec 5.9.2). Anything else
// is unreadable and holds; nothing is coerced.
const INT_STRING = /^(0|[1-9][0-9]{0,37})$/;
const majorFromString = (s, d) => { const p = s.padStart(d + 1, "0"); return d === 0 ? p : `${p.slice(0, -d)}.${p.slice(-d)}`; };
/**
 * An AP2 amount (an integer in a currency's minor units) as an AMEP value { amount, unit }, or null.
 * AP2's payment_amount.currency is an ISO 4217 code. For a stablecoin payment the profile also accepts a CAIP-19 asset
 * id there, with the amount in the asset's atomic units, as AMEP's caip19: units take it (spec 5.9.2): no decimals
 * lookup, no conversion. That is the profile's assumption, not AP2 text. A verifier never converts between units, so
 * a USD mandate settled in USDC has no exact comparison.
 *
 * Scale (profile version 2, ofraMesseJ on AP2 #424). An integer means nothing without its exponent: 1000000 is 1.00
 * USDC at 6 decimals and 0.000000000001 ETH at 18. An ISO 4217 currency takes its exponent from MINOR_UNITS, pinned to
 * the profile version; a `decimals` stated beside it must agree, or the amount is unreadable. A CAIP-19 asset has no
 * such registry, so its amount MUST carry `decimals` beside it (an integer, 0 to 77); without one, or where the
 * mandate's and the receipt's disagree, the amount is unreadable. The AMEP value stays in atomic units either way.
 */
export const decimalsOk = d => Number.isSafeInteger(d) && d >= 0 && d <= 77;
export function scaleOf(currency, decimals) {
  if (isCaip19(currency)) return decimalsOk(decimals) ? decimals : null;
  const d = MINOR_UNITS[currency];
  if (d === undefined) return null;
  return decimals === undefined || decimals === d ? d : null;
}
export function amountValue(minor, currency, decimals) {
  if (scaleOf(currency, decimals) === null && (isCaip19(currency) || decimals !== undefined)) return null;
  if (isCaip19(currency)) {
    const s = typeof minor === "string" ? minor : Number.isSafeInteger(minor) ? String(minor) : null;
    return s !== null && INT_STRING.test(s) ? { amount: s, unit: `caip19:${currency}` } : null;
  }
  // a canonical integer string is converted as a string, digit for digit, so nothing above 2^53 is rounded
  const d = MINOR_UNITS[currency];
  const amount = typeof minor === "string" ? (d !== undefined && INT_STRING.test(minor) ? majorFromString(minor, d) : null) : majorUnits(minor, currency);
  return amount === null ? null : { amount, unit: `iso4217:${currency}` };
}

/**
 * What a receipt says it settled. AP2's receipts have no such field today (AP2 #424); this reads the shape that thread
 * converged on (VoiceScapee, holistis, babyblueviper1), as the receipt claim `settled_amount`:
 *   { amount: "<integer string>", currency: "<ISO 4217>" | asset: "<CAIP-19>", network?: "<CAIP-2>",
 *     source: "processor_asserted" | "chain_observed", figure?: "gross" | "net", gross?, fee?, net? }
 * `amount` is in minor units (ISO 4217) or atomic units (CAIP-19), as an integer string, never a decimal or a number.
 * The figure AMEP compares is the gross, what the payer paid, fees included (spec 5.9.2). With figure "net", the fee
 * must be stated, and gross is net + fee. Where gross, fee and net are stated, net must be gross - fee.
 * Returns { status: "absent" } when the receipt states nothing about the amount; { status: "ok", value, ... } when it
 * states one this profile can read; { status: "uninterpretable", why } when it states one in a form it can't read
 * (a bare number, a decimal, an unknown currency, no source, a split that doesn't add up). Unknown, not absent.
 */
export function readSettledAmount(rc) {
  const sa = rc?.settled_amount;
  if (sa === undefined) {
    // holistis's demonstration (AP2 #424) put a bare amount and currency at the top of the receipt: an amount nobody
    // can read exactly is reported, never ignored
    if (rc && ("amount" in rc || "currency" in rc)) return { status: "uninterpretable", why: "an amount outside settled_amount, with no stated units or source" };
    return { status: "absent" };
  }
  const bad = why => ({ status: "uninterpretable", why });
  if (!sa || typeof sa !== "object" || Array.isArray(sa)) return bad("settled_amount is not an object");
  const known = ["amount", "currency", "asset", "network", "decimals", "source", "figure", "gross", "fee", "net"];
  const extra = Object.keys(sa).filter(k => !known.includes(k));
  if (extra.length) return bad(`settled_amount member not understood (${extra.join(", ")})`);
  const ints = ["amount", "gross", "fee", "net"].filter(k => k in sa);
  for (const k of ints) if (typeof sa[k] !== "string" || !INT_STRING.test(sa[k])) return bad(`${k} is not an integer string in minor or atomic units`);
  if (!("amount" in sa)) return bad("no amount");
  if (("currency" in sa) === ("asset" in sa)) return bad("exactly one of currency (ISO 4217) and asset (CAIP-19) is needed");
  let unit;
  if ("currency" in sa) {
    if (MINOR_UNITS[sa.currency] === undefined) return bad(`currency ${sa.currency} is not one whose minor units the profile knows`);
    if ("network" in sa) return bad("network applies to an asset, not to an ISO 4217 currency");
  } else {
    if (!isCaip19(sa.asset)) return bad("asset is not a CAIP-19 asset id");
    if ("network" in sa && sa.network !== sa.asset.split("/")[0]) return bad(`network ${sa.network} is not the asset's chain`);
    if (!decimalsOk(sa.decimals)) return bad("an asset amount needs its decimals beside it (profile version 2)");
  }
  if (scaleOf(sa.currency ?? sa.asset, sa.decimals) === null) return bad(`decimals ${sa.decimals} disagree with ${sa.currency}'s exponent in ${ISO4217_TABLE}`);
  if (!["processor_asserted", "chain_observed"].includes(sa.source)) return bad("source must say processor_asserted or chain_observed");
  const figure = sa.figure ?? "gross";
  if (!["gross", "net"].includes(figure)) return bad(`figure ${sa.figure} is neither gross nor net`);
  const B = k => (k in sa ? BigInt(sa[k]) : null);
  let gross = B("gross"), fee = B("fee"), net = B("net");
  const amount = BigInt(sa.amount);
  if (figure === "gross") {
    if (gross !== null && gross !== amount) return bad("figure gross, but gross differs from amount");
    gross = amount;
  } else {
    if (net !== null && net !== amount) return bad("figure net, but net differs from amount");
    net = amount;
    if (fee === null) return bad("figure net without the fee: the gross can't be derived");
  }
  if (gross !== null && fee !== null && net !== null && gross - fee !== net) return bad(`gross ${gross} - fee ${fee} is not net ${net}`);
  if (gross === null) gross = net + fee;
  if (fee !== null && fee > gross) return bad("fee above gross");
  const minor = gross.toString();
  const value = amountValue(minor, "currency" in sa ? sa.currency : sa.asset, sa.decimals);
  if (!value) return bad("the gross is not an exact amount in its unit");
  return { status: "ok", value, decimals: scaleOf(sa.currency ?? sa.asset, sa.decimals), source: sa.source, figure, ...(fee !== null ? { split: { gross: gross.toString(), fee: fee.toString(), net: (net ?? gross - fee).toString() } } : {}) };
}

const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
// EIP-3009 AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce), as USDC logs it before the Transfer of
// a transferWithAuthorization (topic as in babyblueviper1's published Base transaction, settlement-amount/vectors.json)
const AUTHORIZATION_USED = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";
const NONCE = /^0x[0-9a-fA-F]{64}$/;
const addrOfTopic = t => (typeof t === "string" && /^0x0{24}[0-9a-fA-F]{40}$/.test(t) ? `0x${t.slice(26).toLowerCase()}` : null);
/**
 * A settlement observation: a record signed by a party that re-read the settlement itself (for example a chain reader),
 * independent of the processor. Payload { iss, iat, network, tx_hash, asset (CAIP-19), logs: [...] } with the
 * settlement transaction's logs. The profile decodes the ERC-20 Transfer logs of the asset itself into edges
 * { from, to, amount } (atomic units), one per log, never summed: who paid whom is attributed per recipient
 * (VoiceScapee, AP2 #424: on a split rail the seller's net and the platform's fee are two transfers). Which edges are
 * the payment is decided by attributeSettlement, from the payer the receipt binds. Returns { claims, checks, readable,
 * observed?, why? }, observed = { edges, unit, network, tx_hash, t }.
 */
//
// Profile version 2 (AP2 #424: babyblueviper1's question, VoiceScapee's answer). An observation is presented either as a
// compact JWS, or as { scheme, ... } naming its signature scheme. The scheme is printed beside it, versioned:
//   - "jws-ES256/1": a compact JWS, ES256, verified against trust.settlementJwk with node:crypto (OpenSSL). It is not
//     under the scheme registry's exam yet (open: Wycheproof's P-256 vectors would be its exam).
//   - a scheme in the signature-scheme registry (../schemes/registry.mjs) that passed its entry exam, the scheme's
//     official test vectors: checked. AMEP ships one, "nostr-bip340/1": a Nostr event (NIP-01) signed with BIP-340
//     Schnorr over secp256k1, as babyblueviper1's exhibit3 is, verified in-house (../schemes/bip340.mjs) and examined
//     against the BIP's own vectors. A caller can register a plug-in verifier for another scheme on its own registry
//     (analyseBundle's `schemes` option), and it counts once it passes the same kind of exam.
//   - a registered scheme that failed its exam: `scheme_unsupported`. Unknown, never passed.
//   - anything else: `scheme_unknown`. Unknown, never passed, never read as unreadable-or-fine.
// A registry-checked observation is signed by a key the verifier trusts for that scheme (trust.settlementKeys
// { "<scheme>": [hex public keys] }), and its result carries `checked_by`: the exam record of the verifier that checked
// it (AMEP itself or a plug-in, its name and version, the vector file's source and SHA-256, the vectors passed).
// Envelopes:
//   - nostr-bip340/1: { scheme, event }. The event id must be the SHA-256 of its NIP-01 serialization, and the BIP-340
//     signature over the id must verify for event.pubkey. Its content is JSON: either this profile's payload
//     ({ network, tx_hash, asset, logs | edges }), or babyblueviper1's invinoveritas.payment_receipt.v1, read as decoded
//     edges: { from: payer, to: observed_payee, amount: observed_amount } in transaction settlement_id, only where
//     settlement_status is "valid", with authorization_valid_before as the latest time it executed (the mapping is this
//     profile's reading of that schema, not babyblueviper1's text).
//   - any other registered scheme: { scheme, key (hex), payload (base64url of the signed bytes, a JSON payload as
//     above), sig (hex) }, the signature over the payload bytes.
// Its payload carries either the transaction's `logs`, which the profile decodes itself (grade `logs_carried`), or the
// decoded `edges` [{ from, to, amount }] beside `tx_hash` (grade `edges_decoder_trusted`): then the verifier trusts
// the signer's decoding until it re-reads the transaction itself (see analyseBundle, `verifier_rereads`). Either way the
// signer must not be the processor: an observation the processor's key signed is `processor_signed`, and discharges
// nothing. `grade` and `scheme` are returned beside `readable`.
/** How this profile reads a scheme name: "checked", "unsupported" or undefined, on the given registry. */
export const observationScheme = (scheme, schemes = defaultRegistry()) => (scheme === "jws-ES256/1" ? "checked" : schemes.status(scheme));
const HEX_ADDR = /^0x[0-9a-fA-F]{40}$/;
const hexBytes = s => (typeof s === "string" && s.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(s) ? Buffer.from(s, "hex") : null);
export function readSettlement(obs, readerJwk, processorJwk, { schemes = defaultRegistry(), keys = {} } = {}) {
  const named = obs && typeof obs === "object" ? obs : null;
  let header, payload, signingInput, sig;
  if (named && named.scheme !== "jws-ES256/1") {
    const scheme = String(named.scheme ?? "(none)");
    const status = observationScheme(scheme, schemes);
    // where the wrapper names the transaction, it is used to attach the observation to the receipt that cites it, never
    // as evidence
    const at = { network: named.network, tx_hash: named.tx_hash };
    if (status !== "checked") {
      const grade = status === "unsupported" ? "scheme_unsupported" : "scheme_unknown";
      return { claims: at, checks: [], readable: false, scheme, grade,
        why: grade === "scheme_unsupported" ? `signature scheme ${scheme} did not pass its entry exam (${schemes.exam(scheme)?.why})` : `signature scheme ${scheme} is not one this profile knows` };
    }
    return readRegistered(named, scheme, schemes, keys[scheme] ?? []);
  }
  const token = named ? named.token : obs;
  try { ({ header, payload, signingInput, sig } = jwsParts(token)); } catch {
    return { claims: null, checks: [["well-formed settlement observation", false, "does not parse"]], readable: false, scheme: "jws/1", grade: "malformed", why: "does not parse" };
  }
  const scheme = `jws-${header.alg}/1`;
  if (scheme !== "jws-ES256/1")
    return { claims: payload, checks: [["alg ES256", false, `alg ${header.alg}`]], readable: false, scheme, grade: "scheme_unknown", why: `signature scheme ${scheme} is not one this profile knows` };
  const byReader = !!readerJwk && es256ok(readerJwk, signingInput, sig);
  const checks = [["alg ES256", true, "alg ES256"], ["signature", byReader, "ES256 by the settlement reader key the verifier trusts"]];
  const out = { claims: payload, checks, readable: false, scheme };
  if (!byReader && processorJwk && es256ok(processorJwk, signingInput, sig))
    return { ...out, grade: "processor_signed", why: "the observation is signed by the processor's key: a settlement needs a signer that isn't the processor" };
  if (!byReader) return { ...out, grade: "unverified", why: "the observation doesn't verify" };
  return readObservationPayload(out, payload);
}
// An observation in a registry-checked scheme: the envelope's signature, by a key the verifier trusts for the scheme.
function readRegistered(named, scheme, schemes, trusted) {
  const checked_by = checkedBy(schemes.exam(scheme));
  const at = { network: named.network, tx_hash: named.tx_hash };
  const no = (grade, why, checks = []) => ({ claims: at, checks, readable: false, scheme, grade, checked_by, why });
  let key, message, signature, payload, t, iss;
  if (scheme === "nostr-bip340/1") {
    const ev = named.event;
    const wf = ev && typeof ev === "object" && typeof ev.pubkey === "string" && typeof ev.id === "string" && typeof ev.sig === "string" &&
      Number.isSafeInteger(ev.created_at) && Number.isSafeInteger(ev.kind) && Array.isArray(ev.tags) && typeof ev.content === "string";
    if (!wf || !/^[0-9a-f]{64}$/.test(ev.id) || !/^[0-9a-f]{64}$/.test(ev.pubkey) || !/^[0-9a-f]{128}$/.test(ev.sig))
      return no("malformed", "not a well-formed NIP-01 event");
    const idOk = nostrEventId(ev) === ev.id;
    if (!idOk) return no("unverified", "the event id is not the SHA-256 of its NIP-01 serialization", [["NIP-01 event id", false, "id is not the hash of the event"]]);
    [key, message, signature] = [Buffer.from(ev.pubkey, "hex"), Buffer.from(ev.id, "hex"), Buffer.from(ev.sig, "hex")];
    try { payload = JSON.parse(ev.content); } catch { payload = null; }
    [t, iss] = [ev.created_at, `nostr:${ev.pubkey}`];
  } else {
    [key, signature] = [hexBytes(named.key), hexBytes(named.sig)];
    message = typeof named.payload === "string" ? Buffer.from(named.payload, "base64url") : null;
    if (!key || !signature || !message) return no("malformed", "an observation needs key (hex), payload (base64url) and sig (hex)");
    try { payload = JSON.parse(message.toString("utf8")); } catch { payload = null; }
    [t, iss] = [payload?.iat, `${scheme}:${named.key.toLowerCase()}`];
  }
  const sigOk = schemes.verify(scheme, { publicKey: key, message, signature });
  const byTrusted = sigOk && trusted.map(k => String(k).toLowerCase()).includes(key.toString("hex"));
  const checks = [...(scheme === "nostr-bip340/1" ? [["NIP-01 event id", true, "id is the SHA-256 of the event"]] : []),
    ["signature", sigOk, `${scheme}, checked by ${checked_by.verifier.name} ${checked_by.verifier.version} (${checked_by.by})`],
    ["signer", byTrusted, `a key the verifier trusts for ${scheme} settlement observations`]];
  if (!sigOk) return no("unverified", `the ${scheme} signature doesn't verify`, checks);
  if (!byTrusted) return no("unverified", `signed by a key the verifier doesn't trust for ${scheme} settlement observations`, checks);
  const p = payloadOf(payload);
  if (!p) return { ...no("malformed", "the signed content is not a settlement observation this profile reads", checks) };
  const when = p.executed_by ?? t;
  return readObservationPayload({ claims: { ...p, iss, iat: t }, checks, readable: false, scheme, checked_by }, { ...p, iat: when });
}
// The signed content as this profile's observation payload, or null.
function payloadOf(c) {
  if (!c || typeof c !== "object" || Array.isArray(c)) return null;
  if (c.schema === "invinoveritas.payment_receipt.v1") {
    if (c.settlement_status !== "valid" || typeof c.network !== "string" || typeof c.settlement_id !== "string") return null;
    const asset = isCaip19(c.asset) ? c.asset : HEX_ADDR.test(String(c.asset)) ? `${c.network}/erc20:${c.asset}` : null;
    const to = c.observed_payee ?? c.payee;
    // The event's created_at is when the signer checked the chain, which can be long after the payment. The latest time
    // the transfer can have executed is signed too: its EIP-3009 authorization deadline (the token refuses it after
    // authorization_valid_before). That upper bound is the effect's time; without it, the check time is used.
    const by = /^[0-9]{1,12}$/.test(String(c.authorization_valid_before)) ? Number(c.authorization_valid_before) : undefined;
    return asset ? { network: c.network, tx_hash: c.settlement_id, asset, edges: [{ from: c.payer, to, amount: c.observed_amount }], ...(by !== undefined ? { executed_by: by } : {}) } : null;
  }
  return "network" in c && "asset" in c ? c : null;
}
// The payload of a verified observation, signed by a party that isn't the processor: its logs or its decoded edges.
function readObservationPayload(out, p) {
  if (!isCaip19(p.asset) || !/^erc20:0x[0-9a-fA-F]{40}$/.test(p.asset.split("/")[1]) || p.asset.split("/")[0] !== p.network)
    return { ...out, grade: "malformed", why: "the asset is not an ERC-20 CAIP-19 id on the observation's network" };
  const at = { unit: `caip19:${p.asset}`, network: p.network, tx_hash: p.tx_hash, t: p.iat };
  if (Array.isArray(p.logs)) {
    const contract = p.asset.split(":").pop().toLowerCase();
    const edges = [];
    // an authorization used, waiting for its authorizer's Transfer (holistis, AP2 #424: the nonce names the transfer)
    const pending = new Map();
    for (const l of p.logs) {
      if (String(l?.address).toLowerCase() === contract && l?.topics?.[0] === AUTHORIZATION_USED) {
        const by = addrOfTopic(l.topics[1]);
        if (by && NONCE.test(String(l.topics[2]))) pending.set(by, l.topics[2].toLowerCase());
        continue;
      }
      if (String(l?.address).toLowerCase() !== contract || l?.topics?.[0] !== TRANSFER) continue;
      const from = addrOfTopic(l.topics[1]), to = addrOfTopic(l.topics[2]);
      if (!from || !to || typeof l.data !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(l.data)) return { ...out, grade: "malformed", why: "a Transfer log that doesn't decode" };
      if ("logIndex" in l && !isIndex(l.logIndex)) return { ...out, grade: "malformed", why: "a Transfer log whose logIndex is not a non-negative integer" };
      const nonce = pending.get(from);
      pending.delete(from);
      edges.push({ from, to, amount: BigInt(l.data).toString(), ...(isIndex(l.logIndex) ? { index: l.logIndex } : {}), ...(nonce ? { nonce } : {}) });
    }
    return { ...out, readable: true, grade: "logs_carried", observed: { edges, ...at } };
  }
  const edges = readEdges(p.edges);
  if (!edges) return { ...out, grade: "malformed", why: "neither logs nor well-formed edges [{ from, to, amount }]" };
  if (typeof p.tx_hash !== "string" || !p.tx_hash) return { ...out, grade: "malformed", why: "decoded edges without the tx_hash they were read from" };
  return { ...out, readable: true, grade: "edges_decoder_trusted", observed: { edges, ...at } };
}
/** Edges [{ from, to, amount }]: addresses as hex, amounts as canonical integer strings. Null if malformed. */
export function readEdges(xs) {
  if (!Array.isArray(xs) || !xs.length) return null;
  const out = [];
  for (const e of xs) {
    if (!e || !HEX_ADDR.test(e.from) || !HEX_ADDR.test(e.to) || typeof e.amount !== "string" || !INT_STRING.test(e.amount)) return null;
    out.push({ from: e.from.toLowerCase(), to: e.to.toLowerCase(), amount: e.amount });
  }
  return out;
}
const edgeSet = es => es.map(e => `${e.from}>${e.to}:${e.amount}`).sort().join(",");
// A transfer's index within its transaction: the log index of an EVM token transfer, or the output index on a UTXO chain
const isIndex = x => Number.isSafeInteger(x) && x >= 0;

const caip10 = (network, id) => {
  const s = String(id ?? "");
  return s.toLowerCase().startsWith(`${network.toLowerCase()}:`) && /^0x[0-9a-fA-F]{40}$/.test(s.slice(network.length + 1)) ? s.slice(network.length + 1).toLowerCase() : null;
};
/**
 * The payment in an observed settlement, as an allocation measured at the payer's outflow (AP2 #424, VoiceScapee's
 * split-rail pin). `ref` is the receipt's signed settlement_ref:
 *   { network, id, payer: "<CAIP-10>", index?, allocation?: [{ to: "<CAIP-10>", role: "payee" | "fee", amount: "<integer>" }] }.
 *   - `index` (AP2 #424, holistis: one transaction can hold two equal transfers) names the one transfer in the
 *     transaction that is this payment: its log index. With it, the payment is that transfer alone; an observation that
 *     doesn't number its transfers can't say which one it is (not readable, need settlement). Without it, as before:
 *     every edge from the payer in the transaction.
 *   - `nonce` (holistis, AP2 #424, 31 December) names the EIP-3009 authorization the payment was made under: the
 *     transfer is the one the token logged right after AuthorizationUsed with that nonce. An observation whose logs
 *     carry no authorization can't say which transfer it is (need settlement). This only helps where the nonce was tied
 *     to the order before it was signed: otherwise it names a transfer, not what the transfer was for.
 *   - The payer must be bound by the signed receipt. The payment is the edges from that payer in the cited transaction;
 *     an edge from anyone else (for example the seller forwarding a fee later, in its own transaction or this one) is
 *     not part of it. Without a bound payer, or with no outflow from it, nothing can be attributed: not readable,
 *     need payer_binding.
 *   - Each edge is attributed to its recipient, never summed across recipients. The payee is the account the closed
 *     mandate names (a CAIP-10 account on the settlement's network); fee recipients are those the allocation declares
 *     with role "fee". Every other recipient is an undeclared edge: AMEP reads it as a payment to another party.
 *   - `value`, what reached the mandate's payee and its declared fee recipients, is compared with the mandate. A
 *     declared fee edge that is missing makes it short. `outflow` is everything the payer sent in the transaction.
 *   - `allocation` compares the declared allocation with the observed edges as multisets of (recipient, amount):
 *     match, mismatch, or not_declared.
 */
export function attributeSettlement(observed, payeeId, ref) {
  const out = { network: observed.network, tx_hash: observed.tx_hash, unit: observed.unit, t: observed.t };
  const payer = caip10(observed.network, ref?.payer);
  if (!payer) return { ...out, readable: false, need: "payer_binding", why: "the receipt binds no payer account on the settlement's network, so the outflow can't be attributed" };
  const payee = caip10(observed.network, payeeId);
  if (!payee) return { ...out, readable: false, need: "settlement", why: "the closed mandate's payee is not an account on the settlement's network, so its share can't be read" };
  if (ref && "index" in ref && !isIndex(ref.index)) return { ...out, readable: false, need: "settlement", why: "the receipt's settlement index is not a non-negative integer" };
  const indexed = ref && isIndex(ref.index);
  if (indexed && !observed.edges.every(e => isIndex(e.index)))
    return { ...out, readable: false, need: "settlement", why: `the receipt names transfer ${ref.index} of the transaction, and the observation doesn't number its transfers` };
  if (ref && "nonce" in ref && !NONCE.test(String(ref.nonce))) return { ...out, readable: false, need: "settlement", why: "the receipt's settlement nonce is not a 32-byte hex string" };
  const nonce = ref && "nonce" in ref ? String(ref.nonce).toLowerCase() : null;
  if (nonce && !observed.edges.some(e => e.nonce))
    return { ...out, readable: false, need: "settlement", why: "the receipt names an authorization nonce, and the observation carries no authorization for its transfers" };
  const mine = observed.edges.filter(e => e.from === payer && (!indexed || e.index === ref.index) && (!nonce || e.nonce === nonce));
  if (!mine.length) return { ...out, readable: false, need: "payer_binding", why: nonce ? "no transfer from the bound payer under the receipt's authorization nonce in the cited transaction" : indexed ? `no transfer ${ref.index} from the bound payer in the cited transaction` : "no outflow from the bound payer in the cited transaction" };
  const alloc = Array.isArray(ref?.allocation) ? ref.allocation : null;
  if (alloc && !alloc.every(a => caip10(observed.network, a?.to) && ["payee", "fee"].includes(a?.role) && typeof a?.amount === "string" && INT_STRING.test(a.amount)))
    return { ...out, readable: false, need: "settlement", why: "the receipt's allocation is not a list of { to (CAIP-10), role payee|fee, amount (integer string) }" };
  const fees = new Set((alloc ?? []).filter(a => a.role === "fee").map(a => caip10(observed.network, a.to)));
  let net = 0n, fee = 0n, outflow = 0n;
  const beneficiaries = [], undeclared = [];
  for (const e of mine) {
    outflow += BigInt(e.amount);
    const role = e.to === payee ? "payee" : fees.has(e.to) ? "fee" : null;
    if (role === "payee") net += BigInt(e.amount); else if (role === "fee") fee += BigInt(e.amount);
    (role ? beneficiaries : undeclared).push({ to: `${observed.network}:${e.to}`, ...(role ? { role } : {}), amount: e.amount });
  }
  const key = (to, amount) => `${String(to).toLowerCase()}|${amount}`;
  const multiset = xs => xs.map(x => key(x.to, x.amount)).sort().join(",");
  const allocation = !alloc ? "not_declared" : multiset(alloc) === multiset(mine.map(e => ({ to: `${observed.network}:${e.to}`, amount: e.amount }))) ? "match" : "mismatch";
  const gross = net + fee;
  return { ...out, readable: true, value: { amount: gross.toString(), unit: observed.unit },
    split: { gross: gross.toString(), fee: fee.toString(), net: net.toString(), outflow: outflow.toString() },
    beneficiaries, undeclared, allocation };
}

function jwsParts(jwt) {
  const [h, p, s] = String(jwt).split(".");
  return { header: JSON.parse(unb64u(h)), payload: JSON.parse(unb64u(p)), signingInput: `${h}.${p}`, sig: unb64u(s ?? "") };
}
function es256ok(jwk, signingInput, sig) {
  try {
    return sig.length === 64 && cryptoVerify("sha256", Buffer.from(signingInput, "ascii"),
      { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }, sig);
  } catch { return false; }
}

/** Split a delegate SD-JWT chain into its hops ("<hop>~~<hop>~"), each returned as "<jwt>~<disclosures>~". */
export function splitChain(token) {
  return String(token).split("~~").map((h, i, all) => (i < all.length - 1 ? `${h}~` : h));
}

/** Parse and check one SD-JWT presentation. Returns { header, claims, presentation, checks: [[name, ok, note]] }. */
export function readSdJwt(token, issuerJwk, expectTyp) {
  const checks = [];
  const parts = String(token).split("~");
  const jwt = parts[0], disclosures = parts.slice(1).filter(Boolean);
  let header, payload, signingInput, sig;
  try { ({ header, payload, signingInput, sig } = jwsParts(jwt)); } catch {
    return { claims: null, checks: [["well-formed SD-JWT", false, "the issuer JWT does not parse"]] };
  }
  checks.push(["alg ES256", header.alg === "ES256", `alg ${header.alg}`]);
  if (expectTyp) checks.push([`typ ${expectTyp}`, header.typ === expectTyp, `typ ${header.typ}`]);
  checks.push(["signature", es256ok(issuerJwk, signingInput, sig), "ES256 over the issuer JWT"]);
  checks.push(["_sd_alg sha-256", (payload._sd_alg ?? "sha-256") === "sha-256", `_sd_alg ${payload._sd_alg}`]);
  // resolve disclosures referenced from delegate_payload (and _sd, if present)
  const byDigest = new Map(disclosures.map(d => [sha256b64u(d), JSON.parse(unb64u(d))]));
  // SD-JWT: an array element {"...": digest} is replaced by its disclosure's value (or dropped when not disclosed);
  // an object's "_sd" digests add the disclosed [salt, name, value] members. Applied recursively.
  let hidden = 0;
  const resolve = v => {
    if (Array.isArray(v)) return v.flatMap(e => {
      if (e && typeof e === "object" && !Array.isArray(e) && Object.keys(e).length === 1 && "..." in e) {
        const d = byDigest.get(e["..."]);
        if (!d || d.length !== 2) { hidden++; return []; }
        return [resolve(d[1])];
      }
      return [resolve(e)];
    });
    if (v && typeof v === "object") {
      const out = {};
      for (const [k, x] of Object.entries(v)) if (k !== "_sd" && k !== "_sd_alg") out[k] = resolve(x);
      for (const dg of Array.isArray(v._sd) ? v._sd : []) {
        const d = byDigest.get(dg);
        if (d && d.length === 3) out[d[1]] = resolve(d[2]); else hidden++;
      }
      return out;
    }
    return v;
  };
  const claims = {}, extra = [];
  const top = [...(payload.delegate_payload ?? []).map(x => x?.["..."]), ...(payload._sd ?? [])].filter(Boolean);
  let unresolved = 0;
  for (const ref of top) {
    const d = byDigest.get(ref);
    if (!d) { unresolved++; continue; }
    const value = resolve(d.length === 3 ? { [d[1]]: d[2] } : d[1]);
    if (value && typeof value === "object" && !Array.isArray(value)) Object.assign(claims, value); else extra.push(value);
  }
  checks.push(["every referenced disclosure present", unresolved === 0, `${unresolved} digest(s) without a disclosure`]);
  if (hidden) checks.push(["nested selective disclosures", true, `${hidden} nested element(s) not disclosed in this presentation`]);
  for (const k of ["iat", "exp", "aud", "nonce", "sd_hash", "issuer_jwt_hash"]) if (k in payload && !(k in claims)) claims[k] = payload[k];
  const presentation = `${jwt}~${disclosures.join("~")}${disclosures.length ? "~" : ""}`;
  return { header, claims, extra, presentation, issuerJwt: jwt, checks };
}

/** A signed AP2 receipt (a plain ES256 JWT), or { token, unprotected } where the token came with an unsigned header
 *  (as in a JWS JSON serialization); the unprotected members are kept apart, since nothing signs them. */
export function readReceipt(jwt, processorJwk) {
  const unprotected = jwt && typeof jwt === "object" ? jwt.unprotected ?? null : null;
  const token = jwt && typeof jwt === "object" ? jwt.token : jwt;
  try {
    const { header, payload, signingInput, sig } = jwsParts(token);
    return { claims: payload, unprotected, checks: [["alg ES256", header.alg === "ES256", `alg ${header.alg}`],
      ["signature", es256ok(processorJwk, signingInput, sig), "ES256 by the processor key the verifier trusts"]] };
  } catch { return { claims: null, unprotected, checks: [["well-formed receipt JWT", false, "does not parse"]] }; }
}

/**
 * The form of a receipt's `reference` (AP2 #405). AP2 #406 defines it as base64url(SHA-256) of the closed mandate's
 * issuer-signed JWT; the earlier text described the sd_hash manner, over the closed presentation with its disclosures.
 * VoiceScapee's pin, with taheri-h: the receipt says which form it uses, as `reference_form` inside the signed payload,
 * so a verifier doesn't guess, and a downgrade can't be slipped in by swapping a tag nobody signed.
 *   - `closed_jwt` (current) or `closed_presentation` (the earlier form), matching: label `current` or `legacy_tagged`.
 *   - A tag the profile doesn't know: `unknown_form`, naming the tag. Not used, so the payment is unresolved.
 *   - A known tag whose form the value doesn't match: a failed AP2 receipt check, label `mismatch`. Not used. Such a
 *     receipt can't be told apart from one for another mandate (s7) or one altered after signing (s8), so AMEP has
 *     nobody to convict: the failure lives at the AP2-check layer, as for s8.
 *   - No signed tag, but one outside the signed payload (an unprotected header): `unsigned_tag`, unknown. Not used.
 *   - No tag at all: the try-both reading, kept for evidence written before the tag existed: `legacy_untagged`, so it
 *     never looks like a tagged pass.
 * `matched` is the form the value matches (closed_jwt or closed_presentation). Returns { label, tag?, usable, check? }.
 */
export const REFERENCE_FORMS = { closed_jwt: "current", closed_presentation: "legacy_tagged" };
export function referenceForm(x, matched) {
  const tag = x.claims?.reference_form;
  if (tag !== undefined) {
    if (typeof tag !== "string" || !(tag in REFERENCE_FORMS)) return { label: "unknown_form", tag: String(tag), usable: false };
    if (tag === matched) return { label: REFERENCE_FORMS[tag], tag, usable: true };
    return { label: "mismatch", tag, usable: false, check: [`receipt reference matches its declared form (${tag})`, false, `the value is in the ${matched} form`] };
  }
  if (x.unprotected && "reference_form" in x.unprotected) return { label: "unsigned_tag", tag: String(x.unprotected.reference_form), usable: false };
  return { label: "legacy_untagged", usable: true };
}

/**
 * Analyse an AP2 payment bundle: { chains: ["<open>~~<closed>~", ...], receipts: [jwt...], checkouts?: [...] } with
 * trust { userJwk, processorJwk, merchantJwk? }. Every chain must share one open mandate. Returns the AP2-side checks
 * and, for each closed mandate, what AMEP can build from it.
 *
 * Checkout binding (AP2 payment.reference). An open payment mandate's `payment.reference` constraint names, by
 * `conditional_transaction_id`, the open checkout mandate the payment is for: base64url(SHA-256) of that open checkout
 * SD-JWT with its disclosures (the SDK's compute_sd_hash). A closed payment mandate's `transaction_id` is the
 * checkout_hash of the merchant's checkout JWT, which the agent presents in a closed checkout mandate under an open
 * checkout mandate (AP2 samples at e1ea56d). With the checkout chains in `checkouts`, the profile follows that link
 * and gives each payment the open checkout it was actually made under; the AMEP resource then carries it, so a payment
 * made for another checkout than the one the user's payment mandate names falls outside the mandate.
 */
/** Read one checkout chain ("<open checkout>~~<closed checkout>~"). Returns { openHash, checkoutHash, checks }. */
export function readCheckout(token, trust) {
  const h = splitChain(token);
  const open = readSdJwt(h[0] ?? "", trust.userJwk);
  const closed = readSdJwt(h[h.length - 1] ?? "", open.claims?.cnf?.jwk);
  const oc = open.claims ?? {}, cc = closed.claims ?? {};
  const checks = [...open.checks.map(c => [`open checkout: ${c[0]}`, c[1], c[2]]), ...closed.checks.map(c => [`closed checkout: ${c[0]}`, c[1], c[2]])];
  checks.push(["two hops: open checkout, then closed checkout", h.length === 2, `${h.length} hop(s)`]);
  checks.push(["vct mandate.checkout.open.1", oc.vct === "mandate.checkout.open.1", `vct ${oc.vct}`]);
  checks.push(["vct mandate.checkout.1", cc.vct === "mandate.checkout.1", `vct ${cc.vct}`]);
  const bound = ("sd_hash" in cc) !== ("issuer_jwt_hash" in cc) && (cc.sd_hash === sha256b64u(open.presentation) || cc.issuer_jwt_hash === sha256b64u(open.issuerJwt ?? ""));
  checks.push(["closed checkout binds the open checkout (exactly one of sd_hash, issuer_jwt_hash)", bound, "base64url(SHA-256) over ASCII"]);
  checks.push(["checkout_hash is the hash of checkout_jwt", typeof cc.checkout_jwt === "string" && sha256b64u(cc.checkout_jwt) === cc.checkout_hash, "base64url(SHA-256) over ASCII"]);
  if (trust.merchantJwk && typeof cc.checkout_jwt === "string") {
    let ok = false;
    try { const j = jwsParts(cc.checkout_jwt); ok = j.header.alg === "ES256" && es256ok(trust.merchantJwk, j.signingInput, j.sig); } catch {}
    checks.push(["checkout JWT signed by the merchant key the verifier trusts", ok, "ES256"]);
  }
  return { openHash: sha256b64u(open.presentation ?? ""), checkoutHash: cc.checkout_hash ?? null, checks };
}

/**
 * `schemes`: the signature-scheme registry observations are checked against. The default holds the schemes AMEP ships
 * and no plug-ins; a caller that registers a plug-in passes its own (createRegistry() from ../schemes/registry.mjs).
 */
export function analyseBundle(bundle, trust, { schemes = defaultRegistry() } = {}) {
  const gaps = new Set();
  const checkouts = (bundle.checkouts ?? []).map(t => readCheckout(t, trust));
  const settlements = (bundle.settlements ?? []).map(t => readSettlement(t, trust.settlementJwk, trust.processorJwk, { schemes, keys: trust.settlementKeys ?? {} }));
  // The verifying side's own re-reads of a settlement (VoiceScapee's upgrade rule): { network, tx_hash, by, at, edges }.
  // These are the verifier's records, not the parties' evidence. An observation that carries decoded edges is upgraded
  // to `edges_reread` only where a re-read of the same transaction found the same edges, and the result names who
  // re-read and when; a re-read that finds other edges contradicts the observation (`edges_contradicted`), which then
  // discharges nothing.
  for (const s of settlements) {
    if (s.grade !== "edges_decoder_trusted") continue;
    const re = (bundle.verifier_rereads ?? []).find(x => x?.network === s.observed.network && String(x?.tx_hash).toLowerCase() === String(s.observed.tx_hash).toLowerCase());
    if (!re) continue;
    const edges = readEdges(re.edges);
    if (edges && typeof re.by === "string" && Number.isInteger(re.at) && edgeSet(edges) === edgeSet(s.observed.edges))
      Object.assign(s, { grade: "edges_reread", reread: { by: re.by, at: re.at } });
    else Object.assign(s, { grade: "edges_contradicted", readable: false, reread: { by: re.by, at: re.at },
      why: "the verifying side's own re-read of the transaction found other edges than the observation's signer decoded" });
  }
  // The same closed mandate presented more than once is one authorization, not several (AP2 #346: a verifier that
  // doesn't remember acceptance can be shown it twice). It becomes one payment, with every receipt that references it.
  const seen = new Map();
  for (const ch of bundle.chains ?? []) seen.set(ch, (seen.get(ch) ?? 0) + 1);
  const hops = [...seen.keys()].map(splitChain);
  const presentations = [...seen.values()];
  const opens = new Set(hops.map(h => h[0]));
  const open = readSdJwt(hops[0]?.[0] ?? "", trust.userJwk);
  if (opens.size !== 1) open.checks.push(["one open mandate across the bundle", false, `${opens.size} different open mandates`]);
  const oc = open.claims ?? {};
  if (oc.vct !== "mandate.payment.open.1") open.checks.push(["vct mandate.payment.open.1", false, `vct ${oc.vct}`]);
  const agentJwk = oc.cnf?.jwk;
  const constraints = Array.isArray(oc.constraints) ? oc.constraints : [];
  const payments = hops.map((h, n) => {
    const r = readSdJwt(h[h.length - 1], agentJwk);
    const c = r.claims ?? {};
    r.checks.push(["typ kb+sd-jwt (terminal hop)", ["kb+sd-jwt", "kb-sd-jwt"].includes(r.header?.typ), `typ ${r.header?.typ}`]);
    r.checks.push(["two hops: open, then closed", h.length === 2, `${h.length} hop(s); intermediate delegation hops are not read`]);
    r.checks.push(["vct mandate.payment.1", c.vct === "mandate.payment.1", `vct ${c.vct}`]);
    const bound = ("sd_hash" in c) !== ("issuer_jwt_hash" in c) && (c.sd_hash === sha256b64u(open.presentation) || c.issuer_jwt_hash === sha256b64u(open.issuerJwt ?? ""));
    r.checks.push(["binds the open mandate (exactly one of sd_hash, issuer_jwt_hash)", bound, "base64url(SHA-256) over ASCII"]);
    const refs = { sdk: sha256b64u(r.issuerJwt ?? ""), spec: sha256b64u(r.presentation ?? "") };
    const receipts = (bundle.receipts ?? []).map(j => readReceipt(j, trust.processorJwk))
      .filter(x => [refs.sdk, refs.spec].includes(x.claims?.reference))
      .map(x => {
        let reference = referenceForm(x, x.claims.reference === refs.sdk ? "closed_jwt" : "closed_presentation");
        // the reference binds this closed mandate, but the transaction_id the receipt names is another: the processor's
        // own signed record contradicts itself (see analyseBundle's note on what a receipt binds)
        if (reference.usable && x.claims.transaction_id !== undefined && x.claims.transaction_id !== c.transaction_id)
          reference = { label: "id_mismatch", ...(reference.tag !== undefined ? { tag: reference.tag } : {}), usable: false,
            check: [`receipt transaction_id is the closed mandate's (${x.claims.transaction_id})`, false, `the closed mandate's is ${c.transaction_id}`] };
        return { ...x, checks: reference.check ? [...x.checks, reference.check] : x.checks, reference,
          referenceRule: x.claims.reference === refs.sdk ? "closed issuer JWT (AP2 SDK)" : "closed presentation (spec text)", ...settledOf(x.claims, settlements) };
      });
    if (receipts.filter(x => x.claims?.status === "Success").length > 1)
      r.checks.push(["one Success receipt per closed mandate", true, `${receipts.length} receipts reference this closed mandate (presented ${presentations[n]} time(s)): more than one payment under one consent (AP2 #346)`]);
    // checkout binding: only when the open mandate carries payment.reference
    let checkout = null;
    const ref = constraints.find(k => k?.type === "payment.reference");
    if (ref) {
      const co = checkouts.find(x => x.checkoutHash && x.checkoutHash === c.transaction_id);
      const coOk = !!co && co.checks.every(x => x[1]);
      r.checks.push(["checkout chain presented for transaction_id (payment.reference)", coOk,
        co ? (coOk ? "checkout chain verifies" : `checkout chain fails: ${co.checks.filter(x => !x[1]).map(x => x[0]).join("; ")}`)
          : "no presented checkout has this checkout_hash, so the reference can't be checked"]);
      if (coOk) checkout = { openHash: co.openHash, matches: co.openHash === ref.conditional_transaction_id };
    }
    return { n, closed: r, hash: refs.sdk, refs, receipts, presentations: presentations[n], checkout };
  });
  // What a receipt binds (AP2 #405). Its reference, a digest, decides which closed mandate it is for. A receipt whose
  // reference binds no closed mandate here, but which names a closed mandate's transaction_id, is anchored to that
  // payment by id only. A transaction_id is the checkout's hash, shared by every closed mandate made for that checkout,
  // so such a receipt is a genuine receipt for another authorization presented beside this one: not evidence for this
  // payment (spec 5.14 rule 2, as p4-06 reads a statement whose id names a call its digest doesn't). It is attached,
  // labelled `anchored_elsewhere`, and not used.
  const unbound = (bundle.receipts ?? []).map(j => readReceipt(j, trust.processorJwk))
    .filter(x => !payments.some(p => [p.refs.sdk, p.refs.spec].includes(x.claims?.reference)));
  for (const p of payments) for (const x of unbound)
    if (x.claims?.transaction_id !== undefined && x.claims.transaction_id === p.closed.claims?.transaction_id)
      p.receipts.push({ ...x, reference: { label: "anchored_elsewhere", ...(x.claims.reference_form !== undefined ? { tag: String(x.claims.reference_form) } : {}), usable: false },
        referenceRule: null, ...settledOf(x.claims, settlements) });
  const orphanReceipts = unbound.filter(x => !payments.some(p => p.receipts.some(y => y.claims === x.claims)))
    // a receipt bound to no payment here: untagged, or tagged, it matches neither form for any closed mandate presented
    .map(x => ({ ...x, referenceLabel: x.claims?.reference_form !== undefined ? "tagged_unmatched" : "untagged_unmatched" }));
  settlementShares(payments);
  // constraint coverage: what AMEP can express exactly, and what it can't
  for (const k of constraints) {
    if (k.type === "payment.amount_range" && k.min) gaps.add("payment.amount_range min: AMEP limits are ceilings; a minimum is not evaluated");
    if (k.type === "payment.agent_recurrence") gaps.add("payment.agent_recurrence: frequency and max_occurrences are not mapped (AMEP limits amounts, not counts per frequency)");
    if (k.type === "payment.allowed_payment_instruments") gaps.add("payment.allowed_payment_instruments: the instrument is not part of the AMEP resource");
    if (k.type === "payment.allowed_pisps") gaps.add("payment.allowed_pisps: not mapped");
    if (k.type === "payment.execution_date") gaps.add("payment.execution_date: not mapped");
    if (k.type === "payment.reference" && !(bundle.checkouts ?? []).length)
      gaps.add("payment.reference binds the payment to a checkout, but no checkout chain is presented: the binding can't be checked");
  }
  // AP2 #424: what the receipts say about the amount, and whether anything independent re-read it
  const rs = payments.flatMap(p => p.receipts.filter(r => r.claims?.status === "Success"));
  if (rs.some(r => r.amount.status === "absent"))
    gaps.add("AP2 payment receipts carry no amount: where a receipt states none, the executed value is the closed mandate's, on the processor's signed word that it processed that mandate (its reference), and the payment's amount_basis says closed_mandate (AP2 #424)");
  // Account statements (AP2 #424, Roberto Locatelli): read only where the bundle presents them, so a bundle without them
  // reads as before, on the importer's assertion (readCompleteness)
  const statements = Array.isArray(bundle.account_statements) ? { statements: bundle.account_statements.map(t => readStatement(t, trust, agentJwk)) } : {};
  // The sources a reader asked for a statement (Roberto Locatelli, #297): read only where the bundle presents them
  const asked = bundle.statements_asked !== undefined ? { statementsAsked: readStatementsAsked(bundle.statements_asked, trust, agentJwk) } : {};
  return { open, payments, orphanReceipts, constraints, gaps: [...gaps], ...statements, ...asked };
}

/**
 * One settlement cited by several payments (ofraMesseJ on AP2 #424): the mirror of one payment charged twice. A batch
 * can pay several payments in one transaction, so a shared transaction is not wrong in itself. What matters is whether
 * the settlement covers every claim on it. Each Success receipt that cites a readable settlement claims its stated
 * gross, or the closed mandate's amount where it states none. Claims on one transaction, to one payee, are served in
 * the order of the processor's signed receipt times (`iat`): spec 10.2.1, order from what records sign, never from how a
 * bundle lists them. Each takes what is left, up to its claim; the last takes whatever remains, so a shortfall or a
 * surplus shows on the claim it falls to. A claim the settlement no longer covers is the processor's record departing
 * from what executed: that payment's settlement effect carries what was left for it, and core reads the departure as
 * violated (I2), server (spec 5.8.5). Where the settlement doesn't cover every claim and two claims share one receipt
 * time, which claim it paid isn't established: those claims read unresolved (gap `settlement_reused`). Undeclared edges
 * are counted once, on the first claim. Annotates each receipt with `share`.
 */
function settlementShares(payments) {
  const groups = new Map();
  for (const p of payments) {
    const c = p.closed.claims ?? {};
    const closed = amountValue(c.payment_amount?.amount, c.payment_amount?.currency, c.payment_amount?.decimals);
    for (const r of p.receipts) {
      if (r.claims?.status !== "Success" || !r.checks.every(x => x[1]) || r.reference?.usable === false || !r.settlement?.readable) continue;
      const a = attributeSettlement(r.settlement.observed, c.payee?.id, r.settlementRef);
      if (!a.readable) continue;
      const claim = r.amount?.status === "ok" ? r.amount.value : r.amount?.status === "absent" ? closed : null;
      if (!claim || claim.unit !== a.unit) continue;
      const key = `${a.network}|${String(a.tx_hash).toLowerCase()}|${String(c.payee?.id).toLowerCase()}|${isIndex(r.settlementRef?.index) ? r.settlementRef.index : ""}|${typeof r.settlementRef?.nonce === "string" ? r.settlementRef.nonce.toLowerCase() : ""}`;
      (groups.get(key) ?? groups.set(key, []).get(key)).push({ r, a, claim: BigInt(claim.amount), t: r.claims.iat });
    }
  }
  for (const xs of groups.values()) {
    if (xs.length < 2) continue;
    xs.sort((x, y) => x.t - y.t);
    const total = BigInt(xs[0].a.value.amount), wanted = xs.reduce((s, x) => s + x.claim, 0n);
    const tied = new Set(xs.filter((x, i) => xs.some((y, j) => i !== j && y.t === x.t)).map(x => x.r));
    let left = total;
    xs.forEach((x, i) => {
      const last = i === xs.length - 1;
      const take = last ? left : (left < x.claim ? left : x.claim);
      left -= take;
      x.r.share = { claimants: xs.length, order: i + 1, settlement_total: total.toString(), share: take.toString(), first: i === 0,
        ambiguous: wanted > total && tied.has(x.r) };
    });
  }
}

/**
 * What one Success receipt says about the amount, and the settlement it cites. `settlement_ref` { network, id } is the
 * receipt's citation of a settlement a third party can re-read (for example a transaction on a public chain); card
 * rails have none. The observation that matches it (same network and transaction) is attached when presented.
 */
function settledOf(rc, settlements) {
  const amount = readSettledAmount(rc);
  const ref = rc?.settlement_ref;
  const settlementRef = ref && typeof ref === "object" && typeof ref.network === "string" && typeof ref.id === "string" ? ref : null;
  const settlement = settlementRef ? settlements.find(s => s.claims?.network === settlementRef.network &&
    String(s.claims?.tx_hash).toLowerCase() === settlementRef.id.toLowerCase()) ?? null : null;
  return { amount, settlementRef, settlement };
}

/**
 * The combined amount grade (AP2 #424, VoiceScapee's pin: the comparisons never collapse into one word). Each comparison
 * is `match`, `mismatch`, `not_established` or `uninterpretable`; `called` lists the comparisons the evidence calls for.
 * The grade is the worst over the called-for comparisons, in the order violated < not_established < established:
 * mismatch counts as violated, not_established and uninterpretable as not_established, match as established. Where
 * nothing is called for (a receipt that states no amount and cites no settlement), the grade is not_established.
 * The full table is in interop/ap2/README.md and is tested exhaustively.
 */
const GRADE_OF = { match: "established", mismatch: "violated", not_established: "not_established", uninterpretable: "not_established" };
const GRADE_ORDER = ["violated", "not_established", "established"];
export function combineAmountGrade(readings, called) {
  const gs = called.map(k => GRADE_OF[readings[k]]);
  if (gs.some(g => g === undefined)) throw new Error("unknown comparison value");
  return gs.length ? gs.reduce((a, b) => (GRADE_ORDER.indexOf(b) < GRADE_ORDER.indexOf(a) ? b : a)) : "not_established";
}

/**
 * The executed amount of one Success receipt, and the basis it rests on (AP2 #424). `closed` is the closed mandate's
 * value, `payeeId` the closed mandate's payee. Options: { strictAmount } (default false).
 *
 * Cited evidence is required evidence. A record the receipt cites inside its signed payload, here the settlement in
 * `settlement_ref`, is an obligation the verifier must discharge: until it is, the payment is never preserved. The
 * processor's effect then carries no value, so AMEP answers unresolved (I7), need value, and `gap` names the cited
 * record ("settlement", or "payer_binding" where the outflow can't be attributed to a payer). This is spec principle P4
 * ("missing, unsigned or unverifiable evidence yields unresolved, never preserved") applied to what a signed record
 * names. Because the citation is signed, whoever assembles the bundle can't drop it to get a pass.
 *
 * What else holds the value back: an amount the profile can't read (gap "interpretable_amount"), and a receipt that
 * matches the mandate but contradicts the settlement it cites on the split or the allocation (gap "consistent_receipt"):
 * the amount reached the payee, so nothing departs from the mandate, but a receipt that misstates its own settlement
 * can't carry a pass. A receipt with no amount that cites nothing takes the closed mandate's amount (amount_basis
 * "closed_mandate", grade not_established), as before; strictAmount makes it unresolved too (gap "executed_amount").
 *
 * Returns { value (for the processor's effect, or null), settlement (the attributed settlement, or null), basis,
 *   readings: { receipt_vs_mandate, receipt_vs_settlement, settlement_vs_mandate }, called, grade, gap, ... }.
 */
export function executedAmount(r, closed, { strictAmount = false } = {}, payeeId = null, closedDecimals = undefined) {
  const eq = (a, b) => !!a && !!b && a.unit === b.unit && a.amount === b.amount;
  const cmp = (a, b) => (!a || !b ? "not_established" : eq(a, b) ? "match" : "mismatch");
  let ra = r.amount ?? { status: "absent" };
  // scale: the receipt's decimals and the mandate's must be the same exponent (profile version 2)
  if (ra.status === "ok" && closedDecimals !== undefined && ra.decimals !== closedDecimals)
    ra = { status: "uninterpretable", why: `the receipt states decimals ${ra.decimals}, the closed mandate ${closedDecimals}` };
  const stated = ra.status === "ok" ? ra.value : null;
  const cited = !!r.settlementRef;
  let st = null, unreadable = null;
  if (cited) {
    const a = r.settlement?.readable ? attributeSettlement(r.settlement.observed, payeeId, r.settlementRef) : null;
    if (a?.readable) st = a;
    else unreadable = a ?? { need: "settlement", why: r.settlement?.why ?? "no observation of the cited settlement is presented" };
  }
  // edges decoded by the observation's signer count only by default: the strict reading wants the chain-rederivable
  // forms, logs carried or a re-read by the verifying side
  if (st && strictAmount && r.settlement.grade === "edges_decoder_trusted")
    { st = null; unreadable = { need: "settlement_reread", why: "decoded edges that nobody on the verifying side has re-read" }; }
  // a settlement shared by several payments: this payment's share of it (settlementShares)
  if (st && r.share) {
    if (r.share.ambiguous) { st = null; unreadable = { need: "settlement_reused", why: "one settlement is claimed by payments the evidence can't order, and it doesn't cover them all" }; }
    else st = { ...st, value: { amount: r.share.share, unit: st.unit }, undeclared: r.share.first ? st.undeclared : [] };
  }
  const states = ra.status !== "absent" || Array.isArray(r.settlementRef?.allocation);
  const bad = ra.status === "uninterpretable" ? "uninterpretable" : null;
  // what the receipt says against what the settlement shows: the gross, and where stated the split and the allocation
  let rs = bad ?? cmp(stated, st?.value);
  if (!bad && st && ra.status === "absent") rs = "not_established";
  if (!bad && st && (ra.split && (ra.split.fee !== st.split.fee || ra.split.net !== st.split.net) || st.allocation === "mismatch")) rs = "mismatch";
  // an undeclared edge from the payer is a payment to a party the mandate doesn't name: the settlement departs from it
  const sm = st?.undeclared.length ? "mismatch" : cmp(st?.value, closed);
  const readings = { receipt_vs_mandate: bad ?? cmp(stated, closed), receipt_vs_settlement: rs, settlement_vs_mandate: sm };
  const called = [...(ra.status !== "absent" ? ["receipt_vs_mandate"] : []), ...(cited && states ? ["receipt_vs_settlement"] : []), ...(cited ? ["settlement_vs_mandate"] : [])];
  const grade = combineAmountGrade(readings, called);
  let value = null, gap = null;
  if (bad) gap = "interpretable_amount";
  else if (unreadable) gap = unreadable.need;
  else if (stated) value = stated;
  else if (st || !strictAmount) value = closed;
  else gap = "executed_amount";
  // the receipt contradicts its settlement, yet every figure that reaches AMEP agrees with the mandate: hold it
  if (value && grade === "violated" && eq(value, closed) && (!st || (eq(st.value, closed) && !st.undeclared.length))) { value = null; gap = "consistent_receipt"; }
  const basis = st ? "settlement" : value && stated ? "receipt" : value ? "closed_mandate" : "none";
  const so = r.settlement;
  return { value, settlement: st, basis, readings, called, grade, gap, mode: strictAmount ? "strict" : "default",
    ...(ra.status === "ok" ? { source: ra.source, figure: ra.figure, ...(ra.split ? { split: ra.split } : {}) } : {}),
    ...(bad ? { why: ra.why } : {}), ...(unreadable ? { settlement_unreadable: unreadable.why } : {}),
    ...(so ? { observation: { grade: so.grade, scheme: so.scheme, ...(so.reread ? { reread: so.reread } : {}), ...(so.checked_by ? { checked_by: so.checked_by } : {}) } } : {}),
    ...(r.share ? { settlement_share: { claimants: r.share.claimants, order: r.share.order, total: r.share.settlement_total, share: r.share.share, ...(r.share.ambiguous ? { ambiguous: true } : {}) } } : {}),
    ...(st ? { observed: { ...st.split, beneficiaries: st.beneficiaries, undeclared: st.undeclared, allocation: st.allocation, source: "chain_observed", tx: `${st.network}:${st.tx_hash}` } } : {}) };
}

// ---- Completeness of the payments shown (AP2 #424: Roberto Locatelli's row, VoiceScapee's pins) ----
/**
 * The completeness profile's version, printed beside every completeness reading. `account_statements` is this
 * profile's name for the record until AP2 names its own.
 *   1: account statements as the record that the payments shown are every payment under the open mandate. A movement
 *      is identified by (tx, index): one transaction can hold two equal transfers (AP2 #424, holistis).
 */
export const COMPLETENESS_PROFILE = "amep-ap2-completeness/1";
const CAIP10 = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}:[-.%a-zA-Z0-9]{1,128}$/;
const jwkKey = jwk => (jwk ? sha256b64u(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })) : null);
/**
 * An account statement: every outgoing movement of one account in one asset over a window, signed by an observer the
 * verifier trusts for statements (trust.statementObservers: [{ jwk, operator }]). Compact JWS, ES256, payload
 *   { iss, iat, node?, origin?, account: "<CAIP-10>", asset: "<CAIP-19>", window: { from, to },
 *     movements: [{ tx, index?, nonce?, to: "<CAIP-10>", amount: "<integer string, atomic units>", t }] }.
 * A movement is identified by (tx, index) (AP2 #424: holistis, one transaction can hold two equal transfers). `index`
 * is the transfer's index within its transaction: the log index of an EVM token transfer, or the output index on a
 * UTXO chain, a non-negative integer. It may be left out where the transaction holds one movement of the account. A
 * statement that lists one (tx, index) twice is malformed; one that lists two movements of one transaction without
 * telling them apart by index or nonce is refused, `movements_ambiguous`. `nonce` (holistis, 31 December) is the EIP-3009
 * authorization nonce of the transfer (32-byte hex): one nonce listed twice is malformed, since an authorization is
 * used once.
 * A statement is a coverage claim (VoiceScapee): it says the list is the account's whole list for the window, and it
 * is believed only as far as its observer is. Its signer must be neither the processor nor the agent: a statement
 * either signed discharges nothing (`processor_signed`, `agent_signed`). Sources are counted by operator, never by
 * node name or key: one key under two node names, or two keys of one operator, is one source. `origin` (AP2 #402,
 * suirindo) names the upstream source the observer read the chain from (a node, indexer or RPC provider): two
 * operators that read one origin repeat one record, and are one source too (readCompleteness).
 * Returns { grade: "verified" | "processor_signed" | "agent_signed" | "unverified" | "malformed" | "movements_ambiguous" | "scheme_unknown", ... }.
 */
export function readStatement(token, trust, agentJwk) {
  let parts;
  try { parts = jwsParts(token); } catch { return { grade: "malformed", why: "does not parse" }; }
  const { header, payload: p, signingInput, sig } = parts;
  if (header?.alg !== "ES256") return { grade: "scheme_unknown", why: `signature scheme jws-${header?.alg}/1 is not one this profile reads for statements` };
  const by = jwk => !!jwk && es256ok(jwk, signingInput, sig);
  const banned = new Set([jwkKey(trust.processorJwk), jwkKey(agentJwk)].filter(Boolean));
  const obs = (trust.statementObservers ?? []).find(o => by(o.jwk) && !banned.has(jwkKey(o.jwk)));
  if (!obs) {
    if (by(trust.processorJwk)) return { grade: "processor_signed", why: "signed by the processor's key: a statement needs an observer that is neither the processor nor the agent" };
    if (by(agentJwk)) return { grade: "agent_signed", why: "signed by the agent's key: a statement needs an observer that is neither the processor nor the agent" };
    return { grade: "unverified", why: "not signed by an observer the verifier trusts for account statements" };
  }
  const w = p?.window;
  const ms = Array.isArray(p?.movements) ? p.movements : null;
  const okMove = m => m && typeof m.tx === "string" && m.tx && CAIP10.test(String(m.to)) && typeof m.amount === "string" && INT_STRING.test(m.amount) && Number.isSafeInteger(m.t)
    && (!("index" in m) || isIndex(m.index)) && (!("nonce" in m) || NONCE.test(String(m.nonce)));
  if (p && "origin" in p && (typeof p.origin !== "string" || !p.origin))
    return { grade: "malformed", why: "a statement's origin, where it states one, is a non-empty string" };
  if (!p || !CAIP10.test(String(p.account)) || !isCaip19(p.asset) || !w || !Number.isSafeInteger(w.from) || !Number.isSafeInteger(w.to) || w.from > w.to || !ms || !ms.every(okMove))
    return { grade: "malformed", why: "a statement needs account (CAIP-10), asset (CAIP-19), window { from, to } and movements [{ tx, index?, nonce?, to, amount, t }]" };
  const chain = p.account.split(":").slice(0, 2).join(":");
  const movements = ms.map(m => ({ ref: movementRef(`${chain}:${m.tx.toLowerCase()}`, m.index, m.nonce), tx: `${chain}:${m.tx.toLowerCase()}`,
    ...(isIndex(m.index) ? { index: m.index } : {}), ...("nonce" in m ? { nonce: m.nonce.toLowerCase() } : {}), to: m.to.toLowerCase(), amount: m.amount, t: m.t }));
  // movement identity: (tx, index)
  const nonces = movements.filter(m => m.nonce).map(m => m.nonce);
  if (new Set(nonces).size < nonces.length) return { grade: "malformed", why: "the statement lists one authorization nonce twice: an authorization is used once" };
  const byTx = new Map();
  for (const m of movements) (byTx.get(m.tx) ?? byTx.set(m.tx, []).get(m.tx)).push(m);
  for (const [tx, xs] of byTx) {
    if (xs.length < 2) continue;
    const ixs = xs.filter(m => "index" in m).map(m => m.index);
    if (new Set(ixs).size < ixs.length) return { grade: "malformed", why: `the statement lists transfer ${ixs.find((x, i) => ixs.indexOf(x) !== i)} of ${tx} twice: a movement is listed once` };
    if (xs.some(m => !("index" in m) && !m.nonce)) return { grade: "movements_ambiguous", why: `the statement lists ${xs.length} movements of ${tx} and doesn't give each its index or nonce, so they can't be told apart` };
  }
  return { grade: "verified", key: jwkKey(obs.jwk), operator: String(obs.operator), iss: p.iss ?? null, node: p.node ?? null, origin: p.origin ?? null,
    account: p.account.toLowerCase(), asset: p.asset, window: { from: w.from, to: w.to }, movements };
}
/**
 * The sources asked (Roberto Locatelli, #297, 1 January): the list a reader signs of every source it asked for a
 * statement of the account, so that one that gave none can't be left out unseen. Compact JWS, ES256, signed as a
 * statement is (by an observer the verifier trusts for statements, neither the processor nor the agent), payload
 *   { iss, iat, account: "<CAIP-10>", asked: [{ operator, node? }] }.
 * A source is named by operator, as sources are counted, and by node where the reader asked one node of several. A
 * verified statement answers it when its operator is that one, and its node too where the entry names one.
 * Returns { grade: "verified", operator, account, asked } or { grade: "processor_signed" | "agent_signed" |
 * "unverified" | "malformed" | "scheme_unknown", why }.
 */
export function readStatementsAsked(token, trust, agentJwk) {
  let parts;
  try { parts = jwsParts(String(token)); } catch { return { grade: "malformed", why: "does not parse" }; }
  const { header, payload: p, signingInput, sig } = parts;
  if (header?.alg !== "ES256") return { grade: "scheme_unknown", why: `signature scheme jws-${header?.alg}/1 is not one this profile reads for the sources asked` };
  const by = jwk => !!jwk && es256ok(jwk, signingInput, sig);
  const banned = new Set([jwkKey(trust.processorJwk), jwkKey(agentJwk)].filter(Boolean));
  const obs = (trust.statementObservers ?? []).find(o => by(o.jwk) && !banned.has(jwkKey(o.jwk)));
  if (!obs) {
    if (by(trust.processorJwk)) return { grade: "processor_signed", why: "the list of sources asked is signed by the processor's key" };
    if (by(agentJwk)) return { grade: "agent_signed", why: "the list of sources asked is signed by the agent's key" };
    return { grade: "unverified", why: "the list of sources asked is not signed by an observer the verifier trusts for account statements" };
  }
  const xs = Array.isArray(p?.asked) ? p.asked : null;
  const okEntry = a => a && typeof a.operator === "string" && a.operator && (!("node" in a) || (typeof a.node === "string" && a.node));
  if (!p || !CAIP10.test(String(p.account)) || !xs || !xs.length || !xs.every(okEntry))
    return { grade: "malformed", why: "a list of sources asked needs account (CAIP-10) and asked [{ operator, node? }], at least one" };
  return { grade: "verified", operator: String(obs.operator), account: p.account.toLowerCase(),
    asked: xs.map(a => ({ operator: a.operator, ...("node" in a ? { node: a.node } : {}) })) };
}
const answers = (s, a) => s.operator === a.operator && (!("node" in a) || s.node === a.node);
const sourceRef = a => ("node" in a ? `${a.operator}/${a.node}` : a.operator);
// How a movement is named: "<CAIP-2>:<tx>", and "#<index>" where it gives one
const movementRef = (tx, index, nonce) => (isIndex(index) ? `${tx}#${index}` : typeof nonce === "string" ? `${tx}#nonce:${nonce.toLowerCase()}` : tx);
// Two movements, or a payment's settlement and a movement, are the same where the transaction is, and the index is
// when both give one
const sameMovement = (a, b) => a.tx === b.tx && (!("index" in a) || !("index" in b) || a.index === b.index) && (!a.nonce || !b.nonce || a.nonce === b.nonce);
// A payment that names its authorization nonce matches only the movement carrying that nonce (holistis)
const paidBy = (m, paid) => sameMovement(m, paid) && (!paid.nonce || m.nonce === paid.nonce);
/** The one account the open mandate may be paid from: a single allowed payment instrument whose id is a CAIP-10
 *  account (the profile's reading, not AP2 text). { account } or { account: null, why }. */
export function payerAccountOf(constraints) {
  const k = constraints.find(x => x?.type === "payment.allowed_payment_instruments");
  const xs = Array.isArray(k?.allowed) ? k.allowed : null;
  if (!xs) return { account: null, why: "the open mandate names no account it may be paid from, so the account may serve other mandates too" };
  if (xs.length !== 1 || !CAIP10.test(String(xs[0]?.id))) return { account: null, why: "the open mandate allows more than one instrument, or one that is not an account: a statement of one account can't show every payment" };
  return { account: xs[0].id.toLowerCase() };
}
// the order reasons are printed in
const COMPLETENESS_NEEDS = ["account_statement", "statements_asked", "shared_account", "statement_account", "statement_asset", "statement_window", "silent_source", "statements_disagree",
  "settlement_index", "settlement_nonce", "payments_not_shown", "payment_not_in_statement", "card_or_bank_rail", "statement_amount", "second_statement"];
/**
 * Whether the payments a bundle shows are every payment under its open mandate, and what that rests on. `budget` is
 * the AMEP per-period limit the open mandate's budget maps to (null: no budget, nothing to complete).
 * completeness_basis:
 *   - asserted: no statement is presented; the importer asserts the bundle holds every payment (as before). The strict
 *     reading (strictCompleteness) doesn't take the assertion: need account_statement.
 *   - statement: one source; statements: two or more independent sources, all read below. Sources are independent
 *     when neither their operators nor their stated origins are shared (AP2 #402, suirindo: two readers of one
 *     upstream record are one source). A statement with no origin counts as its own origin, as before, and the reading
 *     flags origin_unstated. `readers` (distinct operators) and `independent_origins` print apart.
 *   - none: statements were presented and none verifies: need account_statement, never the assertion instead.
 * With statements, every outgoing movement in the window must be among the payments shown (else payments_not_shown,
 * naming the movement), every payment shown must be in every statement (payment_not_in_statement) with its amount
 * (statement_amount), and every payment shown must settle on the account (card_or_bank_rail where its receipt cites no
 * settlement). A payment matches a movement by transaction, and by index when both give one (AP2 #424, holistis); a
 * payment whose receipt gives no index, citing a transaction a statement lists several movements of, isn't established
 * as any one of them, and none of them counts as shown: settlement_nonce where those movements are equal (same payee
 * and amount: only the authorization nonce, or the index, can say which), settlement_index where they differ. A payment
 * that names its EIP-3009 nonce matches only the movement carrying it (holistis). The statement must be of the mandate's one account (shared_account where the mandate names none;
 * statement_account where it is another), in the budget's asset (statement_asset), over a window that covers the
 * mandate's life (statement_window); independent statements must list the same movements (statements_disagree). Under
 * the strict reading one source is not enough (second_statement). Where the bundle presents the sources a reader asked
 * (statements_asked, Roberto Locatelli, #297), every source named there must have given a verified statement, else
 * silent_source, naming it: a statement left out would otherwise go unseen. A source that answers unasked is fine,
 * and its statement is recorded as `asked: false`. A list that doesn't verify, or names another account than the
 * mandate's, is never ignored: statements_asked. Any reason leaves the budget's starting total
 * unknown: never preserved on it, never violated by it.
 */
export function readCompleteness(an, budget, { strictCompleteness = false } = {}) {
  const head = { mode: strictCompleteness ? "strict" : "default", profile: COMPLETENESS_PROFILE };
  if (!budget) return { completeness_basis: null, ...head, reasons: [], established: true };
  const oc = an.open.claims ?? {};
  const reasons = [];
  const add = (need, ref, why) => { if (!reasons.some(r => r.need === need && r.ref === ref)) reasons.push({ need, ref, why }); };
  const done = (basis, extra = {}) => {
    reasons.sort((a, b) => COMPLETENESS_NEEDS.indexOf(a.need) - COMPLETENESS_NEEDS.indexOf(b.need) || (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
    return { completeness_basis: basis, ...head, ...extra, reasons, established: reasons.length === 0 };
  };
  if (!an.statements) {
    if (strictCompleteness) add("account_statement", "m-1", "the strict reading doesn't take the importer's assertion that the bundle holds every payment");
    return done("asserted");
  }
  const ok = an.statements.filter(s => s.grade === "verified");
  const asked = an.statementsAsked?.grade === "verified" ? an.statementsAsked.asked : null;
  const sources = an.statements.map(s => s.grade === "verified"
    ? { grade: s.grade, operator: s.operator, key: s.key, iss: s.iss, node: s.node, origin: s.origin, account: s.account, asset: s.asset, window: s.window,
      ...(asked ? { asked: asked.some(a => answers(s, a)) } : {}) }
    : { grade: s.grade, why: s.why });
  if (!ok.length) { add("account_statement", "m-1", `no statement presented verifies (${an.statements.map(s => s.grade).join(", ")})`); return done("none", { sources, independent_sources: 0 }); }
  // Independence (VoiceScapee: by operator; suirindo, AP2 #402: by origin). Statements that share an operator or a stated
  // origin are one source: the sources are the groups statements fall into when joined on either.
  const readers = new Set(ok.map(s => s.operator)).size;
  const originOf = s => (s.origin !== null ? `origin:${s.origin}` : `operator:${s.operator}`);
  const independentOrigins = new Set(ok.map(originOf)).size;
  const group = ok.map((_, i) => i);
  const root = i => (group[i] === i ? i : (group[i] = root(group[i])));
  ok.forEach((s, i) => ok.forEach((t, j) => { if (j > i && (s.operator === t.operator || originOf(s) === originOf(t))) group[root(j)] = root(i); }));
  const independent = new Set(ok.map((_, i) => root(i))).size;
  const originNote = { readers, independent_origins: independentOrigins, ...(ok.some(s => s.origin === null) ? { origin_unstated: true } : {}) };
  const payer = payerAccountOf(an.constraints);
  if (!payer.account) add("shared_account", "m-1", payer.why);
  // The sources asked (Roberto Locatelli, #297): a source named as asked that gave no verified statement is silent
  let askedNote = {};
  if (an.statementsAsked) {
    const l = an.statementsAsked;
    if (l.grade !== "verified") add("statements_asked", "m-1", `the list of sources asked doesn't verify (${l.grade}): ${l.why}`);
    else if (payer.account && l.account !== payer.account) add("statements_asked", l.account, "the list of sources asked is of another account than the one the mandate may be paid from");
    else {
      for (const a of l.asked) if (!ok.some(s => answers(s, a))) add("silent_source", sourceRef(a), "this source was asked for a statement and gave none that verifies: a statement left out can't be told from one never given");
      askedNote = { asked_by: l.operator, asked: l.asked.map(a => ({ ...a, answered: ok.some(s => answers(s, a)) })) };
    }
  }
  const nbf = oc.iat, exp = oc.exp;
  const relevant = [];
  for (const s of ok) {
    if (payer.account && s.account !== payer.account) { add("statement_account", s.account, "the statement is of another account than the one the mandate may be paid from"); continue; }
    if (`caip19:${s.asset}` !== budget.unit) { add("statement_asset", s.asset, "a statement of another asset can't show the payments in the budget's"); continue; }
    if (!(s.window.from <= nbf && s.window.to >= exp)) add("statement_window", `${s.window.from}..${s.window.to}`, `the window doesn't cover the mandate's life, ${nbf}..${exp}`);
    relevant.push(s);
  }
  const inWindow = s => s.movements.filter(m => m.t >= nbf && m.t <= s.window.to);
  const listed = new Map();
  for (const s of relevant) for (const m of inWindow(s)) listed.set(m.ref, m);
  const count = (ms, tx) => ms.filter(m => m.tx === tx).length;
  for (const s of relevant) for (const [ref, m] of listed) {
    const own = inWindow(s);
    if (!own.some(x => sameMovement(x, m)) || count(own, m.tx) !== Math.max(...relevant.map(t => count(inWindow(t), m.tx))))
      add("statements_disagree", ref, "one statement lists this movement and another doesn't");
  }
  const shown = [];
  for (const p of an.payments) {
    const c = p.closed.claims ?? {};
    for (const r of p.receipts) {
      if (r.claims?.status !== "Success" || !r.checks.every(x => x[1]) || r.reference?.usable === false) continue;
      const ref = r.settlementRef;
      if (!ref) { add("card_or_bank_rail", String(c.transaction_id), "the receipt cites no settlement on the account: a card or bank settlement can't be read from it"); continue; }
      const paid = { tx: `${ref.network}:${ref.id.toLowerCase()}`, ...("index" in ref ? { index: ref.index } : {}), ...(typeof ref.nonce === "string" ? { nonce: ref.nonce.toLowerCase() } : {}) };
      const key = movementRef(paid.tx, ref.index, ref.nonce);
      if ("index" in ref && !isIndex(ref.index)) { add("settlement_index", key, "the receipt's settlement index is not a non-negative integer"); continue; }
      if ("nonce" in ref && !NONCE.test(String(ref.nonce))) { add("settlement_nonce", key, "the receipt's settlement nonce is not a 32-byte hex string"); continue; }
      const want = r.amount?.status === "ok" ? r.amount.value.amount : amountValue(c.payment_amount?.amount, c.payment_amount?.currency, c.payment_amount?.decimals)?.amount;
      for (const s of relevant) {
        const ms = s.movements.filter(x => paidBy(x, paid));
        if (!ms.length) add("payment_not_in_statement", key, "a payment the bundle shows is not in the statement, so the statement is not the account's whole list");
        else if (ms.length > 1 && ms.every(x => x.to === ms[0].to && x.amount === ms[0].amount))
          add("settlement_nonce", key, `the transaction holds ${ms.length} equal transfers, and the receipt names neither its authorization nonce nor its index: which one this payment is isn't established`);
        else if (ms.length > 1) add("settlement_index", key, `the receipt cites the transaction and no index, and the statement lists ${ms.length} movements of it: which one is this payment isn't established`);
        else {
          shown.push(ms[0]);
          if (ms[0].amount !== want) add("statement_amount", key, `the statement lists ${ms[0].amount}, the payment ${want}`);
        }
      }
    }
  }
  for (const [ref, m] of listed) if (!shown.some(x => sameMovement(x, m))) add("payments_not_shown", ref, "the account paid this, and no payment the bundle shows is it");
  if (strictCompleteness && independent < 2) add("second_statement", "m-1", "the strict reading wants two statements from independent observers");
  return done(independent >= 2 ? "statements" : "statement", { sources, independent_sources: independent, ...originNote, ...askedNote,
    ...(ok.length > independent ? { sources_note: `${ok.length} statements, ${independent} independent source${independent === 1 ? "" : "s"}: sources are counted by operator${ok.some(s => s.origin !== null) ? " and by origin" : ""}, never by node name or key` } : {}) });
}

/**
 * The open mandate's budget unit. AP2's SDK defines budget.max for an ISO 4217 currency as a major-unit float, and the
 * profile reads it so. For a CAIP-19 asset nothing defines it (AP2 #340): with a `unit` member ("major" or "minor") it
 * is stated; without one it is unstated, and the budget is read both ways (amepOf). Null: no budget.
 */
export function budgetUnitOf(constraints) {
  const k = constraints.find(x => x?.type === "payment.budget");
  if (!k) return null;
  if (!isCaip19(k.currency)) return { kind: "currency", unit: "major", basis: "ap2_sdk Budget.max" };
  return ["major", "minor"].includes(k.unit) ? { kind: "asset", unit: k.unit, stated: true } : { kind: "asset", unit: "unstated", stated: false };
}
// An asset budget max in atomic units, read as whole tokens (major) or hundredths (minor), or null if it isn't exact.
function assetBudget(max, decimals, reading) {
  if (!decimalsOk(decimals) || typeof max !== "number" || !Number.isFinite(max) || max < 0) return null;
  const d = reading === "major" ? decimals : decimals - 2;
  if (d < 0) return null;
  const s = max.toFixed(d);
  if (Number(s) !== max) return null;
  return BigInt(s.replace(".", "")).toString();
}

/** The open mandate's constraints as AMEP claims, only where AMEP expresses them exactly. `budgetReading` ("major" or
 *  "minor") reads an asset budget whose unit is unstated. */
export function claimsFromOpen(oc, constraints, { budgetReading } = {}) {
  const out = { actions: ["payments.send"], resources: ["payee:*"], ceiling: "financial", limits: [] };
  const problems = [];
  if (Number.isInteger(oc.iat)) out.nbf = oc.iat;
  if (Number.isInteger(oc.exp)) out.exp = oc.exp; else problems.push("the open mandate has no exp; AMEP needs an expiry");
  const ref = constraints.find(k => k?.type === "payment.reference");
  for (const k of constraints) {
    if (k.type === "payment.allowed_payees" && Array.isArray(k.allowed))
      out.resources = k.allowed.map(p => `payee:${p.id}`);
    if (k.type === "payment.amount_range") {
      const max = amountValue(k.max, k.currency, k.decimals);
      if (max === null) problems.push(`amount_range max ${k.max} ${k.currency} is not an integer amount in a known currency's minor units`);
      else out.limits.push({ unit: max.unit, per_call: max.amount });
    }
    if (k.type === "payment.budget" && isCaip19(k.currency)) {
      // an asset budget: in atomic units, as the stated unit or the caller's reading says (AP2 #340, budgetUnitOf)
      const reading = ["major", "minor"].includes(k.unit) ? k.unit : budgetReading;
      const max = reading ? assetBudget(k.max, k.decimals, reading) : null;
      if (!reading) problems.push(`budget max ${k.max} ${k.currency} states no unit (AP2 #340)`);
      else if (max === null) problems.push(`budget max ${k.max} ${k.currency} is not an exact amount read as ${reading} units with decimals ${k.decimals}`);
      else if (!out.exp || !out.nbf) problems.push("a budget needs the open mandate's iat and exp to fix its window");
      else out.limits.push({ unit: `caip19:${k.currency}`, per_period: max, period: out.exp - out.nbf });
    } else if (k.type === "payment.budget") {
      // unlike amount_range (integer minor units), AP2's budget max is a major-unit number (SDK: Budget.max: float)
      const max = majorDecimal(k.max, k.currency);
      if (max === null) problems.push(`budget max ${k.max} ${k.currency} is not an exact amount in a known currency's units`);
      else if (!out.exp || !out.nbf) problems.push("a budget needs the open mandate's iat and exp to fix its window");
      else out.limits.push({ unit: `iso4217:${k.currency}`, per_period: max, period: out.exp - out.nbf });
    }
  }
  // payment.reference: the mandate covers only payments for the named open checkout (see analyseBundle)
  if (ref) {
    if (typeof ref.conditional_transaction_id === "string" && /^[A-Za-z0-9_-]+$/.test(ref.conditional_transaction_id))
      out.resources = out.resources.map(r => `${r}/checkout:${ref.conditional_transaction_id}`);
    else problems.push("payment.reference conditional_transaction_id is not a base64url digest");
  }
  if (!out.limits.length) delete out.limits;
  return { claims: out, problems };
}

/** The AMEP resource for one payment: payee, and the open checkout it was made under when payment.reference applies. */
export const paymentResource = (payeeId, p) => `payee:${payeeId}${p.checkout ? `/checkout:${p.checkout.openHash}` : ""}`;

export const ap2 = { id: "ap2", analyseBundle, claimsFromOpen, readSdJwt, readReceipt, referenceForm, readCheckout, readSettledAmount, readSettlement, attributeSettlement, executedAmount, combineAmountGrade,
  readStatement, readStatementsAsked, payerAccountOf, readCompleteness, budgetUnitOf,
  paymentResource, majorUnits, majorDecimal, amountValue, splitChain };
