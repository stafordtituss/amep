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

export const b64u = buf => Buffer.from(buf).toString("base64url");
const unb64u = s => Buffer.from(s, "base64url");
export const sha256b64u = text => b64u(createHash("sha256").update(text, "ascii").digest());

// ISO 4217 minor units for the currencies the profile maps; anything else is a gap, never guessed.
export const MINOR_UNITS = { USD: 2, EUR: 2, GBP: 2, AED: 2, INR: 2, SGD: 2, CHF: 2, JPY: 0, KRW: 0 };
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
const INT_STRING = /^(0|[1-9][0-9]{0,37})$/;
/**
 * An AP2 amount (an integer in a currency's minor units) as an AMEP value { amount, unit }, or null.
 * AP2's payment_amount.currency is an ISO 4217 code. For a stablecoin payment the profile also accepts a CAIP-19 asset
 * id there, with the amount in the asset's atomic units, as AMEP's caip19: units take it (spec 5.9.2): no decimals
 * lookup, no conversion. That is the profile's assumption, not AP2 text. A verifier never converts between units, so
 * a USD mandate settled in USDC has no exact comparison.
 */
export function amountValue(minor, currency) {
  if (isCaip19(currency)) {
    const s = typeof minor === "string" ? minor : Number.isSafeInteger(minor) ? String(minor) : null;
    return s !== null && INT_STRING.test(s) ? { amount: s, unit: `caip19:${currency}` } : null;
  }
  const amount = majorUnits(minor, currency);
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
  const known = ["amount", "currency", "asset", "network", "source", "figure", "gross", "fee", "net"];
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
  }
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
  const value = "currency" in sa ? amountValue(Number(minor), sa.currency) : amountValue(minor, sa.asset);
  if (!value) return bad("the gross is not an exact amount in its unit");
  return { status: "ok", value, source: sa.source, figure, ...(fee !== null ? { split: { gross: gross.toString(), fee: fee.toString(), net: (net ?? gross - fee).toString() } } : {}) };
}

const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const addrOfTopic = t => (typeof t === "string" && /^0x0{24}[0-9a-fA-F]{40}$/.test(t) ? `0x${t.slice(26).toLowerCase()}` : null);
/**
 * A settlement observation: a record signed by a party that re-read the settlement itself (for example a chain reader),
 * independent of the processor. Payload { iss, iat, network, tx_hash, asset (CAIP-19), payer, logs: [...] } with the
 * settlement transaction's logs. The profile reads the amount from the ERC-20 Transfer logs itself: the transfers of
 * the asset from the payer, which must all go to one recipient. Returns { claims, checks, readable, observed?, why? },
 * observed = { value, to, network, tx_hash, t }.
 */
export function readSettlement(jwt, readerJwk) {
  let header, payload, signingInput, sig;
  try { ({ header, payload, signingInput, sig } = jwsParts(jwt)); } catch {
    return { claims: null, checks: [["well-formed settlement observation", false, "does not parse"]], readable: false, why: "does not parse" };
  }
  const checks = [["alg ES256", header.alg === "ES256", `alg ${header.alg}`],
    ["signature", !!readerJwk && es256ok(readerJwk, signingInput, sig), "ES256 by the settlement reader key the verifier trusts"]];
  const out = { claims: payload, checks, readable: false };
  if (!checks.every(c => c[1])) return { ...out, why: "the observation doesn't verify" };
  const p = payload;
  if (!isCaip19(p.asset) || !/^erc20:0x[0-9a-fA-F]{40}$/.test(p.asset.split("/")[1]) || p.asset.split("/")[0] !== p.network)
    return { ...out, why: "the asset is not an ERC-20 CAIP-19 id on the observation's network" };
  if (typeof p.payer !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(p.payer) || !Array.isArray(p.logs)) return { ...out, why: "no payer address or no logs" };
  const contract = p.asset.split(":").pop().toLowerCase(), payer = p.payer.toLowerCase();
  const moved = new Map();
  for (const l of p.logs) {
    if (String(l?.address).toLowerCase() !== contract || l?.topics?.[0] !== TRANSFER) continue;
    if (addrOfTopic(l.topics[1]) !== payer) continue;
    const to = addrOfTopic(l.topics[2]);
    if (!to || typeof l.data !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(l.data)) return { ...out, why: "a Transfer log that doesn't decode" };
    moved.set(to, (moved.get(to) ?? 0n) + BigInt(l.data));
  }
  if (moved.size === 0) return { ...out, why: "no transfer of the asset from the payer in the logs" };
  if (moved.size > 1) return { ...out, why: "transfers from the payer to more than one recipient: a split this profile doesn't read" };
  const [[to, amt]] = [...moved];
  return { ...out, readable: true, observed: { value: { amount: amt.toString(), unit: `caip19:${p.asset}` }, to, network: p.network, tx_hash: p.tx_hash, t: p.iat } };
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

/** A signed AP2 receipt (a plain ES256 JWT). */
export function readReceipt(jwt, processorJwk) {
  try {
    const { header, payload, signingInput, sig } = jwsParts(jwt);
    return { claims: payload, checks: [["alg ES256", header.alg === "ES256", `alg ${header.alg}`],
      ["signature", es256ok(processorJwk, signingInput, sig), "ES256 by the processor key the verifier trusts"]] };
  } catch { return { claims: null, checks: [["well-formed receipt JWT", false, "does not parse"]] }; }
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

export function analyseBundle(bundle, trust) {
  const gaps = new Set();
  const checkouts = (bundle.checkouts ?? []).map(t => readCheckout(t, trust));
  const settlements = (bundle.settlements ?? []).map(t => readSettlement(t, trust.settlementJwk));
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
      .map(x => ({ ...x, referenceRule: x.claims.reference === refs.sdk ? "closed issuer JWT (AP2 SDK)" : "closed presentation (spec text)",
        ...settledOf(x.claims, settlements) }));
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
  const orphanReceipts = (bundle.receipts ?? []).map(j => readReceipt(j, trust.processorJwk))
    .filter(x => !payments.some(p => [p.refs.sdk, p.refs.spec].includes(x.claims?.reference)));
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
  return { open, payments, orphanReceipts, constraints, gaps: [...gaps] };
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
 * The executed amount of one Success receipt, and the basis it rests on (AP2 #424). `closed` is the closed mandate's
 * value. Options: { strictAmount } (default false).
 *   - Default: a receipt with no amount takes the closed mandate's (amount_basis "closed_mandate"), as before;
 *   - strictAmount: an amount nothing but the closed mandate states is not established: the processor's effect gets no
 *     value, so AMEP answers unresolved (I7), need value, and `gap` names what is missing: "executed_amount" (the
 *     receipt states none) or "settlement" (the receipt cites a settlement that can't be read).
 * A receipt amount the profile can't read is unknown in either reading: no value, so unresolved (I7).
 * Returns { value (for the processor's effect, or null), settlement (the observed value and payee, or null), basis,
 *   readings: { receipt_vs_mandate, receipt_vs_settlement, settlement_vs_mandate }, gap, source?, split?, why? }.
 */
export function executedAmount(r, closed, { strictAmount = false } = {}) {
  const eq = (a, b) => a.unit === b.unit && a.amount === b.amount;
  const cmp = (a, b) => (!a || !b ? "not_established" : eq(a, b) ? "match" : "mismatch");
  const ra = r.amount ?? { status: "absent" };
  const stated = ra.status === "ok" ? ra.value : null;
  const st = r.settlement?.readable ? r.settlement.observed : null;
  const readings = {
    receipt_vs_mandate: ra.status === "uninterpretable" ? "uninterpretable" : cmp(stated, closed),
    receipt_vs_settlement: ra.status === "uninterpretable" ? "uninterpretable" : cmp(stated, st?.value),
    settlement_vs_mandate: cmp(st?.value, closed),
  };
  const cited = !!r.settlementRef;
  let value = null, basis, gap = null;
  if (ra.status === "uninterpretable") { basis = "none"; gap = "interpretable_amount"; }
  else if (stated) { value = stated; basis = "receipt"; if (strictAmount && cited && !st) { value = null; basis = "none"; gap = "settlement"; } }
  else if (!strictAmount || st) { value = closed; basis = "closed_mandate"; }
  else { basis = "none"; gap = cited ? "settlement" : "executed_amount"; }
  if (st) basis = "settlement";
  return { value, settlement: st, basis, readings, gap, ...(ra.status === "ok" ? { source: ra.source, figure: ra.figure, ...(ra.split ? { split: ra.split } : {}) } : {}),
    ...(ra.status === "uninterpretable" ? { why: ra.why } : {}), ...(cited && !st ? { settlement_unreadable: r.settlement?.why ?? "no observation of the cited settlement is presented" } : {}) };
}

/** The open mandate's constraints as AMEP claims, only where AMEP expresses them exactly. */
export function claimsFromOpen(oc, constraints) {
  const out = { actions: ["payments.send"], resources: ["payee:*"], ceiling: "financial", limits: [] };
  const problems = [];
  if (Number.isInteger(oc.iat)) out.nbf = oc.iat;
  if (Number.isInteger(oc.exp)) out.exp = oc.exp; else problems.push("the open mandate has no exp; AMEP needs an expiry");
  const ref = constraints.find(k => k?.type === "payment.reference");
  for (const k of constraints) {
    if (k.type === "payment.allowed_payees" && Array.isArray(k.allowed))
      out.resources = k.allowed.map(p => `payee:${p.id}`);
    if (k.type === "payment.amount_range") {
      const max = amountValue(k.max, k.currency);
      if (max === null) problems.push(`amount_range max ${k.max} ${k.currency} is not an integer amount in a known currency's minor units`);
      else out.limits.push({ unit: max.unit, per_call: max.amount });
    }
    if (k.type === "payment.budget") {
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

export const ap2 = { id: "ap2", analyseBundle, claimsFromOpen, readSdJwt, readReceipt, readCheckout, readSettledAmount, readSettlement, executedAmount,
  paymentResource, majorUnits, majorDecimal, amountValue, splitChain };
