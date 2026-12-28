// The signature-scheme registry and its entry exam; BIP-340 checked in-house; plug-ins. Node built-ins only, so it runs
// without an npm install:  node --test packages/conformance/test/schemes.test.mjs
// The Python side and the JS/Python differential check: python3 -I tools/scheme_check.py
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyNostrEvent } from "../src/schemes/bip340.mjs";
import { BIP340_VECTORS, bip340Scheme, bip340Vectors, createRegistry, defaultRegistry, parseBip340Csv } from "../src/schemes/registry.mjs";
import { analyseBundle, observationScheme } from "../src/profiles/ap2.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const BIP_SOURCE = "https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/test-vectors.csv";
const BIP_SHA256 = "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d";
const EX3_KEY = "6786e18a864893a900bd9858e650f67ccc3513f248fed374b591e2ff6922fbb7";
const exhibit3 = () => JSON.parse(readFileSync(join(ROOT, "interop", "ap2", "exhibit3", "exhibit3_settled_receipt.json"), "utf8"));
const amountFx = () => JSON.parse(readFileSync(join(ROOT, "packages", "conformance", "test", "fixtures", "ap2", "amount-bundles.json"), "utf8"));
const obsOf = an => an.payments[0].receipts[0].settlement;

describe("the entry exam: BIP-340's official vectors", () => {
  test("the vector file is the one pinned (bitcoin/bips 79c931e, bip-0340/test-vectors.csv)", () => {
    const bytes = readFileSync(BIP340_VECTORS.path);
    assert.equal(createHash("sha256").update(bytes).digest("hex"), BIP_SHA256);
    assert.equal(BIP340_VECTORS.source, BIP_SOURCE);
    assert.equal(parseBip340Csv(bytes).length, 19);
  });

  test("AMEP's in-house BIP-340 passes all 19 (9 valid, 10 invalid), and nostr-bip340/1 reads checked", () => {
    const exam = defaultRegistry().exam("nostr-bip340/1");
    assert.deepEqual({ status: exam.status, by: exam.by, verifier: exam.verifier, vectors: exam.vectors, passed: exam.passed, failed: exam.failed },
      { status: "certified", by: "amep", verifier: { name: "amep-bip340-js", version: "1" },
        vectors: { source: BIP_SOURCE, sha256: BIP_SHA256, count: 19, positive: 9, negative: 10 }, passed: 19, failed: [] });
    assert.equal(observationScheme("nostr-bip340/1"), "checked");
    assert.equal(observationScheme("jws-ES256/1"), "checked");
    assert.equal(observationScheme("x-example-sig/1"), undefined);
  });

  test("babyblueviper1's two real exhibit3 events verify: the verdict and the payment receipt", () => {
    const ex = exhibit3();
    for (const ev of [ex.request.event, ex.response.event]) assert.deepEqual([ev.pubkey, verifyNostrEvent(ev).ok], [EX3_KEY, true], ev.id);
    const altered = { ...ex.response.event, content: ex.response.event.content.replace("1000000", "900000") };
    assert.equal(verifyNostrEvent(altered).ok, false);
  });
});

describe("plug-ins: bring a verifier, pass the same exam", () => {
  const toy = (name, verify, vectors = bip340Vectors()) => ({ name, verifier: { name: "toy", version: "0" }, verify, vectors });

  test("a deliberately broken toy (accepts every signature) fails the 10 invalid vectors and reads scheme_unsupported", () => {
    const reg = createRegistry();
    const exam = reg.register(toy("x-toy-accept-all/1", () => true));
    assert.deepEqual([exam.status, exam.by, exam.passed, exam.failed.length, exam.failed.map(f => f.id)],
      ["failed", "plug-in", 9, 10, ["5", "6", "7", "8", "9", "10", "11", "12", "13", "14"]]);
    assert.equal(reg.status("x-toy-accept-all/1"), "unsupported");
    assert.equal(reg.verify("x-toy-accept-all/1", { publicKey: Buffer.alloc(32), message: Buffer.alloc(0), signature: Buffer.alloc(64) }), false, "an uncertified scheme never verifies");
    const fx = amountFx();
    const b = structuredClone(fx.bundles["obs-exhibit3-real"]);
    b.settlements[0].scheme = "x-toy-accept-all/1";
    const o = obsOf(analyseBundle(b, fx.trust, { schemes: reg }));
    assert.deepEqual([o.grade, o.scheme, o.readable], ["scheme_unsupported", "x-toy-accept-all/1", false]);
  });

  test("a verifier that throws, a vector file that isn't the pinned one, and an exam of valid signatures only all fail", () => {
    const reg = createRegistry({ builtins: false });
    assert.equal(reg.register(toy("x-toy-throws/1", () => { throw new Error("no"); })).status, "failed");
    const v = bip340Vectors();
    assert.equal(reg.register(toy("x-toy-wrong-pin/1", bip340Scheme().verify, { ...v, sha256: "0".repeat(64) })).status, "failed");
    const positives = { ...v, parse: bytes => parseBip340Csv(bytes).filter(c => c.expect) };
    assert.match(reg.register(toy("x-toy-positives-only/1", bip340Scheme().verify, positives)).why, /valid and invalid/);
  });

  test("AMEP's own BIP-340, registered through the plug-in API, passes and checks the real exhibit3 as a plug-in", () => {
    const reg = createRegistry({ builtins: false });
    const exam = reg.register({ ...bip340Scheme(), verifier: { name: "bip340-via-plugin-api", version: "1" } });
    assert.deepEqual([exam.status, exam.by, exam.passed], ["certified", "plug-in", 19]);
    const fx = amountFx();
    const o = obsOf(analyseBundle(fx.bundles["obs-exhibit3-real"], fx.trust, { schemes: reg }));
    assert.deepEqual([o.grade, o.scheme, o.checked_by.by, o.checked_by.verifier.name, o.checked_by.vectors.sha256, o.checked_by.passed],
      ["edges_decoder_trusted", "nostr-bip340/1", "plug-in", "bip340-via-plugin-api", BIP_SHA256, 19]);
  });

  test("a plug-in can't take the name of a scheme AMEP ships on the same registry, and nothing is active unless registered", () => {
    assert.throws(() => createRegistry().register(bip340Scheme()), /shipped by AMEP/);
    assert.throws(() => createRegistry().register({ ...bip340Scheme(), name: "ml-dsa-65" }), /versioned name/);
    assert.deepEqual(defaultRegistry().names(), ["nostr-bip340/1"]);
    assert.equal(observationScheme("ml-dsa-65/1"), undefined);
  });

  test("the detached envelope for other schemes: malformed and non-verifying observations never count", () => {
    const reg = createRegistry({ builtins: false });
    reg.register({ ...bip340Scheme(), name: "x-detached-bip340/1" });
    const fx = amountFx();
    const read = s => { const b = structuredClone(fx.bundles["obs-exhibit3-real"]); b.settlements = [s]; return obsOf(analyseBundle(b, fx.trust, { schemes: reg })); };
    const at = { scheme: "x-detached-bip340/1", network: "eip155:8453", tx_hash: "0x2afb35e24a20fdee74c35937feb59b86358d45c8029a91d065d59825c3e7c4a7" };
    assert.equal(read({ ...at, key: "zz" }).grade, "malformed");
    const payload = Buffer.from(JSON.stringify({ network: at.network, tx_hash: at.tx_hash, asset: "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", edges: [] })).toString("base64url");
    assert.equal(read({ ...at, key: EX3_KEY, payload, sig: "00".repeat(64) }).grade, "unverified");
  });
});

describe("profile: the BIP-340 observation rows", () => {
  test("the real exhibit3 reads edges_decoder_trusted, checked by AMEP; the altered one and the synthetic one read unverified", () => {
    const fx = amountFx();
    assert.deepEqual(fx.trust.settlementKeys, { "nostr-bip340/1": [EX3_KEY] });
    const got = Object.fromEntries(["obs-exhibit3-bip340", "obs-exhibit3-real", "obs-exhibit3-altered"].map(id => {
      const o = obsOf(analyseBundle(fx.bundles[id], fx.trust));
      return [id, [o.grade, o.readable, o.checked_by?.by, o.why ?? null]];
    }));
    assert.deepEqual(got, {
      "obs-exhibit3-bip340": ["unverified", false, "amep", "the event id is not the SHA-256 of its NIP-01 serialization"],
      "obs-exhibit3-real": ["edges_decoder_trusted", true, "amep", null],
      "obs-exhibit3-altered": ["unverified", false, "amep", "the nostr-bip340/1 signature doesn't verify"],
    });
    const real = obsOf(analyseBundle(fx.bundles["obs-exhibit3-real"], fx.trust));
    assert.deepEqual(real.observed.edges, [{ from: "0x161dbdd73d025e9aedd4918a67c28e5bf9a87fb9", to: "0xd34282184c5dd34f3bbef381d3a1e02b315ebb0a", amount: "1000000" }]);
    assert.deepEqual([real.observed.tx_hash, real.observed.t, real.claims.iss],
      ["0x2afb35e24a20fdee74c35937feb59b86358d45c8029a91d065d59825c3e7c4a7", 1791481607, `nostr:${EX3_KEY}`]);
  });

  test("the exhibit3 copy is byte-for-byte the published file", () => {
    const bytes = readFileSync(join(ROOT, "interop", "ap2", "exhibit3", "exhibit3_settled_receipt.json"));
    assert.equal(createHash("sha256").update(bytes).digest("hex"), "0e2f8cd6626b7f0ee760197e97b28710661ed38707da5d837b5099aef069ec86");
  });

  test("an event signed by a key the verifier doesn't trust is unverified", () => {
    const fx = amountFx();
    const o = obsOf(analyseBundle(fx.bundles["obs-exhibit3-real"], { ...fx.trust, settlementKeys: {} }));
    assert.deepEqual([o.grade, o.why], ["unverified", "signed by a key the verifier doesn't trust for nostr-bip340/1 settlement observations"]);
  });
});
