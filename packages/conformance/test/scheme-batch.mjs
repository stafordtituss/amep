// The JavaScript side of tools/scheme_check.py: reads { cases: [{ pk, msg, sig }], events: [...] } (hex strings and
// Nostr events) as JSON on stdin, and writes the JS exam record for BIP-340, the JS verdict on every case, and the JS
// reading of every event, as JSON on stdout. Node built-ins only.
import { readFileSync } from "node:fs";
import { verify, verifyNostrEvent } from "../src/schemes/bip340.mjs";
import { bip340Scheme, bip340Vectors, createRegistry } from "../src/schemes/registry.mjs";

const input = JSON.parse(readFileSync(0, "utf8"));
const hex = s => Buffer.from(s, "hex");
const exam = createRegistry().exam("nostr-bip340/1");
// the plug-in path: a toy that accepts everything, and AMEP's own verifier registered as a plug-in
const reg = createRegistry({ builtins: false });
const toy = reg.register({ name: "x-toy-accept-all/1", verifier: { name: "toy", version: "0" }, verify: () => true, vectors: bip340Vectors() });
const plug = reg.register({ ...bip340Scheme(), name: "x-bip340-plugin/1" });
const out = {
  exam,
  plugins: { toy: { status: toy.status, passed: toy.passed, failed: toy.failed.length }, bip340: { status: plug.status, passed: plug.passed, by: plug.by } },
  results: input.cases.map(c => verify(hex(c.pk), hex(c.msg), hex(c.sig))),
  events: input.events.map(e => { const r = verifyNostrEvent(e); return { ok: r.ok, id_ok: r.id_ok, sig_ok: r.sig_ok }; }),
};
process.stdout.write(JSON.stringify(out));
