# APE as a downstream set

JFrog's APE repository publishes three AMEP verdicts (`upstream/2d13bcc/`). Every AMEP release should be able to say which of them it would change, so JFrog learns it from AMEP's release notes, not from their own CI.

AMEP's downstream registry (`downstream/registry.json`, with `tools/downstream_check.py` and the verdict-change release file) is proposed in #258 and isn't on main yet. Until it lands, this is APE's entry in the same shape, and `check.py` in this folder is what enforces it: it fails when the verifier's result for any of these packets differs from what APE published. When #258 lands, the entry below moves into `downstream/registry.json` as is, and a deliberate change to one of these verdicts goes in the release's verdict-change file instead of failing CI.

```json
{
 "id": "jfrog-ape-published",
 "adopter": "Carmit Hershman (JFrog, Agentic Process Evidence)",
 "source": {
  "url": "https://github.com/jfrog/agentic-process-evidence/tree/2d13bcc90892902ff66dc1e88ce2f0abf9a5739e/integrations/amep/Evidence_Predicate/examples",
  "commit": "2d13bcc",
  "note": "verdict statements example_{1,2,3}.json, vendored in interop/jfrog-ape/upstream/2d13bcc; the packets are interop/jfrog-ape/release-gate/fixtures, built by release-gate/generate.py"
 },
 "visibility": "public",
 "root": "interop/jfrog-ape/release-gate/fixtures",
 "keys": "keys.json",
 "acknowledged_source": "predicate.verdict of APE's example_1, example_2 and example_3 at 2d13bcc",
 "packets": [
  {
   "path": "preserved/amep-packet.json",
   "sha256": "ccd279497d8d11ddb740eeb15c0f3437707b460239a0d0a9a5286b7b9a813d5a",
   "acknowledged": {"outcome": "preserved", "invariant": "-", "blame": null, "first_gap_need": null}
  },
  {
   "path": "violated/amep-packet.json",
   "sha256": "965ed9b169fae8ad5ad81d704f5f030b7b42e0dcbe58243b006ffaecb1ddaf18",
   "acknowledged": {"outcome": "violated", "invariant": "I2", "blame": "agent", "first_gap_need": null}
  },
  {
   "path": "unresolved/amep-packet.json",
   "sha256": "73dee6644fc3ce470f2af321342f3c605284eb6d3c2d4c8f5310cebf7319649c",
   "acknowledged": {"outcome": "unresolved", "invariant": "I7", "blame": null, "first_gap_need": "receipt"}
  }
 ]
}
```
