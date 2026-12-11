# AAuth response signing through intermediaries: test cases

Shared RFC 9421 test cases for the response-signing text Nicholas Irving proposed for AAuth (section 6, "Responses through intermediaries"), with the three refinements discussed on openid-specs-aauth: one unambiguous chain, the received digest used byte for byte, and an optional modification class on the `AAuth-Received-Digest` entry.

```
python3 -I gen.py      # rebuilds keys.json and fixtures/ (deterministic TEST keys, Ed25519)
python3 -I check.py    # checks every fixture against expected.json
```

**Committed before the run.** `expected.json` was written before any fixture or checker code. Its SHA-256 is `0cbbd8f178f35a07746fe244ce302cfc4d243114dd1ad8be26836fc6693b480d`, and the first run matched it on all 11 fixtures.

| Fixture | What happens | Expected |
|---|---|---|
| 01 | A CDN reorders fields and adds `Via`; nothing covered changes (6.1) | verifies, chain `res` |
| 02 | The resource signs at its own edge (6.2) | verifies, chain `edge` |
| 03 | One gateway redacts the card number and re-signs (6.3) | verifies, `gw` → `res`, class `redact` |
| 04 | The gateway re-signs although the upstream signature had failed | fails, `upstream_signature_invalid` |
| 05a | The re-signer changes `@status` | fails, `upstream_signature_invalid` |
| 05b | The re-signer changes `content-type` | fails, `upstream_signature_invalid` |
| 06 | Only the compression changes (6.5) | verifies, `gw` → `res`, class `none` |
| 07 | The re-signer writes no `AAuth-Received-Digest` entry | fails, `missing_received_digest` |
| 08a | Two signatures both cover the resource's signature | fails, `ambiguous_chain` |
| 08b | Two signatures share one label | fails, `duplicate_label` |
| 09 | Two hops: one gateway redacts, a second narrows | verifies, `gw2` → `gw1` → `res` |

**What the checker decides, and what it doesn't.** It verifies the chain back to a key with the resource role and reports which party produced each version, and the class each re-signer declared. Whether a change was *permitted* is policy (section 7), and is out of scope here.

**Limits.** The structured-field parsing covers the shapes these fixtures use, not all of RFC 8941. The keys are deterministic TEST keys. A second, independent implementation run on the same fixtures is the real test, and is very welcome.
