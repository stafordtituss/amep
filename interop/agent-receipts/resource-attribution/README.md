# Who named the resource: Agent Receipts import regression cases

Three inputs from **Mikhail Sergeev**, published at [WEXP-dev/wexp-interop@008fcb8](https://github.com/WEXP-dev/wexp-interop/tree/008fcb830f276595243e8b68009ec37a6905dfc4/docs/reviews/amep-resource-attribution-001), copied here unchanged into `inputs/`. They are three alternative single-receipt Agent Receipts histories, sharing one receipt id and signed with the public obsigna fixture key. Their signed sources differ only in the target they name: none, `host:commands`, or `host:batch`.

**The question.** When a recipient holds only the importer's AMEP effect, can it tell a resource the issuer named from one the importer's tool map supplied? Before this change it couldn't. The example tool map fixes `system.command.execute` as `host:commands`, so all three imported as `host:commands`, including the receipt that names `host:batch`. And nothing in the effect showed which.

**What changed in the importer** (`packages/conformance/src/import.mjs`):
- **A fixed map entry can't override a resource the record names.** If the record names its own resource and the map's fixed resource differs, the record is not imported, and the reason is stated. The adapter's rule was already "never invent a value"; this applies it to the resource.
- **The effect says where its resource came from:** `resource_from` is `record` (a template filled from the record) or `map` (a fixed entry).
- **The effect is bound to the exact source:** `source_sha256` is SHA-256 of the RFC 8785 form of the complete signed receipt, proof included. That is not Agent Receipts' `receiptHash`, which leaves the proof out, so the two are not interchangeable. As Mikhail noted, the final representation of a source reference is still open.

Both members are in the importer's `x-agent-receipts` member. Other profiles' effects are unchanged.

```
node interop/agent-receipts/resource-attribution/run.mjs
```

| Input | Result |
|---|---|
| `no-target` | imported as `host:commands`, `resource_from: map` |
| `host-commands` | imported as `host:commands`, `resource_from: map` (the map agrees with the record) |
| `host-batch` | **not imported**: the record names `host:batch`, the map fixes `host:commands` |

**Pre-commitment.** `expected.json` was committed on its own (689e437) before the runner or the importer change was run. All 3 match. The two `source_sha256` values equal the SHA-256 values Mikhail's publication states for the complete canonical signed objects, which is an independent check of the digest.

**Limits.** The inputs are synthetic and use a public test key. These cases test the importer's attribution only. They make no claim about real execution, independent observation or a WEXP integration, as Mikhail's own publication also states.
