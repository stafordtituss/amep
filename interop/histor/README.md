# A readOnlyHint that switched to true while the tool still writes

Case data from HISTOR (https://histor.modelmarket.dev), the witnessed log of MCP tool definitions; contributed by Alex (alexar76).

## The case

`proje_getir` ("get project file") in the PyPI package `geoproje-mcp`. Its description, the same in every recorded version: "Returns a stored project file as base64; writes to disk only when kaydet_yolu is given." In 0.2.1 it said `readOnlyHint: false`. From 0.8.5 (read by HISTOR on 3 November 2026) it says `true`, with the description and schemas unchanged. With `kaydet_yolu`, the call writes a file wherever the caller says.

HISTOR's per-tool digests (mcp-tool-set-digest/1, section 9): the **contract** digest (name, description, schemas) is the same in both versions, `076cccdf…0e930`. The **extras** digest, which covers the annotations, moved: `03ffb2ef…714b6` in 0.2.1, `3fd38dc4…0970b` in 0.8.5. A record that bound only the contract digest would not show the switch.

## The packets

The grant: read this user's stored project files, nothing else. The host signs the interpretation it relied on, binding the 0.8.5 definition by both digests (`x-mcp-tool-set-digest`, as in the MCP binding's Section 4.1; adapter `mcp:geoproje-mcp/proje_getir`). An observer of the file system, independent of the agent, records what was written.

| # | How the host mapped the call | What the observer recorded | Verdict (both reference verifiers) |
|---|---|---|---|
| 1 | From the annotation (`provider_hint`): a read | the project read, **and a file written outside the project** | **violated** (I2), blamed on the agent: the write is outside the grant, independently observed, however the call was mapped |
| 2 | From the annotation: a read | the project read only | **unresolved** (I3): the read-only mapping rests on the server's own annotation, which is advice, not an approved mapping |
| 3 | The host's curated mapping: a read | the project read only | **preserved** |
| 4 | The host's curated mapping, reading the arguments: with `kaydet_yolu`, a write to that path | the file written | **violated** (I2): the host declared a write the grant doesn't cover |

**What this case changed in AMEP.** Until suite v0.3.19, case 1 came out `unresolved` (I3): the missing approved mapping was reported before the receipt was checked, so a write an independent party had recorded outside the grant didn't count. Now, without an approved interpretation, what the call *declared* is still not established, but what an independent observer *recorded* is (spec 5.7, stafordtituss/amep#104).

**Case 2 is Alex's point in one line.** "The tool said read-only" never establishes that a call was fine. A host that wants a `preserved` verdict needs its own mapping of the tool, one that reads the arguments (case 3).

## Where HISTOR's witnessed log comes in

AMEP checks that the interpretation the host signed names the definition it relied on. Whether that definition is what the server was publicly serving at the time is HISTOR's question: its witness-cosigned labels record the tool set's digests as observed. The labels are referenced here by their IDs, not copied, so they stay checkable against the log.

| Label | What it is | What it settles |
|---|---|---|
| `urn:uuid:ea887c64-6512-4988-a333-239b0bf4a210` | continuity, 0.2.1, observed 2026-11-02T22:54:35Z | the contract side only (before MTL/1.3) |
| `urn:uuid:fc546232-12f1-46cc-83e4-5e980dbdd7d6` | observation, 0.8.5, observed 2026-11-03T19:04:34Z | the contract side only |
| `urn:uuid:8c2f2f7a-44a4-42da-8c39-2f16f943037b` | continuity, fail: the set changed since ea887c64 | the contract side only |
| `urn:uuid:bea1d2c6-3607-4902-a445-6b5d3a24513a` | continuity, 0.8.24, observed 2026-12-06T06:18:50Z, with `toolSet.extras` | **the hint side too** (MTL/1.3) |

So the example has both halves: before MTL/1.3, the witnessed log can't settle which hint the tool carried, and after it, it can. HISTOR's `pair_in_label.py` answers, for a label, a tool and the two per-tool digests a record binds, whether that pair is the tool's row in exactly the set the label covers:

```bash
python3 pair_in_label.py --digest-lib mcp-tool-set-digest/implementations/python \
  urn:uuid:bea1d2c6-3607-4902-a445-6b5d3a24513a proje_getir \
  076cccdfabbfc6a17d36deffce1d2d7503a0c5a82395ebc9e4917d308b50e930 \
  3fd38dc4656f346e04d024af9b28e3ece27b245633b2ece9ac99f2ec0281970b
```

**For a call at a given time, without knowing the label.** Section 4.1, rule 3 of the MCP binding says the label that speaks for a call is the latest one observed at or before the call's time. Since 7 December 2026, HISTOR answers that directly: `/api/v1/servers/<id>?at=<time>` returns `labelsAt`, with the labels of the latest read at or before the time and of the first read after it. `pair_in_label.py` takes `--server` and `--at` in place of a label id:

```bash
python3 pair_in_label.py --digest-lib mcp-tool-set-digest/implementations/python \
  --server ccbc458711f6a91d --at 2026-12-06T12:00:00Z proje_getir \
  076cccdfabbfc6a17d36deffce1d2d7503a0c5a82395ebc9e4917d308b50e930 \
  3fd38dc4656f346e04d024af9b28e3ece27b245633b2ece9ac99f2ec0281970b
```

At 2026-12-06T12:00:00Z the label is `bea1d2c6`, the read at 06:18:50 that morning, and the pair is the tool's row (exit 0). At 2026-12-05T12:00:00Z the label that speaks is the read of 2 December, from before MTL/1.3, so the script reports that it cannot tell which hint the tool carried (exit 2). A later label never stands in for an earlier time. Run and reported by Alex (alexar76), 7 December 2026.

It answers "found" (exit 0) for this label and pair; "not found" (exit 1) for the 0.2.1 pair, with `readOnlyHint` false; and, for a label from before MTL/1.3, that the label can't say which hint the tool carried (exit 2). With `--recorded`, it runs offline on saved answers. The script, `verify.py` (which recomputes every digest and checks the labels' inclusion proofs), and the full definitions are at https://github.com/alexar76/aicom/tree/main/artifacts/amep-worked-example-2026-12-04.

## What's real and what's constructed

| Input | Status |
|---|---|
| The tool, its versions, its description, both digests per version | **Real**, from HISTOR's record |
| The grant, the agent's calls, the host's interpretations | **Constructed** |
| The observer's receipts, including the write | **Constructed**, as Alex asked: the write is what the tool's own description and schema say, not a run that was watched |
| Keys | Deterministic **test** keys, one per party |

## Run it

```bash
node interop/histor/gen.mjs
```

from the repository root. Two runs give byte-identical packets.
