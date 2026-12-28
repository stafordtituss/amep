# CoSAI WS4 #410, pattern 4: when is a rollback record beside a receipt a contradiction?

giskard09 (Rama) read AMEP's Python and JavaScript cores at `f92c096` and reported, on cosai-oasis/ws4-secure-design-agentic-systems#410 (comment 8126793850), that the I11 check of spec 5.14 rule 4 blamed the server for contradicting itself before checking the receipt's signature, the receipt's binding to the call, or that the `not_executed` record came from an operator other than the agent host's. His cases were p4-04 (the agent side's `not_executed` in place of the service's), p4-08 with the service's statement altered, and p4-08 with receipt `e-1` altered. Daniel Carredano's ADAE reader (danielcarredano/ADAE#95) and his check 5 on stafordtituss/amep#256 set the reading this folder holds AMEP to.

**Order.** The readings on `main` at `a9f7a3b` were recorded first. `expected.json` was committed next, before any change to a verifier. Then the packets, `build.mjs` and `run.py`, with `results-main-a9f7a3b.json`, the run on `main`. The fix came after, and `results.json` is the run on this branch. No expected reading was changed to match a result.

## The fixture

The pattern 4 fixture of `interop/cosai-ws4-pattern4`, with its keys, plus two observer keys: `other-service` (operator `op:other.example`) and `storage-service-2`, a second key of the storage service's operator (`op:storage.example`). `i11-01` is byte-identical to `p4-08`. The other rows use p4-09's wider grant window, so none of them turns on the receipt's order against the grant's `nbf`. The keys are test keys derived from public labels. Never use them for anything real.

## Results

All three verifiers (the two package CLIs and the TypeScript reference verifier) agree on every row, on `main` and on this branch.

| Row | Case | `main` at a9f7a3b | This branch | giskard09's claim |
|---|---|---|---|---|
| i11-01 | p4-08 as is | `violated` (I11), server | the same | (control) |
| i11-02 | p4-08, wider window | `violated` (I11), server | the same | (control) |
| i11-03 | `not_executed` signed by the agent host's key (p4-04 beside a receipt) | `violated` (I11), server | `preserved`: read on the service's receipt | held |
| i11-04 | `not_executed` altered after signing | `unresolved` (I7), `call_statement_signature` s-svc, `invalid` | the same | didn't hold: rule 1 already ran first |
| i11-05 | `not_executed` bound to another call | `unresolved` (I7), `call_statement_binding` s-svc | the same | didn't hold: rule 2 already ran first |
| i11-06 | receipt `e-1` altered after signing | `violated` (I11), server | `unresolved` (I7), `receipt_signature` e-1, `invalid` | held |
| i11-07 | receipt bound to another call | `violated` (I11), server | `unresolved` (I7), `receipt_binding` e-1 | held |
| i11-08 | receipt under another operator's key, naming storage.example | `violated` (I11), server | `preserved`: that party's receipt, read as any other | held (beyond the three cases reported) |
| i11-09 | receipt under a second key of the service's operator | `violated` (I11), server | the same, with the proof below | (control) |

**The proof.** Where the server is blamed (i11-01, i11-02, i11-09), the result carries a `contradiction` member: both records by digest, the key or keys they verify under, the operator where the key set names one, and the digest of the call both are bound to (spec 10.5.1). `run.py` re-checks each from the two records and `keys.json` alone, without the rest of the packet.

**What it doesn't do.** A `not_executed` record from the agent host's side beside a receipt is not read as the host contradicting itself, or as a host misstatement: it shows nothing for a `write_shared` call (rule 5), and the call is read on the receipt. A rollback after a receipted write still can't be said in AMEP (see `interop/cosai-ws4-pattern4`).

## Run it

```
node interop/cosai-ws4-pattern4-contradiction/build.mjs      # keys.json and packets/
python3 -I interop/cosai-ws4-pattern4-contradiction/run.py   # results.json, and the proofs re-checked
```
