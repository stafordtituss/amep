# Checking the dispute packages by hand: six inputs the page let through

Laurie Scheepers (GRASP) checked every signed object in d1 and d2 by the steps of [`spec/verify-by-hand.md`](../../../spec/verify-by-hand.md), as it stood at `962f932e`, twice and without AMEP's code: once with jq, xxd, shasum and OpenSSL, and once with a checker in plain Python written from the spec sections the page cites (CodeTonight-SA/grasp#48). All nine objects verified. Laurie also found five inputs that the page's steps accepted and the spec refuses, and a receipt that could be moved from one case to the other. None of them affected d1 or d2 as published.

Each case here is d1 or d2 with one change. `expected.json` says what the page's steps and both reference verifiers must do with each. It was committed (91fc6b4) before the page, `tools/verify_by_hand.sh` or the cases changed.

| Case | Spec | The change | The page at 962f932e | Now, by hand | Both verifiers |
|---|---|---|---|---|---|
| h1 | 12.1 | `"limits": []` before the mandate's real `limits` | accepted: step 0 compared only the paths of values, and jq keeps the last copy | refused at step 0: the closing event of each object and array is compared too | `unresolved` (I7), malformed packet text |
| h2 | 12.2 | the bank's receipt signed again with a version-1 proof, in an `amep_version` "0.3" packet | accepted | refused at step 1: a 0.3 packet needs `"v": 2` on every object | `unresolved` (I7) |
| h3 | 12.2 | the receipt's `proof.alg` is ES256; its key is Ed25519 | accepted: `alg` is outside the signing input | refused at step 2: the proof's `alg` must be the key's | `unresolved` (I7) |
| h4 | 12.4 | the bank's key marked `"revoked": true` | accepted | refused at step 2 | `unresolved` (I7) |
| h5 | 12.4 | the bank's key's `exp` one second before the receipt's `executed.t` | accepted | refused at step 2: the object is placed in its key's interval by its own time | `unresolved` (I7) |
| h6 | 5.14 | d2 with d1's bank receipt in place of its own. Both use the ids `i-1` and `e-1` | accepted: neither receipt carried `invocation_digest` | refused at step 5: both receipts now carry `invocation_digest` | `unresolved` (I7), `invocation_digest` mismatch |

Both reference verifiers already refused h1 to h5 before this change. The gap was in the page and in `tools/verify_by_hand.sh`, which follows it. h6 needed the receipts themselves to change: every receipt in the five dispute packages now carries `invocation_digest`, and the verdicts are the same as before (`../gen.py`, 5/5 against `../expected.json`).

The page also left only `t` out of an approval's `effect_digest`. Section 5.10 leaves out `value.period_spent` too, and, for a capped approval, `value.amount`. The page says so now.

## Reproduce

```
python3 -I interop/payment-dispute/by-hand/check.py           # writes cases/, then checks
python3 -I interop/payment-dispute/by-hand/check.py --check   # rebuilds in memory and compares with cases/
```

The by-hand part runs `tools/verify_by_hand.sh` and needs jq, xxd, shasum and OpenSSL 3 or later (set `OPENSSL`). Without them it's skipped, and the script says so. Each case directory holds its own `keys.json`, since h4 and h5 change the key set rather than the packet. The object to check is the `path` in `expected.json`.

Thanks to Laurie for running the page as written, and for the step 0 command that also catches a repeat whose values have different shapes.
