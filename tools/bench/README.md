# Verifier benchmark

Times both reference verifiers, the Python core (`packages/python`) and the JavaScript core (`packages/js`), on the same packet bytes:

- **(a)** every single-packet vector of the core, approval-path and delegation-continuity suites, and the cross-packet sequences replayed with state;
- **(b)** synthetic packets scaled in calls (10 to 4,096, the most one packet may hold under spec 12.1, plus a 10,000-call packet both must reject) and in delegation depth (1 to 32 hops);
- **(c)** sequences of 10 to 1,000 packets judged in order with one carried state that grows by one operation per packet.

```
python3 -I tools/bench/bench.py --out results.json   # the full run, about 10 minutes
python3 -I tools/bench/bench.py --quick              # a smoke test, under a minute
python3 -I tools/bench/bench.py --only depth         # one family
```

It prints p50 and p95 per packet and peak memory per verifier, checks every outcome, flags super-linear scaling, and with `--out` writes a JSON summary with the machine, the tool versions and the commit. Files:
- `bench.py`: the driver;
- `workloads.py`: the synthetic packets, signed with deterministic test keys;
- `run_py.py`, `run_js.mjs`: the timed loops, one fresh process per workload;
- `results/`: summaries of recorded runs. The latest is in [EVALUATION.md, section 8](../../EVALUATION.md#8-performance-and-sizes-ameps-own-measurement-not-independent).

Numbers from one machine don't transfer to another, so compare runs on one machine, and include the summary JSON with any number you report.
