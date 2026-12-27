# Downstream sets

Outside packet sets that AMEP reruns on every change. See `docs/downstream.md` for how it works and how to register a set.

- `registry.json`: the registered sets and the acknowledged result for each packet.
- `sets/`: public sets, built from their sources by `make.*` (each has `--check`).
- `EXPECTED.md`: what the check had to report on #187, written before the tools.
- `private/` (ignored by git): hash-only sets, run locally by the maintainer before each release with `tools/downstream_check.py --private DIR`.
