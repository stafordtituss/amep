# Two Issuers and a shared collector

Two Issuers compare a registry entry with the protocol version in one synthetic MCP `initialize` reply. All four Measurement Capsules report `CONSISTENT`. The same two Issuers, keys, declaration, reply bytes and observation time appear in both pairs. Only the acquisition path and the records that bind it to a capsule change.

- In [the shared pair](data/shared), both signed Issuer intakes name the same signed [capture](data/evidence/captures/actor-feed.json). Its SHA-256 is `bff3e474514cf04e4362bc16c5124f3a533235ef3badd71dc3091da7130c69e3`. Both chains end at the same two-frame log.
- In [the control pair](data/control), each intake names its own signed capture and log. The [north](data/evidence/captures/north-tap.json) and [south](data/evidence/captures/south-tap.json) logs carry the same reply bytes. Their signatures and differing digests alone leave common control unresolved.

Each [capsule](data/shared/north/capsules.jsonl) uses the closed `/0.2` body from [Measurement Capsule -01](https://www.ietf.org/archive/id/draft-templeman-scitt-measurement-capsule-01.html). For the issue 7 experiment, each Issuer's signed [intake](data/shared/north/issuer-intake.json) declares `NONE_OF_LISTED_RELATIONS` at `observed_at`. The intake and capture are fixture-specific evidence formats. The capsule commits to both in `sources`, and the Issuer signs the containing batch.

The [control record](data/control-record.json) supplies the synthetic key assignments, ultimate controllers and capture topology at the time of observation. Under those premises the Issuers are organisationally separate from each other and from the measured party in both pairs. The endpoint operator controls the shared collector. The control pair has two direct acquisition paths with separate operators, hosts, interfaces and administrators within the stated scope. Withhold the topology after signature verification and the shared capture is still identifiable, while source independence in the control pair remains unresolved. All signing seeds are public test data.

## Replay

From this directory, with Python 3.12:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python verify.py
python test_controls.py
```

The verifier checks the capsule IDs, singleton Merkle roots, four COSE batch signatures, four signed intakes, three distinct signed captures, log digests and the reply bytes. [cases.json](cases.json) gives the expected identities for each pair. To check byte-for-byte regeneration, choose a new or empty output directory:

```sh
python build.py rebuilt
diff -r data rebuilt
```

An optional [cross-check](crosscheck.py) uses the draft author's [Appendix A checker and corpus](https://github.com/CSOAI-ORG/councilof-ai/tree/a9ff53af24fc9676fe464806d3b631e55f049ced/docs/ietf/measurement-capsule-01/test-vectors). With its dependencies installed, run `python crosscheck.py /path/to/test-vectors`. The script pins both input files by SHA-256 and checks capsule rules, inclusion and COSE signatures.

## Question for AMEP

[AMEP §12.5.1](https://github.com/stafordtituss/amep/blob/71ff0dced06ece4705445d9fe8159b027ef0a42c/spec/amep-v0.2.md#L1247-L1262) describes the source of an effect receipt or call statement. Its [two-operator vector](../../vectors/must-reject/two-operators--receipts-made-from-one-collector-on-the-host-s-side.json) supplies a higher-impact effect and exercises I10. The capsules here measure protocol-version agreement for one reply. The replay produces measurement and acquisition results only.

Which signed fields from each pair could supply `source.kid` or `source.operator` in an AMEP record, and what additional evidence would establish control of that source at `observed_at`?
