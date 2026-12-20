# "Held at T": AMEP's blind answers for a shared SCITT entry

On the IETF SCITT list (20 December 2026, "Point-in-time verification: proving what a Transparency Service held at time T"), Justin Dobson posted one shared entry and four times, and committed his own answers by hash, timestamped in Bitcoin, before anyone else answered. The entry is a SAG-CTR Trust Withdrawal that Dick Brooks registered in the sebbi.pro Transparency Service. AMEP's answers were posted to the list before his were revealed. They are pinned here as they were sent.

- `receipt.cose`: the receipt as served at the entry URL (598 bytes, SHA-256 `e3c4fc18…5d1d`).
- `decode.py`: prints what the receipt carries, with no dependencies: `python3 -I decode.py receipt.cose`.
- `answers.json`: AMEP's answers and the rule behind them.

## What the receipt carries

A COSE_Sign1 signed with EdDSA, issuer `https://sebbi.pro`, verifiable data structure 3, and an inclusion proof at index 11473 with 11 path hashes. The payload is detached. There is **no signed time and no anchor**. The registration time, 2026-12-11T21:16:56Z, is the service's own clock, stated in the email but not in anything signed. The signature was not checked, because the service's key was not available from a key set.

## AMEP's rule

A *not after* bound for an entry comes only from a signed time over a head that includes it (Section 5.12.11, basis `log_time_honest:<log>`), or from a timestamp of that head, with the timestamp's accuracy added (Section 5.12.8). Inclusion gives no *not before* bound, so AMEP never answers "not held" from a registration time.

| T | From the receipt alone | With a signed head time of 21:16:56Z | With a Bitcoin anchor at header time B |
|---|---|---|---|
| T1 2026-12-11T21:00:00Z | not established | not established | held only if B ≤ T − 7200 s |
| T2 2026-12-11T21:30:00Z | not established | held, on the service's clock | held only if B ≤ T − 7200 s |
| T3 2026-12-12T01:08:00Z | not established | held, on the service's clock | held only if B ≤ T − 7200 s |
| T4 2026-12-12T01:09:00Z | not established | held, on the service's clock | held only if B ≤ T − 7200 s |

The anchor rule matches the one Tiago Pinto proposed on the thread: an anchor after T gives only a *not after* bound, and within 7200 s of T the answer can't be decided.

## What this shows

A verifier holding only the receipt can't answer "as of T" at all, because the receipt carries no time. If a receipt carried its anchor, or at least a signed time over the head, any verifier could answer offline, without asking the service.

The comparison with the reference answers, and with any other implementation that answered blind, will be added here once they are published.
