# Downstream sets: how AMEP tells adopters their results moved

When AMEP changes a rule, the result on someone else's packets can change too. On 23 December 2026, PR #187 correctly moved the blame on 3 of 24 packets that FractalAI had pre-registered ten days earlier, and nothing told them. This check exists so that it can't happen silently again.

## What it does

- `downstream/registry.json` lists outside sets: who they belong to, where they come from, and the result each packet was expected to give.
- On every pull request, CI runs `tools/downstream_check.py`. It verifies every registered packet with both the Python and the JS command-line tools, carrying state through sequences. If a result differs from the acknowledged one, the check fails, unless `verdict-changes/unreleased.json` records the change: the packet's SHA-256, the old and new result, the pull request, the reason, and whether the adopter has been told. A disagreement between the two tools always fails.
- At each suite release, `tools/verdict_diff.py A B` lists every result that moved between two releases, for the suite and the registered sets, in `verdict-changes/<release>.json`.

## Registering a set

- **Public:** the packets live in this repo under `downstream/sets/`, with the adopter's own expected results as the acknowledged values. Open a pull request, or ask the maintainer.
- **Hash-only:** the packets stay with the adopter, and their expected results are recorded in an entry kept out of the repo. The maintainer reruns them locally before each release with `--private DIR`. If the adopter agrees, the registry also lists the packets' SHA-256 (`packet_sha256`, and `keys_sha256` for the key set), with nothing else: no packet, row name or result. The check then fails unless the local entry names exactly those hashes, so anyone can see which bytes are checked. FractalAI's 24 rows are listed this way.

## Checking your own set

You don't need to share anything. Run this on a folder of your packets:

    python3 -I tools/check_changes.py PATH/TO/YOUR/PACKETS

It hashes each `.json` file and reports which of them appear in any `verdict-changes/*.json`, with the old and new result. It runs no verifier and needs nothing installed.

## What it doesn't do

It covers the packets that are registered, not every packet anyone has. And a change it reports is a change in AMEP's reading, not a claim that the earlier reading was wrong. The record says which pull request made the change and why.
