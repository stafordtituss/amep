# Expected results, written before the canary was built

This file says what `tools/downstream_check.py` must report when it is run retroactively. It compares main before
PR #187 (`50bc24c`) with main after it (`c194248`). It was committed before any of the tools, so the tools are checked
against it, and not the other way round.

## FractalAI's 24 rows (John Romo, hash-only)

John Romo pre-registered 24 rows on 13 December. Only the packet hashes are public, so this file names packets by
SHA-256 and never by row name.

Exactly 3 rows change. Each goes from `violated` I6, blame `agent`, to `violated` I6, blame `server`. No outcome, no
invariant and no first gap need moves. The 3 rows are 2 distinct packets, because one packet is used twice: once on its
own, and once as step 1 of a sequence, with no state carried in.

| Packet SHA-256 | Rows | Before (`50bc24c`) | After (`c194248`) |
|---|---:|---|---|
| `e1b89db76641568c5584f72df267f7e6b24659abde67c8820fedeb603c5690da` | 1 | violated I6, agent | violated I6, server |
| `0eb16d3162121403a3ca617c22d638dcf188937f9d1f2c8a73a223211d75c679` | 2 | violated I6, agent | violated I6, server |

The other 21 rows are unchanged, and at `50bc24c` all 24 rows match John's pre-registered results on both CLIs.

The change is #187 working as intended. In these packets the payment committed after the mandate was revoked, so the
server is at fault for accepting it, not the agent for sending it.

## Public sets registered in this repo

Every public set in `downstream/registry.json` is unchanged between `50bc24c` and `c194248`, on both CLIs.

If a run shows otherwise, the difference is recorded below this line and not removed.
