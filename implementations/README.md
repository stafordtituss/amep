# Outside implementations: what each one reported, against which suite

One JSON file per outside implementation or outside run of AMEP's vectors. This is the machine-readable side of the "Independent implementations and reproductions" table on the [implementations page](../site/pages/implementations.html) and of the Implementation Status section of the Internet-Draft ([`ietf/NEXT-REVISION.md`](../ietf/NEXT-REVISION.md)). An entry here isn't on either of those until the implementer has said the listing is right.

```bash
python3 -I tools/check_implementations.py
```

The check compares each entry's pinned cases with the suites as they are now. For each case it prints `current`, `stale` (the case's bytes or expected result changed since they ran, so their result says nothing about it now), `finding` (their result disagrees with the expected result of the suite they ran) or `unchecked` (the case isn't in this checkout). Cases added to a suite since the run are listed too. Two of the suites live outside this branch: the delegation-continuity folder in `stafordtituss/agent-identity` (w3c-cg/agent-identity#8), and `interop/aauth-response-signing` on the `interop-aauth-response` branch. Point the check at a copy with `--root REPO[@REF]=DIR`. Only findings and malformed entries fail the check; `--strict` fails on stale cases too.

## Fields

- **`id`**: the file name without `.json`.
- **`implementer`**: `name`, and `github` and `affiliation` where known.
- **`implementation`**: `name`, `language` and `repository`. A field is `null` where nothing public says what it is.
- **`implements`**: what it does, in a sentence or two.
- **`independence`**: how independent of AMEP's code the run is. Kept narrow: a run of AMEP's own code on someone else's data is said to be that.
- **`status`**: always `reported`. The implementer published the result, and nobody else has re-run it. It is not "independently verified".
- **`listing`**: `listed pending the implementer's OK` until they confirm the entry. Then it says when and where they confirmed it.
- **`runs`**: one per reported run, with:
  - `suite`, `repository`, `ref` and the full `commit` they ran;
  - `date`;
  - `reported`, their summary in a sentence;
  - `sources`, links to where they reported it;
  - `results`, the pinned cases. Each one has `case`, `file` and `sha256` (the case's bytes at that commit), `expected` (the expected result at that commit), `expected_in` (where the expected result lives, when not in the file's `expect`: `file`, `key`, and `in`, the members to step into first when the cases are nested) and `reported` (`"as expected"`, or the result object they gave). It may also carry `reported_native`, their result in their own system's words.
  - Optionally `cases_from` (the suite's index of cases) and `pins` (other digests the run depended on).
- **`caveats`** and **`notes`**: the implementer's own caveats, and context.

Only cases a source reports one by one are pinned. An aggregate result, like ADAE's 26 / 0 / 6 over 32 vectors, is kept in `reported`, not spread over cases.

## Adding an entry

Pin the commit they ran, not a branch. Hash each case's file at that commit (`git show <commit>:<path> | shasum -a 256`), and copy the expected result from that commit. Link the public record of the run. Then ask the implementer whether the entry is right before it goes on the implementations page.
