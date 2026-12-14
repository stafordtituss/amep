# Queue entry: did the verifier see every queued call?

Takao Sato's handoff case from VATE (#25). A queue log signs each AMEP invocation when it enters the queue. At each review of the retry A3, the calls the queue recorded up to the handoff checkpoint are compared with the calls the verifier was actually shown.

`expected.json` was committed before anything was run on the inputs. It pins the four input files by SHA-256.

Two passes use the same signed bytes:

- **Independent queue** (`demo-queue` runs the log, `demo-host` runs the host). A call the queue holds that the verifier never saw is a gap. If nothing is missing, the review is complete through the handoff count.
- **Same-operator control** (the host's operator also runs the log). A missing call is still reported, since it is the host's own record against itself. But "nothing missing" no longer shows completeness, because it is only the host's word about itself (I10).

Queue positions are counted apart from presentations. In H2, A2 is presented twice (its call, then its `not_executed` statement), and it is still one position.
