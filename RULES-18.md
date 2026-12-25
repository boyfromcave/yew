# Additions for batch 18 (they win over RULES-REVIEW.md and RULES-FIX.md where they differ)

## How to wait
- A foreground command on this machine is cut off after 120 seconds. A turn that ends while only a background waiter runs may never be resumed.
- Start long builds and test runs with `nohup` in the background, writing to a log that ends with a marker line (`RUN_OK` or `RUN_FAILED`).
- NEVER end your turn before the final push.
- When you have nothing else to do, wait with single foreground commands of at most 100 seconds each (`sleep 100; tail -c 300 <log>`), repeated as often as needed. Do not use `run_in_background` for waiting.

## Verdict of a re-read (replaces the APPROVE rule of RULES-REVIEW.md)
- Context files are on `b7ctx/batch18`, not `b7ctx/batch15`.
- First job: a table of every finding of the previous round, closed or not closed, with your evidence.
- Line 1 is `CHANGES NEEDED` only for: (a) a blocker; (b) wrong behaviour that a user or the network can reach; (c) an earlier finding that is not closed; (d) a new defect that the fix commits introduced.
- Test gaps on rules that are right, and nits, go under a heading `Follow-ups`, each with file:line and the planted fault that survived. They do not block: then line 1 is `APPROVE <full sha of the reviewed head>`.
- Still plant faults, one at a time, and report every survivor.
