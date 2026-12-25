# Rules for a review run

- Work alone. Never wait for input. Never end without a push.
- `git config user.name boyfromcave`, `git config user.email 57612331+boyfromcave@users.noreply.github.com`.
- No AI attribution anywhere: no co-author trailer, no generated-by line, no session link.
- Open no pull request, write no comment. Never change or push the code branch.
- You are independent. Read no `b7r/*` branch. Files on `b7ctx/batch15` named in your task are context: an author's report is a set of claims to check, not facts.
- Read at most about 80K tokens. Then RUN: build, run the tests, plant faults one at a time (revert each) and record the test that catches each. A rule that no test defends is a "should" finding.
- Start long builds in the background and keep reading meanwhile.
- OUTPUT: one file `REVIEW.md`, the only change of one commit on top of the reviewed head, pushed once, when final, to the side branch your task names: `git push origin HEAD:refs/heads/<side branch>`.
- Line 1 of REVIEW.md is exactly `APPROVE <full sha of the reviewed head>` or `CHANGES NEEDED`.
- Then: numbered findings (blocker, should or nit; file:line; a concrete input; why); for a re-read, a table of every earlier finding, closed or not closed, with your evidence; a table of planted faults; what ran, with counts; what was not verified.
- APPROVE only when no blocker and no should finding remains and the tests pass.
- If you cannot finish, push what you have with line 1 `CHANGES NEEDED` and say what is missing.
- Short sentences. No storytelling.
