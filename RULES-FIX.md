# Rules for a fix round

- Work alone. Never wait for input, never wait for a decision: decide, record it under "Deviations", go on. Never end without a push.
- `git config user.name boyfromcave`, `git config user.email 57612331+boyfromcave@users.noreply.github.com`. Every commit is authored and committed so.
- No AI attribution anywhere: no co-author trailer, no generated-by line, no session link.
- Open no pull request, write no comment.
- Consensus code is not refactorable: the smallest change, never tidy. No feature switch is flipped.
- Every finding gets: the fix (or a reasoned answer why not), a test, and a planted fault that the test catches (plant, see it fail, revert).
- Push the code branch after the first proven commit and at each milestone. Commits are added fast-forward; the only force-push allowed is the one rebase your task names.
- You may change an existing test that a finding reverses; list it under "Deviations".
- Start long builds in the background and keep working.
- OUTPUT: `REPORT.md`, the only change of one commit on top of the final code head, pushed to the side branch your task names (`git push -f origin HEAD:refs/heads/<side branch>`); replace it at each milestone. Line 1 is the full sha of the final code head. Then: a table finding / fix / test / fault caught; what ran, with counts; Deviations; Limits; Not verified.
- Short sentences. No storytelling.
