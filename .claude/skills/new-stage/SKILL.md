---
name: new-stage
description: Use when starting the next build stage of Cipher (or any stage named by number or title in SPEC.md). Plans, writes tests first, implements, verifies and commits one stage.
---

# New stage

Build exactly one stage from the "Build stages" in `SPEC.md`, end to end.

## Steps

1. **Read context.** Re-read `CLAUDE.md` and the stage's section and checklist items in `SPEC.md`.
   Look at the files the stage will touch.
2. **Plan (stop for approval).** Present:
   - the goal in one sentence
   - files to create or change
   - key types and functions, with signatures
   - edge cases and failure modes (dropped connection, bad input, disk full, etc.)
   - how it will be verified (which tests, which manual check)
   - anything in SPEC.md that's ambiguous, as a question
   Then **wait for the user to approve** before writing code.
3. **Branch.** `git checkout -b stage-<N>-<short-name>`.
4. **Tests first.** Write the tests for the stage, including at least one edge case or failure
   case. Run them and show that they fail for the right reason.
5. **Implement** in small steps. Keep the build green. Don't add dependencies without asking.
   Don't build anything outside this stage; note extras under v2 in SPEC.md instead.
6. **Verify.** Run the `verify-stage` skill and fix everything it finds.
7. **Update SPEC.md.** Tick the checklist items this stage completed.
8. **Commit.** `git commit -m "stage <N>: <what>"`.
9. **Report** in this shape:
   - What changed (files, in one line each)
   - How it was verified (commands and results, plus the manual check)
   - Known gaps or follow-ups
   - Suggested next stage

## Rules
- Never claim done without showing passing command output.
- If stuck on the same error for more than ~3 attempts, stop and explain what's failing,
  what was tried, and two options (fix approach or cut scope).
