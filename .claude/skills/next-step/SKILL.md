---
name: next-step
description: Pick up the next Hades roadmap step from PROGRESS.md and drive it end to end, with plan mode for crypto, oracle verification, the git conventions, a PR and a PROGRESS update. Use it when the user says "next step", "continue", "follow PROGRESS.md" or similar.
---

# /next-step: advance the Hades roadmap by one step

You are continuing the Hades project. `CLAUDE.md` is already loaded, and its invariants override
anything in this skill. Do one roadmap step, the first unchecked item, and stop at a PR.

## 1. Load state (read-only)

1. Read `PROGRESS.md`. The step is the **first unchecked `- [ ]` item under "Next up"**. Also read
   "Current focus" and any "Open questions".
2. Read the parts of `docs/design.md` that the step touches (the roadmap phase, §7 algorithms,
   §8 protections, §9 validation). If the step and the design disagree, the design wins. Point out
   the disagreement and don't resolve it silently.
3. Read `docs/git-conventions.md` and any memory notes about the local environment. On this machine
   test binaries can't run locally, so CI is the authoritative runner.
4. Run `git status` and `git log --oneline -5`. Make sure you're on an up-to-date `main` with a clean
   tree. If you aren't, stop and ask.
5. If the user passed arguments (`/next-step <text>`), treat them as extra scope or constraints for
   this step. They don't replace the step.

Tell the user in two or three lines: the step, why it's next, and whether it's crypto.

## 2. Classify the step

**Crypto** covers anything touching the cipher, Chow tables or encodings, key handling, the
protected domain, countermeasures, or attacks. **Plumbing** covers scaffolding, build, CI, docs and
the Kotlin/JNI wiring that carries no key logic.

- **Crypto: enter plan mode** (EnterPlanMode) before writing any code. The plan must include:
  - the formulas and the exact references (paper section, FIPS/RFC section);
  - the files to create;
  - how the oracle verifies the step: which vectors, the differential against `reference/`, and the
    attack and metric if it's a countermeasure;
  - a negative control showing the check can fail;
  - what is explicitly *not* covered.
  Resolve every "Open question" from PROGRESS.md that the step depends on, using AskUserQuestion
  when the decision belongs to the user. Wait for approval before coding.
- **Plumbing:** write a short plan in chat and proceed, unless it's ambiguous.

If the step is itself "write a plan" (for example "Chow math plan"), the deliverable is a document
under `docs/`. It's written in plan mode, committed after approval, and ships with no code.

## 3. Execute

- Branch: `<type>/<scope>-<desc>` per `docs/git-conventions.md`.
- Make small commits in Conventional Commits format. Each commit that touches the cipher, generator
  or runtime gets a `Vectors:` trailer with its CI run. Countermeasure commits get an `Attack:`
  trailer with the measured number, before and after.
- Never weaken a vector, skip a test, or loosen an expected value. If something fails, the code is
  wrong.
- Before every push, run the Linux container (`attacks/local/README.md`: `offline`, `runtime`, and
  the attack being touched) plus `./gradlew :generator:test`.
- Compile locally to catch errors. CI runs on pull requests, not on branch pushes: push, open a draft
  PR (`gh pr create --draft`) and treat its CI run as the test result
  (`"/c/Program Files/GitHub CLI/gh.exe" run watch` / `run view --log`).

## 4. Verify with the oracles, not with opinion

- **Correctness:** after any change to the cipher, generator or runtime, invoke the
  **`vector-check`** agent. Give it the CI run ID and the files. It must report a clean run.
- **Security:** after a root or countermeasure is implemented, invoke **`wbc-attacker`**. Give it
  only the interface and the compiled artifact, never the countermeasure's implementation details.
  Record the cost it measures.
- If an agent reports a real gap, fix it within this step when that's cheap, and say that you did.

## 5. Close out

1. Update `PROGRESS.md` by **overwriting** the relevant sections, never appending:
   - tick the step;
   - set "Current focus" to the next unchecked item;
   - update "Latest numbers" (latest value only);
   - add or remove "Open questions" lines.
   Commit it as `docs: ...`.
2. Push and mark the draft PR ready (`gh pr ready`). The title uses the commit-subject format. The body
   covers what changed, the results with CI run links, the agent verdicts, and what is not covered.
   Do **not** merge it.
3. Report to the user: the PR link, the oracle results, anything you couldn't verify, and what the
   next step will be.

Never claim "correct" or "secure" without the oracle result that backs it.
