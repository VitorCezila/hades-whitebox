# Git conventions

Small, reviewable history is a security property here (CLAUDE.md §5: in crypto, a large diff
cannot be reviewed safely). These rules keep every commit and branch self-describing.

## Commit messages — Conventional Commits

```
<type>(<scope>): <summary>

<body: why, then what — wrapped at 72>

<trailers>
```

**Subject line**
- `<summary>`: imperative mood, lower-case first word, no trailing period, ≤ 72 chars in total.
- `!` after the scope marks a breaking change: `feat(hades)!: ...`, explained in a `BREAKING CHANGE:` trailer.

**Types**

| Type | Use for |
| --- | --- |
| `feat` | New capability (an algorithm, an API operation, a countermeasure) |
| `fix` | Bug fix: wrong output, crash, a vector that should have passed |
| `sec` | Change whose purpose is attack resistance (countermeasure tuning, leak removal) |
| `test` | Vectors, KAT runners, differential tests, attack harness changes |
| `perf` | Speed or size, no behaviour change |
| `refactor` | Restructuring, no behaviour change |
| `build` | CMake, Gradle, toolchains, dependencies |
| `ci` | GitHub Actions workflow |
| `docs` | `docs/`, README, PROGRESS, CLAUDE.md |
| `chore` | Anything else (gitignore, housekeeping) |

**Scopes** — the repo areas from CLAUDE.md §6: `reference`, `generator`, `runtime`, `jni`,
`hades`, `plugin`, `keytool`, `attacks`, `demo`, plus `android` (the emulator / instrumented-test
jobs), `ci`, `git` and `claude` (`.claude/` agents and skills). Two areas may be joined with a comma
(`runtime,attacks`). Omit the scope only when a change genuinely spans the repo (e.g. `docs: ...`).

**Trailers (required where they apply)**
- `Vectors: <sets> - pass (CI run <id>)` — any commit touching the cipher, generator or runtime.
- `Attack: <attack> - <traces/time to break> (before: <n>)` — any `sec` commit or new countermeasure
  (CLAUDE.md §5: the commit records the number).
- `Co-Authored-By:` for assistant-written commits.

**Never** in a commit message: key material other than published test-vector keys, build seeds,
or the words "unbreakable"/"secure" without an attack number behind them.

Example:
```
feat(reference): add reference AES-128 oracle with FIPS-197 KAT runner

The Chow white-box needs a trusted oracle: whitebox(key, block) must equal
reference(key, block). This adds a spec-literal FIPS-197 implementation ...

Vectors: FIPS-197 A.1/B/C.1 + AESAVS ECB128 - pass (CI run 46716204119)
```

## Branches

```
<type>/<scope>-<short-kebab-description>
```
- `<type>` and `<scope>` are from the tables above; description is 2–5 kebab-case words.
- Examples: `feat/reference-aes128-oracle`, `feat/generator-chow-tables`, `sec/runtime-anti-dfa`,
  `docs/git-conventions`, `ci/attack-suite-job`.
- `main` is protected by convention: no direct commits; everything lands through a PR with CI green.
- One concern per branch. Merge once the vectors (and, for `sec`, the attack numbers) are green.

## Pull requests

- Title follows the commit subject format: `<type>(<scope>): <summary>`.
- Body: what changed, the vector/attack results with CI run links, and what is *not* covered yet.
- CI runs on pull requests and on `main`, not on every branch push. Open the PR as a draft to get CI
  while work is in progress, or run it by hand: `gh workflow run ci.yml --ref <branch>`.
