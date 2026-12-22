# Running the attack suite locally

The attacks run on Linux only. This container is the same environment as the CI job `attacks`
(Ubuntu 26.04, JDK 21, the tools at their pinned commits), so an attack can be developed on a Windows
or macOS machine without a push per attempt. It needs Docker.

**CI stays the authoritative run.** A number goes into `docs/attack-report.md` only with its CI run.

From the repository root, in any shell:

```
docker compose -f attacks/local/compose.yml run --rm attacks                          # tool-free gates and controls
docker compose -f attacks/local/compose.yml run --rm attacks ctest -R domain_seal -V  # one attack
docker compose -f attacks/local/compose.yml run --rm attacks masked                   # 4.5 gate, traced live
docker compose -f attacks/local/compose.yml run --rm attacks runtime                  # C runtime suite, ASan, Linux
docker compose -f attacks/local/compose.yml run --rm attacks shell
```

- The working tree is mounted read-only and copied to a Docker volume on each run, uncommitted changes
  included. Ignored files (`local.properties`, secrets, build outputs) are never copied.
- The copy gets the repository's line endings, so a Windows checkout gives the same bytes as CI.
- It needs a normal clone: in a `git worktree` the `.git` file points outside the mount.
- Builds are incremental. The pinned tools are built once and again only when `attacks/tools/` changes.
- Start over with `docker compose -f attacks/local/compose.yml down -v`.
- A rerun after the first build takes about 25 s plus the attack itself. The 4.5 gate traces live and
  takes about 30 min, as in CI; on a slow machine it stops at its deadline with fewer traces.
