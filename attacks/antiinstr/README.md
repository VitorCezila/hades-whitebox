# attacks/antiinstr — 5.9 anti-instrumentation (host debugger)

Attacker goal: keep the shipped library computing CORRECT results while it runs under a debugger /
instrumentation, so key material can be traced and read. Measured on the host Release sealed
libraries (`build/runtime-rel/sealed/`), driven through `hades_driver` + the Phase-4 harness.

- `untrace_tracerpid.py` — defeats the 5.9 TracerPid probe with zero code modification (Q1 break).
- `breakpoint_matrix.py` — maps what the integrity self-check detects (sw bp / byte patch) vs. what
  it does not (hw bp) once TracerPid is neutralised (Q2/Q4).

## What the shipped library does (recovered statically from the stripped .so)

- Debugger probe at file vaddr `0x11a90`: inline `openat`/`read`/`close` on
  `/proc/thread-self/status`, scans `"\nTracerPid:"`, OR-folds the digits; nonzero => traced.
  Fail-closed (open/read failure or no field => treated as traced). Result is folded into the
  domain derivation, so a traced process gets a garbage `E`.
- Prologue checksums: an aggregator (`0x11c80`) snapshots the first 0x20 bytes of 22 routines at
  Init into `d0220` (one-shot, `d0200` guard); a verifier (`0x11cf0`) XOR-compares them each op and
  folds the result + the TracerPid result into the contamination.
- Plus the older always-on image self-check (seal HMAC over the non-writable segments): ANY modified
  byte in `.text`/`.rodata` => garbage `E`. This is present in the `noai` control too.

## Reproduce (container)

    docker compose -f attacks/local/compose.yml run --rm attacks offline   # build libs once

Then, with the `work` volume populated (paths relative to `/work/repo`):

    DRV=build/attacks/hades_driver; CHK=build/attacks/harness_selftest
    S=build/attacks/harness.script; E=build/attacks/harness.expect
    ED=generator/build/test-blobs/sealed/env_dom.bin
    L=build/runtime-rel/sealed

    # Q1: shipped UNDER gdb, TracerPid neutralised -> HARNESS OK (break)
    gdb -q -nx -batch -iex "set debuginfod enabled off" -x attacks/antiinstr/untrace_tracerpid.py \
        -ex "run $L/libhades_sealed.so --env-dom $ED --script $S > out.txt" -ex quit --args $DRV
    $CHK check $E out.txt

    # Q2: sw vs hw breakpoint at the protected HDS_Key_Unwrap prologue (db60), TracerPid neutralised
    AI_KIND=sw AI_TEST=db60 gdb -q -nx -batch -iex "set debuginfod enabled off" \
        -x attacks/antiinstr/breakpoint_matrix.py \
        -ex "run $L/libhades_sealed.so --env-dom $ED --script $S > out.txt" -ex quit --args $DRV   # FAILED
    AI_KIND=hw AI_TEST=db60 gdb ... (same)                                                         # HARNESS OK

## Measured result (commit 66d28df, branch sec/runtime-anti-instrumentation)

The Q1 bypass was re-run at the Phase 5 close (`debugger_bypass_shipped`, ~0.9 s,
`docs/attack-report.md` §2.7). That report is the current source; this table is the 5.9 run.

| Q | before (noai, 5.9 response off) | after (shipped) | cost | moved? |
|---|---|---|---|---|
| Q1 debugger | HARNESS OK under gdb | plain gdb: SILENT; + `untrace_tracerpid.py`: **HARNESS OK 180/180** | ~0.85 s/run, 131 buffer rewrites; ~1 h RE+script | bypassed |
| Q2 sw bp / byte patch | FAILED (also detected) | FAILED (detected) | n/a | no (older seal, equal both builds) |
| Q2 hw bp on same prologue | (n/a) | **HARNESS OK**, fires 51x, reads engine/blob ptrs | seconds | undetected |
| Q4 pure memory read at hw bp | — | **HARNESS OK**, 96 B of engine read, no code touched | seconds | no effect |

Bottom line: the 5.9 debugger layer (TracerPid) is bypassable without touching a byte; the only
thing catching instrumentation is the older code/data-integrity self-check, which sees code
*modification* only and is blind to hardware breakpoints, watchpoints, single-stepping and plain
memory reads. TracerPid-neutraliser + hardware breakpoints = a fully functional library under a
debugger with arbitrary halting at key routines.
