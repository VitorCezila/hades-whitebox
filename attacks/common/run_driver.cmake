# Runs the target driver on one library with the harness script, then the checker on its output.
# cmake -DDRIVER= -DCHECKER= -DLIB= -DSCRIPT= -DEXPECT= -DOUT= -DMODE=check|check-silent
#       [-DZERO_RNG=ON] [-DCORRUPT=ON] [-DWRONG_DSEC=ON] [-DENV_DOM=<env_dom.bin>]
#       [-DPRELOAD=<shim.so>] [-DGDB=<gdb>] [-DCONTINUE=ON] [-DBUNDLE=<root.hdsb>] -P run_driver.cmake
# BUNDLE (6.3): the root bundle given to init; unset, the driver uses the library's lib<t>.hdsb.
# GDB (5.9 debugger gate): the driver runs as a gdb inferior (a real ptrace tracer, TracerPid != 0);
# its stdout goes to OUT through gdb's run redirection and its exit code is gdb's. CONTINUE passes
# --continue-unprovisioned.
set(_script_used ${SCRIPT})
if(WRONG_DSEC)
  # Negative control (5.5): bind a different device secret than the expectations name (first byte
  # of the device-bind hex flipped); the first DEVICE check must fail.
  file(READ ${SCRIPT} _s)
  string(REGEX REPLACE "device-bind 65" "device-bind 64" _s "${_s}")
  set(_script_used ${OUT}.script)
  file(WRITE ${_script_used} "${_s}")
endif()
set(_args ${LIB} --script ${_script_used})
if(ZERO_RNG)
  list(APPEND _args --test-rng zero)
endif()
if(ENV_DOM)
  # Phase 5: the library is unprovisioned at load; provision the domain over the root first.
  list(APPEND _args --env-dom ${ENV_DOM})
endif()
if(CONTINUE)
  list(APPEND _args --continue-unprovisioned)
endif()
if(BUNDLE)
  list(APPEND _args --bundle ${BUNDLE})
endif()
if(DEFINED GDB)
  if(NOT GDB OR NOT EXISTS "${GDB}")
    message(FATAL_ERROR "HARNESS FAILED: gdb not found (the 5.9 debugger gate needs it; never skipped)")
  endif()
  list(JOIN _args " " _argline)
  set(_gdb_x)
  if(GDB_X)
    # 5.10: a gdb Python script loaded before the run (an attack script, e.g.
    # attacks/antiinstr/untrace_tracerpid.py); the harness check below decides what it achieved.
    set(_gdb_x -iex "set debuginfod enabled off" -x ${GDB_X})
  endif()
  execute_process(COMMAND ${GDB} -q -nx -batch ${_gdb_x} -ex "run ${_argline} > ${OUT}" -ex "quit $_exitcode"
                          --args ${DRIVER}
                  OUTPUT_VARIABLE _gdb_out ERROR_VARIABLE _err RESULT_VARIABLE _rc)
  string(REGEX MATCH "process [0-9]+" _gdb_pid "${_gdb_out}")
  message("gdb: driver ran as a traced inferior (${_gdb_pid}), exit ${_rc}")
elseif(PRELOAD)
  # 5.6: run the driver with an LD_PRELOAD shim (attacks/rng/zero_getrandom.c).
  execute_process(COMMAND ${CMAKE_COMMAND} -E env LD_PRELOAD=${PRELOAD} ${DRIVER} ${_args}
                  OUTPUT_FILE ${OUT} ERROR_VARIABLE _err RESULT_VARIABLE _rc)
else()
  execute_process(COMMAND ${DRIVER} ${_args} OUTPUT_FILE ${OUT} ERROR_VARIABLE _err RESULT_VARIABLE _rc)
endif()
if(_err)
  message("driver stderr: ${_err}")
endif()
if(NOT _rc EQUAL 0)
  message(FATAL_ERROR "HARNESS FAILED: driver exit ${_rc} on ${LIB}")
endif()

if(CORRUPT)
  # Negative control: replace output line 2 (the first decrypt: "ok <pt>", "ok -" or "err AUTH")
  # with "ok 00", which no case can expect (CAVP PT lengths are never 1 byte). The checker must
  # report line 2.
  file(STRINGS ${OUT} _lines)
  list(GET _lines 1 _l)
  if(_l STREQUAL "ok 00")
    message(FATAL_ERROR "corrupt control: line 2 is already ok 00")
  endif()
  list(REMOVE_AT _lines 1)
  list(INSERT _lines 1 "ok 00")
  message("corrupt control: output line 2 \"${_l}\" -> \"ok 00\"")
  list(JOIN _lines "\n" _text)
  file(WRITE ${OUT} "${_text}\n")
endif()

execute_process(COMMAND ${CHECKER} ${MODE} ${EXPECT} ${OUT} RESULT_VARIABLE _crc)
if(NOT _crc EQUAL 0)
  message(FATAL_ERROR "checker exit ${_crc}")
endif()
