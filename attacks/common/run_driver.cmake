# Runs the target driver on one library with the harness script, then the checker on its output.
# cmake -DDRIVER= -DCHECKER= -DLIB= -DSCRIPT= -DEXPECT= -DOUT= -DMODE=check|check-silent
#       [-DZERO_RNG=ON] [-DCORRUPT=ON] [-DWRONG_DSEC=ON] [-DENV_DOM=<env_dom.bin>]
#       [-DPRELOAD=<shim.so>] -P run_driver.cmake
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
if(PRELOAD)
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
