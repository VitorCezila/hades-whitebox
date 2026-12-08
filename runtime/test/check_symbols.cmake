# check_symbols.cmake — symbol map coverage (docs/android.md §3, §10 row 3.3).
#
#   cmake -DNM=<nm> -DLIB=<libhades_runtime.a> -P check_symbols.cmake
#
# Lists the defined global symbols of LIB. Prints "unmapped global: <name>" for each one that still
# carries an HDS_/hds_ name, the count of h_<16 hex> names, and "SYMBOLS OK" only when nothing is
# unmapped and at least one h_ name exists. Exits non-zero otherwise.
if(NOT NM OR NOT LIB)
  message(FATAL_ERROR "usage: cmake -DNM=<nm> -DLIB=<lib> -P check_symbols.cmake")
endif()
execute_process(COMMAND ${NM} -g --defined-only ${LIB}
                OUTPUT_VARIABLE _out RESULT_VARIABLE _rc ERROR_VARIABLE _err)
if(NOT _rc EQUAL 0)
  message(FATAL_ERROR "nm failed (${_rc}): ${_err}")
endif()
string(REPLACE "\n" ";" _lines "${_out}")
set(_unmapped 0)
set(_mapped 0)
foreach(_l IN LISTS _lines)
  # "<addr> <type> <name>"; member headers ("x.o:") and blank lines have no type column.
  if(_l MATCHES "^[0-9A-Fa-f]* *[A-Za-z] +([^ ]+)$")
    set(_name "${CMAKE_MATCH_1}")
    if(_name MATCHES "(HDS|hds)_")
      message("unmapped global: ${_name}")
      math(EXPR _unmapped "${_unmapped} + 1")
    elseif(_name MATCHES "^_?h_[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]$")
      math(EXPR _mapped "${_mapped} + 1")
    endif()
  endif()
endforeach()
message("symbols: ${_mapped} h_<hex> globals, ${_unmapped} unmapped HDS_/hds_ globals")
if(_unmapped GREATER 0 OR _mapped EQUAL 0)
  message(FATAL_ERROR "SYMBOLS FAILED")
endif()
message("SYMBOLS OK")
