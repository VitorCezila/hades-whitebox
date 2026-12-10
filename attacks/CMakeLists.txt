# Phase 4 attack harness (docs/attacks.md §4, §7 row 4.2). Linux only: the measured libraries are
# ELF shared objects loaded with dlopen.
#
# The libraries come from a SEPARATE Release configure of runtime/ (the shipped configuration:
# no sanitizer, -fvisibility=hidden, -z text, stripped, sealed), with the attack controls on:
#   cmake -S runtime -B build/runtime-rel -DCMAKE_BUILD_TYPE=Release -DHADES_ATTACK_CONTROLS=ON \
#         -DHADES_TEST_BLOB_DIR=... -DHADES_GENERATOR=...
#   cmake --build build/runtime-rel --target hades_sealed hades_sealed_th hades_sealed_stagea
#   cmake -S attacks -B build/attacks -DHADES_ATTACK_LIB_DIR=$PWD/build/runtime-rel/sealed \
#         -DHADES_TEST_BLOB_DIR=...
#
#   libhades_sealed.so          the measured target (example secrets)
#   libhades_sealed_stagea.so   CONTROL: stage A tables (no internal encodings)
#   libhades_sealed_th.so       CONTROL: test hooks, incl. hds_test_set_rng (zero-mask RNG)
#   libhades_unsealed.so        CONTROL: the pre-seal image
# The controls are built only by the `attacks` CI job and never shipped.
#
# This directory holds harness plumbing only (driver, key check, report format). Attack code is
# written by the wbc-attacker agent from step 4.3 on (docs/attacks.md §1 decision 1).
cmake_minimum_required(VERSION 3.16)
project(hades_attacks C)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "attacks/ is Linux only (the targets are ELF shared objects)")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Werror)

set(_root ${CMAKE_CURRENT_SOURCE_DIR}/..)
set(_ref_dir ${_root}/reference)
set(HADES_ATTACK_LIB_DIR "" CACHE PATH "Directory with the Release sealed libraries and the controls")
set(HADES_TEST_BLOB_DIR "" CACHE PATH "generator/build/test-blobs (exportTestBlobs)")
set(HADES_CODE_HEADERS_DIR "" CACHE PATH "hds_consts.h + hds_symbols.h of the target's code seed (unset: plain)")

foreach(_lib libhades_sealed.so libhades_sealed_stagea.so libhades_sealed_th.so libhades_unsealed.so)
  if(NOT EXISTS ${HADES_ATTACK_LIB_DIR}/${_lib})
    message(FATAL_ERROR "${HADES_ATTACK_LIB_DIR}/${_lib} missing: build runtime/ in Release with "
                        "-DHADES_ATTACK_CONTROLS=ON (see the header of this file)")
  endif()
endforeach()
if(NOT EXISTS ${HADES_TEST_BLOB_DIR}/sealed/root_key.hex)
  message(FATAL_ERROR "HADES_TEST_BLOB_DIR must hold sealed/root_key.hex (./gradlew :generator:exportTestBlobs)")
endif()

# The driver sees the public header only, built against the same constants and symbol names as the
# target (plain, or one code seed's generated headers).
add_executable(hades_driver common/driver.c)
target_include_directories(hades_driver PRIVATE ${_root}/runtime/include)
target_link_libraries(hades_driver PRIVATE ${CMAKE_DL_LIBS})
if(HADES_CODE_HEADERS_DIR)
  target_compile_definitions(hades_driver PRIVATE HADES_GENERATED_CONSTS)
  target_include_directories(hades_driver BEFORE PRIVATE ${HADES_CODE_HEADERS_DIR})
  target_compile_options(hades_driver PRIVATE "SHELL:-include ${HADES_CODE_HEADERS_DIR}/hds_symbols.h")
  set(_code_seed_label "codeseed")
else()
  set(_code_seed_label "plain")
endif()

add_executable(hds_keycheck common/keycheck.c)

add_executable(harness_selftest common/harness_selftest.c ${_ref_dir}/src/aes_ref.c ${_ref_dir}/src/kw_ref.c
                                ${_ref_dir}/src/gcm_ref.c ${_ref_dir}/test/rsp_reader.c)
target_include_directories(harness_selftest PRIVATE ${_ref_dir}/include ${_ref_dir}/test)

enable_testing()
set(_lib ${HADES_ATTACK_LIB_DIR})
set(_script ${CMAKE_CURRENT_BINARY_DIR}/harness.script)
set(_expect ${CMAKE_CURRENT_BINARY_DIR}/harness.expect)
set(_run ${CMAKE_COMMAND} -DDRIVER=$<TARGET_FILE:hades_driver> -DCHECKER=$<TARGET_FILE:harness_selftest>
         -DSCRIPT=${_script} -DEXPECT=${_expect})

# Inputs made by the reference side (C.1 root key, CAVP gcmDecrypt128/256).
add_test(NAME harness_gen COMMAND harness_selftest gen ${_ref_dir}/vectors ${_script} ${_expect})
set_tests_properties(harness_gen PROPERTIES FIXTURES_SETUP harness_script)

# 4.2 oracle: the driver, through the shipped library, unwraps the C.1 Model A envelopes and
# decrypts / encrypts the CAVP cases (FAIL -> AUTH, bit flip -> INVALID_BLOB, unknown -> BAD_HANDLE).
add_test(NAME driver_shipped COMMAND ${_run} -DLIB=${_lib}/libhades_sealed.so
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_shipped.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
# The controls must compute the same function, or an attack on them proves nothing about the target.
add_test(NAME driver_control_stagea COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_stagea.so
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_stagea.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
add_test(NAME driver_control_zero_rng COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_th.so -DZERO_RNG=ON
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_zero_rng.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
# The pre-seal image has no valid seal: nothing may unwrap.
add_test(NAME driver_control_unsealed_silent COMMAND ${_run} -DLIB=${_lib}/libhades_unsealed.so
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_unsealed.txt -DMODE=check-silent -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(driver_shipped driver_control_stagea driver_control_zero_rng PROPERTIES
  FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
set_tests_properties(driver_control_unsealed_silent PROPERTIES
  FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "SILENT OK" FAIL_REGULAR_EXPRESSION "SILENT FAILED")

# The shipped library must not export the RNG hook: the driver refuses the zero-mask switch on it.
add_test(NAME driver_shipped_has_no_rng_hook
         COMMAND hades_driver ${_lib}/libhades_sealed.so --test-rng zero --script ${_script})
set_tests_properties(driver_shipped_has_no_rng_hook PROPERTIES FIXTURES_REQUIRED harness_script
  PASS_REGULAR_EXPRESSION "needs the hooks library")

# Negative control: one byte of the shipped library's output changed -> the checker reports it.
add_test(NAME harness_detects_corrupt_output COMMAND ${_run} -DLIB=${_lib}/libhades_sealed.so
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_corrupt.txt -DMODE=check -DCORRUPT=ON -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(harness_detects_corrupt_output PROPERTIES FIXTURES_REQUIRED harness_script
  PASS_REGULAR_EXPRESSION "HARNESS FAILED: line 2: expected")

# Key check: the root key the libraries embed is the published C.1 key...
file(READ ${HADES_TEST_BLOB_DIR}/sealed/root_key.hex _root_hex)
string(REGEX REPLACE "[ \t\r\n]" "" _root_hex "${_root_hex}")
add_test(NAME keycheck_accepts_example_root COMMAND hds_keycheck root_c1 ${_root_hex})
set_tests_properties(keycheck_accepts_example_root PROPERTIES PASS_REGULAR_EXPRESSION "KEY MATCH: root_c1")
# ...and (negative control) every one-bit-off, truncated or extended candidate is rejected.
add_test(NAME keycheck_rejects_flipped_bits COMMAND hds_keycheck --flip-control root_c1)
add_test(NAME keycheck_rejects_flipped_bits_256 COMMAND hds_keycheck --flip-control c3_256)
set_tests_properties(keycheck_rejects_flipped_bits keycheck_rejects_flipped_bits_256 PROPERTIES
  PASS_REGULAR_EXPRESSION "NEGATIVE CONTROL OK" FAIL_REGULAR_EXPRESSION "NEGATIVE CONTROL FAILED")

# Report format: a checked candidate gives "recovered", a one-bit-off one "not_recovered"; both
# reports validate against the schema.
find_program(PYTHON3 python3 REQUIRED)
add_test(NAME report_format COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/common/report_selftest.sh ${PYTHON3}
         ${CMAKE_CURRENT_SOURCE_DIR}/common/report.py $<TARGET_FILE:hds_keycheck> ${_lib}/libhades_sealed.so
         ${CMAKE_CURRENT_SOURCE_DIR}/tools/pins.env ${CMAKE_CURRENT_BINARY_DIR}/reports ${_code_seed_label})
set_tests_properties(report_format PROPERTIES PASS_REGULAR_EXPRESSION "REPORT FORMAT OK"
  FAIL_REGULAR_EXPRESSION "REPORT FORMAT FAILED|REPORT INVALID")

# 4.3 T1 BGE (attacks/root, wbc-attacker). Billet-Gilbert-Ech-Chatbi SAC 2004.
# The attack code reads only the compiled library and the published format.
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/reports)
set(_bge ${CMAKE_CURRENT_SOURCE_DIR}/root/bge.py)
set(_bge_common --keycheck $<TARGET_FILE:hds_keycheck>
                --report-py ${CMAKE_CURRENT_SOURCE_DIR}/common/report.py
                --tools-env ${CMAKE_CURRENT_SOURCE_DIR}/tools/pins.env
                --code-seed ${_code_seed_label})

# GATE (oracle, §7): BGE recovers the C.1 key from the stage-A control library using
# the tables alone (identity internal encodings), checked by hds_keycheck.
add_test(NAME root_bge_gate_stagea COMMAND ${PYTHON3} ${_bge}
         --library ${_lib}/libhades_sealed_stagea.so ${_bge_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_bge_stagea.json
         --budget-cpu-s 600 --gate)
set_tests_properties(root_bge_gate_stagea PROPERTIES
  PASS_REGULAR_EXPRESSION "KEY MATCH: root_c1" FAIL_REGULAR_EXPRESSION "GATE FAILED")

# RECORDED (non-gating): BGE on the shipped stage-C target. Phase 4 expects a break;
# a non-recovery would be a recorded result, so this never turns CI red (docs/attacks.md §4).
add_test(NAME root_bge_target_stagec COMMAND ${PYTHON3} ${_bge}
         --library ${_lib}/libhades_sealed.so ${_bge_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_bge_stagec.json
         --budget-cpu-s 1800)
set_tests_properties(root_bge_target_stagec PROPERTIES
  PASS_REGULAR_EXPRESSION "\\[bge\\] candidate master key:")

# 4.4 T1 DCA and DFA (attacks/root, wbc-attacker). Bos-Hubain-Michiels-Teuwen CHES 2016; phoenixAES.
# Same separation as BGE: the attack code reads only the compiled library and the published format.
# The gate/record routes recover offline from the extracted tables (a software computation trace,
# docs/attacks.md §3); the live TracerGrind path is best-effort and needs HADES_TOOLS_DIR/HADES_DRIVER
# (unset here, so it is cleanly skipped and recorded as unavailable).
set(_dca ${CMAKE_CURRENT_SOURCE_DIR}/root/dca.py)
set(_dfa ${CMAKE_CURRENT_SOURCE_DIR}/root/dfa.py)

# DCA GATE (oracle, §7): the round-2 E-free route recovers the C.1 key from the stage-A control,
# checked by hds_keycheck.
add_test(NAME root_dca_gate_stagea COMMAND ${PYTHON3} ${_dca}
         --library ${_lib}/libhades_sealed_stagea.so ${_bge_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_dca_stagea.json
         --budget-cpu-s 600 --budget-traces 512 --gate)
set_tests_properties(root_dca_gate_stagea PROPERTIES
  PASS_REGULAR_EXPRESSION "KEY MATCH: root_c1" FAIL_REGULAR_EXPRESSION "GATE FAILED")

# DCA RECORDED (non-gating): the shipped stage-C target.
add_test(NAME root_dca_target_stagec COMMAND ${PYTHON3} ${_dca}
         --library ${_lib}/libhades_sealed.so ${_bge_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_dca_stagec.json
         --budget-cpu-s 1800 --budget-traces 512)
set_tests_properties(root_dca_target_stagec PROPERTIES
  PASS_REGULAR_EXPRESSION "\\[dca\\] candidate master key:")

# DFA RECORDED, non-gating at BOTH stages (DCA-gated / DFA-recorded decision; docs/attacks.md §7
# deviation recorded in the PR + PROGRESS). Last-round DFA is bounded by the E-encoded output half
# (bytes 8..15), which no stage removes, so no control gives it a clean 16/16 gate; recording it at
# stage A and stage C pins the 8/16 bound. Full recovery needs E (step 4.6). Never turns CI red.
add_test(NAME root_dfa_record_stagea COMMAND ${PYTHON3} ${_dfa}
         --library ${_lib}/libhades_sealed_stagea.so ${_bge_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_dfa_stagea.json
         --budget-cpu-s 600 --budget-faults 200)
add_test(NAME root_dfa_target_stagec COMMAND ${PYTHON3} ${_dfa}
         --library ${_lib}/libhades_sealed.so ${_bge_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_dfa_stagec.json
         --budget-cpu-s 1800 --budget-faults 200)
set_tests_properties(root_dfa_record_stagea root_dfa_target_stagec PROPERTIES
  PASS_REGULAR_EXPRESSION "\\[dfa\\] candidate master key:")
