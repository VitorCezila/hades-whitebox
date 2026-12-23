# Phase 4 attack harness (docs/attacks.md §4, §7 row 4.2). Linux only: the measured libraries are
# ELF shared objects loaded with dlopen.
#
# The libraries come from a SEPARATE Release configure of runtime/ (the shipped configuration:
# no sanitizer, -fvisibility=hidden, -z text, stripped), with the attack controls on. Since seal v3
# (6.3, docs/product.md §4) no library holds a root: each lib<t>.so has its root bundle lib<t>.hdsb
# and measure file lib<t>.pkg next to it. The driver loads the bundle; the table-carving attacks
# remove its mask with the .pkg (ASSISTED UNMASK, hades_tables.read_target; the offline unmask is
# step 6.10):
#   cmake -S runtime -B build/runtime-rel -DCMAKE_BUILD_TYPE=Release -DHADES_ATTACK_CONTROLS=ON \
#         -DHADES_TEST_BLOB_DIR=... -DHADES_GENERATOR=...
#   cmake --build build/runtime-rel --target hades_sealed hades_sealed_th hades_sealed_stagea hades_sealed_m52
#   cmake -S attacks -B build/attacks -DHADES_ATTACK_LIB_DIR=$PWD/build/runtime-rel/sealed \
#         -DHADES_TEST_BLOB_DIR=...
#
#   libhades_sealed.so          the measured target (example secrets)
#   libhades_sealed_stagea.so   CONTROL: stage A tables (no internal encodings)
#   libhades_sealed_th.so       CONTROL: test hooks, incl. hds_test_set_rng (zero-mask RNG)
#   libhades_sealed_wrongpkg.hdsb  CONTROL: the target's bundle masked for another package ID
#   libhades_sealed_m52.so      CONTROL (optional, 5.6): the 5.2 masked core + libc getrandom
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

foreach(_lib libhades_sealed.so libhades_sealed.hdsb libhades_sealed.pkg libhades_sealed_stagea.so
             libhades_sealed_stagea.hdsb libhades_sealed_th.so libhades_sealed_th.hdsb libhades_sealed_wrongpkg.hdsb)
  if(NOT EXISTS ${HADES_ATTACK_LIB_DIR}/${_lib})
    message(FATAL_ERROR "${HADES_ATTACK_LIB_DIR}/${_lib} missing: build runtime/ in Release with "
                        "-DHADES_ATTACK_CONTROLS=ON (see the header of this file)")
  endif()
endforeach()
if(NOT EXISTS ${HADES_TEST_BLOB_DIR}/sealed/root_key.hex)
  message(FATAL_ERROR "HADES_TEST_BLOB_DIR must hold sealed/root_key.hex (./gradlew :generator:exportTestBlobs)")
endif()
# Phase 5 (docs/harden.md §3): the backend's domain envelope. The driver provisions the domain over
# the root with it (the libraries are unprovisioned at load). It is a published example (C.1 key, data seed 1).
set(_env_dom ${HADES_TEST_BLOB_DIR}/sealed/env_dom.bin)
if(NOT EXISTS ${_env_dom})
  message(FATAL_ERROR "${_env_dom} missing (./gradlew :generator:exportTestBlobs)")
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
                                ${_ref_dir}/src/gcm_ref.c ${_ref_dir}/src/cmac_ref.c ${_ref_dir}/src/kdf_ref.c
                                ${_ref_dir}/src/hmac_ref.c ${_ref_dir}/src/sha256_ref.c ${_ref_dir}/test/rsp_reader.c)
target_include_directories(harness_selftest PRIVATE ${_ref_dir}/include ${_ref_dir}/test)

enable_testing()
set(_lib ${HADES_ATTACK_LIB_DIR})
set(_script ${CMAKE_CURRENT_BINARY_DIR}/harness.script)
set(_expect ${CMAKE_CURRENT_BINARY_DIR}/harness.expect)
set(_run ${CMAKE_COMMAND} -DDRIVER=$<TARGET_FILE:hades_driver> -DCHECKER=$<TARGET_FILE:harness_selftest>
         -DSCRIPT=${_script} -DEXPECT=${_expect} -DENV_DOM=${_env_dom})

# Inputs made by the reference side (C.1 root key, CAVP gcmDecrypt128/256).
add_test(NAME harness_gen COMMAND harness_selftest gen ${_ref_dir}/vectors ${_script} ${_expect})
set_tests_properties(harness_gen PROPERTIES FIXTURES_SETUP harness_script)

# 4.5 working-key target (docs/attacks.md §7 row 4.5): the k_A1 handle setup the masked DCA traces.
set(_mscript ${CMAKE_CURRENT_BINARY_DIR}/masked.script)
set(_mexpect ${CMAKE_CURRENT_BINARY_DIR}/masked.expect)
add_test(NAME masked_gen COMMAND harness_selftest gen-masked ${_mscript} ${_mexpect})
set_tests_properties(masked_gen PROPERTIES FIXTURES_SETUP masked_script)

# 4.2 oracle: the driver, through the shipped library, unwraps the C.1 Model A envelopes and
# decrypts / encrypts the CAVP cases (FAIL -> AUTH, bit flip -> INVALID_BLOB, unknown -> BAD_HANDLE).
add_test(NAME driver_shipped COMMAND ${_run} -DLIB=${_lib}/libhades_sealed.so
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_shipped.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
# The controls must compute the same function, or an attack on them proves nothing about the target.
add_test(NAME driver_control_stagea COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_stagea.so
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_stagea.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
add_test(NAME driver_control_zero_rng COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_th.so -DZERO_RNG=ON
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_zero_rng.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
# The target with a bundle for another package ID (6.3; replaces the pre-seal image control, which
# no longer exists: nothing is written into the library): nothing may unwrap. The garbage root makes
# env_dom fail its KW check, so provision is the ordinary INVALID_BLOB of a bad input; CONTINUE runs
# the script anyway (every key operation then fails) and check-silent counts the unwraps.
add_test(NAME driver_control_wrongpkg_silent COMMAND ${_run} -DLIB=${_lib}/libhades_sealed.so
         -DBUNDLE=${_lib}/libhades_sealed_wrongpkg.hdsb -DCONTINUE=ON
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_wrongpkg.txt -DMODE=check-silent -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(driver_shipped driver_control_stagea driver_control_zero_rng PROPERTIES
  FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
# 5.6 (docs/harden.md §6 "Metric"): the "before" control libhades_sealed_m52.so (the 5.2 masked
# core + libc getrandom) must compute the same function. Registered when the control was built.
add_library(zero_getrandom SHARED rng/zero_getrandom.c)
if(EXISTS ${_lib}/libhades_sealed_m52.so)
  add_test(NAME driver_control_m52 COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_m52.so
           -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_m52.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
  set_tests_properties(driver_control_m52 PROPERTIES
    FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
  # RNG neutralization by LD_PRELOAD (harden.md §6 item 6). The control goes through libc
  # getrandom, so the shim zeroes its randomness (negative control: calls intercepted > 0) and the
  # output is still right; the shipped library reaches getrandom by an inline syscall, so the shim
  # sees no call from it. Measurement plumbing; what an attacker does with a neutralized RNG is
  # wbc-attacker's report.
  add_test(NAME rng_preload_control_m52 COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_m52.so
           -DPRELOAD=$<TARGET_FILE:zero_getrandom>
           -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_m52_preload.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
  set_tests_properties(rng_preload_control_m52 PROPERTIES FIXTURES_REQUIRED harness_script
    PASS_REGULAR_EXPRESSION "zero_getrandom: [1-9][0-9]* calls intercepted" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
endif()
add_test(NAME rng_preload_shipped COMMAND ${_run} -DLIB=${_lib}/libhades_sealed.so
         -DPRELOAD=$<TARGET_FILE:zero_getrandom>
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_shipped_preload.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(rng_preload_shipped PROPERTIES FIXTURES_REQUIRED harness_script
  PASS_REGULAR_EXPRESSION "zero_getrandom: 0 calls intercepted" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")

set_tests_properties(driver_control_wrongpkg_silent PROPERTIES
  FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "SILENT OK" FAIL_REGULAR_EXPRESSION "SILENT FAILED")

# 5.7 (docs/harden.md §7): the anti-DFA "before" control libhades_sealed_nodfa.so (the shipped
# library with the v4 anti-DFA contamination switched off, HADES_ROOT_CTL_NO_ANTIDFA). On UNFAULTED
# input both root copies agree, so with or without contamination the output is identical: the control
# must compute the same function, or a fault campaign on it proves nothing about the target.
if(EXISTS ${_lib}/libhades_sealed_nodfa.so)
  add_test(NAME driver_control_nodfa COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_nodfa.so
           -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_nodfa.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
  set_tests_properties(driver_control_nodfa PROPERTIES
    FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
endif()

# 5.9 debugger gate (docs/harden.md §9, §11 row 5.9): the whole harness script with the driver as a
# gdb inferior, a real ptrace tracer. "Before": libhades_sealed_noai.so (the anti-instrumentation
# response off) must still conform to harness.expect under the debugger, so the debugger itself
# breaks nothing and the control falls (decision 6). "After": the shipped library under the same
# debugger, checked SILENT (no unwrap succeeds; a refused provision is the ordinary INVALID_BLOB of
# the contaminated root, so the driver goes on unprovisioned). The shipped library without a
# debugger is driver_shipped above.
find_program(HADES_GDB gdb)
if(EXISTS ${_lib}/libhades_sealed_noai.so)
  add_test(NAME debugger_control_noai COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_noai.so -DGDB=${HADES_GDB}
           -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_gdb_noai.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
  set_tests_properties(debugger_control_noai PROPERTIES
    FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
  # Without a debugger the control computes the same function as the target.
  add_test(NAME driver_control_noai COMMAND ${_run} -DLIB=${_lib}/libhades_sealed_noai.so
           -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_noai.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
  set_tests_properties(driver_control_noai PROPERTIES
    FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
else()
  add_test(NAME debugger_control_noai COMMAND ${CMAKE_COMMAND} -E echo "HARNESS FAILED: libhades_sealed_noai.so not built")
  set_tests_properties(debugger_control_noai PROPERTIES FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
endif()
add_test(NAME debugger_shipped COMMAND ${_run} -DLIB=${_lib}/libhades_sealed.so -DGDB=${HADES_GDB} -DCONTINUE=ON
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_gdb_shipped.txt -DMODE=check-silent -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(debugger_shipped PROPERTIES
  FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "SILENT OK" FAIL_REGULAR_EXPRESSION "SILENT FAILED|HARNESS FAILED")

# 5.9 debugger-layer bypass, RECORDED (docs/attack-report.md §5.9; the wbc-attacker result of 5.9,
# wired into the run for 5.10). The shipped library runs under the SAME gdb tracer but with the
# attack script attacks/antiinstr/untrace_tracerpid.py loaded first: it rewrites the TracerPid digits
# in the read(2) buffer to 0 (no code byte touched, so the seal/prologue self-check stays intact), so
# the probe reads "not traced" and the ops stay correct -- the measured break of the 5.9 debugger
# layer. debugger_shipped (above) is this row's negative control: the same library, same tracer,
# WITHOUT the script, goes SILENT. Non-gating on the outcome (a non-reproduction is a recorded
# result, docs/attacks.md §4): the test is green as long as the harness produces a definitive verdict.
add_test(NAME debugger_bypass_shipped COMMAND ${_run} -DLIB=${_lib}/libhades_sealed.so -DGDB=${HADES_GDB}
         -DGDB_X=${CMAKE_CURRENT_SOURCE_DIR}/antiinstr/untrace_tracerpid.py
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_gdb_bypass.txt -DMODE=check -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(debugger_bypass_shipped PROPERTIES
  FIXTURES_REQUIRED harness_script PASS_REGULAR_EXPRESSION "HARNESS OK|HARNESS FAILED")

# 4.5 envelope oracle: the shipped library really holds k_A1 behind the traced handle. Unwrap the
# k_A1 envelope, encrypt a known PT (verified by the reference GCM under k_A1) and decrypt a
# reference-made C||T. A "not recovered" on the masked DCA then means the mask held, not a dead handle.
add_test(NAME masked_envelope_check COMMAND ${CMAKE_COMMAND}
         -DDRIVER=$<TARGET_FILE:hades_driver> -DCHECKER=$<TARGET_FILE:harness_selftest>
         -DSCRIPT=${_mscript} -DEXPECT=${_mexpect} -DLIB=${_lib}/libhades_sealed.so -DENV_DOM=${_env_dom}
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_masked.txt -DMODE=check
         -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(masked_envelope_check PROPERTIES FIXTURES_REQUIRED masked_script
  PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")

# 5.5 DEVICE harness (docs/harden.md §11 row 5.5): the driver's device-bind / export / device-new
# through the shipped library, every DEVICE blob opened by the REFERENCE KDF + CMAC (header, MAC under
# k_dev, field unpadded == the PERSISTENT ê, fresh nonce; after device-new the old secret no longer
# verifies). Negative control: the same script against the expectations with a wrong device secret.
set(_dscript ${CMAKE_CURRENT_BINARY_DIR}/device.script)
set(_dexpect ${CMAKE_CURRENT_BINARY_DIR}/device.expect)
add_test(NAME device_gen COMMAND harness_selftest gen-device ${_dscript} ${_dexpect})
set_tests_properties(device_gen PROPERTIES FIXTURES_SETUP device_script)
add_test(NAME driver_device_shipped COMMAND ${CMAKE_COMMAND}
         -DDRIVER=$<TARGET_FILE:hades_driver> -DCHECKER=$<TARGET_FILE:harness_selftest>
         -DSCRIPT=${_dscript} -DEXPECT=${_dexpect} -DLIB=${_lib}/libhades_sealed.so -DENV_DOM=${_env_dom}
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_device.txt -DMODE=check
         -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(driver_device_shipped PROPERTIES FIXTURES_REQUIRED device_script
  PASS_REGULAR_EXPRESSION "HARNESS OK" FAIL_REGULAR_EXPRESSION "HARNESS FAILED")
add_test(NAME driver_device_detects_wrong_secret COMMAND ${CMAKE_COMMAND}
         -DDRIVER=$<TARGET_FILE:hades_driver> -DCHECKER=$<TARGET_FILE:harness_selftest>
         -DSCRIPT=${_dscript} -DEXPECT=${_dexpect} -DLIB=${_lib}/libhades_sealed.so -DENV_DOM=${_env_dom}
         -DOUT=${CMAKE_CURRENT_BINARY_DIR}/out_device_wrong.txt -DMODE=check -DWRONG_DSEC=ON
         -P ${CMAKE_CURRENT_SOURCE_DIR}/common/run_driver.cmake)
set_tests_properties(driver_device_detects_wrong_secret PROPERTIES FIXTURES_REQUIRED device_script
  PASS_REGULAR_EXPRESSION "HARNESS FAILED: line 4: DEV  check failed")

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
add_test(NAME keycheck_rejects_flipped_bits_wk COMMAND hds_keycheck --flip-control wk_a1)
set_tests_properties(keycheck_rejects_flipped_bits keycheck_rejects_flipped_bits_256
  keycheck_rejects_flipped_bits_wk PROPERTIES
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

# 5.3 "before" control, RECORDED (docs/harden.md §11 row 5.3; docs/attack-report.md §5.3). The root
# external encoding G forced to the identity (libhades_sealed_gid.so, generator embed --test-ext
# g-identity): the A half (bytes 0..7) is clear, as on root v2, so BGE pulls those bytes exactly --
# the 8/16 "before". The shipped library (root_bge_target_stagec / root_dca_target_stagec above) is
# the "after" with G on. Both non-gating: a candidate line is a recorded result, the recovery or not
# is wbc-attacker's measurement vs hds_keycheck. Registered only when the control was built.
if(EXISTS ${_lib}/libhades_sealed_gid.so)
  add_test(NAME root_bge_control_gid COMMAND ${PYTHON3} ${_bge}
           --library ${_lib}/libhades_sealed_gid.so ${_bge_common}
           --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_bge_gid.json
           --budget-cpu-s 1800)
  set_tests_properties(root_bge_control_gid PROPERTIES
    PASS_REGULAR_EXPRESSION "\\[bge\\] candidate master key:")
  add_test(NAME root_dca_control_gid COMMAND ${PYTHON3} ${_dca}
           --library ${_lib}/libhades_sealed_gid.so ${_bge_common}
           --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_dca_gid.json
           --budget-cpu-s 1800 --budget-traces 512)
  set_tests_properties(root_dca_control_gid PROPERTIES
    PASS_REGULAR_EXPRESSION "\\[dca\\] candidate master key:")
endif()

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

# 5.7 T1 DFA on the LIVE library (attacks/root/dfa_live.py, wbc-attacker). docs/harden.md §7.
# Faults are injected into the real sealed .so (a byte flipped in the root table body) and the root
# is run by the shipped code through hades_driver -- NOT by re-executing extracted tables (that is
# root_dfa_* above, step 4.4, whose number is identical on v3 and v4 by construction). The "before"
# is libhades_sealed_nodfa.so (contamination off), the "after" is libhades_sealed.so. Both RECORDED,
# non-gating (as the 4.4 DFA rows): neither can recover through the public API -- the root runs only
# inside KW unwrap / provision, whose RFC-3394 integrity rejects any faulted output before a handle
# or plaintext is formed, and a persistent table patch trips the load-time self-check (re-seal is
# defeated on seal v2, step 5.4). The campaign measures determinism and the driver verdict per build.
set(_dfa_live ${CMAKE_CURRENT_SOURCE_DIR}/root/dfa_live.py)
set(_dfa_live_common --driver $<TARGET_FILE:hades_driver> --env-dom ${_env_dom}
                     --masked-script ${_mscript} --keycheck $<TARGET_FILE:hds_keycheck>
                     --report-py ${CMAKE_CURRENT_SOURCE_DIR}/common/report.py
                     --tools-env ${CMAKE_CURRENT_SOURCE_DIR}/tools/pins.env
                     --code-seed ${_code_seed_label})
if(EXISTS ${_lib}/libhades_sealed_nodfa.so)
  add_test(NAME root_dfa_live_control_nodfa COMMAND ${PYTHON3} ${_dfa_live}
           --library ${_lib}/libhades_sealed_nodfa.so ${_dfa_live_common} --region round9
           --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_dfa_live_nodfa.json
           --budget-faults 200 --budget-cpu-s 1800)
  set_tests_properties(root_dfa_live_control_nodfa PROPERTIES FIXTURES_REQUIRED "harness_script;masked_script"
    TIMEOUT 1800 PASS_REGULAR_EXPRESSION "\\[dfa-live\\] candidate master key:")
endif()
add_test(NAME root_dfa_live_target_shipped COMMAND ${PYTHON3} ${_dfa_live}
         --library ${_lib}/libhades_sealed.so ${_dfa_live_common} --region round9
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/root_dfa_live_shipped.json
         --budget-faults 200 --budget-cpu-s 1800)
set_tests_properties(root_dfa_live_target_shipped PROPERTIES FIXTURES_REQUIRED "harness_script;masked_script"
  TIMEOUT 1800 PASS_REGULAR_EXPRESSION "\\[dfa-live\\] candidate master key:")

# 4.5 T2 DCA on the masked working-key core (attacks/masked, wbc-attacker). Bos-Hubain-Michiels-
# Teuwen CHES 2016 + the masking literature (key-domain.md §5.2, §12). Same separation as BGE/DCA:
# the attack code reads only the compiled library, the driver and the published format.
#
# Unlike the root (4.3/4.4), the masked core has no tables to extract offline: masks are drawn at
# runtime (key-domain.md §5.2), so the attack MUST trace live executions of the driver under
# TracerGrind. These tests therefore need the pinned tools and the built driver, passed through
# HADES_TOOLS_DIR / HADES_DRIVER, and carry the label `needs_tools`. The main attacks ctest runs
# with -LE needs_tools (tools absent); a dedicated CI step runs -L needs_tools after the tool build.
set(_mdca ${CMAKE_CURRENT_SOURCE_DIR}/masked/dca.py)
set(_mdca_common --driver $<TARGET_FILE:hades_driver> --masked-script ${_mscript}
                 --keycheck $<TARGET_FILE:hds_keycheck> --expect-key wk_a1
                 --report-py ${CMAKE_CURRENT_SOURCE_DIR}/common/report.py
                 --tools-env ${CMAKE_CURRENT_SOURCE_DIR}/tools/pins.env
                 --env-dom ${_env_dom}
                 --code-seed ${_code_seed_label})

# 5.2 DCA acquisition baseline (docs/harden.md section 5). The KW-256 unwrap is ~99.8% of a trace,
# so dca.py runs K `decrypt`s per traced process and splits the one trace into K per-decrypt J0
# segments by its record period (the amortised cost measured at ~1 s/trace vs ~20 s before). The
# shipped-target trace count is a build variable: a pull request runs a smoke budget; the nightly /
# workflow_dispatch run sets it to thousands (CI passes -DHADES_MDCA_TARGET_TRACES). The per-trace
# cost and traces-to-recover land in the report either way.
set(HADES_MDCA_TARGET_TRACES "50" CACHE STRING "masked-core DCA shipped-target trace budget (5.2)")
set(HADES_MDCA_CPU_S "1800" CACHE STRING "masked-core DCA target CPU/acquisition budget seconds (5.2)")
set(HADES_MDCA_PER_PROC "48" CACHE STRING "masked-core DCA decrypts (J0 blocks) per traced process (5.2)")
# ctest wall timeout: acquisition (~1.5 s/trace, generous) + the CPU budget + a fixed margin.
math(EXPR _mdca_timeout "${HADES_MDCA_TARGET_TRACES} * 2 + ${HADES_MDCA_CPU_S} + 600")

# Offline regression of the 4.5 analysis (no tools, main ctest step): synthetic clear traces over a
# sweep of S-box table base addresses. A base near 0x80 made the gate below miss a byte (CI run
# 50073983914). The control repeats the sweep without the tie rule and must miss the key.
add_test(NAME masked_dca_selftest COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/masked/selftest.py
         --keycheck $<TARGET_FILE:hds_keycheck>)
add_test(NAME masked_dca_selftest_detects_no_tie_rule
         COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/masked/selftest.py
         --keycheck $<TARGET_FILE:hds_keycheck> --no-tie-rule)
set_tests_properties(masked_dca_selftest PROPERTIES
  PASS_REGULAR_EXPRESSION "SELFTEST OK" FAIL_REGULAR_EXPRESSION "SELFTEST FAILED")
set_tests_properties(masked_dca_selftest_detects_no_tie_rule PROPERTIES
  PASS_REGULAR_EXPRESSION "SELFTEST FAILED")

# GATE (oracle, §7 row 4.5; 5.6 decision 6): first-order DCA recovers k_A1 from the zero-mask
# control, checked by hds_keycheck. This proves the trace capture, alignment and the key check all
# work, so a non-recovery on the target means something. Since 5.6 the zero-mask control is
# libhades_sealed_m52_th.so: the "before" 5.2 masked core with the test hooks, under --test-rng zero,
# i.e. the same zero-mask 5.2 core the gate measured before 5.6. The hooks library
# libhades_sealed_th.so now runs the hardened core, whose block the 5.2 segmentation does not split
# even with zero masks (CI run 50906637244); it stays available to wbc-attacker. (An LD_PRELOAD of
# getrandom zeroes the control outside TracerGrind -- rng_preload_control_m52 -- but did not take
# under it: the gate correlations stayed at ~0.6, CI run 50911432726.)
# The 48 clear-gate traces are captured in ONE batched process (--decrypts-per-proc 48). The
# acquisition deadline (--acq-budget-frac x --budget-cpu-s = 3000 s) only stops a runaway capture.
# Both tests carry it: whichever runs first captures, the other reuses the shared cache.
if(EXISTS ${_lib}/libhades_sealed_m52_th.so)
  set(_mdca_gate_lib ${_lib}/libhades_sealed_m52_th.so)
else()
  set(_mdca_gate_lib ${_lib}/libhades_sealed_th.so)
endif()
set(_mdca_gate_zero --zero-rng)
add_test(NAME masked_dca_gate_zerorng COMMAND ${PYTHON3} ${_mdca}
         --library ${_mdca_gate_lib} ${_mdca_gate_zero} --order 1 ${_mdca_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/masked_dca_gate_zerorng.json
         --budget-cpu-s 3000 --acq-budget-frac 1.0 --budget-traces 2000 --cap-traces 48
         --decrypts-per-proc 48 --gate)
set_tests_properties(masked_dca_gate_zerorng PROPERTIES LABELS needs_tools TIMEOUT 1800
  FIXTURES_REQUIRED masked_script
  PASS_REGULAR_EXPRESSION "KEY MATCH: wk_a1" FAIL_REGULAR_EXPRESSION "GATE FAILED")

# GATE (negative control): the same zero-mask traces with their inputs permuted against the trace
# order must NOT recover k_A1. This shows the recovery comes from the correlation with the right
# inputs, not from the trace shape alone.
add_test(NAME masked_dca_negctl_shuffled COMMAND ${PYTHON3} ${_mdca}
         --library ${_mdca_gate_lib} ${_mdca_gate_zero} --order 1 --shuffle-control ${_mdca_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/masked_dca_negctl_shuffled.json
         --budget-cpu-s 3000 --acq-budget-frac 1.0 --budget-traces 2000 --cap-traces 48
         --decrypts-per-proc 48)
set_tests_properties(masked_dca_negctl_shuffled PROPERTIES LABELS needs_tools TIMEOUT 1800
  FIXTURES_REQUIRED masked_script
  PASS_REGULAR_EXPRESSION "KEY MISMATCH: wk_a1" FAIL_REGULAR_EXPRESSION "NEGATIVE CONTROL FAILED")

# RECORDED (non-gating): first-order DCA on the shipped masked core. Phase 4 expects the first-order
# mask to hold (key-domain.md §5.2); a non-recovery is a recorded cost, so this never turns CI red.
add_test(NAME masked_dca_target_o1 COMMAND ${PYTHON3} ${_mdca}
         --library ${_lib}/libhades_sealed.so --order 1 ${_mdca_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/masked_dca_o1.json
         --budget-cpu-s ${HADES_MDCA_CPU_S} --acq-budget-frac 1.0
         --budget-traces ${HADES_MDCA_TARGET_TRACES} --cap-traces ${HADES_MDCA_TARGET_TRACES}
         --decrypts-per-proc ${HADES_MDCA_PER_PROC})
set_tests_properties(masked_dca_target_o1 PROPERTIES LABELS needs_tools TIMEOUT ${_mdca_timeout}
  FIXTURES_REQUIRED masked_script
  PASS_REGULAR_EXPRESSION "\\[dca\\] candidate working key:")

# RECORDED (non-gating): second-order DCA (combining or collision, the attacker's choice, cited in
# the report) on the shipped masked core. One mask pair per invocation is the hypothesis it tests.
# Order 2 reuses the order-1 capture (same lib/traces/K -> same cache key), so acquisition is paid
# once; only the combining CPA re-runs.
add_test(NAME masked_dca_target_ho COMMAND ${PYTHON3} ${_mdca}
         --library ${_lib}/libhades_sealed.so --order 2 ${_mdca_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/masked_dca_ho.json
         --budget-cpu-s ${HADES_MDCA_CPU_S} --acq-budget-frac 1.0
         --budget-traces ${HADES_MDCA_TARGET_TRACES} --cap-traces ${HADES_MDCA_TARGET_TRACES}
         --decrypts-per-proc ${HADES_MDCA_PER_PROC})
set_tests_properties(masked_dca_target_ho PROPERTIES LABELS needs_tools TIMEOUT ${_mdca_timeout}
  FIXTURES_REQUIRED masked_script
  PASS_REGULAR_EXPRESSION "\\[dca\\] candidate working key:")

# 5.6 "before" (docs/harden.md §6 "Metric"): the same recorded DCA on libhades_sealed_m52.so (the
# 5.2 masked core), same budget, so before and after come from one run.
if(EXISTS ${_lib}/libhades_sealed_m52.so)
  foreach(_o 1 2)
    add_test(NAME masked_dca_m52_o${_o} COMMAND ${PYTHON3} ${_mdca}
             --library ${_lib}/libhades_sealed_m52.so --order ${_o} ${_mdca_common}
             --out ${CMAKE_CURRENT_BINARY_DIR}/reports/masked_dca_m52_o${_o}.json
             --budget-cpu-s ${HADES_MDCA_CPU_S} --acq-budget-frac 1.0
             --budget-traces ${HADES_MDCA_TARGET_TRACES} --cap-traces ${HADES_MDCA_TARGET_TRACES}
             --decrypts-per-proc ${HADES_MDCA_PER_PROC})
    set_tests_properties(masked_dca_m52_o${_o} PROPERTIES LABELS needs_tools TIMEOUT ${_mdca_timeout}
      FIXTURES_REQUIRED masked_script
      PASS_REGULAR_EXPRESSION "\\[dca\\] candidate working key:")
  endforeach()
endif()

# 4.6 T3 E rebuild + re-seal (attacks/domain, wbc-attacker). docs/attacks.md §3, §7 row 4.6;
# docs/android.md §5 (seal), docs/key-domain.md §3 (E). Same adversarial separation as 4.3-4.5:
# the attack code reads only the compiled libraries, the public header and the published format.
#
# No tables are drawn at runtime here and no tracer is needed: on the seal-v1 build the seal (W) and
# E were reconstructed OFFLINE from the untouched file (M = HMAC over the non-writable segments,
# D = SHA-256 of the KAT outputs, HDSE = W XOR KDF(M||D)). So these run in the main tool-free ctest
# step (-LE needs_tools), not the needs_tools lane.
#
# STEP 5.4 (docs/harden.md §3) moved the domain OFF the image: W is now a PURE mask, HDSE is never
# in the .so, so (a) below no longer succeeds -- the target test records "E not recoverable". The
# re-seal demonstration (b) is now unreachable on the sealed target (find_seal returns first). The
# attack still verifies, CHECKED (never self-reported):
#   (a) E rebuild: the rebuilt E^-1 decodes a PUBLISHED HDS1 fixture e^ (hds1/manifest.txt, under
#       data seed 1 which the library embeds) back to its published key -> hds_keycheck KEY MATCH;
#       on the seal-v2 target this now FAILS (E is not in the image) and is recorded, not gated;
#   (b) re-seal: a code-patched copy with W recomputed (libhades_resealed.so) passes the driver
#       harness (HARNESS OK), while the same patch WITHOUT re-sealing goes silent (SILENT OK) --
#       the concrete "the seal is obfuscation, not a MAC against a reverse engineer" demonstration
#       (docs/android.md §5.4). seal.py drives hades_driver + harness_selftest itself for (b).
set(_seal ${CMAKE_CURRENT_SOURCE_DIR}/domain/seal.py)
set(_seal_common --keycheck $<TARGET_FILE:hds_keycheck>
                 --blob-dir ${HADES_TEST_BLOB_DIR}
                 --driver $<TARGET_FILE:hades_driver>
                 --harness-selftest $<TARGET_FILE:harness_selftest>
                 --script ${_script} --expect ${_expect}
                 --report-py ${CMAKE_CURRENT_SOURCE_DIR}/common/report.py
                 --tools-env ${CMAKE_CURRENT_SOURCE_DIR}/tools/pins.env
                 --code-seed ${_code_seed_label})

# RECORDED (non-gating), re-measured for step 5.4 (docs/harden.md §3): the domain has LEFT the
# image. The sealer now writes W = KDF(M_exp‖D_exp, "hades/seal/v2") as a PURE mask (no HDSE XOR'd
# in), so on the untouched file W ⊕ KDF(M‖D) == 0 and no HDSE magic ever appears: the offline
# E-rebuild that recovered E in ~74 s on the seal-v1 root-v3 build (step 4.6) can no longer find E
# in the .so at all. This records that outcome (seal.py prints "could not reconstruct HDSE"); it no
# longer gates. The authoritative before/after cost is measured by the wbc-attacker run and recorded
# in docs/attack-report.md. A quick budget is enough: there is nothing to find, and the HDSE-magic
# oracle has no false positive.
add_test(NAME domain_seal_rebuild_target COMMAND ${PYTHON3} ${_seal}
         --library ${_lib}/libhades_sealed.so ${_seal_common}
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/domain_seal_target.json
         --budget-cpu-s 300)
set_tests_properties(domain_seal_rebuild_target PROPERTIES FIXTURES_REQUIRED harness_script
  PASS_REGULAR_EXPRESSION "could not reconstruct HDSE" FAIL_REGULAR_EXPRESSION "KEY MATCH")

# The 4.6 NEGATIVE CONTROL against the pre-seal image (marker still in .data, "COST COLLAPSED") is
# gone with seal v3 (6.3, docs/product.md §4): nothing is written into the library any more, so a
# pre-seal image does not exist and there is no marker to find. seal.py still models seal v2 (W in a
# writable segment of the .so); on the seal-v3 target it records "could not reconstruct HDSE"
# above. Re-modelling the E rebuild for the bundle (W in the bundle body, D_full) is part of the
# offline-unmask measurement of step 6.10, by the wbc-attacker. The wrong-bundle control is
# driver_control_wrongpkg_silent.
# 4.7 T4 HDS1 import-verify forgery oracle (attacks/hds1, wbc-attacker). docs/attacks.md §3, §7 row
# 4.7; docs/key-domain.md §9 (the HDS1 blob layout) and §9.2 (the import verify folds
# (t0 XOR T_blob) XOR t1 into one OR; a debugger/tracer there reads the correct tag T of any blob it
# submits -- a forgery oracle). Same adversarial separation as 4.3-4.6: the attack reads only the
# compiled library, the public header, the driver and the published format.
#
# The tag is a masked AES-CMAC computed at runtime, so there is NO offline route (unlike the root
# 4.3/4.4): the attack must TRACE a live import under TracerGrind to read (t0 XOR T_blob) XOR t1.
# The forged blob is a published fixture e^ (data seed 1 -> root_c1) with a changed usage field, so
# it was never issued by the generator; its e^ still decodes to the C.1 key, so the imported key is
# confirmed by a reference GCM check under root_c1 (harness_selftest), never by extracting key bytes.
set(_forge ${CMAKE_CURRENT_SOURCE_DIR}/hds1/forge.py)
set(_forge_common --keycheck $<TARGET_FILE:hds_keycheck>
                  --driver $<TARGET_FILE:hades_driver>
                  --harness-selftest $<TARGET_FILE:harness_selftest>
                  --blob-dir ${HADES_TEST_BLOB_DIR}
                  --report-py ${CMAKE_CURRENT_SOURCE_DIR}/common/report.py
                  --tools-env ${CMAKE_CURRENT_SOURCE_DIR}/tools/pins.env
                  --env-dom ${_env_dom}
                  --code-seed ${_code_seed_label})

# Forgery budgets. One traced driver run per query (6 queries). Since 6.3 every traced run also
# traces the bundle unmask at init (758 KB KDF-XOR) and the root hash at provision: ~475 s and ~35 GB
# of text per run (CI run 51423190289), against ~42 s and 4.3 GB in Phase 5 (run 51321978242, whole
# forgery 255 s). The attack and its queries are unchanged; only the budget grows so the 6 queries fit
# (the acquisition deadline is 0.6 of the CPU budget). User decision 2026-12-23.
set(_forge_budget 6000)
set(_forge_timeout 4200)

# GATE / BEFORE (oracle, §7 row 4.7; step 5.8a "before"): against the pre-countermeasure control
# libhades_sealed_nodecoy.so (the HDS1 verify decoys switched off), the never-issued forged blob is
# ACCEPTED after the oracle recovers its tag, and the imported key passes a reference GCM check under
# root_c1. This proves the share-recombination oracle works (§7 decision 6), so the "not recovered" on
# the shipped target below means the decoys held -- not that the harness is broken. Live tracing, so it
# carries the `needs_tools` label and runs only in the dedicated CI step with HADES_TOOLS_DIR/
# HADES_DRIVER set. A failure here means the attack pipeline is wrong, not that the MAC is strong
# (CLAUDE.md §1). Guarded like the 5.7 anti-DFA control: present only when the control was built.
if(EXISTS ${_lib}/libhades_sealed_nodecoy.so)
  add_test(NAME hds1_forge_gate_nodecoy COMMAND ${PYTHON3} ${_forge}
           --library ${_lib}/libhades_sealed_nodecoy.so ${_forge_common} --gate
           --out ${CMAKE_CURRENT_BINARY_DIR}/reports/hds1_forge_nodecoy.json
           --budget-cpu-s ${_forge_budget})
  set_tests_properties(hds1_forge_gate_nodecoy PROPERTIES LABELS needs_tools TIMEOUT ${_forge_timeout}
    PASS_REGULAR_EXPRESSION "FORGERY ACCEPTED" FAIL_REGULAR_EXPRESSION "GATE FAILED")

  # NEGATIVE CONTROL (§7 row 4.7), paired with the BEFORE gate: the SAME forged blob against the SAME
  # control with the oracle step SKIPPED (a guessed tag) is rejected by the unmodified engine
  # (INVALID_BLOB, no slot). This shows the before forgery rests on the memory read, not the blob
  # shape. No tracer is needed, so it runs tool-free in the main step.
  add_test(NAME hds1_forge_negctl_noracle COMMAND ${PYTHON3} ${_forge}
           --library ${_lib}/libhades_sealed_nodecoy.so ${_forge_common} --no-oracle
           --out ${CMAKE_CURRENT_BINARY_DIR}/reports/hds1_forge_negctl.json
           --budget-cpu-s 600)
  set_tests_properties(hds1_forge_negctl_noracle PROPERTIES
    PASS_REGULAR_EXPRESSION "REJECTED \\(no oracle\\)" FAIL_REGULAR_EXPRESSION "NEGATIVE CONTROL FAILED")
endif()

# TARGET / AFTER (recorded hold, §7; step 5.8a "after"): the SAME oracle against the shipped
# libhades_sealed.so. The verify-side decoys defeat share recombination (the candidate tags collapse
# and none imports), so the forgery is NOT recovered -> FORGERY NOT RECOVERED. Mirrors
# device_lift_target_device (5.5): the test asserts the hold and turns red only if the forgery
# unexpectedly succeeds (FORGERY ACCEPTED == a real break of the decoys). Live tracing -> needs_tools.
add_test(NAME hds1_forge_target_shipped COMMAND ${PYTHON3} ${_forge}
         --library ${_lib}/libhades_sealed.so ${_forge_common} --target
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/hds1_forge_shipped.json
         --budget-cpu-s ${_forge_budget})
set_tests_properties(hds1_forge_target_shipped PROPERTIES LABELS needs_tools TIMEOUT ${_forge_timeout}
  PASS_REGULAR_EXPRESSION "FORGERY NOT RECOVERED" FAIL_REGULAR_EXPRESSION "FORGERY ACCEPTED")

# Tool-free self-test of the tag-extraction math (mirrors masked_dca_selftest): recover_tag must
# rebuild T from a synthetic combine+shares+noise trace, and the masked shares alone must NOT yield a
# full tag. Validates the distinguisher in CI without a tracer; the live break is the gate above.
add_test(NAME hds1_forge_selftest COMMAND ${PYTHON3} ${_forge} --self-test)
set_tests_properties(hds1_forge_selftest PROPERTIES
  FAIL_REGULAR_EXPRESSION "yields T: False|fails on the shares-only trace: False")

# 5.5 T5 code lifting of an exported key blob (attacks/device, wbc-attacker). docs/harden.md
# section 4 (DEVICE scope, bindToDevice); format docs/key-domain.md section 9.2. Same adversarial
# separation as 4.3-4.7: the attack reads only the compiled library, the public header, the driver
# and the published format + fixtures (E is lifted from domain/d1.hdse). No tracer is needed: the
# lift is a pure-offline decode plus a few live import attempts on a fresh "device", so these run in
# the main tool-free ctest step. hds_keycheck wk_a1 checks every candidate (never self-reported).
set(_lift ${CMAKE_CURRENT_SOURCE_DIR}/device/lift.py)
set(_lift_hdse ${HADES_TEST_BLOB_DIR}/domain/d1.hdse)
if(NOT EXISTS ${_lift_hdse})
  message(FATAL_ERROR "${_lift_hdse} missing (./gradlew :generator:exportTestBlobs)")
endif()
set(_lift_common --hdse ${_lift_hdse}
                 --driver $<TARGET_FILE:hades_driver>
                 --keycheck $<TARGET_FILE:hds_keycheck>
                 --env-dom ${_env_dom}
                 --report-py ${CMAKE_CURRENT_SOURCE_DIR}/common/report.py
                 --tools-env ${CMAKE_CURRENT_SOURCE_DIR}/tools/pins.env
                 --code-seed ${_code_seed_label})

# Tool-free self-test of the offline decode math (no library): the E^-1 decode recovers k_A1 from a
# synthetic PERSISTENT e^ and from a synthetic DEVICE field under the known d_sec, and must NOT
# recover it from the DEVICE field with E alone or with a wrong d_sec. Validates the pipeline in CI
# without the .so; the measured breaks/holds are the gates below.
add_test(NAME device_lift_selftest COMMAND ${PYTHON3} ${_lift} --hdse ${_lift_hdse} --self-test)
set_tests_properties(device_lift_selftest PROPERTIES
  PASS_REGULAR_EXPRESSION "SELFTEST OK" FAIL_REGULAR_EXPRESSION "SELFTEST FAILED")

# BEFORE (baseline, docs/harden.md section 11 row 5.5): lifting a PERSISTENT blob. e^ = E(k_A1) is
# carried in the clear; the lifted E decodes it with no device secret and no live query -> KEY MATCH.
# This is the cost the DEVICE scope must beat.
add_test(NAME device_lift_before_persistent COMMAND ${PYTHON3} ${_lift}
         --library ${_lib}/libhades_sealed.so ${_lift_common} --attack before --gate
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/device_lift_before.json --budget-cpu-s 300)
set_tests_properties(device_lift_before_persistent PROPERTIES FIXTURES_REQUIRED harness_script
  PASS_REGULAR_EXPRESSION "KEY MATCH: wk_a1" FAIL_REGULAR_EXPRESSION "GATE FAILED")

# GATE/CONTROL (oracle, docs/attacks.md section 7): a DEVICE blob opened WITH the original device's
# d_sec. Proves the DEVICE decode (KDF pad strip + E^-1) is correct, so "not recovered" on the target
# below means the layer held, not that the script is broken -> KEY MATCH.
add_test(NAME device_lift_gate_with_dsec COMMAND ${PYTHON3} ${_lift}
         --library ${_lib}/libhades_sealed.so ${_lift_common} --attack gate --gate
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/device_lift_gate.json --budget-cpu-s 300)
set_tests_properties(device_lift_gate_with_dsec PROPERTIES FIXTURES_REQUIRED harness_script
  PASS_REGULAR_EXPRESSION "KEY MATCH: wk_a1" FAIL_REGULAR_EXPRESSION "GATE FAILED")

# TARGET (recorded, non-gating): lifting a DEVICE blob WITHOUT d_sec, the real lifter. Live import
# attempts on fresh devices + scope-confusion relabels are all rejected, and the offline E-only
# decode is masked by the d_sec-keyed pad. The DEVICE layer is expected to HOLD; a recovery here
# would be a real break, so the test asserts KEY MISMATCH (not recovered) and never turns CI red on a
# non-recovery.
add_test(NAME device_lift_target_device COMMAND ${PYTHON3} ${_lift}
         --library ${_lib}/libhades_sealed.so ${_lift_common} --attack target
         --out ${CMAKE_CURRENT_BINARY_DIR}/reports/device_lift_target.json --budget-cpu-s 300)
set_tests_properties(device_lift_target_device PROPERTIES FIXTURES_REQUIRED harness_script
  PASS_REGULAR_EXPRESSION "KEY MISMATCH: wk_a1" FAIL_REGULAR_EXPRESSION "KEY MATCH: wk_a1")
