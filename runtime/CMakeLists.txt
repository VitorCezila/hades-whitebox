# Hades native runtime — host build and correctness tests.
#
# Standalone host build (the NDK build of the .so arrives in Phase 3). The tests need blobs made by
# the generator from PUBLISHED example keys (FIPS-197 C.1, NIST AESAVS), public-seed test-DRBG keys
# and example seeds:
#
#   ./gradlew :generator:exportTestBlobs
#   cmake -S runtime -B build/runtime -DHADES_TEST_BLOB_DIR=$PWD/generator/build/test-blobs
#   cmake --build build/runtime
#   ctest --test-dir build/runtime --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(hades_runtime LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(HADES_RUNTIME_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
set(HADES_TEST_BLOB_DIR "" CACHE PATH "Directory written by ./gradlew :generator:exportTestBlobs")

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
  if(HADES_RUNTIME_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
  endif()
endif()

# Diversified constants and symbols (docs/android.md §3, §10 row 3.3). Point this at a directory
# holding the generator's hds_consts.h + hds_symbols.h for one code seed (exportTestBlobs writes
# codeseed/s{1,2,3}/ from example seeds): the runtime and every test unit are rebuilt against them,
# so the whole suite runs under that seed's constants and h_<hex> names. Unset: the committed
# example constants of hds_result.h and the plain names.
set(HADES_CODE_HEADERS_DIR "" CACHE PATH "Generated hds_consts.h + hds_symbols.h for one code seed")
if(HADES_CODE_HEADERS_DIR)
  if(NOT EXISTS "${HADES_CODE_HEADERS_DIR}/hds_consts.h" OR NOT EXISTS "${HADES_CODE_HEADERS_DIR}/hds_symbols.h"
     OR NOT EXISTS "${HADES_CODE_HEADERS_DIR}/hds_obf_cf.h")
    message(FATAL_ERROR "HADES_CODE_HEADERS_DIR=${HADES_CODE_HEADERS_DIR} lacks hds_consts.h, hds_symbols.h or hds_obf_cf.h")
  endif()
  add_compile_definitions(HADES_GENERATED_CONSTS)
  include_directories(BEFORE ${HADES_CODE_HEADERS_DIR})
  add_compile_options("$<$<COMPILE_LANGUAGE:C>:SHELL:-include ${HADES_CODE_HEADERS_DIR}/hds_symbols.h>")
  message(STATUS "Hades: building against code-seed headers in ${HADES_CODE_HEADERS_DIR}")
endif()

# Per-build obfuscation material (docs/harden.md §8): the committed default hds_obf.h. A code-seed
# build's generated hds_obf.h is on the include path BEFORE this (via HADES_CODE_HEADERS_DIR above,
# or HADES_GEN_DIR in the plugin), so it shadows the default, as hds_consts.h / hds_symbols.h do.
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/obf)

# --- The runtime itself. Never links the reference oracle. ---
set(_runtime_sources src/hds_root.c src/hds_kw.c src/hds_rng.c src/hds_domain.c src/hds_maes.c
                     src/hds_gcm.c src/hds_kwm.c src/hds_cmacm.c src/hds_engine.c
                     src/hds_sha256.c src/hds_session.c src/hds_ai.c)
# hds_session.c: the SESSION secret's mutex and pthread_atfork (docs/android.md §6).
find_package(Threads REQUIRED)
add_library(hades_runtime STATIC ${_runtime_sources})
target_include_directories(hades_runtime PUBLIC include)
target_link_libraries(hades_runtime PUBLIC Threads::Threads)
if(WIN32)
  target_link_libraries(hades_runtime PUBLIC bcrypt)
endif()

# TEST-ONLY twin of hades_runtime, compiled with HADES_TEST_HOOKS: the RNG override and the masked
# core's probe callback (docs/key-domain.md §6, §10 row 2.3). Never shipped; hades_runtime itself
# never contains the hooks.
add_library(hades_runtime_testhooks STATIC ${_runtime_sources})
target_include_directories(hades_runtime_testhooks PUBLIC include)
target_compile_definitions(hades_runtime_testhooks PUBLIC HADES_TEST_HOOKS)
target_link_libraries(hades_runtime_testhooks PUBLIC Threads::Threads)
if(WIN32)
  target_link_libraries(hades_runtime_testhooks PUBLIC bcrypt)
endif()

# TEST-ONLY: the hooks twin with the anti-DFA contamination switched off (HADES_ROOT_CTL_NO_ANTIDFA,
# docs/harden.md §11 row 5.7). Only root_fault_test_nodfa links it: the negative control.
add_library(hades_runtime_testhooks_nodfa STATIC ${_runtime_sources})
target_include_directories(hades_runtime_testhooks_nodfa PUBLIC include)
target_compile_definitions(hades_runtime_testhooks_nodfa PUBLIC HADES_TEST_HOOKS HADES_ROOT_CTL_NO_ANTIDFA)
target_link_libraries(hades_runtime_testhooks_nodfa PUBLIC Threads::Threads)
if(WIN32)
  target_link_libraries(hades_runtime_testhooks_nodfa PUBLIC bcrypt)
endif()

# TEST-ONLY: the hooks twin with the anti-instrumentation response switched off (HADES_AI_CTL_OFF,
# docs/harden.md §9, §11 row 5.9): both probes still run, the detection word is ignored at the fold
# points. Only ai_test_noai links it: the negative control.
add_library(hades_runtime_testhooks_noai STATIC ${_runtime_sources})
target_include_directories(hades_runtime_testhooks_noai PUBLIC include)
target_compile_definitions(hades_runtime_testhooks_noai PUBLIC HADES_TEST_HOOKS HADES_AI_CTL_OFF)
target_link_libraries(hades_runtime_testhooks_noai PUBLIC Threads::Threads)
if(WIN32)
  target_link_libraries(hades_runtime_testhooks_noai PUBLIC bcrypt)
endif()

# --- Tests ---
# The tests are mandatory: refuse to configure without blobs rather than skip silently.
if(NOT HADES_TEST_BLOB_DIR OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/c1_v1_stageC_seed1.hdsr"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/c1_v3_stageC_seed1.hdsr"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/diff/manifest.txt"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/kw/manifest.txt"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/domain/manifest.txt"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/domain/d1_v1.hdse"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/hds1/manifest.txt"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/hds1/malformed.txt"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/kdf/manifest.txt"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/sealed/env_dom.bin")
  message(FATAL_ERROR "HADES_TEST_BLOB_DIR must point at the output of "
                      "'./gradlew :generator:exportTestBlobs' (missing c1_stageC_seed1.c, c1_v1_stageC_seed1.hdsr, diff/, kw/, domain/, hds1/, kdf/ or sealed/env_dom.bin files)")
endif()

# Reference AES oracle, TEST-ONLY: it takes raw keys and is not constant-time. It must never be
# linked into hades_runtime or any shipped artifact.
set(_ref_dir ${CMAKE_CURRENT_SOURCE_DIR}/../reference)
add_library(hades_test_aes_ref STATIC ${_ref_dir}/src/aes_ref.c ${_ref_dir}/src/kw_ref.c
            ${_ref_dir}/src/gcm_ref.c ${_ref_dir}/src/cmac_ref.c ${_ref_dir}/test/kw_vectors.c
            ${_ref_dir}/src/sha256_ref.c ${_ref_dir}/src/hmac_ref.c ${_ref_dir}/src/kdf_ref.c)
target_include_directories(hades_test_aes_ref PUBLIC ${_ref_dir}/include ${_ref_dir}/test)

# c1_stageC_seed1.c is the generator's --emit-c output (symbol hades_test_blob), linked in to
# cover the C-wrapper hand-off of docs/table-format.md.
#
# Every root is HDSR v2 (docs/key-domain.md §4): bytes 8..15 under the domain encoding E of the
# blob's example data seed. root_test, differential_test and kw_test apply Ê in the harness and
# decode with the TEST-ONLY Ê⁻¹ of maes_support.c (key-domain §10 row 2.4); they read domain/.
add_library(hades_test_support STATIC test/test_support.c)
target_include_directories(hades_test_support PUBLIC test)
target_link_libraries(hades_test_support PUBLIC hades_runtime)

add_executable(root_test test/root_test.c test/maes_support.c ${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c)
target_link_libraries(root_test PRIVATE hades_runtime hades_test_support hades_test_aes_ref)

# docs/chow-math.md §11 differential: 102 random keys x 100 blocks + all 284 AESAVS [DECRYPT]
# cases (expected values parsed from the vendored NIST files), plus negative controls N1-N3.
add_executable(differential_test test/differential_test.c test/maes_support.c)
target_link_libraries(differential_test PRIVATE hades_runtime hades_test_support hades_test_aes_ref)

# AES-KW unwrap over the root v2 (output is ê): RFC 3394 §4.1, all 500 NIST CAVP KW_AD_128 cases
# (kw/ blobs), a round-trip differential vs the reference KW over the 102 diff/ keys, all decoded
# with the test-only Ê⁻¹, and negative controls N1-N3, N6 (wrong data seed), N7 (wrong E in unwrap).
add_executable(kw_test test/kw_test.c test/maes_support.c ${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c)
target_link_libraries(kw_test PRIVATE hades_runtime hades_test_support hades_test_aes_ref)

enable_testing()
add_test(NAME root_test COMMAND root_test ${HADES_TEST_BLOB_DIR})
add_test(NAME differential_test COMMAND differential_test ${HADES_TEST_BLOB_DIR}/diff ${_ref_dir}/vectors)
add_test(NAME kw_test COMMAND kw_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors)

# Anti-DFA (docs/harden.md §7, §11 row 5.7): transient faults in rounds 7..10 of either path and a
# patched round-8 table byte give non-deterministic output; RFC 3394 unwrap under a fault fails its
# integrity check; the shared round-7 input is the stated limit. root_fault_test_nodfa is the
# negative control: the same fault through the contamination-off build gives a deterministic
# 4-byte DFA differential.
add_executable(root_fault_test test/root_fault_test.c test/maes_support.c test/test_support.c)
target_link_libraries(root_fault_test PRIVATE hades_runtime_testhooks)
add_test(NAME root_fault_test COMMAND root_fault_test ${HADES_TEST_BLOB_DIR})
add_executable(root_fault_test_nodfa test/root_fault_test.c test/maes_support.c test/test_support.c)
target_compile_definitions(root_fault_test_nodfa PRIVATE ROOT_FAULT_EXPECT_NODFA)
target_link_libraries(root_fault_test_nodfa PRIVATE hades_runtime_testhooks_nodfa)
add_test(NAME root_fault_test_nodfa COMMAND root_fault_test_nodfa ${HADES_TEST_BLOB_DIR})
# Anti-instrumentation (docs/harden.md §9, §11 row 5.9): a clean process gives z = 0 and correct
# GCM / KW / HDS1; a corrupted prologue snapshot and a real ptrace tracer each give silent,
# non-deterministic garbage through the ordinary result codes, and correct output again once the
# stimulus is gone. ai_test_noai is the negative control: the same stimuli, the response off, every
# output correct.
add_executable(ai_test test/ai_test.c test/maes_support.c test/test_support.c)
target_link_libraries(ai_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME ai_test COMMAND ai_test ${HADES_TEST_BLOB_DIR})
add_executable(ai_test_noai test/ai_test.c test/maes_support.c test/test_support.c)
target_compile_definitions(ai_test_noai PRIVATE AI_EXPECT_NOAI)
target_link_libraries(ai_test_noai PRIVATE hades_runtime_testhooks_noai hades_test_aes_ref)
add_test(NAME ai_test_noai COMMAND ai_test_noai ${HADES_TEST_BLOB_DIR})
# Root per-block latency (informative, docs/harden.md §7; never fails on a number).
add_executable(root_bench test/root_bench.c test/test_support.c)
target_link_libraries(root_bench PRIVATE hades_runtime)
if(NOT HADES_RUNTIME_SANITIZE)
  add_test(NAME root_bench COMMAND root_bench ${HADES_TEST_BLOB_DIR})
endif()

# N4: proves the AESAVS comparison CAN fail. A build-dir copy of the vectors has one expected byte
# flipped (ECBGFSbox128 [DECRYPT] COUNT=0 PLAINTEXT f3.. -> 03..; the identical ENCRYPT plaintext is
# flipped too and is not read here). The test requires the runner to report that divergence. The
# vendored files themselves are never touched.
set(_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/vectors_corrupted)
file(GLOB _rsp_files ${_ref_dir}/vectors/*.rsp)
file(COPY ${_rsp_files} DESTINATION ${_corrupt_dir})
file(READ ${_corrupt_dir}/ECBGFSbox128.rsp _gfs)
string(REPLACE "PLAINTEXT = f34481ec3cc627bacd5dc3fb08f273e6"
               "PLAINTEXT = 034481ec3cc627bacd5dc3fb08f273e6" _gfs_bad "${_gfs}")
if(_gfs_bad STREQUAL _gfs)
  message(FATAL_ERROR "negative control: target vector not found in ECBGFSbox128.rsp")
endif()
file(WRITE ${_corrupt_dir}/ECBGFSbox128.rsp "${_gfs_bad}")
add_test(NAME differential_detects_corrupt_vector
         COMMAND differential_test ${HADES_TEST_BLOB_DIR}/diff ${_corrupt_dir})
set_tests_properties(differential_detects_corrupt_vector PROPERTIES
  PASS_REGULAR_EXPRESSION
  "ECBGFSbox128\\.rsp DECRYPT COUNT=0: first diverging byte: index 0 \\(expected 03, actual f3\\)"
  # PASS_REGULAR_EXPRESSION ignores the exit code: a sanitizer abort must still fail this test.
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# kw_test N4: proves the CAVP comparison CAN fail. A build-dir copy of KW_AD_128 has one expected
# byte flipped ([PLAINTEXT LENGTH = 128] COUNT=0, P 9c.. -> 8c..); the runner must report it.
set(_kw_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/kw_vectors_corrupted)
file(COPY ${_ref_dir}/vectors/KW_AD_128.txt DESTINATION ${_kw_corrupt_dir})
file(READ ${_kw_corrupt_dir}/KW_AD_128.txt _kwad)
string(REPLACE "P = 9c4e675277a3bdc3a071048b327a011e"
               "P = 8c4e675277a3bdc3a071048b327a011e" _kwad_bad "${_kwad}")
if(_kwad_bad STREQUAL _kwad)
  message(FATAL_ERROR "negative control: target vector not found in KW_AD_128.txt")
endif()
file(WRITE ${_kw_corrupt_dir}/KW_AD_128.txt "${_kwad_bad}")
add_test(NAME kw_detects_corrupt_vector COMMAND kw_test ${HADES_TEST_BLOB_DIR} ${_kw_corrupt_dir})
set_tests_properties(kw_detects_corrupt_vector PROPERTIES
  PASS_REGULAR_EXPRESSION
  "KW_AD_128\\.txt \\[PLAINTEXT LENGTH = 128\\] COUNT=0: first diverging byte: index 0 \\(expected 8c, actual 9c\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# kw_test N5: proves the FAIL check CAN fail. A build-dir copy of KW_AD_128 turns a valid case
# ([PLAINTEXT LENGTH = 128] COUNT=0) into an expected FAIL; the white-box unwrap accepts it and
# the runner must report exactly that.
set(_kw_failctl_dir ${CMAKE_CURRENT_BINARY_DIR}/kw_vectors_fail_control)
file(COPY ${_ref_dir}/vectors/KW_AD_128.txt DESTINATION ${_kw_failctl_dir})
file(READ ${_kw_failctl_dir}/KW_AD_128.txt _kwad)
string(REPLACE "P = 9c4e675277a3bdc3a071048b327a011e" "FAIL" _kwad_bad "${_kwad}")
if(_kwad_bad STREQUAL _kwad)
  message(FATAL_ERROR "negative control: target vector not found in KW_AD_128.txt")
endif()
file(WRITE ${_kw_failctl_dir}/KW_AD_128.txt "${_kwad_bad}")
add_test(NAME kw_detects_accepted_fail COMMAND kw_test ${HADES_TEST_BLOB_DIR} ${_kw_failctl_dir})
set_tests_properties(kw_detects_accepted_fail PROPERTIES
  PASS_REGULAR_EXPRESSION
  "KW_AD_128\\.txt \\[PLAINTEXT LENGTH = 128\\] COUNT=0: FAIL vector was accepted"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- Domain encoding E + masked AES-128/256 core (docs/key-domain.md §10 row 2.3) ---
set(_domain_dir ${HADES_TEST_BLOB_DIR}/domain)

# Vectors through the PRODUCTION library (OS RNG): generator ê agreement, FIPS-197 C.1/C.3, AESAVS
# ECB 128/256 enc+dec under 3 example-data-seed domains, 12,000-block differential vs the reference,
# shares round trip, and the wrong-domain negative control.
add_executable(maes_kat_test test/maes_kat_test.c test/maes_support.c ${_ref_dir}/test/rsp_reader.c)
target_link_libraries(maes_kat_test PRIVATE hades_runtime hades_test_support hades_test_aes_ref)
add_test(NAME maes_kat_test COMMAND maes_kat_test ${_domain_dir} ${_ref_dir}/vectors)

# Same output under two deterministic RNG streams and the OS RNG; shares differ between streams.
add_executable(maes_rng_test test/maes_rng_test.c test/maes_support.c)
target_link_libraries(maes_rng_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME maes_rng_test COMMAND maes_rng_test ${_domain_dir})

# Negative control: with stream B seeded like stream A, the shares check must fail.
add_test(NAME maes_rng_detects_same_stream COMMAND maes_rng_test ${_domain_dir} --same-stream)
set_tests_properties(maes_rng_detects_same_stream PROPERTIES
  PASS_REGULAR_EXPRESSION "shares differ between streams A and B: 0/4000 blocks"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Leak scan of the core's buffers at every probe point (100 keys per size, enc + dec): zero hits.
add_executable(maes_leak_scan test/maes_leak_scan.c test/maes_support.c)
target_link_libraries(maes_leak_scan PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME maes_leak_scan COMMAND maes_leak_scan ${_domain_dir})

# Negative control: a zero-mask RNG must trip the leak scan.
add_test(NAME maes_leak_scan_detects_zero_mask COMMAND maes_leak_scan ${_domain_dir} --zero-mask)
set_tests_properties(maes_leak_scan_detects_zero_mask PROPERTIES
  PASS_REGULAR_EXPRESSION "leak scan: [1-9][0-9]* hits \\(zero-mask RNG\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|probe count mismatch")

# Negative control (harden.md §6 item 2): the 5.2 core leaves all 16 bytes under one m_out after
# SubBytes; the pairwise scan must trip at every "sub" probe.
add_test(NAME maes_leak_scan_detects_v52_shared_mask COMMAND maes_leak_scan ${_domain_dir} --v52)
set_tests_properties(maes_leak_scan_detects_v52_shared_mask PROPERTIES
  PASS_REGULAR_EXPRESSION "v52 control: every sub probe shares a mask"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|probe count mismatch")

# Byte/column order and dummy positions are uniform (χ², p = 1e-6), every block has D dummies.
add_executable(maes_shuffle_test test/maes_shuffle_test.c test/maes_support.c)
target_link_libraries(maes_shuffle_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME maes_shuffle_test COMMAND maes_shuffle_test ${_domain_dir})
set_tests_properties(maes_shuffle_test PROPERTIES
  PASS_REGULAR_EXPRESSION "uniform: 3/3"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|FAIL")
# Negative control: every Fisher–Yates draw 0 (fixed order and dummy positions) must fail all three.
add_test(NAME maes_shuffle_detects_bias COMMAND maes_shuffle_test ${_domain_dir} --bias)
set_tests_properties(maes_shuffle_detects_bias PROPERTIES
  PASS_REGULAR_EXPRESSION "bias detected: 3/3"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Latency of the 5.2 core vs the shipped core and the D sweep (harden.md §6 "Fixing D"). Timing is
# only meaningful without sanitizers, so the test is registered only in a non-sanitized build.
add_executable(maes_bench test/maes_bench.c test/maes_support.c)
target_link_libraries(maes_bench PRIVATE hades_runtime_testhooks hades_test_aes_ref)
if(NOT HADES_RUNTIME_SANITIZE)
  add_test(NAME maes_bench COMMAND maes_bench ${_domain_dir})
  set_tests_properties(maes_bench PROPERTIES PASS_REGULAR_EXPRESSION "within budget")
endif()

# Negative control: proves the AESAVS-256 comparison CAN fail. A build-dir copy of ECBVarKey256 has
# the COUNT=0 CIPHERTEXT flipped (e3.. -> f3..; it appears in both ENCRYPT and DECRYPT, and the
# ENCRYPT divergence is the one required). The vendored files are never touched.
set(_maes_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/maes_vectors_corrupted)
file(COPY ${_rsp_files} DESTINATION ${_maes_corrupt_dir})
file(READ ${_maes_corrupt_dir}/ECBVarKey256.rsp _vk)
string(REPLACE "CIPHERTEXT = e35a6dcb19b201a01ebcfa8aa22b5759"
               "CIPHERTEXT = f35a6dcb19b201a01ebcfa8aa22b5759" _vk_bad "${_vk}")
if(_vk_bad STREQUAL _vk)
  message(FATAL_ERROR "negative control: target vector not found in ECBVarKey256.rsp")
endif()
file(WRITE ${_maes_corrupt_dir}/ECBVarKey256.rsp "${_vk_bad}")
add_test(NAME maes_detects_corrupt_vector COMMAND maes_kat_test ${_domain_dir} ${_maes_corrupt_dir})
set_tests_properties(maes_detects_corrupt_vector PROPERTIES
  PASS_REGULAR_EXPRESSION
  "ECBVarKey256\\.rsp ENCRYPT COUNT=0: first diverging byte: index 0 \\(expected f3, actual e3\\) \\[d1\\]"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- Engine, handle table, Model A unwrap (docs/key-domain.md §6, §7, §10 row 2.5) ---

# Result codes: no code 0 / all-ones, pairwise Hamming distance >= 12.
add_executable(result_codes_test test/result_codes_test.c)
target_link_libraries(result_codes_test PRIVATE hades_runtime)
add_test(NAME result_codes_test COMMAND result_codes_test)

# Negative control: a pair at distance 11 must be flagged by the checker.
add_test(NAME result_codes_detects_close_pair COMMAND result_codes_test --inject-close-pair)
set_tests_properties(result_codes_detects_close_pair PROPERTIES
  PASS_REGULAR_EXPRESSION "Hamming distance 11 < 12"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Symbol map coverage (docs/android.md §3, §10 row 3.3): no defined global of the shipped static
# library may still carry an HDS_/hds_ name. With code-seed headers this must pass; without them
# (plain names) the same check must trip, which is its negative control.
add_test(NAME symbols_all_mapped
         COMMAND ${CMAKE_COMMAND} -DNM=${CMAKE_NM} -DLIB=$<TARGET_FILE:hades_runtime>
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/test/check_symbols.cmake)
if(HADES_CODE_HEADERS_DIR)
  set_tests_properties(symbols_all_mapped PROPERTIES PASS_REGULAR_EXPRESSION "SYMBOLS OK")
else()
  set_tests_properties(symbols_all_mapped PROPERTIES
    PASS_REGULAR_EXPRESSION "unmapped global: _?HDS_Key_Unwrap")
endif()

if(HADES_CODE_HEADERS_DIR)
  # Negative control (row 3.3): a build-dir copy of this seed's hds_consts.h with HDS_ERR_AUTH set
  # to the value of HDS_OK. result_codes_test built against it must report the duplicate.
  file(READ ${HADES_CODE_HEADERS_DIR}/hds_consts.h _consts)
  string(REGEX MATCH "#define HDS_OK \\(\\(HDS_Result\\)(0x[0-9A-F]+u)\\)" _ok_line "${_consts}")
  set(_ok_value "${CMAKE_MATCH_1}")
  string(REGEX REPLACE "#define HDS_ERR_AUTH \\(\\(HDS_Result\\)0x[0-9A-F]+u\\)"
                       "#define HDS_ERR_AUTH ((HDS_Result)${_ok_value})" _consts_dup "${_consts}")
  if(NOT _ok_value OR _consts_dup STREQUAL _consts)
    message(FATAL_ERROR "negative control: HDS_OK / HDS_ERR_AUTH not found in hds_consts.h")
  endif()
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/consts_dup/hds_consts.h "${_consts_dup}")
  add_executable(result_codes_dup_test test/result_codes_test.c)
  target_include_directories(result_codes_dup_test BEFORE PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/consts_dup)
  target_include_directories(result_codes_dup_test PRIVATE include)
  add_test(NAME result_codes_detects_duplicate COMMAND result_codes_dup_test)
  set_tests_properties(result_codes_detects_duplicate PROPERTIES
    PASS_REGULAR_EXPRESSION "results 0 and 7: Hamming distance 0 < 12"
    FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
endif()

# Envelope round-trip vs reference KW (102 keys x 2 sizes), INVALID_BLOB with no slot, refs,
# usage, args. Links the TEST-HOOKS library (slot peek) and compiles test_support.c directly so
# hades_runtime is not linked twice.
add_executable(engine_test test/engine_test.c test/maes_support.c test/test_support.c)
target_link_libraries(engine_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME engine_test COMMAND engine_test ${HADES_TEST_BLOB_DIR})

# Negative control (row 2.5): with the usage check disabled by the test hook, T4 must report
# accepted denials.
add_test(NAME engine_detects_disabled_usage_check COMMAND engine_test ${HADES_TEST_BLOB_DIR} --no-usage-check)
set_tests_properties(engine_detects_disabled_usage_check PROPERTIES
  PASS_REGULAR_EXPRESSION "usage check: [1-9][0-9]* denials accepted"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- AES-GCM over a handle, masked GHASH (docs/key-domain.md §8, §10 row 2.6) ---

# CAVP gcmEncryptExtIV / gcmDecrypt 128/256 (96-bit IV, 128-bit tag; other parameters skipped by
# parameter and counted), differential vs the reference GCM, tampering, RNG independence, IV
# freshness, usage/refs/arguments. Keys enter through HDS_Key_Unwrap under the C.1 root.
add_executable(gcm_test test/gcm_test.c test/test_support.c ${_ref_dir}/test/rsp_reader.c)
target_include_directories(gcm_test PRIVATE ${_ref_dir}/test)
target_link_libraries(gcm_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME gcm_test COMMAND gcm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors)

# Negative control (row 2.6): with the tag check disabled by the test hook, FAIL vectors must be
# reported as accepted.
add_test(NAME gcm_detects_skipped_tag_check
         COMMAND gcm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --skip-tag-check)
set_tests_properties(gcm_detects_skipped_tag_check PROPERTIES
  PASS_REGULAR_EXPRESSION "gcmDecrypt128\\.rsp: [0-9]+ cases.*FAIL vectors accepted: [1-9][0-9]*"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Negative control: proves the CAVP comparison CAN fail. A build-dir copy of gcmEncryptExtIV128 has
# the tag of the first (96-bit IV, 128-bit tag) case flipped (25.. -> 35..); the vendored files are
# never touched.
set(_gcm_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/gcm_vectors_corrupted)
file(COPY ${_ref_dir}/vectors/gcmEncryptExtIV128.rsp ${_ref_dir}/vectors/gcmEncryptExtIV256.rsp
          ${_ref_dir}/vectors/gcmDecrypt128.rsp ${_ref_dir}/vectors/gcmDecrypt256.rsp
     DESTINATION ${_gcm_corrupt_dir})
file(READ ${_gcm_corrupt_dir}/gcmEncryptExtIV128.rsp _gcmenc)
string(REPLACE "Tag = 250327c674aaf477aef2675748cf6971" "Tag = 350327c674aaf477aef2675748cf6971"
       _gcmenc_bad "${_gcmenc}")
if(_gcmenc_bad STREQUAL _gcmenc)
  message(FATAL_ERROR "negative control: target vector not found in gcmEncryptExtIV128.rsp")
endif()
file(WRITE ${_gcm_corrupt_dir}/gcmEncryptExtIV128.rsp "${_gcmenc_bad}")
add_test(NAME gcm_detects_corrupt_vector COMMAND gcm_test ${HADES_TEST_BLOB_DIR} ${_gcm_corrupt_dir})
set_tests_properties(gcm_detects_corrupt_vector PROPERTIES
  PASS_REGULAR_EXPRESSION
  "gcmEncryptExtIV128\\.rsp \\[Keylen = 128, IVlen = 96, PTlen = 0, AADlen = 0, Taglen = 128\\] Count=0: Tag first diverging byte: index 0 \\(expected 35, actual 25\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# GHASH leak scan: no 4-byte window of the clear H_g or any clear Y_i in the GCM ctx at any probe.
add_test(NAME gcm_leak_scan COMMAND gcm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --leak-scan)

# Negative control: a zero-mask RNG must trip the GHASH leak scan.
add_test(NAME gcm_leak_scan_detects_zero_mask
         COMMAND gcm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --leak-scan --zero-mask)
set_tests_properties(gcm_leak_scan_detects_zero_mask PROPERTIES
  PASS_REGULAR_EXPRESSION "gcm leak scan: [1-9][0-9]* hits \\(zero-mask RNG\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|probe count mismatch")

# Negative control (android.md §10 row 3.4): with the GCM invocation cap check disabled by the test
# hook, T8 must report the cap not enforced.
add_test(NAME gcm_detects_disabled_iv_cap
         COMMAND gcm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --no-gcm-cap)
set_tests_properties(gcm_detects_disabled_iv_cap PROPERTIES
  PASS_REGULAR_EXPRESSION "IV cap not enforced: YES"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- AES-KW over a KEK context, masked core (docs/key-domain.md §9.1, §10 row 2.7) ---

# RFC 3394 §4.1/§4.3/§4.6 and all 2,000 CAVP KW_AE/AD_128/256 cases through hds_kwm (KEK loaded
# from its ê, key data as shares), differential vs the reference KW, RNG independence, arguments.
add_executable(kwm_test test/kwm_test.c test/maes_support.c test/test_support.c)
target_link_libraries(kwm_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME kwm_test COMMAND kwm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors)

# Negative control (row 2.7): with the ICV check disabled by the test hook, the CAVP FAIL vectors
# must be reported as accepted.
add_test(NAME kwm_detects_skipped_icv_check
         COMMAND kwm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --skip-icv-check)
set_tests_properties(kwm_detects_skipped_icv_check PROPERTIES
  PASS_REGULAR_EXPRESSION "KW_AD_256\\.txt: 500 cases \\(100 FAIL\\), [0-9]+ pass, FAIL vectors accepted: 100"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Negative control: proves the CAVP comparison CAN fail. A build-dir copy of KW_AE_256 has one
# expected byte flipped ([PLAINTEXT LENGTH = 128] COUNT=0, C 2e.. -> 3e..).
set(_kwm_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/kwm_vectors_corrupted)
file(COPY ${_ref_dir}/vectors/KW_AE_128.txt ${_ref_dir}/vectors/KW_AD_128.txt
          ${_ref_dir}/vectors/KW_AE_256.txt ${_ref_dir}/vectors/KW_AD_256.txt
     DESTINATION ${_kwm_corrupt_dir})
file(READ ${_kwm_corrupt_dir}/KW_AE_256.txt _kwmae)
string(REPLACE "C = 2e63946ea3c090902fa1558375fdb2907742ac74e39403fc"
               "C = 3e63946ea3c090902fa1558375fdb2907742ac74e39403fc" _kwmae_bad "${_kwmae}")
if(_kwmae_bad STREQUAL _kwmae)
  message(FATAL_ERROR "negative control: target vector not found in KW_AE_256.txt")
endif()
file(WRITE ${_kwm_corrupt_dir}/KW_AE_256.txt "${_kwmae_bad}")
add_test(NAME kwm_detects_corrupt_vector COMMAND kwm_test ${HADES_TEST_BLOB_DIR} ${_kwm_corrupt_dir})
set_tests_properties(kwm_detects_corrupt_vector PROPERTIES
  PASS_REGULAR_EXPRESSION
  "KW_AE_256\\.txt \\[PLAINTEXT LENGTH = 128\\] COUNT=0: first diverging byte: index 0 \\(expected 3e, actual 2e\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- HDS_Key_Wrap / HDS_Key_UnwrapWith (docs/key-domain.md §9.1, §10 row 2.7) ---

# Wrap vs reference KW (102 keys x 3 size pairs), UnwrapWith of reference blobs (102 x 4, all
# usages), round-trip + GCM, wrong KEK / bit flips / bad H / bad lengths rejected with no slot,
# WRAP/UNWRAP/EXPORT gates, KEK strength, refs, arguments. Keys enter through HDS_Key_Unwrap.
add_executable(keywrap_test test/keywrap_test.c test/maes_support.c test/test_support.c)
target_link_libraries(keywrap_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME keywrap_test COMMAND keywrap_test ${HADES_TEST_BLOB_DIR})

# Negative control (row 2.7): with UnwrapWith's integrity decision disabled by the test hook,
# wrong-KEK unwraps must be reported as accepted.
add_test(NAME keywrap_detects_wrong_kek_accepted
         COMMAND keywrap_test ${HADES_TEST_BLOB_DIR} --skip-integrity-check)
set_tests_properties(keywrap_detects_wrong_kek_accepted PROPERTIES
  PASS_REGULAR_EXPRESSION "wrong-KEK unwraps accepted: [1-9][0-9]* of 102"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Leak scan: no 4-byte window of the wrapped key in the masked core's ctx during Wrap/UnwrapWith.
add_test(NAME keywrap_leak_scan COMMAND keywrap_test ${HADES_TEST_BLOB_DIR} --leak-scan)

# Negative control: a zero-mask RNG must trip the leak scan.
add_test(NAME keywrap_leak_scan_detects_zero_mask
         COMMAND keywrap_test ${HADES_TEST_BLOB_DIR} --leak-scan --zero-mask)
set_tests_properties(keywrap_leak_scan_detects_zero_mask PROPERTIES
  PASS_REGULAR_EXPRESSION "keywrap leak scan: [1-9][0-9]* hits \\(zero-mask RNG\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- AES-CMAC over the masked core (docs/key-domain.md §9.2, §10 row 2.8) ---

# SP 800-38B App. D.1/D.3 (incl. K1/K2 via the probe) and every CAVP CMACGen/CMACVer 128/256 case
# through hds_cmacm (key loaded from its ê), differential vs the reference CMAC, RNG independence,
# arguments.
add_executable(cmacm_test test/cmacm_test.c test/maes_support.c test/test_support.c
               ${_ref_dir}/test/rsp_reader.c)
target_include_directories(cmacm_test PRIVATE ${_ref_dir}/test)
target_link_libraries(cmacm_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME cmacm_test COMMAND cmacm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors)

# Negative control: proves the CAVP comparison CAN fail. A build-dir copy of CMACGenAES128 has one
# expected byte flipped (Count = 0, Mac f2.. -> e2..).
set(_cmacm_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/cmacm_vectors_corrupted)
file(COPY ${_ref_dir}/vectors/CMACGenAES128.rsp ${_ref_dir}/vectors/CMACGenAES256.rsp
          ${_ref_dir}/vectors/CMACVerAES128.rsp ${_ref_dir}/vectors/CMACVerAES256.rsp
     DESTINATION ${_cmacm_corrupt_dir})
file(READ ${_cmacm_corrupt_dir}/CMACGenAES128.rsp _cmg)
string(REPLACE "Mac = f266a187" "Mac = e266a187" _cmg_bad "${_cmg}")
if(_cmg_bad STREQUAL _cmg)
  message(FATAL_ERROR "negative control: target vector not found in CMACGenAES128.rsp")
endif()
file(WRITE ${_cmacm_corrupt_dir}/CMACGenAES128.rsp "${_cmg_bad}")
add_test(NAME cmacm_detects_corrupt_vector COMMAND cmacm_test ${HADES_TEST_BLOB_DIR} ${_cmacm_corrupt_dir})
set_tests_properties(cmacm_detects_corrupt_vector PROPERTIES
  PASS_REGULAR_EXPRESSION
  "CMACGenAES128\\.rsp Count=0: first diverging byte: index 0 \\(expected e2, actual f2\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Leak scan: no 4-byte window of k, L, K1 or K2 in the masked core's ctx or the CMAC share state.
add_test(NAME cmacm_leak_scan COMMAND cmacm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --leak-scan)

# Negative control: a zero-mask RNG must trip the leak scan.
add_test(NAME cmacm_leak_scan_detects_zero_mask
         COMMAND cmacm_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --leak-scan --zero-mask)
set_tests_properties(cmacm_leak_scan_detects_zero_mask PROPERTIES
  PASS_REGULAR_EXPRESSION "cmac leak scan: [1-9][0-9]* hits \\(zero-mask RNG\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- HDS1 import / export PERSISTENT (docs/key-domain.md §9.2, §10 row 2.8) ---

# Generator HDS1 fixtures (CAVP GCM / FIPS-197 keys, 3 example data seeds) import as the encoded
# key, export byte for byte and decrypt their CAVP gcmDecrypt cases; Model A -> Export -> Import
# round-trip with GCM; another data seed, every single-bit flip, MAC-valid malformed blobs and bad
# lengths rejected with no slot; table full, export gates, arguments.
add_executable(hds1_test test/hds1_test.c test/maes_support.c test/test_support.c
               ${_ref_dir}/test/rsp_reader.c)
target_include_directories(hds1_test PRIVATE ${_ref_dir}/test)
target_link_libraries(hds1_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME hds1_test COMMAND hds1_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors)

# Negative control (row 2.8): with the MAC compare skipped by the test hook, the bit-flip test must
# report accepted flips.
add_test(NAME hds1_detects_skipped_mac
         COMMAND hds1_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --skip-mac-check)
set_tests_properties(hds1_detects_skipped_mac PROPERTIES
  PASS_REGULAR_EXPRESSION "bit flips accepted: [1-9][0-9]*"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Negative control (harden.md §6 item 5): with rho = 0 (zero RNG during import) the raw slot holds ê
# itself, which T8's re-randomization check would refuse.
add_test(NAME hds1_detects_zero_rho
         COMMAND hds1_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors --zero-rho)
set_tests_properties(hds1_detects_zero_rho PROPERTIES
  PASS_REGULAR_EXPRESSION "raw slot equals the encoded key 60/60"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- SESSION export scope (docs/android.md §6, §10 row 3.4) ---

# S1 round-trip across two engines + GCM + reference CMAC under k_sess; S2 the 8-way cross-scope
# matrix (scope byte x tag x MAC key); S3 every single-bit flip; S4 another data seed; S5 a second
# process (fork + exec of this binary); S6 a fork child without exec; S7 session reset and RNG
# failure / retry; S8 gates. S5/S6 are Linux only.
add_executable(session_test test/session_test.c test/maes_support.c test/test_support.c)
target_include_directories(session_test PRIVATE ${_ref_dir}/test)
target_link_libraries(session_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME session_test COMMAND session_test ${HADES_TEST_BLOB_DIR})
set_tests_properties(session_test PROPERTIES
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Negative controls (row 3.4): with the MAC compare skipped, S3 must report accepted bit flips;
# with the fork-child reset disabled, a forked child must accept its parent's SESSION blob.
add_test(NAME session_detects_skipped_mac COMMAND session_test ${HADES_TEST_BLOB_DIR} --skip-mac-check)
set_tests_properties(session_detects_skipped_mac PROPERTIES
  PASS_REGULAR_EXPRESSION "bit flips accepted: [1-9][0-9]*"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
if(NOT WIN32)
  add_test(NAME session_detects_inherited_secret COMMAND session_test ${HADES_TEST_BLOB_DIR} --no-fork-reset)
  set_tests_properties(session_detects_inherited_secret PROPERTIES
    PASS_REGULAR_EXPRESSION "fork child accepted parent blob: 1"
    FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
endif()

# --- DEVICE export scope (docs/harden.md §4, §11 row 5.5) ---

# D1 reference differential over every HDS1 fixture (reference KDF + CMAC build / open DEVICE
# blobs; GCM == reference under the published key); D2 cross-engine round-trip; D3 every bit flip;
# D4 another d_sec / data seed / unbound engine / k_mac fallback / relabelled scope / bad lengths; D5 gates; D6 leak
# scan of the engine struct (clear d_sec, k_dev, resident keys) with an encoded-value probe check.
add_executable(device_test test/device_test.c test/maes_support.c test/test_support.c)
target_include_directories(device_test PRIVATE ${_ref_dir}/test)
target_link_libraries(device_test PRIVATE hades_runtime_testhooks hades_test_aes_ref)
add_test(NAME device_test COMMAND device_test ${HADES_TEST_BLOB_DIR})
set_tests_properties(device_test PROPERTIES
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Negative controls (row 5.5): with the MAC compare skipped, a blob under another device secret
# is accepted; with the pad switched off, exported DEVICE fields equal the slot key.
add_test(NAME device_detects_wrong_dsec COMMAND device_test ${HADES_TEST_BLOB_DIR} --skip-mac-check)
set_tests_properties(device_detects_wrong_dsec PROPERTIES
  PASS_REGULAR_EXPRESSION "wrong d_sec accepted: [1-9][0-9]*"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
add_test(NAME device_detects_skipped_pad COMMAND device_test ${HADES_TEST_BLOB_DIR} --skip-pad)
set_tests_properties(device_detects_skipped_pad PROPERTIES
  PASS_REGULAR_EXPRESSION "exported fields equal to the slot key: [1-9][0-9]*"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# --- SHA-256 / HMAC-SHA-256 / SP 800-108 KDF for the self-check (docs/android.md §5, §10 row 3.2) ---

# The same vector runners as reference/test/sha_kat.c (FIPS 180-4, CAVP SHA256*/HMAC/KDFCTR,
# RFC 4231), the differential vs the reference SHA-256 / HMAC / KDF on pseudorandom inputs, and the
# generator's labelled-KDF fixtures (kdf/manifest.txt: the seal contract of android.md §5.3).
add_executable(sha_test test/sha_test.c ${_ref_dir}/test/sha2_vectors.c ${_ref_dir}/test/rsp_reader.c)
target_include_directories(sha_test PRIVATE ${_ref_dir}/test)
target_link_libraries(sha_test PRIVATE hades_runtime hades_test_aes_ref)
set(_kdf_fixtures ${HADES_TEST_BLOB_DIR}/kdf/manifest.txt)
add_test(NAME sha_test COMMAND sha_test ${_ref_dir}/vectors ${_kdf_fixtures})

# Negative control: the first reference output of each differential family has one bit flipped;
# the test must report each of those exact mismatches.
add_test(NAME sha_detects_perturbed_reference COMMAND sha_test ${_ref_dir}/vectors ${_kdf_fixtures} --perturb-ref)
set_tests_properties(sha_detects_perturbed_reference PROPERTIES
  PASS_REGULAR_EXPRESSION
  "differential SHA-256 case 0 \\(len [0-9]+\\): first diverging byte: index 0.*differential HMAC case 0 .*: first diverging byte: index 0.*differential KDF case 0 .*: first diverging byte: index 0.*differential raw KDF case 0 .*: first diverging byte: index 0.*KDF-XOR differs from buf \\^ KDF at len 1.*KDF-XOR differs from buf \\^ KDF at len 758480"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|FATAL")

# Negative control: a build-dir copy of KDFCTR_gen.rsp with the RLEN=32 COUNT=0 KO flipped
# (10.. -> 20..); the runtime must report that divergence. The vendored file is never touched.
set(_sha_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/sha_vectors_corrupted)
file(COPY ${_ref_dir}/vectors/SHA256ShortMsg.rsp ${_ref_dir}/vectors/SHA256LongMsg.rsp
          ${_ref_dir}/vectors/SHA256Monte.rsp ${_ref_dir}/vectors/HMAC.rsp
          ${_ref_dir}/vectors/KDFCTR_gen.rsp
     DESTINATION ${_sha_corrupt_dir})
file(READ ${_sha_corrupt_dir}/KDFCTR_gen.rsp _kdfctr)
string(REPLACE "KO = 10621342bfb0fd40046c0e29f2cfdbf0" "KO = 20621342bfb0fd40046c0e29f2cfdbf0"
       _kdfctr_bad "${_kdfctr}")
if(_kdfctr_bad STREQUAL _kdfctr)
  message(FATAL_ERROR "negative control: target vector not found in KDFCTR_gen.rsp")
endif()
file(WRITE ${_sha_corrupt_dir}/KDFCTR_gen.rsp "${_kdfctr_bad}")
add_test(NAME sha_detects_corrupt_kdf_vector COMMAND sha_test ${_sha_corrupt_dir} ${_kdf_fixtures})
set_tests_properties(sha_detects_corrupt_kdf_vector PROPERTIES
  PASS_REGULAR_EXPRESSION
  "RLEN=32\\] COUNT=0 L=128: first diverging byte: index 0 \\(expected 20, actual 10\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|FATAL")

# Negative control: a build-dir copy of the generator fixtures with the first output nibble of the
# seal-shaped line (line 3: 64-byte K_I, "hades/seal/v1", empty context, 176 bytes) changed; the
# runtime must report that line.
file(READ ${_kdf_fixtures} _kdffix)
string(REGEX MATCH "\n([0-9a-f]+ [0-9a-f]+ - 176 )([0-9a-f])" _kdffix_m "${_kdffix}")
if(NOT _kdffix_m)
  message(FATAL_ERROR "negative control: seal-shaped line not found in kdf/manifest.txt")
endif()
set(_kdffix_pre "${CMAKE_MATCH_1}")
if(CMAKE_MATCH_2 STREQUAL "0")
  set(_kdffix_new "1")
else()
  set(_kdffix_new "0")
endif()
string(REPLACE "${_kdffix_m}" "\n${_kdffix_pre}${_kdffix_new}" _kdffix_bad "${_kdffix}")
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/kdf_fixtures_corrupted.txt "${_kdffix_bad}")
add_test(NAME sha_detects_corrupt_kdf_fixture
         COMMAND sha_test ${_ref_dir}/vectors ${CMAKE_CURRENT_BINARY_DIR}/kdf_fixtures_corrupted.txt)
set_tests_properties(sha_detects_corrupt_kdf_fixture PROPERTIES
  PASS_REGULAR_EXPRESSION "generator KDF fixture line 3 \\(ki 64, out 176\\): first diverging byte: index 0"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|FATAL")

# --- Phase 2 close: differential vs BoringSSL (docs/key-domain.md §1 decision 3, §10 row 2.9) ---

# BoringSSL is an external, independent implementation built in CI at a pinned commit (see
# .github/workflows/ci.yml, BORINGSSL_COMMIT). HADES_BORINGSSL_DIR points at a directory holding
# include/openssl/*.h and lib/libcrypto.a of that build. TEST-ONLY: never linked into hades_runtime.
# Unset (e.g. a dev box without the build), the differential is not built; CI always sets it.
set(HADES_BORINGSSL_DIR "" CACHE PATH "BoringSSL build (include/ + lib/libcrypto.a) for the differential")
set(HADES_BSSL_SEED "" CACHE STRING "Case-stream seed for bssl_diff_test (CI passes the run id)")
if(HADES_BORINGSSL_DIR)
  set(_bssl_lib ${HADES_BORINGSSL_DIR}/lib/libcrypto.a)
  if(NOT EXISTS ${_bssl_lib} OR NOT EXISTS ${HADES_BORINGSSL_DIR}/include/openssl/base.h)
    message(FATAL_ERROR "HADES_BORINGSSL_DIR=${HADES_BORINGSSL_DIR} lacks lib/libcrypto.a or include/openssl")
  endif()
  enable_language(CXX) # libcrypto has C++ objects: link with the C++ driver
  find_package(Threads REQUIRED)
  add_library(hades_bssl_crypto STATIC IMPORTED)
  set_target_properties(hades_bssl_crypto PROPERTIES
    IMPORTED_LOCATION ${_bssl_lib}
    INTERFACE_INCLUDE_DIRECTORIES ${HADES_BORINGSSL_DIR}/include
    INTERFACE_LINK_LIBRARIES Threads::Threads)

  # D1 Model A envelope, D2/D3 GCM-AE/AD (+ tamper agreement), D4/D5 KW wrap/unwrap under a KEK
  # handle (+ wrong-KEK agreement), D6 masked CMAC, D7 HDS1 export tag: random keys, Hades vs BoringSSL.
  add_executable(bssl_diff_test test/bssl_diff_test.c test/maes_support.c test/test_support.c)
  set_target_properties(bssl_diff_test PROPERTIES C_STANDARD 11 LINKER_LANGUAGE CXX)
  target_link_libraries(bssl_diff_test PRIVATE hades_runtime_testhooks hades_bssl_crypto)
  set(_bssl_seed_args "")
  if(HADES_BSSL_SEED)
    set(_bssl_seed_args --seed ${HADES_BSSL_SEED})
  endif()
  add_test(NAME bssl_diff_test COMMAND bssl_diff_test ${HADES_TEST_BLOB_DIR} ${_bssl_seed_args})

  # Negative control (row 2.9): one bit of each Hades output (or of the BoringSSL blob Hades
  # consumes) flipped before the comparison - every case of every family must diverge.
  add_test(NAME bssl_diff_detects_perturbed_hades
           COMMAND bssl_diff_test ${HADES_TEST_BLOB_DIR} ${_bssl_seed_args} --perturb)
  # Negative control: BoringSSL fed the key with byte 0 XOR 1 - every case must diverge, so the
  # BoringSSL side cannot be agreeing trivially.
  add_test(NAME bssl_diff_detects_wrong_key
           COMMAND bssl_diff_test ${HADES_TEST_BLOB_DIR} ${_bssl_seed_args} --wrong-key)
  set_tests_properties(bssl_diff_detects_perturbed_hades bssl_diff_detects_wrong_key PROPERTIES
    PASS_REGULAR_EXPRESSION "NEGATIVE CONTROL OK"
    FAIL_REGULAR_EXPRESSION "NEGATIVE CONTROL FAILED|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
else()
  message(STATUS "HADES_BORINGSSL_DIR not set: bssl_diff_test (BoringSSL differential) not built")
endif()

# --- Sealed shared library: embedded root + sealed HDSE + self-check on load (docs/android.md §4,
#     §5, §10 row 3.5). ELF only (dl_iterate_phdr, the ELF sealer): Linux hosts; the Windows dev box
#     skips it. ---
#
# Built like the NDK library of step 3.6: -fPIC, -fvisibility=hidden (only HDS_API is exported),
# -z text (no text relocations, so the non-writable segments in memory equal the file bytes the
# sealer hashed), stripped. Inputs are PUBLISHED example values only (exportTestBlobs: the FIPS-197
# C.1 root key, ExampleDataSeeds 1, the ExampleSeeds code seed of this build). `generator embed`
# writes the embedded data; `generator seal` runs post-link on the stripped file.
#   hades_sealed     the shipped configuration (its pre-seal copy is kept as libhades_unsealed.so)
#   hades_sealed_th  the same plus HADES_TEST_HOOKS (self-check capture, KAT corruption, override);
#                    sealed with --test-dump-md for the C-vs-JVM M ‖ D check. TEST-ONLY.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(HADES_GENERATOR "" CACHE FILEPATH "generator launcher (./gradlew :generator:installDist: generator/build/install/generator/bin/generator)")
  set(HADES_SWEEP_FLIPS 1000 CACHE STRING "Tamper-sweep flips of sealed_test (android.md §10 row 3.5: >= 1,000)")
  set(HADES_SWEEP_SEED "" CACHE STRING "Tamper-sweep offset seed (CI passes the run id)")
  if(NOT HADES_GENERATOR OR NOT EXISTS "${HADES_GENERATOR}")
    message(FATAL_ERROR "HADES_GENERATOR must point at the generator launcher from "
                        "'./gradlew :generator:installDist' (the sealed library tests are mandatory on Linux)")
  endif()
  if(HADES_CODE_HEADERS_DIR)
    set(_cs_dir ${HADES_CODE_HEADERS_DIR})
  else()
    set(_cs_dir ${HADES_TEST_BLOB_DIR}/codeseed/s1)
  endif()
  set(_sealed_in ${HADES_TEST_BLOB_DIR}/sealed)
  foreach(_f ${_sealed_in}/root_key.hex ${_sealed_in}/data_seed.bin ${_cs_dir}/code_seed.bin ${_cs_dir}/hds_obf_cf.h)
    if(NOT EXISTS ${_f})
      message(FATAL_ERROR "sealed library input ${_f} missing: rerun ./gradlew :generator:exportTestBlobs")
    endif()
  endforeach()
  set(_secret_args --key-file ${_sealed_in}/root_key.hex --seed-file ${_cs_dir}/code_seed.bin
                   --data-seed-file ${_sealed_in}/data_seed.bin)
  set(_sealed_dir ${CMAKE_CURRENT_BINARY_DIR}/sealed)
  set(_emb_c ${_sealed_dir}/hds_embedded_data.c)
  add_custom_command(OUTPUT ${_emb_c}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${_sealed_dir}
    COMMAND ${HADES_GENERATOR} embed ${_secret_args} --out ${_emb_c}
    DEPENDS ${_sealed_in}/root_key.hex ${_sealed_in}/data_seed.bin ${_cs_dir}/code_seed.bin
    COMMENT "Hades: embedded root + self-check material (example secrets)"
    VERBATIM)
  add_custom_target(hades_embedded_data DEPENDS ${_emb_c})

  # docs/harden.md §8b (5.8b): the shipped sealed library carries the per-seed control-flow
  # obfuscation. ONLY hds_obf_cf.h is placed on its include path (a lone copy, not the whole
  # code-seed dir), so the consts/symbols of the other attack gates that reuse hades_sealed are
  # unchanged — the obfuscation is semantics-preserving. The straight-line control
  # hades_sealed_noobf (built under HADES_ATTACK_CONTROLS below) omits it and so compiles against
  # the committed identity default runtime/obf/hds_obf_cf.h: it is the time-to-locate "before".
  # When HADES_CODE_HEADERS_DIR is set (the s1..s3 matrix) the whole dir is already BEFORE on the
  # global include path, so this lone copy is the same per-seed header, earlier in the list.
  set(_obfcf_dir ${_sealed_dir}/obfcf)
  add_custom_command(OUTPUT ${_obfcf_dir}/hds_obf_cf.h
    COMMAND ${CMAKE_COMMAND} -E make_directory ${_obfcf_dir}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${_cs_dir}/hds_obf_cf.h ${_obfcf_dir}/hds_obf_cf.h
    DEPENDS ${_cs_dir}/hds_obf_cf.h
    COMMENT "Hades: per-seed hds_obf_cf.h for the shipped library (5.8b)"
    VERBATIM)
  add_custom_target(hades_sealed_obfcf DEPENDS ${_obfcf_dir}/hds_obf_cf.h)

  foreach(_t hades_sealed hades_sealed_th)
    add_library(${_t} SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_c})
    add_dependencies(${_t} hades_embedded_data hades_sealed_obfcf)
    target_include_directories(${_t} BEFORE PRIVATE ${_obfcf_dir})
    target_include_directories(${_t} PRIVATE include)
    target_compile_definitions(${_t} PRIVATE HADES_EMBEDDED HADES_EXPORT_API)
    set_target_properties(${_t} PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                           LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(${_t} PRIVATE -Wl,-z,text -s)
    target_link_libraries(${_t} PRIVATE Threads::Threads)
  endforeach()
  target_compile_definitions(hades_sealed_th PRIVATE HADES_TEST_HOOKS)

  # Phase 4 attack controls (docs/attacks.md §4, §7), built only by the `attacks` CI job, never
  # shipped: hades_sealed_stagea is hades_sealed with STAGE A tables (no internal encodings; the same
  # function, so the self-check and the seal hold), embedded by the test-only `--test-stage A`.
  # The other controls already exist: hades_sealed_th (exports hds_test_set_rng: the zero-mask RNG)
  # and the pre-seal libhades_unsealed.so.
  option(HADES_ATTACK_CONTROLS "Build the Phase 4 attack control libraries (docs/attacks.md §4)" OFF)
  if(HADES_ATTACK_CONTROLS)
    set(_emb_a_c ${_sealed_dir}/stagea/hds_embedded_data.c)
    add_custom_command(OUTPUT ${_emb_a_c}
      COMMAND ${CMAKE_COMMAND} -E make_directory ${_sealed_dir}/stagea
      COMMAND ${HADES_GENERATOR} embed ${_secret_args} --test-stage A --out ${_emb_a_c}
      DEPENDS ${_sealed_in}/root_key.hex ${_sealed_in}/data_seed.bin ${_cs_dir}/code_seed.bin
      COMMENT "Hades: embedded STAGE A root (attack control, example secrets)"
      VERBATIM)
    add_custom_target(hades_embedded_data_stagea DEPENDS ${_emb_a_c})
    add_library(hades_sealed_stagea SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_a_c})
    add_dependencies(hades_sealed_stagea hades_embedded_data_stagea)
    target_include_directories(hades_sealed_stagea PRIVATE include)
    target_compile_definitions(hades_sealed_stagea PRIVATE HADES_EMBEDDED HADES_EXPORT_API)
    set_target_properties(hades_sealed_stagea PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                         LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_stagea PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_stagea PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_stagea POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_stagea>
              --out $<TARGET_FILE:hades_sealed_stagea>
      COMMENT "Hades: sealing libhades_sealed_stagea.so (attack control)"
      VERBATIM)

    # hades_sealed_gid is hades_sealed with the root external encoding G forced to the identity
    # (docs/harden.md §1 decision 5): the "before" of 5.3, so BGE/DCA can measure the A half with G
    # off. The embedded root and the self-check KAT 7 both use identity G (`--test-ext g-identity`),
    # so the sealed control still loads and runs.
    set(_emb_gid_c ${_sealed_dir}/gid/hds_embedded_data.c)
    add_custom_command(OUTPUT ${_emb_gid_c}
      COMMAND ${CMAKE_COMMAND} -E make_directory ${_sealed_dir}/gid
      COMMAND ${HADES_GENERATOR} embed ${_secret_args} --test-ext g-identity --out ${_emb_gid_c}
      DEPENDS ${_sealed_in}/root_key.hex ${_sealed_in}/data_seed.bin ${_cs_dir}/code_seed.bin
      COMMENT "Hades: embedded G-off root (attack control, example secrets)"
      VERBATIM)
    add_custom_target(hades_embedded_data_gid DEPENDS ${_emb_gid_c})
    add_library(hades_sealed_gid SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_gid_c})
    add_dependencies(hades_sealed_gid hades_embedded_data_gid)
    target_include_directories(hades_sealed_gid PRIVATE include)
    target_compile_definitions(hades_sealed_gid PRIVATE HADES_EMBEDDED HADES_EXPORT_API)
    set_target_properties(hades_sealed_gid PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                      LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_gid PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_gid PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_gid POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_gid>
              --out $<TARGET_FILE:hades_sealed_gid>
      COMMENT "Hades: sealing libhades_sealed_gid.so (attack control)"
      VERBATIM)

    # hades_sealed_m52 is hades_sealed with the 5.2 masked core (one mask pair per block, fixed
    # order, no dummy rounds; HADES_MAES_CTL_V52) and libc getrandom (HADES_RNG_LIBC): the "before"
    # of 5.6 (docs/harden.md §6 "Metric"). Same embedded data as the shipped library; never shipped.
    add_library(hades_sealed_m52 SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_c})
    add_dependencies(hades_sealed_m52 hades_embedded_data)
    target_include_directories(hades_sealed_m52 PRIVATE include)
    target_compile_definitions(hades_sealed_m52 PRIVATE HADES_EMBEDDED HADES_EXPORT_API HADES_MAES_CTL_V52 HADES_RNG_LIBC)
    set_target_properties(hades_sealed_m52 PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                      LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_m52 PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_m52 PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_m52 POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_m52>
              --out $<TARGET_FILE:hades_sealed_m52>
      COMMENT "Hades: sealing libhades_sealed_m52.so (attack control, 5.2 masked core)"
      VERBATIM)

    # hades_sealed_m52_th: the same 5.2 core with the test hooks (exports hds_test_set_rng), so the
    # masked-DCA gate runs on the zero-mask 5.2 core exactly as it did before 5.6 (driver
    # --test-rng zero). Never shipped.
    add_library(hades_sealed_m52_th SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_c})
    add_dependencies(hades_sealed_m52_th hades_embedded_data)
    target_include_directories(hades_sealed_m52_th PRIVATE include)
    target_compile_definitions(hades_sealed_m52_th PRIVATE HADES_EMBEDDED HADES_EXPORT_API HADES_MAES_CTL_V52
                                                           HADES_RNG_LIBC HADES_TEST_HOOKS)
    set_target_properties(hades_sealed_m52_th PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                         LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_m52_th PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_m52_th PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_m52_th POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_m52_th>
              --out $<TARGET_FILE:hades_sealed_m52_th>
      COMMENT "Hades: sealing libhades_sealed_m52_th.so (attack control, 5.2 core + test hooks)"
      VERBATIM)

    # hades_sealed_nodfa is hades_sealed with the anti-DFA contamination switched off
    # (HADES_ROOT_CTL_NO_ANTIDFA): both root paths still run and their divergence is computed, then
    # ignored, so a fault passes through. The "before" of 5.7 (docs/harden.md §7 "Metric"). Same
    # embedded data as the shipped library; never shipped.
    add_library(hades_sealed_nodfa SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_c})
    add_dependencies(hades_sealed_nodfa hades_embedded_data)
    target_include_directories(hades_sealed_nodfa PRIVATE include)
    target_compile_definitions(hades_sealed_nodfa PRIVATE HADES_EMBEDDED HADES_EXPORT_API HADES_ROOT_CTL_NO_ANTIDFA)
    set_target_properties(hades_sealed_nodfa PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                        LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_nodfa PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_nodfa PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_nodfa POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_nodfa>
              --out $<TARGET_FILE:hades_sealed_nodfa>
      COMMENT "Hades: sealing libhades_sealed_nodfa.so (attack control, anti-DFA contamination off)"
      VERBATIM)

    # hades_sealed_nodecoy is hades_sealed with the HDS1 verify decoys switched off
    # (-DHDS_OBF_DECOYS=0): import computes only the real tag's shares, so the 4.7 forgery oracle
    # recovers the one constant pair again. The "before" of 5.8a (docs/harden.md §8 "Metric"). Same
    # embedded data as the shipped library; never shipped.
    add_library(hades_sealed_nodecoy SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_c})
    add_dependencies(hades_sealed_nodecoy hades_embedded_data)
    target_include_directories(hades_sealed_nodecoy PRIVATE include)
    target_compile_definitions(hades_sealed_nodecoy PRIVATE HADES_EMBEDDED HADES_EXPORT_API HDS_OBF_DECOYS=0)
    set_target_properties(hades_sealed_nodecoy PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                          LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_nodecoy PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_nodecoy PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_nodecoy POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_nodecoy>
              --out $<TARGET_FILE:hades_sealed_nodecoy>
      COMMENT "Hades: sealing libhades_sealed_nodecoy.so (attack control, HDS1 verify decoys off)"
      VERBATIM)

    # hades_sealed_noai is hades_sealed with the anti-instrumentation response switched off
    # (HADES_AI_CTL_OFF): the debugger and prologue probes still run, the detection word is ignored at
    # the fold points, so a debugger or an inline hook leaves the operations correct. The "before" of
    # 5.9 (docs/harden.md §9, §11 row 5.9). Same embedded data as the shipped library; never shipped.
    add_library(hades_sealed_noai SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_c})
    add_dependencies(hades_sealed_noai hades_embedded_data)
    target_include_directories(hades_sealed_noai PRIVATE include)
    target_compile_definitions(hades_sealed_noai PRIVATE HADES_EMBEDDED HADES_EXPORT_API HADES_AI_CTL_OFF)
    set_target_properties(hades_sealed_noai PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                       LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_noai PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_noai PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_noai POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_noai>
              --out $<TARGET_FILE:hades_sealed_noai>
      COMMENT "Hades: sealing libhades_sealed_noai.so (attack control, anti-instrumentation response off)"
      VERBATIM)

    # hades_sealed_noobf is hades_sealed WITHOUT the per-seed hds_obf_cf.h on its include path, so
    # the critical routines compile against the committed identity default (HDS_CF_ACTIVE 0) and the
    # flattened dispatchers collapse to straight-line code. It is the 5.8b static time-to-locate
    # "before" (docs/harden.md §8b, §11 row 5.8b) and the byte-identical-output negative control.
    # Same embedded data as the shipped library; never shipped.
    add_library(hades_sealed_noobf SHARED ${_runtime_sources} src/hds_selfcheck.c src/hds_engine_embedded.c ${_emb_c})
    add_dependencies(hades_sealed_noobf hades_embedded_data)
    target_include_directories(hades_sealed_noobf PRIVATE include)
    target_compile_definitions(hades_sealed_noobf PRIVATE HADES_EMBEDDED HADES_EXPORT_API)
    set_target_properties(hades_sealed_noobf PROPERTIES C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
                                                        LIBRARY_OUTPUT_DIRECTORY ${_sealed_dir})
    target_link_options(hades_sealed_noobf PRIVATE -Wl,-z,text -s)
    target_link_libraries(hades_sealed_noobf PRIVATE Threads::Threads)
    add_custom_command(TARGET hades_sealed_noobf POST_BUILD
      COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_noobf>
              --out $<TARGET_FILE:hades_sealed_noobf>
      COMMENT "Hades: sealing libhades_sealed_noobf.so (attack control, source-level obfuscation off)"
      VERBATIM)
  endif()

  add_custom_command(TARGET hades_sealed POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:hades_sealed> ${_sealed_dir}/libhades_unsealed.so
    COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed> --out $<TARGET_FILE:hades_sealed>
    COMMENT "Hades: sealing libhades_sealed.so (post-link, android.md §5.3)"
    VERBATIM)
  add_custom_command(TARGET hades_sealed_th POST_BUILD
    COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed_th>
            --out $<TARGET_FILE:hades_sealed_th> --test-dump-md $<TARGET_FILE:hades_sealed_th>.md
    COMMENT "Hades: sealing libhades_sealed_th.so (test hooks, M_exp ‖ D_exp dumped)"
    VERBATIM)

  # T1 C M ‖ D == JVM; T2 KATs == published; T3 shipped library vs reference KW / CMAC + CAVP GCM,
  # exports == public API; T4 each KAT corrupted -> silent; T5 tamper sweep (tiered); T6 unsealed ->
  # silent. Links the generated embedded data only to read y for T2.
  add_executable(sealed_test test/sealed_test.c test/maes_support.c ${_ref_dir}/test/rsp_reader.c ${_emb_c})
  add_dependencies(sealed_test hades_embedded_data hades_sealed hades_sealed_th)
  target_include_directories(sealed_test PRIVATE ${_ref_dir}/test)
  target_link_libraries(sealed_test PRIVATE hades_test_support hades_runtime hades_test_aes_ref ${CMAKE_DL_LIBS})
  set(_sealed_args ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors $<TARGET_FILE:hades_sealed>
                   $<TARGET_FILE:hades_sealed_th> $<TARGET_FILE:hades_sealed_th>.md
                   ${_sealed_dir}/libhades_unsealed.so)
  set(_sweep_args --flips ${HADES_SWEEP_FLIPS})
  if(HADES_SWEEP_SEED)
    list(APPEND _sweep_args --seed ${HADES_SWEEP_SEED})
  endif()
  add_test(NAME sealed_test COMMAND sealed_test ${_sealed_args} ${_sweep_args})
  set_tests_properties(sealed_test PROPERTIES TIMEOUT 2400
    PASS_REGULAR_EXPRESSION "SEALED OK"
    FAIL_REGULAR_EXPRESSION "SEALED FAILED|FAIL:|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

  # Negative control (row 3.5): with the hooks library's self-check overridden by the M ‖ D of the
  # untampered file, tampering goes undetected; the sweep must report working keys.
  add_test(NAME sealed_detects_override
           COMMAND sealed_test ${_sealed_args} --flips 64 --override-control)
  set_tests_properties(sealed_detects_override PROPERTIES TIMEOUT 600
    PASS_REGULAR_EXPRESSION "override control: working keys under tamper: [1-9][0-9]*"
    FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

  # Negative control: a sealed library has no marker left, so sealing it again must be refused.
  add_test(NAME seal_refuses_resealing
           COMMAND ${HADES_GENERATOR} seal ${_secret_args} --so $<TARGET_FILE:hades_sealed>
                   --out ${_sealed_dir}/resealed.so)
  set_tests_properties(seal_refuses_resealing PROPERTIES
    PASS_REGULAR_EXPRESSION "seal refused: seal marker not found")
else()
  message(STATUS "Hades: not an ELF host: the sealed library and sealed_test are not built")
endif()
