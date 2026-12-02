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

# --- The runtime itself. Never links the reference oracle. ---
add_library(hades_runtime STATIC src/hds_root.c src/hds_kw.c)
target_include_directories(hades_runtime PUBLIC include)

# --- Tests ---
# The tests are mandatory: refuse to configure without blobs rather than skip silently.
if(NOT HADES_TEST_BLOB_DIR OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/diff/manifest.txt"
   OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/kw/manifest.txt")
  message(FATAL_ERROR "HADES_TEST_BLOB_DIR must point at the output of "
                      "'./gradlew :generator:exportTestBlobs' (missing c1_stageC_seed1.c, diff/ or kw/ manifest)")
endif()

# Reference AES oracle, TEST-ONLY: it takes raw keys and is not constant-time. It must never be
# linked into hades_runtime or any shipped artifact.
set(_ref_dir ${CMAKE_CURRENT_SOURCE_DIR}/../reference)
add_library(hades_test_aes_ref STATIC ${_ref_dir}/src/aes_ref.c ${_ref_dir}/src/kw_ref.c
            ${_ref_dir}/test/kw_vectors.c)
target_include_directories(hades_test_aes_ref PUBLIC ${_ref_dir}/include ${_ref_dir}/test)

# c1_stageC_seed1.c is the generator's --emit-c output (symbol hades_test_blob), linked in to
# cover the C-wrapper hand-off of docs/table-format.md.
add_library(hades_test_support STATIC test/test_support.c)
target_include_directories(hades_test_support PUBLIC test)
target_link_libraries(hades_test_support PUBLIC hades_runtime)

add_executable(root_test test/root_test.c ${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c)
target_link_libraries(root_test PRIVATE hades_runtime hades_test_support hades_test_aes_ref)

# docs/chow-math.md §11 differential: 102 random keys x 100 blocks + all 284 AESAVS [DECRYPT]
# cases (expected values parsed from the vendored NIST files), plus negative controls N1-N3.
add_executable(differential_test test/differential_test.c)
target_link_libraries(differential_test PRIVATE hades_runtime hades_test_support hades_test_aes_ref)

# AES-KW unwrap over the root: RFC 3394 §4.1, all 500 NIST CAVP KW_AD_128 cases (kw/ blobs), a
# round-trip differential vs the reference KW over the 102 diff/ keys, and negative controls N1-N3.
add_executable(kw_test test/kw_test.c ${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c)
target_link_libraries(kw_test PRIVATE hades_runtime hades_test_support hades_test_aes_ref)

enable_testing()
add_test(NAME root_test COMMAND root_test ${HADES_TEST_BLOB_DIR})
add_test(NAME differential_test COMMAND differential_test ${HADES_TEST_BLOB_DIR}/diff ${_ref_dir}/vectors)
add_test(NAME kw_test COMMAND kw_test ${HADES_TEST_BLOB_DIR} ${_ref_dir}/vectors)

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
