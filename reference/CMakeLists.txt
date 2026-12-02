# Reference AES (FIPS-197) — the Hades correctness oracle.
#
# Standalone host build, independent of Gradle/NDK. Never add this directory to the Android
# build: the oracle takes raw keys and is not constant-time.
#
#   cmake -S reference -B build/reference
#   cmake --build build/reference
#   ctest --test-dir build/reference --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(hades_reference LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(HADES_REF_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
  if(HADES_REF_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
  endif()
endif()

add_library(hades_aes_ref STATIC src/aes_ref.c src/kw_ref.c)
target_include_directories(hades_aes_ref PUBLIC include)

add_executable(fips197_kat test/kat_main.c)
target_link_libraries(fips197_kat PRIVATE hades_aes_ref)

# Reference AES-KW (RFC 3394) vs RFC 3394 §4.1 + NIST CAVP SP 800-38F KW_AE_128 / KW_AD_128.
add_executable(kw_kat test/kw_kat.c test/kw_vectors.c)
target_include_directories(kw_kat PRIVATE test)
target_link_libraries(kw_kat PRIVATE hades_aes_ref)

enable_testing()
add_test(NAME fips197_kat COMMAND fips197_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)
add_test(NAME kw_kat COMMAND kw_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)

# Negative control: proves the oracle CAN fail. A build-dir copy of the vectors has one expected
# byte flipped (ECBGFSbox128 COUNT=0 ciphertext 03.. -> 13..; this hits the ENCRYPT expected value
# and the DECRYPT input, so both cases fail). The test requires the runner to report the ENCRYPT
# divergence at byte 0. The vendored files themselves are never touched.
set(_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/vectors_corrupted)
file(GLOB _rsp_files ${CMAKE_CURRENT_SOURCE_DIR}/vectors/*.rsp)
file(COPY ${_rsp_files} DESTINATION ${_corrupt_dir})
file(READ ${_corrupt_dir}/ECBGFSbox128.rsp _gfs)
string(REPLACE "CIPHERTEXT = 0336763e966d92595a567cc9ce537f5e"
               "CIPHERTEXT = 1336763e966d92595a567cc9ce537f5e" _gfs_bad "${_gfs}")
if(_gfs_bad STREQUAL _gfs)
  message(FATAL_ERROR "negative control: target vector not found in ECBGFSbox128.rsp")
endif()
file(WRITE ${_corrupt_dir}/ECBGFSbox128.rsp "${_gfs_bad}")
add_test(NAME fips197_kat_detects_corruption COMMAND fips197_kat ${_corrupt_dir})
set_tests_properties(fips197_kat_detects_corruption PROPERTIES
  PASS_REGULAR_EXPRESSION "first diverging byte: index 0 \\(expected 13, actual 03\\)")

# Negative control for kw_kat: a build-dir copy of the KW vectors has one expected byte flipped
# (KW_AE_128 [PLAINTEXT LENGTH = 128] COUNT=0, C 03.. -> 13..). The runner must report that exact
# divergence; a sanitizer abort fails the test. The vendored files themselves are never touched.
set(_kw_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/kw_vectors_corrupted)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AE_128.txt ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AD_128.txt
     DESTINATION ${_kw_corrupt_dir})
file(READ ${_kw_corrupt_dir}/KW_AE_128.txt _kwae)
string(REPLACE "C = 031f6bd7e61e643df68594816f64caa3f56fabea2548f5fb"
               "C = 131f6bd7e61e643df68594816f64caa3f56fabea2548f5fb" _kwae_bad "${_kwae}")
if(_kwae_bad STREQUAL _kwae)
  message(FATAL_ERROR "negative control: target vector not found in KW_AE_128.txt")
endif()
file(WRITE ${_kw_corrupt_dir}/KW_AE_128.txt "${_kwae_bad}")
add_test(NAME kw_kat_detects_corruption COMMAND kw_kat ${_kw_corrupt_dir})
set_tests_properties(kw_kat_detects_corruption PROPERTIES
  PASS_REGULAR_EXPRESSION
  "KW_AE_128\\.txt \\[PLAINTEXT LENGTH = 128\\] COUNT=0: first diverging byte: index 0 \\(expected 13, actual 03\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
