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

add_library(hades_aes_ref STATIC src/aes_ref.c)
target_include_directories(hades_aes_ref PUBLIC include)

add_executable(fips197_kat test/kat_main.c)
target_link_libraries(fips197_kat PRIVATE hades_aes_ref)

enable_testing()
add_test(NAME fips197_kat COMMAND fips197_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)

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
