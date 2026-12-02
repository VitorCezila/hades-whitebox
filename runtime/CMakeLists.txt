# Hades native runtime — host build and correctness tests.
#
# Standalone host build (the NDK build of the .so arrives in Phase 3). The tests need blobs made by
# the generator from the PUBLISHED FIPS-197 C.1 example key and example seeds:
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
add_library(hades_runtime STATIC src/hds_root.c)
target_include_directories(hades_runtime PUBLIC include)

# --- Tests ---
# The tests are mandatory: refuse to configure without blobs rather than skip silently.
if(NOT HADES_TEST_BLOB_DIR OR NOT EXISTS "${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c")
  message(FATAL_ERROR "HADES_TEST_BLOB_DIR must point at the output of "
                      "'./gradlew :generator:exportTestBlobs' (missing c1_stageC_seed1.c)")
endif()

# Reference AES oracle, TEST-ONLY: it takes raw keys and is not constant-time. It must never be
# linked into hades_runtime or any shipped artifact.
set(_ref_dir ${CMAKE_CURRENT_SOURCE_DIR}/../reference)
add_library(hades_test_aes_ref STATIC ${_ref_dir}/src/aes_ref.c)
target_include_directories(hades_test_aes_ref PUBLIC ${_ref_dir}/include)

# c1_stageC_seed1.c is the generator's --emit-c output (symbol hades_test_blob), linked in to
# cover the C-wrapper hand-off of docs/table-format.md.
add_executable(root_test test/root_test.c ${HADES_TEST_BLOB_DIR}/c1_stageC_seed1.c)
target_link_libraries(root_test PRIVATE hades_runtime hades_test_aes_ref)

enable_testing()
add_test(NAME root_test COMMAND root_test ${HADES_TEST_BLOB_DIR})
