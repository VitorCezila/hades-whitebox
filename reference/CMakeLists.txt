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
