# libhades.so for one Android ABI (docs/android.md §2, §3, §4). Driven by the Gradle plugin's
# hadesBuild<Variant> task with the NDK toolchain file; not meant to be configured by hand.
#
#   HADES_GEN_DIR     the task's generated files: hds_consts.h, hds_symbols.h, hds_obf.h,
#                     hds_obf_cf.h, hds_embedded_data.c
#   HADES_SYMBOL_MAP  ON (always, except the plugin's test-only negative control of §10 row 3.6)
#
# Built like the sealed host library of step 3.5: hidden visibility, -z text (the non-writable
# segments in memory equal the file bytes the sealer hashes), version script exporting JNI_OnLoad
# only. The task strips the result with llvm-strip and seals it (§5.3).
cmake_minimum_required(VERSION 3.22.1)
project(hades_android LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(HADES_SYMBOL_MAP "Force-include the generated hds_symbols.h" ON)
# TEST-ONLY negative control of docs/android.md §10 row 3.7: the JNI decrypt flips byte 0 of its
# output, so the instrumented differential must fail. The plugin refuses it on release variants.
option(HADES_TEST_PERTURB_DECRYPT "Test-only: perturb the JNI decrypt output" OFF)
# TEST-ONLY attack control of docs/harden.md §11 row 5.9 (the emulator Frida "before"): the
# anti-instrumentation probes run, their detection word is ignored (HADES_AI_CTL_OFF). Refused on
# release variants by the plugin.
option(HADES_TEST_NO_ANTI_INSTRUMENTATION "Test-only: anti-instrumentation response off" OFF)
if(NOT HADES_GEN_DIR OR NOT EXISTS "${HADES_GEN_DIR}/hds_embedded_data.c"
   OR NOT EXISTS "${HADES_GEN_DIR}/hds_consts.h" OR NOT EXISTS "${HADES_GEN_DIR}/hds_symbols.h"
   OR NOT EXISTS "${HADES_GEN_DIR}/hds_obf.h" OR NOT EXISTS "${HADES_GEN_DIR}/hds_obf_cf.h")
  message(FATAL_ERROR "HADES_GEN_DIR must hold hds_embedded_data.c, hds_consts.h, hds_symbols.h, hds_obf.h and hds_obf_cf.h")
endif()

file(GLOB _runtime_sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/runtime/src/*.c)
add_library(hades SHARED ${_runtime_sources} jni/hades_jni.c ${HADES_GEN_DIR}/hds_embedded_data.c)
target_include_directories(hades BEFORE PRIVATE ${HADES_GEN_DIR})
target_include_directories(hades PRIVATE runtime/include)
target_compile_definitions(hades PRIVATE HADES_EMBEDDED HADES_GENERATED_CONSTS)
target_compile_options(hades PRIVATE -Wall -Wextra)
if(HADES_TEST_PERTURB_DECRYPT)
  target_compile_definitions(hades PRIVATE HADES_TEST_PERTURB_DECRYPT)
endif()
if(HADES_TEST_NO_ANTI_INSTRUMENTATION)
  target_compile_definitions(hades PRIVATE HADES_AI_CTL_OFF)
endif()
if(HADES_SYMBOL_MAP)
  target_compile_options(hades PRIVATE "SHELL:-include ${HADES_GEN_DIR}/hds_symbols.h")
endif()
set_target_properties(hades PROPERTIES C_VISIBILITY_PRESET hidden)
# The NDK's --gc-sections keeps what JNI_OnLoad's RegisterNatives table reaches: the engine, the
# self-check and the seal placeholder (the sealer refuses a library whose marker is gone).
target_link_options(hades PRIVATE
  -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/jni/hades.map
  -Wl,-z,text)
