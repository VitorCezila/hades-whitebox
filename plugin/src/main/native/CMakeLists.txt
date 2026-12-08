# libhades.so for one Android ABI (docs/android.md §2, §3, §4). Driven by the Gradle plugin's
# hadesBuild<Variant> task with the NDK toolchain file; not meant to be configured by hand.
#
#   HADES_GEN_DIR     the task's generated files: hds_consts.h, hds_symbols.h, hds_embedded_data.c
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
if(NOT HADES_GEN_DIR OR NOT EXISTS "${HADES_GEN_DIR}/hds_embedded_data.c"
   OR NOT EXISTS "${HADES_GEN_DIR}/hds_consts.h" OR NOT EXISTS "${HADES_GEN_DIR}/hds_symbols.h")
  message(FATAL_ERROR "HADES_GEN_DIR must hold hds_embedded_data.c, hds_consts.h and hds_symbols.h")
endif()

file(GLOB _runtime_sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/runtime/src/*.c)
add_library(hades SHARED ${_runtime_sources} jni/hades_jni.c ${HADES_GEN_DIR}/hds_embedded_data.c)
target_include_directories(hades BEFORE PRIVATE ${HADES_GEN_DIR})
target_include_directories(hades PRIVATE runtime/include)
target_compile_definitions(hades PRIVATE HADES_EMBEDDED HADES_GENERATED_CONSTS)
target_compile_options(hades PRIVATE -Wall -Wextra)
if(HADES_SYMBOL_MAP)
  target_compile_options(hades PRIVATE "SHELL:-include ${HADES_GEN_DIR}/hds_symbols.h")
endif()
set_target_properties(hades PROPERTIES C_VISIBILITY_PRESET hidden)
# --no-gc-sections: until step 3.7 binds the natives, nothing is reachable from JNI_OnLoad, and the
# NDK's release --gc-sections would drop the runtime and the seal placeholder. Step 3.7 removes it.
target_link_options(hades PRIVATE
  -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/jni/hades.map
  -Wl,-z,text
  -Wl,--no-gc-sections)
