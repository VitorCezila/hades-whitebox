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

# The vendored vectors are pinned: an edited file stops the configure, not just review
# (hashes from reference/vectors/README.md).
foreach(_pin
    "ECBGFSbox128.rsp=62f17126e870b9700234cc5b592b5bb50b295320b9844f341ee58a33eae735e6"
    "ECBKeySbox128.rsp=f23ae1259a894fcabe955c42904e0d09394dceb17b8a3dc150767fa2a6482aa7"
    "ECBVarKey128.rsp=81ce3d0f80b57c4cfcacdde88e2ff9bc609050a1d80a0beb92fda30acdd98598"
    "ECBVarTxt128.rsp=447001742e5576da2213888f2187258bdd07c120106792c509786d46da2464f1"
    "ECBGFSbox256.rsp=6b0800d4d666d57abaaa4ede64c9dbdbf5ab2239a13adcac5ce516516dedf526"
    "ECBKeySbox256.rsp=010a648bfc725f0ea2bd6e9892c88498cd71d805bac84c3f93199e1d919aba03"
    "ECBVarKey256.rsp=41026476e854b2e941804726300da7222c5f7ee5b28490a1e52c4ebfbb9dfc11"
    "ECBVarTxt256.rsp=0be3b50f6b3e28e34e16f72d1acbcea4e3c240d725a32b30917b9e560e8ef24e"
    "CMACGenAES128.rsp=2a4b71021698d70a790a17d279d429cd728519473615dd53ac449cc21810350f"
    "CMACGenAES256.rsp=b7bbc0e72324efa5155b33c525850e967abf4cea2a078089262bf628a96bc0ea"
    "CMACVerAES128.rsp=8c8e0f065f893aede1f465a4bb3219b15b90e2f65efb8e0049b9987055b18b65"
    "CMACVerAES256.rsp=d6e1fd72aa32d188bfcaba1afeaa018f6757fb384af17f10823b787889d79a05"
    "gcmEncryptExtIV128.rsp=30156236f768b0d81e58a3e5bd3bd79ce294cf9ef0ba0a84cf7b869c89ebd9fd"
    "gcmEncryptExtIV256.rsp=4448b4998c3f58cd9f5542ddf7c573189a721ff3d3ac24cd5177bb4910a787f8"
    "gcmDecrypt128.rsp=0d1f98d0c9e176ede1f3e85484dd13de92c3436ca97df378ec3481e04c19a732"
    "gcmDecrypt256.rsp=ed318735a517d5a85c82d2846c23dcf56e57a352fb0f0a163d9e7617a7bd12ad"
    "KW_AD_128.txt=45af11e9bcbbace141a46c014bde3eb872f666e48dcb0298201f0f47926304e4"
    "KW_AE_128.txt=ede25239dc6c6e6d045e35783bca1c46b93630272980ba3eea8eaaf3216203d3"
    "KW_AD_256.txt=92a4b36140bfc40c2c01f4aec620d65cfa5bacca55dd6b769fbbc1b338e84c85"
    "KW_AE_256.txt=58db9474ba937a8235d15d07ddab38179e957ec1d5e5a017c13387ac68a8026e"
    "SHA256ShortMsg.rsp=75e1cb83994638481808e225b9eb0c1ebd0c232d952ac42b61abce6363be283c"
    "SHA256LongMsg.rsp=6fac36f37360bcf74ffcf4465c18e30d6d5a04cc90885b901fc3130c16060974"
    "SHA256Monte.rsp=29ea30c6bb4b84e425fb8c1d731c6bb852dac935825f2bd1143e5d3c4f10bfb9"
    "HMAC.rsp=cf27b6ad24fc3d72f8d18f8cee8a2b366302395cc50f5d9e607fbce4e98001eb"
    "KDFCTR_gen.rsp=d3f568ad2a034b6b5b0bf0c7944170aa1a39c140b20d172a716b497792e8f713")
  string(REPLACE "=" ";" _pin "${_pin}")
  list(GET _pin 0 _vf)
  list(GET _pin 1 _vh)
  file(SHA256 ${CMAKE_CURRENT_SOURCE_DIR}/vectors/${_vf} _actual)
  if(NOT _actual STREQUAL _vh)
    message(FATAL_ERROR "reference/vectors/${_vf}: SHA-256 ${_actual} does not match the pinned ${_vh}")
  endif()
endforeach()

add_library(hades_aes_ref STATIC src/aes_ref.c src/kw_ref.c src/cmac_ref.c src/gcm_ref.c
            src/sha256_ref.c src/hmac_ref.c src/kdf_ref.c)
target_include_directories(hades_aes_ref PUBLIC include)

# Reference SHA-256 / HMAC-SHA-256 / SP 800-108 KDF vs FIPS 180-4 examples, CAVP SHA256*,
# HMAC [L=32], RFC 4231, KDFCTR HMAC_SHA256 BEFORE_FIXED (docs/android.md §10 row 3.2).
add_executable(sha_kat test/sha_kat.c test/sha2_vectors.c test/rsp_reader.c)
target_include_directories(sha_kat PRIVATE test)
target_link_libraries(sha_kat PRIVATE hades_aes_ref)

add_executable(fips197_kat test/kat_main.c)
target_link_libraries(fips197_kat PRIVATE hades_aes_ref)

# Reference AES-KW (RFC 3394) vs RFC 3394 §4.1/§4.3/§4.6 + NIST CAVP SP 800-38F KW_AE/KW_AD 128/256.
add_executable(kw_kat test/kw_kat.c test/kw_vectors.c)
target_include_directories(kw_kat PRIVATE test)
target_link_libraries(kw_kat PRIVATE hades_aes_ref)

# Reference AES-CMAC (SP 800-38B) vs App. D.1/D.3 + NIST CAVP CMACGen/CMACVer AES-128/256.
add_executable(cmac_kat test/cmac_kat.c test/rsp_reader.c)
target_include_directories(cmac_kat PRIVATE test)
target_link_libraries(cmac_kat PRIVATE hades_aes_ref)

# Reference AES-GCM (SP 800-38D) vs NIST CAVP gcmEncryptExtIV / gcmDecrypt 128/256.
add_executable(gcm_kat test/gcm_kat.c test/rsp_reader.c)
target_include_directories(gcm_kat PRIVATE test)
target_link_libraries(gcm_kat PRIVATE hades_aes_ref)

enable_testing()
add_test(NAME fips197_kat COMMAND fips197_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)
add_test(NAME kw_kat COMMAND kw_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)
add_test(NAME cmac_kat COMMAND cmac_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)
add_test(NAME gcm_kat COMMAND gcm_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)
add_test(NAME sha_kat COMMAND sha_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors)

# SHA-256 / HMAC / KDF negative controls (build-dir copies; the vendored files are never touched).
# One expected byte is flipped in each file and each runner must report exactly that divergence:
#  - SHA256ShortMsg Len = 8: MD 28.. -> 38..;
#  - HMAC.rsp [L=32] Count 0: Mac 05.. -> 15..;
#  - KDFCTR_gen.rsp HMAC_SHA256 BEFORE_FIXED RLEN=32 COUNT=0: KO 10.. -> 20..
set(_sha_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/sha_vectors_corrupted)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/vectors/SHA256ShortMsg.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/SHA256LongMsg.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/SHA256Monte.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/HMAC.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KDFCTR_gen.rsp
     DESTINATION ${_sha_corrupt_dir})
foreach(_ctl
    "SHA256ShortMsg.rsp|MD = 28969cdfa74a12c82f3bad960b0b000aca2ac329deea5c2328ebc6f2ba9802c1|MD = 38969cdfa74a12c82f3bad960b0b000aca2ac329deea5c2328ebc6f2ba9802c1"
    "HMAC.rsp|Mac = 05d1243e6465ed9620c9aec1c351a186|Mac = 15d1243e6465ed9620c9aec1c351a186"
    "KDFCTR_gen.rsp|KO = 10621342bfb0fd40046c0e29f2cfdbf0|KO = 20621342bfb0fd40046c0e29f2cfdbf0")
  string(REPLACE "|" ";" _ctl "${_ctl}")
  list(GET _ctl 0 _cf)
  list(GET _ctl 1 _cold)
  list(GET _ctl 2 _cnew)
  file(READ ${_sha_corrupt_dir}/${_cf} _ctext)
  string(REPLACE "${_cold}" "${_cnew}" _ctext_bad "${_ctext}")
  if(_ctext_bad STREQUAL _ctext)
    message(FATAL_ERROR "negative control: target vector not found in ${_cf}")
  endif()
  file(WRITE ${_sha_corrupt_dir}/${_cf} "${_ctext_bad}")
endforeach()
add_test(NAME sha_kat_detects_corrupt_digest COMMAND sha_kat ${_sha_corrupt_dir})
set_tests_properties(sha_kat_detects_corrupt_digest PROPERTIES
  PASS_REGULAR_EXPRESSION
  "SHA256ShortMsg\\.rsp Len=8: first diverging byte: index 0 \\(expected 38, actual 28\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|FATAL")
add_test(NAME sha_kat_detects_corrupt_hmac COMMAND sha_kat ${_sha_corrupt_dir})
set_tests_properties(sha_kat_detects_corrupt_hmac PROPERTIES
  PASS_REGULAR_EXPRESSION
  "HMAC\\.rsp \\[L=32\\] Count=0 Klen=40 Tlen=16: first diverging byte: index 0 \\(expected 15, actual 05\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|FATAL")
add_test(NAME sha_kat_detects_corrupt_kdf COMMAND sha_kat ${_sha_corrupt_dir})
set_tests_properties(sha_kat_detects_corrupt_kdf PROPERTIES
  PASS_REGULAR_EXPRESSION
  "RLEN=32\\] COUNT=0 L=128: first diverging byte: index 0 \\(expected 20, actual 10\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|FATAL")

# GCM negative controls (build-dir copies; the vendored files are never touched):
#  - gcmEncryptExtIV128 first group, Count 0: Tag 25.. -> 35..; the runner must report it;
#  - gcmDecrypt128 Count 0 of the first group with a non-empty PT (PT 28286a32...) turned into
#    FAIL; the decrypt accepts it and the runner must report "FAIL vector was accepted".
set(_gcm_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/gcm_vectors_corrupted)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/vectors/gcmEncryptExtIV128.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/gcmEncryptExtIV256.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/gcmDecrypt128.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/gcmDecrypt256.rsp
     DESTINATION ${_gcm_corrupt_dir})
file(READ ${_gcm_corrupt_dir}/gcmEncryptExtIV128.rsp _gcmenc)
string(REPLACE "Tag = 250327c674aaf477aef2675748cf6971" "Tag = 350327c674aaf477aef2675748cf6971"
       _gcmenc_bad "${_gcmenc}")
if(_gcmenc_bad STREQUAL _gcmenc)
  message(FATAL_ERROR "negative control: target vector not found in gcmEncryptExtIV128.rsp")
endif()
file(WRITE ${_gcm_corrupt_dir}/gcmEncryptExtIV128.rsp "${_gcmenc_bad}")
file(READ ${_gcm_corrupt_dir}/gcmDecrypt128.rsp _gcmdec)
string(REPLACE "PT = 28286a321293253c3e0aa2704a278032" "FAIL" _gcmdec_bad "${_gcmdec}")
if(_gcmdec_bad STREQUAL _gcmdec)
  message(FATAL_ERROR "negative control: target vector not found in gcmDecrypt128.rsp")
endif()
file(WRITE ${_gcm_corrupt_dir}/gcmDecrypt128.rsp "${_gcmdec_bad}")
add_test(NAME gcm_kat_detects_corruption COMMAND gcm_kat ${_gcm_corrupt_dir})
set_tests_properties(gcm_kat_detects_corruption PROPERTIES
  PASS_REGULAR_EXPRESSION "Tag first diverging byte: index 0 \\(expected 35, actual 25\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
add_test(NAME gcm_kat_detects_accepted_fail COMMAND gcm_kat ${_gcm_corrupt_dir})
set_tests_properties(gcm_kat_detects_accepted_fail PROPERTIES
  PASS_REGULAR_EXPRESSION
  "gcmDecrypt128\\.rsp \\[Keylen = 128, IVlen = 96, PTlen = 128, AADlen = 0, Taglen = 128\\] Count=0: FAIL vector was accepted"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# CMAC negative controls (build-dir copies; the vendored files are never touched):
#  - CMACGenAES128 Count 0: Mac f266a187 -> 0266a187; the runner must report that divergence;
#  - CMACVerAES128 Count 2 (the first Result = P case) turned into Result = F; verify accepts it
#    and the runner must report "F vector was accepted".
set(_cmac_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/cmac_vectors_corrupted)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/vectors/CMACGenAES128.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/CMACGenAES256.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/CMACVerAES128.rsp
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/CMACVerAES256.rsp
     DESTINATION ${_cmac_corrupt_dir})
file(READ ${_cmac_corrupt_dir}/CMACGenAES128.rsp _cmacgen)
string(REPLACE "Mac = f266a187" "Mac = 0266a187" _cmacgen_bad "${_cmacgen}")
if(_cmacgen_bad STREQUAL _cmacgen)
  message(FATAL_ERROR "negative control: target vector not found in CMACGenAES128.rsp")
endif()
file(WRITE ${_cmac_corrupt_dir}/CMACGenAES128.rsp "${_cmacgen_bad}")
file(READ ${_cmac_corrupt_dir}/CMACVerAES128.rsp _cmacver)
string(REGEX REPLACE "(Mac = d4d7fcc5f979230f\r?\n)Result = P" "\\1Result = F" _cmacver_bad "${_cmacver}")
if(_cmacver_bad STREQUAL _cmacver)
  message(FATAL_ERROR "negative control: target vector not found in CMACVerAES128.rsp")
endif()
file(WRITE ${_cmac_corrupt_dir}/CMACVerAES128.rsp "${_cmacver_bad}")
add_test(NAME cmac_kat_detects_corruption COMMAND cmac_kat ${_cmac_corrupt_dir})
set_tests_properties(cmac_kat_detects_corruption PROPERTIES
  PASS_REGULAR_EXPRESSION
  "first diverging byte: index 0 \\(expected 02, actual f2\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
add_test(NAME cmac_kat_detects_accepted_fail COMMAND cmac_kat ${_cmac_corrupt_dir})
set_tests_properties(cmac_kat_detects_accepted_fail PROPERTIES
  PASS_REGULAR_EXPRESSION "CMACVerAES128\\.rsp Count=2: F vector was accepted"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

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
  PASS_REGULAR_EXPRESSION "first diverging byte: index 0 \\(expected 13, actual 03\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# AES-256 negative control: a second build-dir copy flips ECBGFSbox256 COUNT=0's expected
# ciphertext (5c.. -> 4c..). The runner must report that ENCRYPT divergence at byte 0, which proves
# the 256-bit files are actually checked.
set(_corrupt256_dir ${CMAKE_CURRENT_BINARY_DIR}/vectors_corrupted_256)
file(COPY ${_rsp_files} DESTINATION ${_corrupt256_dir})
file(READ ${_corrupt256_dir}/ECBGFSbox256.rsp _gfs256)
string(REPLACE "CIPHERTEXT = 5c9d844ed46f9885085e5d6a4f94c7d7"
               "CIPHERTEXT = 4c9d844ed46f9885085e5d6a4f94c7d7" _gfs256_bad "${_gfs256}")
if(_gfs256_bad STREQUAL _gfs256)
  message(FATAL_ERROR "negative control: target vector not found in ECBGFSbox256.rsp")
endif()
file(WRITE ${_corrupt256_dir}/ECBGFSbox256.rsp "${_gfs256_bad}")
add_test(NAME fips197_kat_detects_corruption_256 COMMAND fips197_kat ${_corrupt256_dir})
set_tests_properties(fips197_kat_detects_corruption_256 PROPERTIES
  PASS_REGULAR_EXPRESSION
  "first diverging byte: index 0 \\(expected 4c, actual 5c\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Negative control for kw_kat: a build-dir copy of the KW vectors has one expected byte flipped
# (KW_AE_128 [PLAINTEXT LENGTH = 128] COUNT=0, C 03.. -> 13..). The runner must report that exact
# divergence; a sanitizer abort fails the test. The vendored files themselves are never touched.
set(_kw_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/kw_vectors_corrupted)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AE_128.txt ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AD_128.txt
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AE_256.txt ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AD_256.txt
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

# Same control for the 256-bit KEK files: KW_AE_256 [PLAINTEXT LENGTH = 128] COUNT=0, C 2e.. -> 3e..
set(_kw256_corrupt_dir ${CMAKE_CURRENT_BINARY_DIR}/kw256_vectors_corrupted)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AE_128.txt ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AD_128.txt
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AE_256.txt ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AD_256.txt
     DESTINATION ${_kw256_corrupt_dir})
file(READ ${_kw256_corrupt_dir}/KW_AE_256.txt _kwae256)
string(REPLACE "C = 2e63946ea3c090902fa1558375fdb2907742ac74e39403fc"
               "C = 3e63946ea3c090902fa1558375fdb2907742ac74e39403fc" _kwae256_bad "${_kwae256}")
if(_kwae256_bad STREQUAL _kwae256)
  message(FATAL_ERROR "negative control: target vector not found in KW_AE_256.txt")
endif()
file(WRITE ${_kw256_corrupt_dir}/KW_AE_256.txt "${_kwae256_bad}")
add_test(NAME kw_kat_detects_corruption_256 COMMAND kw_kat ${_kw256_corrupt_dir})
set_tests_properties(kw_kat_detects_corruption_256 PROPERTIES
  PASS_REGULAR_EXPRESSION
  "KW_AE_256\\.txt \\[PLAINTEXT LENGTH = 128\\] COUNT=0: first diverging byte: index 0 \\(expected 3e, actual 2e\\)"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")

# Second KW negative control: proves the FAIL check CAN fail. A build-dir copy of KW_AD_128 turns
# a valid case ([PLAINTEXT LENGTH = 128] COUNT=0) into an expected FAIL; the unwrap accepts it and
# the runner must report exactly that.
set(_kw_failctl_dir ${CMAKE_CURRENT_BINARY_DIR}/kw_vectors_fail_control)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AE_128.txt ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AD_128.txt
          ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AE_256.txt ${CMAKE_CURRENT_SOURCE_DIR}/vectors/KW_AD_256.txt DESTINATION ${_kw_failctl_dir})
file(READ ${_kw_failctl_dir}/KW_AD_128.txt _kwad)
string(REPLACE "P = 9c4e675277a3bdc3a071048b327a011e" "FAIL" _kwad_bad "${_kwad}")
if(_kwad_bad STREQUAL _kwad)
  message(FATAL_ERROR "negative control: target vector not found in KW_AD_128.txt")
endif()
file(WRITE ${_kw_failctl_dir}/KW_AD_128.txt "${_kwad_bad}")
add_test(NAME kw_kat_detects_accepted_fail COMMAND kw_kat ${_kw_failctl_dir})
set_tests_properties(kw_kat_detects_accepted_fail PROPERTIES
  PASS_REGULAR_EXPRESSION
  "KW_AD_128\\.txt \\[PLAINTEXT LENGTH = 128\\] COUNT=0: FAIL vector was accepted"
  FAIL_REGULAR_EXPRESSION "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:")
