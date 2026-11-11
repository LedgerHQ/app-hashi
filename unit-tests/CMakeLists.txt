cmake_minimum_required(VERSION 3.14)

project(hashi_unit_tests
  VERSION 0.1
  DESCRIPTION "Unit tests of the Hashi deposit verification"
  LANGUAGES C)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "Debug")
endif()

include(CTest)
enable_testing()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED True)
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -Wall -pedantic -g -O0 --coverage")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} --coverage")

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
  message(FATAL_ERROR "In-source builds not allowed. Please make a new directory (called a build directory) and run CMake from there.")
endif()

if(NOT DEFINED ENV{BOLOS_SDK})
  message(FATAL_ERROR "BOLOS_SDK is not defined.")
endif()

# The real application code is linked against the C implementation of the BOLOS syscalls provided
# by speculos, as done by the unit tests of the base app. Same pinned tag as the base app, fetched
# at configure time unless SPECULOS_SRC (variable or environment) points to a checkout.
set(SPECULOS_GIT_TAG "v0.25.13" CACHE STRING
    "Tag/branch/commit of speculos to fetch when SPECULOS_SRC is not set.")
if(NOT DEFINED SPECULOS_SRC AND DEFINED ENV{SPECULOS_SRC})
  set(SPECULOS_SRC $ENV{SPECULOS_SRC})
endif()
if(NOT SPECULOS_SRC)
  include(FetchContent)
  FetchContent_Declare(speculos
    GIT_REPOSITORY https://github.com/LedgerHQ/speculos.git
    GIT_TAG        ${SPECULOS_GIT_TAG}
    GIT_SHALLOW    TRUE
  )
  FetchContent_GetProperties(speculos)
  if(NOT speculos_POPULATED)
    FetchContent_Populate(speculos)
  endif()
  set(SPECULOS_SRC "${speculos_SOURCE_DIR}")
endif()

find_package(OpenSSL REQUIRED)

set(BASE_APP ${CMAKE_CURRENT_SOURCE_DIR}/../bitcoin_app_base)

add_compile_definitions(TEST DEBUG=0 PRINTF=printf COIN_NATIVE_SEGWIT_PREFIX=\"tb\")

include_directories(${BASE_APP}/src)
include_directories(${BASE_APP}/src/debug-helpers)
include_directories(${BASE_APP}/src/boilerplate)
include_directories(${BASE_APP}/unit-tests/libs)
include_directories($ENV{BOLOS_SDK})
include_directories($ENV{BOLOS_SDK}/include)
include_directories($ENV{BOLOS_SDK}/lib_standard_app)
include_directories($ENV{BOLOS_SDK}/target/nanos2/include)

add_library(base58 SHARED $ENV{BOLOS_SDK}/lib_standard_app/base58.c)
add_library(bip32  SHARED $ENV{BOLOS_SDK}/lib_standard_app/bip32.c)
add_library(read   SHARED $ENV{BOLOS_SDK}/lib_standard_app/read.c)
add_library(varint SHARED $ENV{BOLOS_SDK}/lib_standard_app/varint.c)
add_library(write  SHARED $ENV{BOLOS_SDK}/lib_standard_app/write.c)

set(SPECULOS_BOLOS_SOURCES
  ${SPECULOS_SRC}/src/bolos/cx_bn.c
  ${SPECULOS_SRC}/src/bolos/cx_blake2b.c
  ${SPECULOS_SRC}/src/bolos/cx_curve25519.c
  ${SPECULOS_SRC}/src/bolos/cx_ec.c
  ${SPECULOS_SRC}/src/bolos/cx_ec_domain.c
  ${SPECULOS_SRC}/src/bolos/cx_ecpoint.c
  ${SPECULOS_SRC}/src/bolos/cx_ed25519.c
  ${SPECULOS_SRC}/src/bolos/cx_hash.c
  ${SPECULOS_SRC}/src/bolos/cx_hmac.c
  ${SPECULOS_SRC}/src/bolos/cx_math.c
  ${SPECULOS_SRC}/src/bolos/cx_montgomery.c
  ${SPECULOS_SRC}/src/bolos/cx_mpi.c
  ${SPECULOS_SRC}/src/bolos/cx_ripemd160.c
  ${SPECULOS_SRC}/src/bolos/cx_rng_rfc6979.c
  ${SPECULOS_SRC}/src/bolos/cx_scc.c
  ${SPECULOS_SRC}/src/bolos/cx_sha256.c
  ${SPECULOS_SRC}/src/bolos/cx_sha3.c
  ${SPECULOS_SRC}/src/bolos/cx_sha512.c
  ${SPECULOS_SRC}/src/bolos/cx_twisted_edwards.c
  ${SPECULOS_SRC}/src/bolos/cx_utils.c
  ${SPECULOS_SRC}/src/bolos/cx_weierstrass.c
  ${SPECULOS_SRC}/src/bolos/cxlib.c
  ${SPECULOS_SRC}/src/bolos/os_bip32.c
)

add_library(speculos_bolos STATIC ${SPECULOS_BOLOS_SOURCES})
target_compile_options(speculos_bolos PRIVATE -w)
target_compile_definitions(speculos_bolos PRIVATE OS_LITTLE_ENDIAN NATIVE_64BITS HAVE_BOLOS=1)
target_include_directories(speculos_bolos BEFORE PRIVATE
  ${SPECULOS_SRC}/sdk
  ${SPECULOS_SRC}/src
  ${SPECULOS_SRC}/src/bolos
  ${SPECULOS_SRC}/src/bolos/io/sdk/include
)
target_link_libraries(speculos_bolos PUBLIC OpenSSL::Crypto)

add_library(speculos_bridge STATIC ${BASE_APP}/unit-tests/libs/speculos_bridge.c)
target_compile_definitions(speculos_bridge PRIVATE HAVE_BOLOS=1)
target_include_directories(speculos_bridge BEFORE PRIVATE
  ${SPECULOS_SRC}/sdk
  ${SPECULOS_SRC}/src
  ${SPECULOS_SRC}/src/bolos
  $ENV{BOLOS_SDK}/lib_cxng/include
)
target_link_libraries(speculos_bridge PUBLIC speculos_bolos OpenSSL::Crypto)

# SHA3 init, which the base app's bridge does not provide
add_library(speculos_sha3_bridge STATIC speculos_sha3_bridge.c)
target_compile_definitions(speculos_sha3_bridge PRIVATE HAVE_BOLOS=1)
target_include_directories(speculos_sha3_bridge BEFORE PRIVATE
  ${SPECULOS_SRC}/sdk
  ${SPECULOS_SRC}/src
  ${SPECULOS_SRC}/src/bolos
)
target_link_libraries(speculos_sha3_bridge PUBLIC speculos_bolos)

# Builds a target against the real SDK headers, with SHA3 enabled.
function(app_apply_real_sdk_config target)
  target_compile_definitions(${target} PRIVATE
    HAVE_HASH HAVE_RIPEMD160 HAVE_SHA256 HAVE_SHA3 HAVE_SHA512 HAVE_HMAC HAVE_MATH
    HAVE_ECC HAVE_ECC_WEIERSTRASS HAVE_SECP256K1_CURVE HAVE_ECDSA HAVE_EDDSA
    API_LEVEL=26 OS_IO_SEPH_BUFFER_SIZE=272 IO_USB_MAX_ENDPOINTS=6
    BIP32_PUBKEY_VERSION=0x043587CF BIP44_COIN_TYPE=1
    COIN_P2PKH_VERSION=111 COIN_P2SH_VERSION=196
    COIN_COINID_SHORT=\"TEST\"
  )
  target_include_directories(${target} BEFORE PRIVATE
    ${BASE_APP}/src
    ${BASE_APP}/src/common
    ${BASE_APP}/src/debug-helpers
    ${BASE_APP}/src/boilerplate
    ${BASE_APP}/src/handler
    ${BASE_APP}/src/handler/lib
    $ENV{BOLOS_SDK}/target/nanos2/include
    $ENV{BOLOS_SDK}/include
    $ENV{BOLOS_SDK}/io/include
    $ENV{BOLOS_SDK}/io_legacy/include
    $ENV{BOLOS_SDK}/protocol/include
    $ENV{BOLOS_SDK}/lib_standard_app
    $ENV{BOLOS_SDK}/lib_cxng/include
    $ENV{BOLOS_SDK}/lib_cxng/src
    $ENV{BOLOS_SDK}/lib_stusb/include
  )
endfunction()

# the base app code the address derivation relies on
add_library(base_crypto STATIC
  ${BASE_APP}/src/crypto.c
  ${BASE_APP}/src/secp256k1.c
  $ENV{BOLOS_SDK}/lib_standard_app/crypto_helpers.c
)
app_apply_real_sdk_config(base_crypto)
target_link_libraries(base_crypto PUBLIC speculos_bridge speculos_sha3_bridge base58 bip32 read write varint)

# one test executable per network, so that both sets of pinned keys are exercised
function(add_hashi_test name source network)
  add_executable(${name} ${source} ${ARGN})
  target_compile_definitions(${name} PRIVATE ${network})
  target_include_directories(${name} PRIVATE ../src)
  app_apply_real_sdk_config(${name})
  target_link_libraries(${name} PRIVATE cmocka base_crypto)
  add_test(NAME ${name} COMMAND ${name})
endfunction()

foreach(network TESTNET MAINNET)
  string(TOLOWER ${network} suffix)
  add_hashi_test(test_hashi_hkdf_${suffix} test_hashi_hkdf.c HASHI_NETWORK_${network})
  add_hashi_test(test_hashi_address_${suffix} test_hashi_address.c HASHI_NETWORK_${network}
                 ../src/hashi_hkdf.c ../src/hashi_config.c)
  add_hashi_test(test_hashi_config_${suffix} test_hashi_config.c HASHI_NETWORK_${network}
                 ../src/hashi_config.c)
  # the refusal paths of src/main.c, with the host requests and the derivation stubbed
  add_hashi_test(test_hashi_validate_${suffix} test_hashi_validate.c HASHI_NETWORK_${network}
                 ../src/hashi_config.c)
  # The base app headers main.c includes resolve "display.h" to the base app's ui/display.h, as in
  # the app build: it comes before ../src. main.c's own "display.h" still resolves next to main.c.
  target_include_directories(test_hashi_validate_${suffix} BEFORE PRIVATE
    ${BASE_APP}/src/ui
    ${BASE_APP}/src/musig
    ${BASE_APP}/src/handler/sign_psbt
  )
endforeach()
