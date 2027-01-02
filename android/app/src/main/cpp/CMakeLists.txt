cmake_minimum_required(VERSION 3.22.1)
project(tailremote_host C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# android/app/src/main/cpp -> repo root is five levels up.
get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../.." ABSOLUTE)
set(TAILRTC_DIR "${REPO_ROOT}/tailrtc")
set(ANDROID_DIR "${REPO_ROOT}/android")
set(SHARED_DIR "${REPO_ROOT}/shared")
set(MBEDTLS_CACHE "${ANDROID_DIR}/.cxx/mbedtls")

if(NOT DEFINED ANDROID_ABI)
    message(FATAL_ERROR "ANDROID_ABI is required")
endif()

set(MBEDTLS_PREFIX "${MBEDTLS_CACHE}/install/${ANDROID_ABI}")

if(NOT EXISTS "${MBEDTLS_PREFIX}/lib/libmbedtls.a"
   OR NOT EXISTS "${MBEDTLS_PREFIX}/lib/libmbedx509.a"
   OR NOT EXISTS "${MBEDTLS_PREFIX}/lib/libmbedcrypto.a"
   OR NOT EXISTS "${MBEDTLS_PREFIX}/include/mbedtls/build_info.h")
    if(CMAKE_ANDROID_NDK)
        set(ENV{ANDROID_NDK_HOME} "${CMAKE_ANDROID_NDK}")
    endif()
    message(STATUS "Building Mbed TLS 3.6.4 for ${ANDROID_ABI}")
    execute_process(
        COMMAND bash "${ANDROID_DIR}/scripts/build-mbedtls-android.sh" "${ANDROID_ABI}"
        WORKING_DIRECTORY "${REPO_ROOT}"
        RESULT_VARIABLE MBEDTLS_RESULT)
    if(NOT MBEDTLS_RESULT EQUAL 0)
        message(FATAL_ERROR "build-mbedtls-android.sh ${ANDROID_ABI} failed (${MBEDTLS_RESULT})")
    endif()
endif()

# The 15 tailrtc C sources (platform alternates apple_alt/cng_alt/ecp_p256_alt and the
# OpenSSL backend are excluded by design: Android uses Mbed TLS).
set(TAILRTC_SOURCES
    "${TAILRTC_DIR}/src/slab.c"
    "${TAILRTC_DIR}/src/sdp.c"
    "${TAILRTC_DIR}/src/sdp_answer.c"
    "${TAILRTC_DIR}/src/ice_stun.c"
    "${TAILRTC_DIR}/src/srtp_wrap.c"
    "${TAILRTC_DIR}/src/rtp_rtcp.c"
    "${TAILRTC_DIR}/src/bwe.c"
    "${TAILRTC_DIR}/src/sctp.c"
    "${TAILRTC_DIR}/src/sctp_data.c"
    "${TAILRTC_DIR}/src/tailrtc.c"
    "${TAILRTC_DIR}/src/tailrtc_crypto.c"
    "${TAILRTC_DIR}/src/tailrtc_send.c"
    "${TAILRTC_DIR}/src/tailrtc_transport.c"
    "${TAILRTC_DIR}/src/tailrtc_media.c"
    "${TAILRTC_DIR}/src/dtls.c"
)

add_library(tailrtc_android STATIC ${TAILRTC_SOURCES})
target_include_directories(tailrtc_android
    PUBLIC "${TAILRTC_DIR}/include"
    PRIVATE "${TAILRTC_DIR}/src" "${MBEDTLS_PREFIX}/include")
target_compile_options(tailrtc_android PRIVATE -Wall -Wextra)

add_library(tailremote_host SHARED "jni/tailremote_jni.c")
target_include_directories(tailremote_host
    PRIVATE "${TAILRTC_DIR}/include" "${TAILRTC_DIR}/src" "${MBEDTLS_PREFIX}/include"
            "${CMAKE_CURRENT_SOURCE_DIR}/jni" "${SHARED_DIR}")
target_compile_options(tailremote_host PRIVATE -Wall -Wextra)

# Self-contained C11 Opus encoder shared with the Linux/macOS/Windows hosts. It is
# only used by the host JNI bridge; no new third-party library is introduced.
add_library(tailopus STATIC "${SHARED_DIR}/TailOpus.c")
target_include_directories(tailopus PUBLIC "${SHARED_DIR}")
target_compile_options(tailopus PRIVATE -Wall -Wextra)

target_link_libraries(tailremote_host PRIVATE
    tailrtc_android
    tailopus
    "${MBEDTLS_PREFIX}/lib/libmbedtls.a"
    "${MBEDTLS_PREFIX}/lib/libmbedx509.a"
    "${MBEDTLS_PREFIX}/lib/libmbedcrypto.a"
    log
    m)
# 16 KB page-size compatible LOAD segments (NDK r27 does not default to this).
target_link_options(tailremote_host PRIVATE
    "-Wl,-z,max-page-size=16384"
    "-Wl,-z,common-page-size=16384")
