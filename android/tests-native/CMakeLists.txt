cmake_minimum_required(VERSION 3.22.1)
project(tailremote_native_tests C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

if(NOT DEFINED TAILREMOTE_MBEDTLS_PREFIX OR "${TAILREMOTE_MBEDTLS_PREFIX}" STREQUAL "")
    message(FATAL_ERROR "TAILREMOTE_MBEDTLS_PREFIX must point at the Android Mbed TLS install")
endif()
set(ENV{TAILRTC_MBEDTLS_PREFIX} "${TAILREMOTE_MBEDTLS_PREFIX}")

# Put every test executable in <build>/bin for easy adb push.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bin")

set(TAILRTC_BUILD_TESTS ON CACHE BOOL "" FORCE)
set(TAILRTC_CRYPTO_BACKEND "mbedtls" CACHE STRING "" FORCE)
set(TAILRTC_DTLS_SERVER_ONLY OFF CACHE BOOL "" FORCE)
set(TAILRTC_ENABLE_SANITIZERS OFF CACHE BOOL "" FORCE)

# The NDK toolchain restricts find_path()/find_library() to its sysroot, but tailrtc's
# CMakeLists locates Mbed TLS via absolute PATHS in find_path()/find_library(). Allow
# both roots for this native-test build so the Android Mbed TLS install is found.
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)

# Bionic has no separate libpthread (pthreads are in libc), but tailrtc's CMake links
# "pthread m" on every UNIX platform. An empty INTERFACE target named pthread makes CMake
# consume "pthread" as a target instead of emitting -lpthread for the test binaries.
if(NOT TARGET pthread)
    add_library(pthread INTERFACE)
endif()

add_subdirectory("${REPO_ROOT}/tailrtc" "${CMAKE_CURRENT_BINARY_DIR}/tailrtc")

# NDK clang is newer than the toolchains tailrtc -Werror was tuned for. Warnings stay
# visible but must not fail the P0 spike; the library logic is untouched.
if(TARGET tailrtc)
    target_compile_options(tailrtc PRIVATE -Wno-error)
endif()
foreach(t test_sdp test_stun test_rtp_packetizer test_dtls_srtp test_bwe test_sctp test_session test_session_dualstack)
    if(TARGET ${t})
        target_compile_options(${t} PRIVATE -Wno-error)
    endif()
endforeach()

# TailOpus encoder check (48 kHz stereo PCM16, 960 samples, 128 kbps) used by the
# Android host JNI audio path. It has no tailrtc/mbedtls dependency.
add_executable(test_tailopus
    "${REPO_ROOT}/shared/TailOpus.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/test_tailopus.c")
target_include_directories(test_tailopus PRIVATE "${REPO_ROOT}/shared")
target_compile_options(test_tailopus PRIVATE -Wno-error)
target_link_libraries(test_tailopus PRIVATE m)
