# Copyright (c) 2026 bosonnetwork.io
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

cmake_minimum_required(VERSION 3.22)
project(boson_ice LANGUAGES C)

set(BOSON_PLATFORMS_FILE "${CMAKE_CURRENT_SOURCE_DIR}/platforms.json"
    CACHE FILEPATH "Platform matrix shared with the Maven build")
set(BOSON_UPSTREAM_FILE "${CMAKE_CURRENT_SOURCE_DIR}/rice.json"
    CACHE FILEPATH "Pinned upstream rice-proto crate versions")
set(BOSON_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/src/main/c"
    CACHE PATH "JNI C sources")
set(BOSON_CARGO_SUBCOMMAND ""
    CACHE STRING "Extra Cargo subcommand, for example xwin for MSVC cross builds")

if(NOT BOSON_BINDING_ABI MATCHES "^[1-9][0-9]*$" OR NOT BOSON_BINDING_VERSION)
    message(FATAL_ERROR "Binding ABI and version are required")
endif()
if(NOT JNI_INCLUDE AND DEFINED ENV{JAVA_HOME})
    set(JNI_INCLUDE "$ENV{JAVA_HOME}/include")
endif()
if(NOT JNI_INCLUDE AND APPLE)
    execute_process(COMMAND /usr/libexec/java_home
        OUTPUT_VARIABLE boson_java_home OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET RESULT_VARIABLE boson_java_result)
    if(boson_java_result EQUAL 0)
        set(JNI_INCLUDE "${boson_java_home}/include")
    endif()
endif()
if(NOT JNI_INCLUDE AND ANDROID)
    set(JNI_INCLUDE "${CMAKE_SYSROOT}/usr/include")
endif()
if(NOT JNI_INCLUDE OR NOT EXISTS "${JNI_INCLUDE}")
    message(FATAL_ERROR "A JDK or NDK include directory is required; "
                        "pass -DJNI_INCLUDE=<jdk>/include or set JAVA_HOME")
endif()
if(NOT EXISTS "${BOSON_SOURCE}/boson_ice.c")
    message(FATAL_ERROR "Missing JNI sources in ${BOSON_SOURCE}")
endif()
set(BOSON_RUST_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/src/main/rust/lib.rs")
if(NOT EXISTS "${BOSON_RUST_SOURCE}")
    message(FATAL_ERROR "Missing Rust adapter source: ${BOSON_RUST_SOURCE}")
endif()
foreach(input BOSON_PLATFORMS_FILE BOSON_UPSTREAM_FILE)
    if(NOT EXISTS "${${input}}")
        message(FATAL_ERROR "Missing native build input ${input}: ${${input}}")
    endif()
endforeach()

if(NOT BOSON_JNI_PLATFORM)
    if(APPLE)
        set(BOSON_JNI_PLATFORM darwin)
    elseif(ANDROID)
        set(BOSON_JNI_PLATFORM android)
    elseif(WIN32)
        set(BOSON_JNI_PLATFORM win32)
    else()
        set(BOSON_JNI_PLATFORM linux)
    endif()
endif()
if(NOT JNI_PLATFORM_INCLUDE)
    if(ANDROID)
        set(JNI_PLATFORM_INCLUDE "${JNI_INCLUDE}")
    else()
        set(JNI_PLATFORM_INCLUDE "${JNI_INCLUDE}/${BOSON_JNI_PLATFORM}")
    endif()
endif()

file(READ "${BOSON_UPSTREAM_FILE}" boson_upstream)
string(JSON boson_rice_proto_version GET "${boson_upstream}" rice_proto)
string(JSON boson_stun_proto_version GET "${boson_upstream}" stun_proto)
string(JSON boson_turn_client_proto_version GET "${boson_upstream}" turn_client_proto)

# ---------------------------------------------------------------------------
# Driver crate for the pinned dependency graph.
# ---------------------------------------------------------------------------
set(boson_driver "${CMAKE_BINARY_DIR}/driver")
file(MAKE_DIRECTORY "${boson_driver}/src")
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Cargo.toml.in"
               "${boson_driver}/Cargo.toml" @ONLY)
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/Cargo.lock"
               "${boson_driver}/Cargo.lock" COPYONLY)
configure_file("${BOSON_RUST_SOURCE}"
               "${boson_driver}/src/lib.rs" COPYONLY)

# ---------------------------------------------------------------------------
# Rust: pure-Rust rice-proto static archive built by Cargo.
# ---------------------------------------------------------------------------
if(NOT RICE_ARCHIVE)
    if(NOT RUST_TARGET)
        message(FATAL_ERROR "RUST_TARGET is required to build the rice-proto archive; "
                            "see native/platforms.json")
    endif()
    find_program(CARGO_EXECUTABLE NAMES cargo REQUIRED)
    find_program(PYTHON3_EXECUTABLE NAMES python3 REQUIRED)

    file(GLOB boson_rice_patches CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/patches/*.patch")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${boson_rice_patches})
    execute_process(
        COMMAND "${PYTHON3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/scripts/prepare_rice_proto.py"
                --manifest-dir "${CMAKE_CURRENT_SOURCE_DIR}"
                --driver-dir "${boson_driver}"
                --cargo-executable "${CARGO_EXECUTABLE}"
        RESULT_VARIABLE boson_patch_result)
    if(NOT boson_patch_result EQUAL 0)
        message(FATAL_ERROR "Failed to prepare patched rice-proto ${boson_rice_proto_version}")
    endif()

    if(WIN32)
        set(boson_rust_archive "${CMAKE_BINARY_DIR}/rust/${RUST_TARGET}/release/boson_ice_build.lib")
    else()
        set(boson_rust_archive "${CMAKE_BINARY_DIR}/rust/${RUST_TARGET}/release/libboson_ice_build.a")
    endif()

    set(boson_cargo_env
        "CARGO_TARGET_DIR=${CMAKE_BINARY_DIR}/rust"
        "BOSON_RICE_PROTO_VERSION=${boson_rice_proto_version}")
    if(DEFINED ENV{CARGO_HOME})
        list(APPEND boson_cargo_env "CARGO_HOME=$ENV{CARGO_HOME}")
    endif()
    if(CMAKE_OSX_DEPLOYMENT_TARGET)
        list(APPEND boson_cargo_env "MACOSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET}")
    endif()
    if(DEFINED ENV{CMAKE_BUILD_PARALLEL_LEVEL})
        list(APPEND boson_cargo_env "CARGO_BUILD_JOBS=$ENV{CMAKE_BUILD_PARALLEL_LEVEL}")
    endif()

    add_custom_target(rice_ffi ALL
        COMMAND "${CMAKE_COMMAND}" -E env --unset=MAKEFLAGS --unset=MFLAGS --unset=CARGO_MAKEFLAGS ${boson_cargo_env}
                "${CARGO_EXECUTABLE}" ${BOSON_CARGO_SUBCOMMAND} rustc --release --locked --target "${RUST_TARGET}"
                --manifest-path "${boson_driver}/Cargo.toml" -- --print=native-static-libs
        BYPRODUCTS "${boson_rust_archive}"
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
        COMMENT "Building the pinned rice-proto archive for ${RUST_TARGET}"
        VERBATIM)
endif()

# ---------------------------------------------------------------------------
# JNI library.
# ---------------------------------------------------------------------------
add_library(boson_ice SHARED "${BOSON_SOURCE}/boson_ice.c")
set_target_properties(boson_ice PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED YES C_VISIBILITY_PRESET hidden)
target_include_directories(boson_ice PRIVATE
    "${BOSON_SOURCE}" "${JNI_INCLUDE}" "${JNI_PLATFORM_INCLUDE}")

if(RICE_ARCHIVE)
    target_link_libraries(boson_ice PRIVATE "${RICE_ARCHIVE}")
else()
    add_dependencies(boson_ice rice_ffi)
    target_link_libraries(boson_ice PRIVATE "${boson_rust_archive}")
endif()
target_compile_definitions(boson_ice PRIVATE
    BOSON_BINDING_ABI=${BOSON_BINDING_ABI} BOSON_BINDING_VERSION="${BOSON_BINDING_VERSION}")

if(MSVC)
    set_property(TARGET boson_ice PROPERTY MSVC_RUNTIME_LIBRARY MultiThreaded)
    target_compile_options(boson_ice PRIVATE /W4 /WX /wd4100)
    target_link_libraries(boson_ice PRIVATE
        advapi32 bcrypt dbghelp kernel32 ntdll synchronization userenv ws2_32)
else()
    target_compile_options(boson_ice PRIVATE
        -Wall -Wextra -Werror -Wno-unused-parameter)
    if(APPLE)
        file(GLOB boson_jni_sources CONFIGURE_DEPENDS "${BOSON_SOURCE}/*.c" "${BOSON_SOURCE}/*.inc")
        list(SORT boson_jni_sources)
        set(boson_exports_manifest "${CMAKE_CURRENT_BINARY_DIR}/jni.sources.list")
        string(JOIN "\n" boson_exports_manifest_content ${boson_jni_sources})
        string(APPEND boson_exports_manifest_content "\n")
        file(GENERATE OUTPUT "${boson_exports_manifest}" CONTENT "${boson_exports_manifest_content}")
        set(boson_exports_file "${CMAKE_CURRENT_BINARY_DIR}/jni.exports")
        add_custom_command(
            OUTPUT "${boson_exports_file}"
            COMMAND "${CMAKE_COMMAND}"
                    "-DSOURCE_DIR=${BOSON_SOURCE}"
                    "-DOUTPUT=${boson_exports_file}"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate_macos_exports.cmake"
            DEPENDS ${boson_jni_sources} "${boson_exports_manifest}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate_macos_exports.cmake"
            COMMENT "Updating macOS JNI exported symbols list"
            VERBATIM)
        add_custom_target(boson_jni_exports DEPENDS "${boson_exports_file}")
        add_dependencies(boson_ice boson_jni_exports)
        set_target_properties(boson_ice PROPERTIES LINK_DEPENDS "${boson_exports_file}")
        target_link_options(boson_ice PRIVATE
            "-Wl,-exported_symbols_list,${boson_exports_file}" "-Wl,-dead_strip")
        set_target_properties(boson_ice PROPERTIES INSTALL_NAME_DIR "@rpath" BUILD_WITH_INSTALL_NAME_DIR YES)
    else()
        file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/jni.exports"
            "{ global: JNI_OnLoad; JNI_OnUnload; Java_io_bosonnetwork_ice_Native_*; local: *; };\n")
        target_link_options(boson_ice PRIVATE
            "-Wl,--version-script=${CMAKE_CURRENT_BINARY_DIR}/jni.exports" "-Wl,-z,defs"
            "-Wl,--gc-sections" "-Wl,--strip-all")
        if(ANDROID)
            target_link_libraries(boson_ice PRIVATE log dl m)
            target_link_options(boson_ice PRIVATE "-Wl,-z,max-page-size=16384")
        else()
            target_link_libraries(boson_ice PRIVATE pthread dl m)
            target_link_options(boson_ice PRIVATE -static-libgcc)
        endif()
    endif()
endif()

option(BOSON_TEST_NATIVES "Build isolated native loader fixtures" OFF)
if(BOSON_TEST_NATIVES)
    add_subdirectory(src/test/c)
endif()

if(BOSON_TARGET)
    if(NOT BOSON_CLASSIFIER)
        message(FATAL_ERROR "BOSON_CLASSIFIER is required with BOSON_TARGET; "
                            "see native/platforms.json")
    endif()
    install(TARGETS boson_ice
        LIBRARY DESTINATION "native/${BOSON_CLASSIFIER}"
        RUNTIME DESTINATION "native/${BOSON_CLASSIFIER}")
    if(BOSON_TEST_NATIVES)
        install(DIRECTORY "${CMAKE_BINARY_DIR}/test-libraries/"
            DESTINATION "test-libraries")
    endif()
    configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cmake/build-info.json.in"
                   "${CMAKE_CURRENT_BINARY_DIR}/build-info.json" @ONLY)
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/build-info.json"
        DESTINATION "native/${BOSON_CLASSIFIER}")
endif()
