# The C++ TurboModule, built INTO THE APP's native library by React Native's
# autolinking (react-native.config.cjs: cxxModuleCMakeListsPath points here,
# cxxModuleCMakeListsModuleName is the target below, cxxModuleHeaderName the
# class the generated autolinking.cpp instantiates). The app's
# ReactNative-application.cmake has already declared the `jsi`, `reactnative`
# and `fbjni` prefab aliases and added the codegen directory, so the generated
# `react_codegen_RNPartyNightProverSpec` target (and its include path for
# RNPartyNightProverSpecJSI.h) exists when this file is read.
#
# `libpnp.so` is the Rust prover (rust/crates/host/pnp-ffi, a cdylib). The
# library module's Gradle task `pnpProver` (android/build.gradle) copies it per
# ABI, with pnp.h, out of the prover-android AAR into build/pnp/ before the
# app's native build starts; the module packages build/pnp/jniLibs as jniLibs,
# and this file links the library as an imported shared library so that the
# module's undefined pnp_* symbols resolve at link time and libappmodules.so
# carries DT_NEEDED libpnp.so.
cmake_minimum_required(VERSION 3.13)
project(partynightprover)

set(CMAKE_VERBOSE_MAKEFILE ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(PNP_PROVER "${CMAKE_CURRENT_SOURCE_DIR}/build/pnp")
set(PNP_SO "${PNP_PROVER}/jniLibs/${ANDROID_ABI}/libpnp.so")
if(NOT EXISTS "${PNP_SO}")
  message(FATAL_ERROR
    "libpnp.so for ${ANDROID_ABI} is missing at ${PNP_SO}. "
    "The prover-android AAR carries arm64-v8a and x86_64 only: set "
    "reactNativeArchitectures=arm64-v8a (and x86_64 for an emulator) in the "
    "app's gradle.properties. If the ABI is one of those, the library "
    "module's pnpProver task has not run; see android/build.gradle.")
endif()

# IMPORTED_NO_SONAME: link as `-L<dir> -lpnp`, so DT_NEEDED is `libpnp.so`
# and not the absolute path of the file at build time. The .so also carries
# a DT_SONAME (ci/cross-build.sh android-ffi sets one); this covers a
# libpnp.so built any other way.
add_library(pnp SHARED IMPORTED)
set_target_properties(pnp PROPERTIES
  IMPORTED_LOCATION "${PNP_SO}"
  IMPORTED_NO_SONAME TRUE
  INTERFACE_INCLUDE_DIRECTORIES "${PNP_PROVER}/include")

add_library(partynightprover STATIC
  ../cpp/PartyNightProver.cpp
  ../cpp/PartyNightPublicKeys.cpp
  ../cpp/PartyNightCodec.cpp
  ../cpp/PartyNightKeystore.cpp)

target_include_directories(partynightprover PUBLIC ../cpp)

target_compile_options(partynightprover PRIVATE
  -fexceptions
  -frtti
  -Wall
  -DLOG_TAG=\"PartyNightProver\")

# The plain signature, not PUBLIC/PRIVATE: ReactNative-application.cmake links
# every autolinked target with `target_link_libraries(<target> common_flags)`,
# and CMake refuses a target linked with both signatures. With it the
# dependencies are transitive, so libappmodules.so links libpnp.so too.
target_link_libraries(partynightprover
  react_codegen_RNPartyNightProverSpec
  jsi
  reactnative
  pnp)
