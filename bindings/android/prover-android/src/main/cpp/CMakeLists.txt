# libpnp_jni.so: the JNI layer of the Kotlin API. It is a C shim over the C ABI of
# libpnp.so (pnp.h), which stays the one native API: the shim holds no prover logic.
#
# PNP_NATIVE_DIR is the output of scripts/build-android.sh (build.gradle.kts passes it):
# include/pnp.h and jniLibs/<abi>/libpnp.so, the library this one links and ships beside.
cmake_minimum_required(VERSION 3.22)
project(pnp_jni C)

if(NOT PNP_NATIVE_DIR)
  message(FATAL_ERROR "PNP_NATIVE_DIR (the output of scripts/build-android.sh) is not set")
endif()

add_library(pnp SHARED IMPORTED)
set_target_properties(pnp PROPERTIES
  IMPORTED_LOCATION "${PNP_NATIVE_DIR}/jniLibs/${ANDROID_ABI}/libpnp.so"
  IMPORTED_SONAME "libpnp.so")

add_library(pnp_jni SHARED pnp_jni.c)
target_include_directories(pnp_jni PRIVATE "${PNP_NATIVE_DIR}/include")
set_target_properties(pnp_jni PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)

# Only the JNI entry points are exported; the library is stripped, aligned to 16 KiB
# pages, carries a GNU build ID and none of the build machine's paths.
target_compile_options(pnp_jni PRIVATE
  -Wall -Wextra -Werror -O2 -g0 -fvisibility=hidden -fstack-protector-strong
  "-ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=src"
  "-ffile-prefix-map=${PNP_NATIVE_DIR}=native")
target_link_options(pnp_jni PRIVATE
  -Wl,--no-undefined -Wl,-z,max-page-size=16384 -Wl,--build-id=sha1
  -Wl,-z,relro -Wl,-z,now -Wl,--strip-all)
target_link_libraries(pnp_jni PRIVATE pnp)
