# The AAR's prefab package, the way an app's native code links it.
cmake_minimum_required(VERSION 3.22)
project(prefabcheck C)

find_package(pnp REQUIRED CONFIG)

add_library(prefabcheck SHARED prefabcheck.c)
target_link_libraries(prefabcheck pnp::pnp)
