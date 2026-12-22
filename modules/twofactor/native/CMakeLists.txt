cmake_minimum_required(VERSION 3.20)
project(t2f_crypto VERSION 1.1.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBOATH REQUIRED IMPORTED_TARGET liboath>=2.6.15)
add_library(t2f_crypto SHARED src/t2f_crypto.cpp)
target_include_directories(t2f_crypto PUBLIC include)
target_link_libraries(t2f_crypto PRIVATE PkgConfig::LIBOATH)
target_compile_definitions(t2f_crypto PRIVATE T2F_BUILD_DLL)
set_target_properties(t2f_crypto PROPERTIES
  OUTPUT_NAME t2f_crypto
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN YES
)
