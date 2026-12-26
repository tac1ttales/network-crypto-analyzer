cmake_minimum_required(VERSION 3.20)
project(network_crypto_analyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(SANITIZE "Stop on memory errors and undefined behaviour" OFF)
option(FUZZ "Build the fuzz test (needs clang)" OFF)

option(STATIC "Build one file that runs without extra libraries" OFF)
if(STATIC)
  set(OPENSSL_USE_STATIC_LIBS ON)
endif()

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

add_compile_options(-Wall -Wextra -Wshadow)
if(SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -g)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(nca_core
  src/analyzer.cpp src/benchmark.cpp src/capture.cpp src/certificate.cpp src/checks.cpp
  src/cipher_suites.cpp src/cleartext.cpp src/explain.cpp src/flow.cpp src/live.cpp src/live_analyzer.cpp src/packet.cpp
  src/pcap_library.cpp src/reassembly.cpp
  src/report.cpp src/tls.cpp)
target_include_directories(nca_core PUBLIC src)
target_link_libraries(nca_core PUBLIC OpenSSL::Crypto ${CMAKE_DL_LIBS})
if(WIN32)
  target_compile_definitions(nca_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(nca_core PUBLIC ws2_32 crypt32 bcrypt)
endif()

add_executable(nca src/main.cpp)
target_link_libraries(nca PRIVATE nca_core)

if(STATIC AND WIN32)
  target_link_options(nca PRIVATE -static)
elseif(STATIC AND NOT APPLE)
  target_link_options(nca PRIVATE -static-libgcc -static-libstdc++)
endif()

enable_testing()
add_executable(nca_tests tests/tests.cpp)
target_link_libraries(nca_tests PRIVATE nca_core)
target_compile_definitions(nca_tests PRIVATE SAMPLES="${CMAKE_SOURCE_DIR}/samples")
add_test(NAME nca_tests COMMAND nca_tests)

if(FUZZ)
  target_compile_options(nca_core PRIVATE -fsanitize=fuzzer-no-link)
  add_executable(nca_fuzz tests/fuzz.cpp)
  target_link_libraries(nca_fuzz PRIVATE nca_core)
  target_link_options(nca_fuzz PRIVATE -fsanitize=fuzzer)
endif()
