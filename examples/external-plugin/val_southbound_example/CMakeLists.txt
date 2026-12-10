# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

cmake_minimum_required(VERSION 3.16)
project(opensfi_external_val_example C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(OPENSFI_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." CACHE PATH "Path to opensfi-reference root")
set(LIBOPENSFI_DIR "${OPENSFI_ROOT}/libopensfi")

set(OPENSFI_COMMON_SRCS
  "${LIBOPENSFI_DIR}/src/common/TransferList.c"
  "${LIBOPENSFI_DIR}/src/common/UpciWire.c"
  "${LIBOPENSFI_DIR}/src/common/SfiCrypto.c"
  "${LIBOPENSFI_DIR}/src/common/OpenSfiFdtAdapter.c"
  "${LIBOPENSFI_DIR}/src/common/OpenSfiSmbiosAcpi.c"
)

add_library(opensfi_common_ext STATIC ${OPENSFI_COMMON_SRCS})
target_include_directories(opensfi_common_ext PUBLIC "${LIBOPENSFI_DIR}/include")
target_compile_options(opensfi_common_ext PRIVATE -ffreestanding -Wall -Wextra -Werror -Wpedantic)

# Production freestanding archive (zero test hooks)
add_library(opensfi_example_val STATIC ExampleSouthboundVal.c)
target_include_directories(opensfi_example_val PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(opensfi_example_val PUBLIC opensfi_common_ext)
target_compile_options(opensfi_example_val PRIVATE -ffreestanding -Wall -Wextra -Werror -Wpedantic)

# Host-testable variant linked against the upstream 16-test FAS v0.5 CTS
add_library(opensfi_example_val_test STATIC ExampleSouthboundVal.c)
target_include_directories(opensfi_example_val_test PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(opensfi_example_val_test PUBLIC OPENSFI_HOST_TEST)
target_link_libraries(opensfi_example_val_test PUBLIC opensfi_common_ext)
target_compile_options(opensfi_example_val_test PRIVATE -Wall -Wextra -Werror)

enable_testing()
add_executable(cts_example_val
  "${LIBOPENSFI_DIR}/cts/CtsV05.c"
  cts_example_val.c
)
target_include_directories(cts_example_val PRIVATE "${LIBOPENSFI_DIR}/cts")
target_link_libraries(cts_example_val PRIVATE opensfi_example_val_test)
target_compile_options(cts_example_val PRIVATE -Wall -Wextra -Werror)
add_test(NAME cts_v05_external_southbound_val COMMAND cts_example_val)
