# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

cmake_minimum_required(VERSION 3.16)
project(libopensfi C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(OPENSFI_BUILD_TESTS "Build host unit tests and CTS" ON)

set(OPENSFI_COMMON_SOURCES
  src/common/TransferList.c
  src/common/UpciWire.c
  src/common/SfiCrypto.c
  src/common/OpenSfiFdtAdapter.c
  src/common/OpenSfiSmbiosAcpi.c
)

# Pure freestanding core library (no OPENSFI_HOST_TEST, no libc)
add_library(opensfi_common STATIC ${OPENSFI_COMMON_SOURCES})
target_include_directories(opensfi_common PUBLIC include)
target_compile_options(opensfi_common PRIVATE -ffreestanding -Wall -Wextra -Werror -Wpedantic)

# Production freestanding VAL archives (no test hooks compiled in)
add_library(opensfi_qemu_q35_val STATIC vals/qemu_q35/QemuQ35Val.c)
target_link_libraries(opensfi_qemu_q35_val PUBLIC opensfi_common)
target_compile_options(opensfi_qemu_q35_val PRIVATE -ffreestanding -Wall -Wextra -Werror -Wpedantic)

add_library(opensfi_qemu_sbsa_val STATIC vals/qemu_sbsa/QemuSbsaVal.c)
target_link_libraries(opensfi_qemu_sbsa_val PUBLIC opensfi_common)
target_compile_options(opensfi_qemu_sbsa_val PRIVATE -ffreestanding -Wall -Wextra -Werror -Wpedantic)

if(OPENSFI_BUILD_TESTS)
  enable_testing()

  add_executable(test_core tests/test_core.c)
  target_link_libraries(test_core PRIVATE opensfi_common)
  target_compile_options(test_core PRIVATE -Wall -Wextra -Werror)
  add_test(NAME core_unit_tests COMMAND test_core)

  # Host-testable VAL variants explicitly compile with OPENSFI_HOST_TEST
  add_library(opensfi_qemu_q35_val_test STATIC vals/qemu_q35/QemuQ35Val.c)
  target_compile_definitions(opensfi_qemu_q35_val_test PUBLIC OPENSFI_HOST_TEST)
  target_link_libraries(opensfi_qemu_q35_val_test PUBLIC opensfi_common)
  target_compile_options(opensfi_qemu_q35_val_test PRIVATE -Wall -Wextra -Werror)

  add_library(opensfi_qemu_sbsa_val_test STATIC vals/qemu_sbsa/QemuSbsaVal.c)
  target_compile_definitions(opensfi_qemu_sbsa_val_test PUBLIC OPENSFI_HOST_TEST)
  target_link_libraries(opensfi_qemu_sbsa_val_test PUBLIC opensfi_common)
  target_compile_options(opensfi_qemu_sbsa_val_test PRIVATE -Wall -Wextra -Werror)

  add_executable(cts_qemu_q35 cts/CtsV05.c cts/cts_qemu_q35.c)
  target_link_libraries(cts_qemu_q35 PRIVATE opensfi_qemu_q35_val_test)
  target_compile_options(cts_qemu_q35 PRIVATE -Wall -Wextra -Werror)
  add_test(NAME cts_v05_qemu_q35 COMMAND cts_qemu_q35)

  add_executable(cts_qemu_sbsa cts/CtsV05.c cts/cts_qemu_sbsa.c)
  target_link_libraries(cts_qemu_sbsa PRIVATE opensfi_qemu_sbsa_val_test)
  target_compile_options(cts_qemu_sbsa PRIVATE -Wall -Wextra -Werror)
  add_test(NAME cts_v05_qemu_sbsa COMMAND cts_qemu_sbsa)
endif()
