/** @file
 *  QEMU ARM64 SBSA Reference VAL Header.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_VAL_QEMU_SBSA_H_
#define OPENSFI_VAL_QEMU_SBSA_H_

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <opensfi/OpenSfi.h>

typedef struct {
  uint64_t RamBase;
  uint64_t RamSize;
  uint32_t RamNodeID;
  uint32_t NumCpus;
  uint32_t Sockets;
  uint32_t Clusters;
  uint32_t Cores;
  uint32_t Threads;
  uint64_t CpuMpidr[64];
  uint32_t CpuNodeID[64];
  uint64_t GicDistBase;
  uint64_t GicRedistBase;
  uint64_t GicItsBase;
  uint64_t PcieEcamBase;
  uint64_t PcieEcamSize;
  uint64_t PcieMmio32Base;
  uint64_t PcieMmio32Size;
  uint64_t PcieMmio64Base;
  uint64_t PcieMmio64Size;
  uint32_t PlatformVerMajor;
  uint32_t PlatformVerMinor;
} QEMU_SBSA_HW_FACTS;

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Registers platform-discovered hardware facts (from TF-A DTB in BL2) and
 * optional compiled-in static UPCI fallback blob before invoking openSFI stages.
 */
void
QemuSbsaValSetContext (
  const QEMU_SBSA_HW_FACTS *HwFacts,
  const uint8_t            *StaticUpciBlob,
  size_t                   StaticUpciBlobSize
  );

#ifdef OPENSFI_HOST_TEST
typedef uint64_t (*QEMU_SBSA_MIDR_HOOK)(void);
void QemuSbsaValSetTestMidrHook(QEMU_SBSA_MIDR_HOOK Hook);
#endif

#ifdef __cplusplus
}
#endif

#endif /* OPENSFI_VAL_QEMU_SBSA_H_ */
