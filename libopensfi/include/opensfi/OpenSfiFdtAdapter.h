/** @file
 *  Freestanding FDT-to-Transfer-List Adapter (openSFI Co-Processor / Pre-AP).
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_FDT_ADAPTER_H_
#define OPENSFI_FDT_ADAPTER_H_

#include <stdint.h>
#include <stdbool.h>
#include <opensfi/OpenSfiStatus.h>
#include <opensfi/OpenSfiTransferList.h>

#define OPENSFI_FDT_MAGIC 0xD00DFEEDU

typedef struct {
  uint32_t MemoryRegionCount;
  uint64_t TotalMemoryBytes;
  uint32_t CpuCount;
  uint32_t SocketCount;
  uint64_t GicDistributorBase;
  uint64_t GicRedistributorBase;
  uint64_t GicItsBase;
  uint64_t PcieEcamBase;
  uint64_t PcieEcamSize;
  uint32_t PlatformVerMajor;
  uint32_t PlatformVerMinor;
} OPENSFI_FDT_SUMMARY;

#ifdef __cplusplus
extern "C" {
#endif

bool
OpenSfiIsValidFdt (
  const void *FdtBase,
  uint32_t   MaxSize
  );

SFIStatus
OpenSfiSynthesizeFromFdt (
  const void          *FdtBase,
  uint32_t            FdtSize,
  XFERLIST_HEADER     *XferList,
  OPENSFI_FDT_SUMMARY *SummaryOut
  );

#ifdef __cplusplus
}
#endif

#endif /* OPENSFI_FDT_ADAPTER_H_ */
