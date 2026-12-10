/** @file
 *  External Out-of-Tree Southbound Adapter VAL Example.
 *
 *  Models how a silicon integrator wraps an existing native silicon init API
 *  (host-orchestrated or pre-AP co-processor init) behind FAS v0.5
 *  InitializeSilicon() / ExecutePostSiliconInitOp() without upstream forks.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef EXAMPLE_SOUTHBOUND_VAL_H_
#define EXAMPLE_SOUTHBOUND_VAL_H_

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <opensfi/OpenSfi.h>

/* Simulated native silicon init input/output structs */
typedef struct {
  uint16_t DdrMaxSpeedMtps;
  uint8_t  ActivePortCount;
  uint8_t  CxlEnabled;
  uint8_t  PortMaxGen[8];
  uint8_t  PortWidth[8];
  uint16_t PortSlotId[8];
  uint8_t  PortFlags[8];
  char     PortName[8][24];
} NATIVE_SILICON_CONFIG;

typedef struct {
  uint64_t DramBase;
  uint64_t DramSize;
  uint64_t EcamBase;
  uint32_t CpuCount;
  uint16_t TrainedDdrSpeedMtps;
  bool     Locked;
} NATIVE_SILICON_HOB_SUMMARY;

#ifdef OPENSFI_HOST_TEST
typedef uint32_t (*EXAMPLE_SOC_ID_HOOK)(void);
void ExampleValSetTestSocIdHook(EXAMPLE_SOC_ID_HOOK Hook);
#endif

void ExampleValSetStaticPolicy(const uint8_t *Blob, size_t BlobSize);

#endif /* EXAMPLE_SOUTHBOUND_VAL_H_ */
