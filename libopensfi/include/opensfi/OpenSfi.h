/** @file
 *  openSFI FAS v0.5 Master C ABI Header.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_H_
#define OPENSFI_H_

#include <opensfi/OpenSfiStatus.h>
#include <opensfi/OpenSfiStages.h>
#include <opensfi/OpenSfiTransferList.h>
#include <opensfi/OpenSfiUpciWire.h>
#include <opensfi/OpenSfiEnvelope.h>

#define OPENSFI_SPEC_VERSION_MAJOR 0U
#define OPENSFI_SPEC_VERSION_MINOR 5U

#ifdef __cplusplus
extern "C" {
#endif

/**
 * FAS v0.5 Section 8.1: Silicon Initialization Entry Point.
 */
SFIStatus
InitializeSilicon (
  void     *SFIInput,
  void     *SFIOutput,
  uint32_t InitStageID
  );

/**
 * FAS v0.5 Section 8.2: Post-Silicon Initialization Operations Entry Point.
 */
SFIStatus
ExecutePostSiliconInitOp (
  void     *SFIInput,
  void     *SFIOutput,
  uint32_t PostInitOpsID
  );

/**
 * FAS v0.5 Section 8.3: Host Firmware Main Entry Point (implemented by host FW).
 */
void
HostFWMain (
  void *SFIMemData
  );

/**
 * FAS v0.5 Section 10.2: Retrieves the read-only Stage Sequence Manifest.
 */
const SFI_STAGE_MANIFEST *
GetSiliconStageManifest (
  void
  );

#ifdef __cplusplus
}
#endif

#endif /* OPENSFI_H_ */
