/** @file
 *  openSFI Vendor Abstraction Layer (VAL) DXE Protocol Bridge.
 *
 *  Allows a separately compiled binary Silicon FV to expose the standard
 *  openSFI C ABI entry points to a silicon-agnostic host firmware driver
 *  with zero vendor headers or library dependencies in host firmware.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_VAL_PROTOCOL_H_
#define OPENSFI_VAL_PROTOCOL_H_

#include <opensfi/OpenSfi.h>

#define OPEN_SFI_VAL_PROTOCOL_REVISION  0x00010000U

typedef
SFIStatus
(EFIAPI *OPEN_SFI_VAL_INITIALIZE_SILICON)(
  IN     VOID    *SFIInput,
  IN OUT VOID    *SFIOutput,
  IN     UINT32  InitStageID
  );

typedef
SFIStatus
(EFIAPI *OPEN_SFI_VAL_EXECUTE_POST_INIT_OP)(
  IN     VOID    *SFIInput,
  IN OUT VOID    *SFIOutput,
  IN     UINT32  PostInitOpsID
  );

typedef
CONST SFI_STAGE_MANIFEST *
(EFIAPI *OPEN_SFI_VAL_GET_STAGE_MANIFEST)(
  VOID
  );

typedef struct _OPEN_SFI_VAL_PROTOCOL {
  UINT32                             Revision;
  OPEN_SFI_VAL_INITIALIZE_SILICON    InitializeSilicon;
  OPEN_SFI_VAL_EXECUTE_POST_INIT_OP  ExecutePostSiliconInitOp;
  OPEN_SFI_VAL_GET_STAGE_MANIFEST    GetSiliconStageManifest;
} OPEN_SFI_VAL_PROTOCOL;

extern EFI_GUID  gOpenSfiValProtocolGuid;

#endif /* OPENSFI_VAL_PROTOCOL_H_ */
