/** @file
 *  DXE Transfer List locator for Zero-SMC SbsaQemuHardwareInfoLib.
 *
 *  Reads permanent DRAM Transfer List HOB (gOpenSfiTransferListHobGuid),
 *  falling back to ArmPlatformPkg's gOpenSfiArmTransferListHobGuid.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <PiDxe.h>
#include <Library/HobLib.h>
#include <opensfi/OpenSfi.h>

CONST XFERLIST_HEADER *
EFIAPI
SbsaQemuLocateTransferList (
  VOID
  )
{
  EFI_HOB_GUID_TYPE  *GuidHob;
  UINTN              TlAddr;

  GuidHob = GetFirstGuidHob (&gOpenSfiTransferListHobGuid);
  if (GuidHob != NULL) {
    return (CONST XFERLIST_HEADER *)GET_GUID_HOB_DATA (GuidHob);
  }

  GuidHob = GetFirstGuidHob (&gOpenSfiArmTransferListHobGuid);
  if (GuidHob != NULL && GET_GUID_HOB_DATA_SIZE (GuidHob) >= sizeof (UINTN)) {
    TlAddr = *(CONST UINTN *)GET_GUID_HOB_DATA (GuidHob);
    return (CONST XFERLIST_HEADER *)TlAddr;
  }

  return NULL;
}
