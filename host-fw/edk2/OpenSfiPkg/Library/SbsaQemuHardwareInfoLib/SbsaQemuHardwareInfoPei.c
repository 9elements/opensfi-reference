/** @file
 *  PEI Transfer List locator for Zero-SMC SbsaQemuHardwareInfoLib.
 *
 *  Locates gOpenSfiArmTransferListPpiGuid installed by ArmPlatformPkg/Sec.c
 *  from TF-A register handoff (zero hardcoded addresses, zero SMCs).
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <PiPei.h>
#include <Library/HobLib.h>
#include <Library/PeiServicesLib.h>
#include <opensfi/OpenSfi.h>

CONST XFERLIST_HEADER *
EFIAPI
SbsaQemuLocateTransferList (
  VOID
  )
{
  EFI_HOB_GUID_TYPE  *GuidHob;
  VOID               *PpiPtr;
  EFI_STATUS         Status;

  GuidHob = GetFirstGuidHob (&gOpenSfiTransferListHobGuid);
  if (GuidHob != NULL) {
    return (CONST XFERLIST_HEADER *)GET_GUID_HOB_DATA (GuidHob);
  }

  PpiPtr = NULL;
  Status = PeiServicesLocatePpi (
             &gOpenSfiArmTransferListPpiGuid,
             0,
             NULL,
             &PpiPtr
             );
  if (!EFI_ERROR (Status) && PpiPtr != NULL) {
    return (CONST XFERLIST_HEADER *)PpiPtr;
  }

  return NULL;
}
