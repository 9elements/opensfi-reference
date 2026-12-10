/** @file
 *  Generic OpenSfiValLib adapter backed by gOpenSfiValProtocolGuid.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <PiDxe.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/OpenSfiVal.h>

STATIC OPEN_SFI_VAL_PROTOCOL  *mValProto = NULL;

STATIC
OPEN_SFI_VAL_PROTOCOL *
GetValProtocol (
  VOID
  )
{
  EFI_STATUS  Status;

  if (mValProto != NULL) {
    return mValProto;
  }

  Status = gBS->LocateProtocol (
                  &gOpenSfiValProtocolGuid,
                  NULL,
                  (VOID **)&mValProto
                  );
  if (EFI_ERROR (Status)) {
    mValProto = NULL;
  }
  return mValProto;
}

const SFI_STAGE_MANIFEST *
GetSiliconStageManifest (
  void
  )
{
  OPEN_SFI_VAL_PROTOCOL  *Proto;

  Proto = GetValProtocol ();
  if (Proto == NULL || Proto->GetSiliconStageManifest == NULL) {
    return NULL;
  }
  return Proto->GetSiliconStageManifest ();
}

SFIStatus
InitializeSilicon (
  void      *SFIInput,
  void      *SFIOutput,
  uint32_t  InitStageID
  )
{
  OPEN_SFI_VAL_PROTOCOL  *Proto;

  Proto = GetValProtocol ();
  if (Proto == NULL || Proto->InitializeSilicon == NULL) {
    return SFI_STATUS_NOT_FOUND;
  }
  return Proto->InitializeSilicon (SFIInput, SFIOutput, InitStageID);
}

SFIStatus
ExecutePostSiliconInitOp (
  void      *SFIInput,
  void      *SFIOutput,
  uint32_t  PostInitOpsID
  )
{
  OPEN_SFI_VAL_PROTOCOL  *Proto;

  Proto = GetValProtocol ();
  if (Proto == NULL || Proto->ExecutePostSiliconInitOp == NULL) {
    return SFI_STATUS_NOT_FOUND;
  }
  return Proto->ExecutePostSiliconInitOp (SFIInput, SFIOutput, PostInitOpsID);
}
