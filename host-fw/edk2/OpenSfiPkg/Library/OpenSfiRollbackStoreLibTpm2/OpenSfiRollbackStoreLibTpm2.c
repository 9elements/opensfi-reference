/** @file
 *  Host-Firmware TPM 2.0 NV Anti-Rollback Store using EDK2 Tpm2CommandLib.
 *
 *  Transport-agnostic: relies exclusively on the platform's EDK2 Tpm2DeviceLib
 *  instance (supporting TIS FIFO, PTP CRB, SPI, I2C, SVSM, or FF-A) after
 *  Tcg2Pei has completed TPM detection and startup.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <PiPei.h>
#include <Guid/TpmInstance.h>
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/OpenSfiRollbackStoreLib.h>
#include <Library/PcdLib.h>
#include <Library/Tpm2CommandLib.h>

#define OPENSFI_TPM2_RB_DEFAULT_FLOOR  1U

STATIC
EFI_STATUS
Tpm2WriteFloorValue (
  IN TPMI_RH_NV_INDEX  NvIndex,
  IN UINT32            Floor
  )
{
  TPM2B_MAX_BUFFER  InData;
  UINT32            BeVal;

  ZeroMem (&InData, sizeof (InData));
  InData.size = sizeof (UINT32);
  BeVal       = SwapBytes32 (Floor);
  CopyMem (InData.buffer, &BeVal, sizeof (UINT32));

  return Tpm2NvWrite (
           TPM_RH_OWNER,
           NvIndex,
           NULL,
           &InData,
           0U
           );
}

STATIC
EFI_STATUS
Tpm2ReadFloorValue (
  IN  TPMI_RH_NV_INDEX  NvIndex,
  OUT UINT32            *FloorOut
  )
{
  EFI_STATUS        Status;
  TPM2B_MAX_BUFFER  OutData;
  UINT32            BeVal;

  ZeroMem (&OutData, sizeof (OutData));
  Status = Tpm2NvRead (
             TPM_RH_OWNER,
             NvIndex,
             NULL,
             sizeof (UINT32),
             0U,
             &OutData
             );
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (OutData.size < sizeof (UINT32)) {
    return EFI_COMPROMISED_DATA;
  }

  CopyMem (&BeVal, OutData.buffer, sizeof (UINT32));
  *FloorOut = SwapBytes32 (BeVal);
  return EFI_SUCCESS;
}

STATIC
SFIStatus
Tpm2RollbackReadFloor (
  void      *Context,
  uint32_t  *FloorOut
  )
{
  TPMI_RH_NV_INDEX  NvIndex;
  TPM2B_NV_PUBLIC   NvPublic;
  TPM2B_NAME        NvName;
  TPM2B_AUTH        Auth;
  EFI_STATUS        Status;
  UINT32            Floor;

  (VOID)Context;
  if (FloorOut == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  NvIndex = (TPMI_RH_NV_INDEX)PcdGet32 (PcdOpenSfiTpm2NvRollbackIndex);
  ZeroMem (&NvPublic, sizeof (NvPublic));
  ZeroMem (&NvName, sizeof (NvName));

  Status = Tpm2NvReadPublic (NvIndex, &NvPublic, &NvName);
  if (Status == EFI_NOT_FOUND) {
    ZeroMem (&Auth, sizeof (Auth));
    ZeroMem (&NvPublic, sizeof (NvPublic));
    NvPublic.nvPublic.nvIndex                       = NvIndex;
    NvPublic.nvPublic.nameAlg                       = TPM_ALG_SHA256;
    NvPublic.nvPublic.attributes.TPMA_NV_OWNERWRITE = 1U;
    NvPublic.nvPublic.attributes.TPMA_NV_AUTHWRITE  = 1U;
    NvPublic.nvPublic.attributes.TPMA_NV_OWNERREAD  = 1U;
    NvPublic.nvPublic.attributes.TPMA_NV_AUTHREAD   = 1U;
    NvPublic.nvPublic.authPolicy.size               = 0U;
    NvPublic.nvPublic.dataSize                      = sizeof (UINT32);
    NvPublic.size                                   = (UINT16)(
      sizeof (NvPublic.nvPublic.nvIndex) +
      sizeof (NvPublic.nvPublic.nameAlg) +
      sizeof (NvPublic.nvPublic.attributes) +
      sizeof (NvPublic.nvPublic.authPolicy.size) +
      NvPublic.nvPublic.authPolicy.size +
      sizeof (NvPublic.nvPublic.dataSize)
      );

    Status = Tpm2NvDefineSpace (TPM_RH_OWNER, NULL, &Auth, &NvPublic);
    if (EFI_ERROR (Status) && Status != EFI_ALREADY_STARTED) {
      DEBUG ((DEBUG_ERROR, "[openSFI-TPM2] Tpm2NvDefineSpace(0x%08x) failed: %r\n", NvIndex, Status));
      return SFI_STATUS_DEVICE_ERROR;
    }

    Status = Tpm2WriteFloorValue (NvIndex, OPENSFI_TPM2_RB_DEFAULT_FLOOR);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "[openSFI-TPM2] Initial Tpm2NvWrite(0x%08x) failed: %r\n", NvIndex, Status));
      return SFI_STATUS_DEVICE_ERROR;
    }

    *FloorOut = OPENSFI_TPM2_RB_DEFAULT_FLOOR;
    return SFI_SUCCESS;
  }

  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[openSFI-TPM2] Tpm2NvReadPublic(0x%08x) failed: %r\n", NvIndex, Status));
    return SFI_STATUS_DEVICE_ERROR;
  }

  Floor  = 0U;
  Status = Tpm2ReadFloorValue (NvIndex, &Floor);
  if (EFI_ERROR (Status)) {
    Status = Tpm2WriteFloorValue (NvIndex, OPENSFI_TPM2_RB_DEFAULT_FLOOR);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "[openSFI-TPM2] Recovery Tpm2NvWrite(0x%08x) failed: %r\n", NvIndex, Status));
      return SFI_STATUS_DEVICE_ERROR;
    }
    *FloorOut = OPENSFI_TPM2_RB_DEFAULT_FLOOR;
    return SFI_SUCCESS;
  }

  *FloorOut = (Floor < OPENSFI_TPM2_RB_DEFAULT_FLOOR) ? OPENSFI_TPM2_RB_DEFAULT_FLOOR : Floor;
  return SFI_SUCCESS;
}

STATIC
SFIStatus
Tpm2RollbackCommitFloor (
  void      *Context,
  uint32_t  NewFloor
  )
{
  TPMI_RH_NV_INDEX  NvIndex;
  UINT32            CurrentFloor;
  EFI_STATUS        Status;

  (VOID)Context;
  NvIndex      = (TPMI_RH_NV_INDEX)PcdGet32 (PcdOpenSfiTpm2NvRollbackIndex);
  CurrentFloor = 0U;
  Status       = Tpm2ReadFloorValue (NvIndex, &CurrentFloor);
  if (EFI_ERROR (Status)) {
    return SFI_STATUS_DEVICE_ERROR;
  }

  if (NewFloor <= CurrentFloor) {
    return SFI_STATUS_SECURITY_VIOLATION;
  }

  Status = Tpm2WriteFloorValue (NvIndex, NewFloor);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[openSFI-TPM2] Ratchet Tpm2NvWrite(%u -> %u) failed: %r\n", CurrentFloor, NewFloor, Status));
    return SFI_STATUS_DEVICE_ERROR;
  }

  return SFI_SUCCESS;
}

STATIC CONST UPCI_ROLLBACK_STORE  mTpm2RollbackStore = {
  NULL,
  Tpm2RollbackReadFloor,
  Tpm2RollbackCommitFloor
};

EFI_STATUS
EFIAPI
OpenSfiGetRollbackStore (
  OUT CONST UPCI_ROLLBACK_STORE  **Store
  )
{
  CONST EFI_GUID  *TpmGuid;

  if (Store == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *Store = NULL;

  TpmGuid = (CONST EFI_GUID *)PcdGetPtr (PcdTpmInstanceGuid);
  if (TpmGuid == NULL ||
      CompareGuid (TpmGuid, &gEfiTpmDeviceInstanceNoneGuid) ||
      CompareGuid (TpmGuid, &gEfiTpmDeviceInstanceTpm12Guid)) {
    return EFI_NOT_FOUND;
  }

  *Store = &mTpm2RollbackStore;
  return EFI_SUCCESS;
}
