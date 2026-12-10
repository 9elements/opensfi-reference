/** @file
 *  openSFI FAS v0.5 Unified PEI Orchestrator.
 *
 *  XIP-safe (zero writable module globals): allocates the Transfer List inside
 *  a GUID HOB so PeiCore automatically migrates it from temporary RAM to
 *  permanent DRAM before DXE handoff.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <PiPei.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/IoLib.h>
#include <Library/OpenSfiRollbackStoreLib.h>
#include <Library/PcdLib.h>
#include <Library/PeiServicesLib.h>
#include <Library/TimerLib.h>
#include <Ppi/OpenSfiPpi.h>

#define OPENSFI_MAX_RECONFIG_ITERATIONS  8U

STATIC
UINT64
MeasureElapsedUs (
  IN UINT64  StartTicks
  )
{
  UINT64  EndTicks;
  UINT64  DeltaTicks;
  UINT64  Ns;

  EndTicks = GetPerformanceCounter ();
  if (EndTicks >= StartTicks) {
    DeltaTicks = EndTicks - StartTicks;
  } else {
    DeltaTicks = StartTicks - EndTicks;
  }
  Ns = GetTimeInNanoSecond (DeltaTicks);
  return Ns / 1000ULL;
}

STATIC
EFI_STATUS
EFIAPI
OpenSfiPpiGetTransferList (
  IN  OPEN_SFI_PPI           *This,
  OUT CONST XFERLIST_HEADER  **TransferList,
  OUT UINT32                 *TransferListSize
  )
{
  EFI_HOB_GUID_TYPE      *GuidHob;
  CONST XFERLIST_HEADER  *Tl;

  (VOID)This;

  if (TransferList == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  GuidHob = GetFirstGuidHob (&gOpenSfiTransferListHobGuid);
  if (GuidHob == NULL) {
    return EFI_NOT_FOUND;
  }

  Tl = (CONST XFERLIST_HEADER *)GET_GUID_HOB_DATA (GuidHob);
  if (XferListValidate (Tl, GET_GUID_HOB_DATA_SIZE (GuidHob)) != SFI_SUCCESS) {
    return EFI_COMPROMISED_DATA;
  }

  *TransferList = Tl;
  if (TransferListSize != NULL) {
    *TransferListSize = Tl->UsedSize;
  }
  return EFI_SUCCESS;
}

STATIC CONST OPEN_SFI_PPI  mOpenSfiPpi = {
  OPEN_SFI_PPI_VERSION_1,
  OpenSfiPpiGetTransferList
};

STATIC CONST EFI_PEI_PPI_DESCRIPTOR  mOpenSfiPpiDescriptor = {
  EFI_PEI_PPI_DESCRIPTOR_PPI | EFI_PEI_PPI_DESCRIPTOR_TERMINATE_LIST,
  &gOpenSfiPpiGuid,
  (VOID *)&mOpenSfiPpi
};

STATIC
VOID
AppendTelemetryEntry (
  IN OUT XFERLIST_HEADER  *Tl,
  IN     UINT32           StageId,
  IN     UINT32           Iteration,
  IN     SFIStatus        StageStatus,
  IN     UINT64           DurationUs,
  IN     UINT32           OutputFlags
  )
{
  XFERLIST_STAGE_TELEMETRY_DESC  Desc;

  ZeroMem (&Desc, sizeof (Desc));
  Desc.StageID               = StageId;
  Desc.Iteration             = Iteration;
  Desc.Status                = StageStatus;
  Desc.DurationUs            = DurationUs;
  Desc.OutputFlags           = OutputFlags;
  Desc.TransferListUsedBytes = Tl->UsedSize;

  (VOID)XferListAppend (
          Tl,
          XFERLIST_TAG_STAGE_TELEMETRY,
          &Desc,
          (UINT32)sizeof (Desc)
          );
}

STATIC
BOOLEAN
IsPeiExecutableStage (
  IN UINT32  StageId
  )
{
  return (StageId == SFI_STAGE_MEM_INIT ||
          StageId == SFI_STAGE_SI_RECONFIG ||
          StageId == SFI_STAGE_POST_PCI_INIT);
}

EFI_STATUS
EFIAPI
OpenSfiPeiEntryPoint (
  IN EFI_PEI_FILE_HANDLE     FileHandle,
  IN CONST EFI_PEI_SERVICES  **PeiServices
  )
{
  CONST SFI_STAGE_MANIFEST  *Manifest;
  SFI_INPUT_ENVELOPE        InEnv;
  SFI_OUTPUT_ENVELOPE       OutEnv;
  SFIStatus                 SfiRet;
  VOID                      *PreApTlPtr;
  CONST XFERLIST_HEADER     *PreApTl;
  XFERLIST_HEADER           *HobTl;
  UINT32                    TlCapacity;
  UINT32                    StageIdx;
  UINT32                    Iter;
  UINT64                    StartTicks;
  UINT64                    ElapsedUs;
  EFI_STATUS                  Status;
  BOOLEAN                     HavePreApTl;
  CONST UPCI_ROLLBACK_STORE   *RollbackStore;

  (VOID)FileHandle;
  (VOID)PeiServices;

  Manifest = GetSiliconStageManifest ();
  if (Manifest == NULL) {
    DEBUG ((DEBUG_ERROR, "[openSFI-PEI] GetSiliconStageManifest returned NULL\n"));
    return EFI_UNSUPPORTED;
  }

  DEBUG ((
    DEBUG_INFO,
    "[openSFI-PEI] FAS v%u.%u orchestrator starting (target=%a, profile=%a, stages=%u)\n",
    OPENSFI_SPEC_VERSION_MAJOR,
    OPENSFI_SPEC_VERSION_MINOR,
    (Manifest->TargetName != NULL) ? Manifest->TargetName : "unknown",
    (Manifest->ExecutionProfile == SFI_EXEC_PROFILE_COPROCESSOR_PRE_AP)
      ? "Co-Processor/Pre-AP" : "Host-Orchestrated",
    Manifest->StageCount
    ));

  ZeroMem (&InEnv, sizeof (InEnv));
  ZeroMem (&OutEnv, sizeof (OutEnv));
  InEnv.StructVersion  = SFI_ENVELOPE_VERSION_1;
  InEnv.TotalSize      = (UINT32)sizeof (InEnv);
  InEnv.OutputCapacity = (UINT32)sizeof (OutEnv);
  InEnv.Flags          = PcdGet32 (PcdOpenSfiInputFlags);

  RollbackStore = NULL;
  if (!EFI_ERROR (OpenSfiGetRollbackStore (&RollbackStore)) && RollbackStore != NULL) {
    InEnv.RollbackStoreAddr = (UINT64)(UINTN)RollbackStore;
    DEBUG ((DEBUG_INFO, "[openSFI-PEI] Host persistent anti-rollback store attached\n"));
  }

  StartTicks = GetPerformanceCounter ();
  SfiRet     = InitializeSilicon (&InEnv, &OutEnv, SFI_INIT_STAGE_LIB_INIT);
  ElapsedUs  = MeasureElapsedUs (StartTicks);

  if (SfiRet == SFI_STATUS_UNSUPPORTED_SOC) {
    DEBUG ((
      DEBUG_WARN,
      "[openSFI-PEI] Hardware SoC check rejected target '%a': SFI_STATUS_UNSUPPORTED_SOC (0x%lx, %lu us)\n",
      (Manifest->TargetName != NULL) ? Manifest->TargetName : "unknown",
      (UINT64)SfiRet,
      ElapsedUs
      ));
    return EFI_SUCCESS;
  }

  if (SFI_IS_ERROR (SfiRet)) {
    DEBUG ((
      DEBUG_ERROR,
      "[openSFI-PEI] LIB_INIT failed: status=0x%lx\n",
      (UINT64)SfiRet
      ));
    return EFI_DEVICE_ERROR;
  }

  TlCapacity = PcdGet32 (PcdOpenSfiTransferListSize);
  if (OutEnv.RecommendedTlSize > TlCapacity) {
    TlCapacity = OutEnv.RecommendedTlSize;
  }

  HavePreApTl = FALSE;
  PreApTlPtr  = NULL;
  Status      = PeiServicesLocatePpi (
                  &gOpenSfiArmTransferListPpiGuid,
                  0,
                  NULL,
                  &PreApTlPtr
                  );
  if (!EFI_ERROR (Status) && PreApTlPtr != NULL) {
    PreApTl = (CONST XFERLIST_HEADER *)PreApTlPtr;
    if (XferListValidate (PreApTl, PreApTl->TotalSize) == SFI_SUCCESS) {
      HavePreApTl = TRUE;
      if (PreApTl->TotalSize > TlCapacity) {
        TlCapacity = PreApTl->TotalSize;
      }
      DEBUG ((
        DEBUG_INFO,
        "[openSFI-PEI] Ingested Pre-AP Firmware Handoff Transfer List @ 0x%p (used=%u/%u B, sig=0x%08x)\n",
        PreApTl,
        PreApTl->UsedSize,
        PreApTl->TotalSize,
        PreApTl->Signature
        ));
    } else {
      DEBUG ((
        DEBUG_WARN,
        "[openSFI-PEI] Pre-AP Transfer List PPI @ 0x%p failed validation; falling back to fresh TL\n",
        PreApTlPtr
        ));
    }
  }

  if (TlCapacity > 0xF000U) {
    TlCapacity = 0xF000U;
  }
  if (HavePreApTl && PreApTl->UsedSize > TlCapacity) {
    DEBUG ((
      DEBUG_ERROR,
      "[openSFI-PEI] Pre-AP Transfer List used size (%u B) exceeds max HOB capacity (%u B)\n",
      PreApTl->UsedSize,
      TlCapacity
      ));
    return EFI_BUFFER_TOO_SMALL;
  }

  HobTl = (XFERLIST_HEADER *)BuildGuidHob (&gOpenSfiTransferListHobGuid, TlCapacity);
  if (HobTl == NULL) {
    DEBUG ((DEBUG_ERROR, "[openSFI-PEI] Failed to allocate Transfer List HOB (%u B)\n", TlCapacity));
    return EFI_OUT_OF_RESOURCES;
  }

  if (HavePreApTl) {
    ZeroMem (HobTl, TlCapacity);
    CopyMem (HobTl, PreApTl, PreApTl->UsedSize);
    HobTl->TotalSize = TlCapacity;
    XferListUpdateChecksum (HobTl);
  } else {
    SfiRet = XferListInit (HobTl, TlCapacity);
    if (SFI_IS_ERROR (SfiRet)) {
      DEBUG ((DEBUG_ERROR, "[openSFI-PEI] XferListInit failed: 0x%lx\n", (UINT64)SfiRet));
      return EFI_DEVICE_ERROR;
    }
  }

  AppendTelemetryEntry (
    HobTl,
    SFI_INIT_STAGE_LIB_INIT,
    0U,
    SFI_SUCCESS,
    ElapsedUs,
    OutEnv.Flags
    );

  OutEnv.TransferListAddr = (UINT64)(UINTN)HobTl;
  OutEnv.TransferListSize = TlCapacity;

  for (StageIdx = 0U; StageIdx < Manifest->StageCount; StageIdx++) {
    CONST SFI_STAGE_ENTRY  *Stage;

    Stage = &Manifest->Stages[StageIdx];
    if (Stage->StageID == SFI_INIT_STAGE_LIB_INIT ||
        !IsPeiExecutableStage (Stage->StageID)) {
      continue;
    }

    if (HavePreApTl && ((Stage->Flags & SFI_STAGE_FLAG_PRE_COMPLETED) != 0U)) {
      DEBUG ((
        DEBUG_INFO,
        "[openSFI-PEI] Stage %u (%a): PRE-COMPLETED in PEP/TF-A (skipped)\n",
        Stage->StageID,
        (Stage->StageName != NULL) ? Stage->StageName : ""
        ));
      continue;
    }

    Iter = 0U;
    do {
      InEnv.Iteration = Iter;
      StartTicks      = GetPerformanceCounter ();
      SfiRet          = InitializeSilicon (&InEnv, &OutEnv, Stage->StageID);
      ElapsedUs       = MeasureElapsedUs (StartTicks);

      AppendTelemetryEntry (
        HobTl,
        Stage->StageID,
        Iter,
        SfiRet,
        ElapsedUs,
        OutEnv.Flags
        );

      DEBUG ((
        DEBUG_INFO,
        "[openSFI-PEI] Stage %u (%a) iter=%u: status=0x%lx, elapsed=%lu us, TL=%u/%u B\n",
        Stage->StageID,
        (Stage->StageName != NULL) ? Stage->StageName : "",
        Iter,
        (UINT64)SfiRet,
        ElapsedUs,
        HobTl->UsedSize,
        HobTl->TotalSize
        ));

      if (SfiRet == SFI_STATUS_RESET_REQUIRED) {
        DEBUG ((
          DEBUG_WARN,
          "[openSFI-PEI] Stage %u requested warm reset (SFI_STATUS_RESET_REQUIRED); issuing platform reset\n",
          Stage->StageID
          ));
#if defined (MDE_CPU_X64) || defined (MDE_CPU_IA32)
        IoWrite8 (0xCF9, 0x06);
#endif
        PeiServicesResetSystem2 (EfiResetWarm, EFI_SUCCESS, 0, NULL);
        CpuDeadLoop ();
      }

      if (SfiRet == SFI_STATUS_RECONFIG_REQUIRED) {
        Iter++;
        continue;
      }
      break;
    } while (Iter < OPENSFI_MAX_RECONFIG_ITERATIONS);

    if (SFI_IS_ERROR (SfiRet) && ((Stage->Flags & SFI_STAGE_FLAG_OPTIONAL) == 0U)) {
      DEBUG ((
        DEBUG_ERROR,
        "[openSFI-PEI] Mandatory stage %u failed with status 0x%lx\n",
        Stage->StageID,
        (UINT64)SfiRet
        ));
      break;
    }
  }

  Status = PeiServicesInstallPpi (&mOpenSfiPpiDescriptor);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[openSFI-PEI] Failed to install gOpenSfiPpiGuid: %r\n", Status));
    return Status;
  }

  DEBUG ((
    DEBUG_INFO,
    "[openSFI-PEI] Completed PEI handoff: TL HOB @ 0x%p (used=%u/%u B, csum=0x%02x)\n",
    HobTl,
    HobTl->UsedSize,
    HobTl->TotalSize,
    HobTl->Checksum
    ));
  return EFI_SUCCESS;
}
