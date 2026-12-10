/** @file
 *  openSFI Silicon-Agnostic Host Firmware DXE Driver.
 *
 *  Identical host firmware driver across x86_64 and AARCH64 platforms:
 *    - Zero silicon vendor headers, zero board-specific hardcodes
 *    - Drives OpenSfiValLib via GetSiliconStageManifest(), InitializeSilicon(),
 *      and ExecutePostSiliconInitOp()
 *    - Supports both Host-Orchestrated (PEI Transfer List HOB) and
 *      Co-Processor/Pre-AP (LIB_INIT pre-populated Transfer List) profiles
 *    - Actively publishes SMBIOS Type 9 slots and Dynamic ACPI SSDTs
 *      ('SFIPCIE ' and 'SFIPERIP') from the verified 0x4A0FB10B Transfer List
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <PiDxe.h>
#include <IndustryStandard/Acpi10.h>
#include <IndustryStandard/Pci22.h>
#include <IndustryStandard/SmBios.h>
#include <Guid/EventGroup.h>
#include <Protocol/AcpiSystemDescriptionTable.h>
#include <Protocol/AcpiTable.h>
#include <Protocol/MpService.h>
#include <Protocol/PciEnumerationComplete.h>
#include <Protocol/PciRootBridgeIo.h>
#include <Protocol/Smbios.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/PrintLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/UefiLib.h>

#include <opensfi/OpenSfi.h>
#include <opensfi/OpenSfiCrypto.h>
#include <opensfi/OpenSfiDemoPubKey.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>

#define OPENSFI_HOST_TL_SIZE      (64U * 1024U)
#define OPENSFI_PEI_TL_HOB_MAX    4096U
#define OPENSFI_MAX_POLICY_PORTS  32U
#define OPENSFI_MAX_RP_PER_SEG    64U
#define PCI_CAP_ID_EXP            0x10U
#define PCI_EXT_CAP_ID_DVSEC      0x0023U
#define CXL_DVSEC_VENDOR_ID       0x1E98U

STATIC BOOLEAN                        mHostMerged          = FALSE;
STATIC BOOLEAN                        mSmbiosLateLogged    = FALSE;
STATIC BOOLEAN                        mAcpiPublished       = FALSE;
STATIC BOOLEAN                        mValPostPciRan       = FALSE;
STATIC BOOLEAN                        mReadyToBootRan      = FALSE;
STATIC VOID                           *mPciEnumValReg      = NULL;
STATIC VOID                           *mPciEnumReg         = NULL;
STATIC XFERLIST_HEADER                *mSavedTl            = NULL;
STATIC XFERLIST_UPCI_PROVENANCE_DESC  mSavedProv;
STATIC BOOLEAN                        mHasSavedProv        = FALSE;
STATIC XFERLIST_PCIE_ROOT_PORT_DESC   mSavedPolicyPorts[OPENSFI_MAX_POLICY_PORTS];
STATIC UINT32                         mSavedPolicyCount    = 0U;
STATIC XFERLIST_PCIE_ROOT_PORT_DESC   mSavedLivePorts[OPENSFI_MAX_POLICY_PORTS];
STATIC UINT32                         mSavedLiveCount      = 0U;

/* Pre-signed Ed25519 UPCI self-test probe (zero board/silicon data) */
STATIC CONST UINT8  mSignedUpciProbe[172] = {
  0x55U, 0x43U, 0x50U, 0x53U, 0x00U, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U,
  0x01U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x54U, 0x00U, 0x00U, 0x00U,
  0x69U, 0xfcU, 0x7eU, 0xfcU, 0x32U, 0xffU, 0x0cU, 0x75U, 0xf5U, 0x94U, 0xccU, 0xc3U,
  0x38U, 0x8eU, 0x0fU, 0x3aU, 0x7bU, 0xc8U, 0xeaU, 0xdeU, 0x87U, 0x5bU, 0x57U, 0x02U,
  0xfdU, 0xa4U, 0x15U, 0x38U, 0xcbU, 0x00U, 0x4bU, 0xb8U, 0xd1U, 0xe7U, 0x5eU, 0x8eU,
  0xb8U, 0x9cU, 0xa3U, 0xbcU, 0x99U, 0x72U, 0xe9U, 0x27U, 0x6aU, 0xbeU, 0x00U, 0x31U,
  0xd5U, 0x09U, 0xd9U, 0xd3U, 0x5bU, 0x6cU, 0x1bU, 0x76U, 0x63U, 0xb3U, 0x3aU, 0x44U,
  0x0eU, 0x6fU, 0x9bU, 0x01U, 0x49U, 0x43U, 0x50U, 0x55U, 0x00U, 0x00U, 0x02U, 0x00U,
  0x54U, 0x00U, 0x00U, 0x00U, 0x2fU, 0x41U, 0x8bU, 0x6bU, 0x00U, 0x00U, 0x00U, 0x00U,
  0x01U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x34U, 0x00U, 0x00U, 0x00U,
  0x01U, 0x00U, 0x01U, 0x00U, 0x6fU, 0x70U, 0x65U, 0x6eU, 0x73U, 0x66U, 0x69U, 0x2dU,
  0x73U, 0x74U, 0x61U, 0x67U, 0x65U, 0x30U, 0x2dU, 0x70U, 0x72U, 0x6fU, 0x62U, 0x65U,
  0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
  0x73U, 0x65U, 0x72U, 0x76U, 0x65U, 0x72U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
  0x00U, 0x00U, 0x00U, 0x00U
};

STATIC
UINT64
MeasureElapsedUs (
  IN UINT64  StartTicks
  )
{
  UINT64  EndTicks;
  UINT64  DeltaTicks;

  EndTicks   = GetPerformanceCounter ();
  DeltaTicks = (EndTicks >= StartTicks) ? (EndTicks - StartTicks) : (StartTicks - EndTicks);
  return GetTimeInNanoSecond (DeltaTicks) / 1000ULL;
}

STATIC
CONST CHAR8 *
PolicySourceStr (
  IN UINT32  Src
  )
{
  switch (Src) {
    case XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE:
      return "DYNAMIC_WIRE";
    case XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK:
      return "DEGRADED_FALLBACK";
    case XFERLIST_UPCI_SOURCE_STATIC_FALLBACK:
      return "STATIC_FALLBACK";
    default:
      return "NONE";
  }
}

STATIC
EFI_STATUS
ReadPciCfg32 (
  IN  EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL  *RbIo,
  IN  UINT8                            Bus,
  IN  UINT8                            Dev,
  IN  UINT8                            Func,
  IN  UINT32                           Reg,
  OUT UINT32                           *ValOut
  )
{
  UINT64  Addr;

  if (Reg < 0x100U) {
    Addr = ((UINT64)Bus << 24) | ((UINT64)Dev << 16) | ((UINT64)Func << 8) | (UINT64)Reg;
  } else {
    Addr = ((UINT64)Reg << 32) | ((UINT64)Bus << 24) | ((UINT64)Dev << 16) | ((UINT64)Func << 8);
  }

  *ValOut = 0xFFFFFFFFU;
  return RbIo->Pci.Read (RbIo, EfiPciWidthUint32, Addr, 1, ValOut);
}

STATIC
BOOLEAN
DetectCxlDvsec (
  IN EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL  *RbIo,
  IN UINT8                            Bus,
  IN UINT8                            Dev,
  IN UINT8                            Func
  )
{
  UINT32  Offset;
  UINT32  Steps;
  UINT32  Hdr;
  UINT32  Dvsec1;

  Offset = 0x100U;
  for (Steps = 0U; Steps < 32U && Offset >= 0x100U && Offset < 0xFFCU; Steps++) {
    if (EFI_ERROR (ReadPciCfg32 (RbIo, Bus, Dev, Func, Offset, &Hdr))) {
      break;
    }
    if (Hdr == 0U || Hdr == 0xFFFFFFFFU) {
      break;
    }
    if ((Hdr & 0xFFFFU) == PCI_EXT_CAP_ID_DVSEC) {
      if (!EFI_ERROR (ReadPciCfg32 (RbIo, Bus, Dev, Func, Offset + 4U, &Dvsec1))) {
        if ((Dvsec1 & 0xFFFFU) == CXL_DVSEC_VENDOR_ID) {
          return TRUE;
        }
      }
    }
    Offset = (Hdr >> 20) & 0xFFCU;
  }

  return FALSE;
}

STATIC
BOOLEAN
MatchLivePort (
  IN CONST XFERLIST_PCIE_ROOT_PORT_DESC  *PolicyPort,
  IN CONST XFERLIST_PCIE_ROOT_PORT_DESC  *LivePorts,
  IN UINT32                              LiveCount,
  OUT UINT32                             *MatchedIdxOut
  )
{
  UINT32  Idx;

  /* 1. Exact Segment:Bus:Device:Function match */
  for (Idx = 0U; Idx < LiveCount; Idx++) {
    if (LivePorts[Idx].Segment  == PolicyPort->Segment &&
        LivePorts[Idx].Bus      == PolicyPort->Bus &&
        LivePorts[Idx].Device   == PolicyPort->Device &&
        LivePorts[Idx].Function == PolicyPort->Function) {
      *MatchedIdxOut = Idx;
      return TRUE;
    }
  }

  /* 2. Physical slot number match (when dynamically renumbered buses differ) */
  for (Idx = 0U; Idx < LiveCount; Idx++) {
    if (LivePorts[Idx].PhysicalSlotNumber == PolicyPort->PhysicalSlotNumber &&
        (PolicyPort->PhysicalSlotNumber != 0U ||
         (LivePorts[Idx].Device == PolicyPort->Device &&
          LivePorts[Idx].Bus == PolicyPort->Bus))) {
      *MatchedIdxOut = Idx;
      return TRUE;
    }
  }

  return FALSE;
}

STATIC
VOID
AuditSmbiosSummary (
  IN CONST CHAR8  *PhaseLabel
  )
{
  EFI_STATUS               Status;
  EFI_SMBIOS_PROTOCOL      *Smbios;
  EFI_SMBIOS_HANDLE        Handle;
  EFI_SMBIOS_TYPE          Type;
  EFI_SMBIOS_TABLE_HEADER  *Record;
  UINT32                   T9Total;
  UINT32                   T9InUse;
  UINT32                   T17Pop;
  UINT64                   T17Mb;
  UINT16                   MaxSpeedMtps;

  T9Total      = 0U;
  T9InUse      = 0U;
  T17Pop       = 0U;
  T17Mb        = 0ULL;
  MaxSpeedMtps = 0U;

  Status = gBS->LocateProtocol (&gEfiSmbiosProtocolGuid, NULL, (VOID **)&Smbios);
  if (!EFI_ERROR (Status) && Smbios != NULL) {
    Handle = SMBIOS_HANDLE_PI_RESERVED;
    Type   = EFI_SMBIOS_TYPE_SYSTEM_SLOTS;
    while (!EFI_ERROR (Smbios->GetNext (Smbios, &Handle, &Type, &Record, NULL))) {
      SMBIOS_TABLE_TYPE9  *T9;

      T9 = (SMBIOS_TABLE_TYPE9 *)Record;
      T9Total++;
      if (T9->CurrentUsage == SlotUsageInUse) {
        T9InUse++;
      }
    }

    Handle = SMBIOS_HANDLE_PI_RESERVED;
    Type   = EFI_SMBIOS_TYPE_MEMORY_DEVICE;
    while (!EFI_ERROR (Smbios->GetNext (Smbios, &Handle, &Type, &Record, NULL))) {
      SMBIOS_TABLE_TYPE17  *T17;
      UINT64               SizeMb;

      T17    = (SMBIOS_TABLE_TYPE17 *)Record;
      SizeMb = 0ULL;
      if (T17->Size == 0x7FFFU) {
        SizeMb = (UINT64)(T17->ExtendedSize & 0x7FFFFFFFU);
      } else if (T17->Size != 0U && T17->Size != 0xFFFFU) {
        if ((T17->Size & 0x8000U) != 0U) {
          SizeMb = ((UINT64)(T17->Size & 0x7FFFU)) / 1024ULL;
        } else {
          SizeMb = (UINT64)(T17->Size & 0x7FFFU);
        }
      }
      if (SizeMb > 0ULL) {
        T17Pop++;
        T17Mb += SizeMb;
        if (T17->ConfiguredMemoryClockSpeed > MaxSpeedMtps &&
            T17->ConfiguredMemoryClockSpeed != 0xFFFFU) {
          MaxSpeedMtps = T17->ConfiguredMemoryClockSpeed;
        }
      }
    }
  }

  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] SMBIOS(%a): Type9=%u (in_use=%u) Type17_populated=%u total_gib=%lu speed_mtps=%u\n",
    PhaseLabel,
    T9Total,
    T9InUse,
    T17Pop,
    (UINT64)(T17Mb / 1024ULL),
    MaxSpeedMtps
    ));
}

STATIC
BOOLEAN
ExtractPolicyFromTransferList (
  IN  CONST XFERLIST_HEADER         *SrcTl,
  IN  UINT32                        MaxBytes,
  OUT XFERLIST_UPCI_PROVENANCE_DESC *ProvOut,
  OUT XFERLIST_PCIE_ROOT_PORT_DESC  *PortsOut,
  OUT UINT32                        *PortCountOut
  )
{
  XFERLIST_ITERATOR  Iter;
  UINT32             TagId;
  CONST VOID         *Payload;
  UINT32             PayloadSize;
  BOOLEAN            FoundProv;
  UINT32             Count;

  ZeroMem (ProvOut, sizeof (*ProvOut));
  *PortCountOut = 0U;

  if (SrcTl == NULL || SrcTl->Signature != XFERLIST_SIGNATURE) {
    return FALSE;
  }
  if (XferListValidate (SrcTl, MaxBytes) != SFI_SUCCESS) {
    return FALSE;
  }

  FoundProv = FALSE;
  Count     = 0U;
  if (XferListIterInit (SrcTl, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      if (TagId == XFERLIST_TAG_UPCI_PROVENANCE &&
          PayloadSize >= sizeof (XFERLIST_UPCI_PROVENANCE_DESC)) {
        CopyMem (ProvOut, Payload, sizeof (*ProvOut));
        FoundProv = TRUE;
      } else if (TagId == XFERLIST_TAG_PCIE_TOPOLOGY &&
                 PayloadSize >= sizeof (XFERLIST_PCIE_TOPOLOGY_HEADER)) {
        CONST XFERLIST_PCIE_TOPOLOGY_HEADER  *Hdr;
        CONST XFERLIST_PCIE_ROOT_PORT_DESC   *Ports;
        UINT32                               Idx;

        Hdr   = (CONST XFERLIST_PCIE_TOPOLOGY_HEADER *)Payload;
        Ports = (CONST XFERLIST_PCIE_ROOT_PORT_DESC *)(Hdr + 1);
        for (Idx = 0U; Idx < Hdr->PortCount && Count < OPENSFI_MAX_POLICY_PORTS; Idx++) {
          if (sizeof (*Hdr) + (Idx + 1U) * sizeof (*Ports) > PayloadSize) {
            break;
          }
          CopyMem (&PortsOut[Count], &Ports[Idx], sizeof (*Ports));
          Count++;
        }
      }
    }
  }

  *PortCountOut = Count;
  return FoundProv;
}

STATIC
UINT32
SynthesizeActiveSmbiosType9 (
  IN CONST XFERLIST_PCIE_ROOT_PORT_DESC  *PolicyPorts,
  IN UINT32                              PolicyPortCount,
  IN CONST XFERLIST_PCIE_ROOT_PORT_DESC  *LivePorts,
  IN UINT32                              LivePortCount
  )
{
  EFI_STATUS               Status;
  EFI_SMBIOS_PROTOCOL      *Smbios;
  EFI_SMBIOS_HANDLE        Handle;
  EFI_SMBIOS_TYPE          Type;
  EFI_SMBIOS_TABLE_HEADER  *Record;
  UINT32                   Idx;
  UINT32                   MatchedIdx;
  UINT32                   Added;
  UINT8                    Buf[128];
  UINT32                   RecLen;

  if (PolicyPortCount == 0U) {
    return 0U;
  }

  Status = gBS->LocateProtocol (&gEfiSmbiosProtocolGuid, NULL, (VOID **)&Smbios);
  if (EFI_ERROR (Status) || Smbios == NULL) {
    return 0U;
  }

  do {
    Handle = SMBIOS_HANDLE_PI_RESERVED;
    Type   = EFI_SMBIOS_TYPE_SYSTEM_SLOTS;
    Status = Smbios->GetNext (Smbios, &Handle, &Type, &Record, NULL);
    if (!EFI_ERROR (Status)) {
      Smbios->Remove (Smbios, Handle);
    }
  } while (!EFI_ERROR (Status) && Handle != SMBIOS_HANDLE_PI_RESERVED);

  Added = 0U;
  for (Idx = 0U; Idx < PolicyPortCount; Idx++) {
    XFERLIST_PCIE_ROOT_PORT_DESC  Merged;
    BOOLEAN                       InUse;

    CopyMem (&Merged, &PolicyPorts[Idx], sizeof (Merged));
    InUse      = FALSE;
    MatchedIdx = 0U;
    if (MatchLivePort (&Merged, LivePorts, LivePortCount, &MatchedIdx)) {
      Merged.Segment          = LivePorts[MatchedIdx].Segment;
      Merged.Bus              = LivePorts[MatchedIdx].Bus;
      Merged.Device           = LivePorts[MatchedIdx].Device;
      Merged.Function         = LivePorts[MatchedIdx].Function;
      Merged.CurrentSpeedGen  = LivePorts[MatchedIdx].CurrentSpeedGen;
      Merged.CurrentLinkWidth = LivePorts[MatchedIdx].CurrentLinkWidth;
      InUse                   = (LivePorts[MatchedIdx].CurrentLinkWidth > 0U);
    }

    RecLen = 0U;
    if (OpenSfiBuildSmbiosType9FromPort (
          &Merged,
          SMBIOS_HANDLE_PI_RESERVED,
          Buf,
          sizeof (Buf),
          &RecLen
          ) != SFI_SUCCESS) {
      continue;
    }

    Buf[7] = InUse ? SlotUsageInUse : SlotUsageAvailable;
    Handle = SMBIOS_HANDLE_PI_RESERVED;
    Status = Smbios->Add (Smbios, NULL, &Handle, (EFI_SMBIOS_TABLE_HEADER *)Buf);
    DEBUG ((
      DEBUG_ERROR,
      "[openSFI-HostFW] ACTIVE_TYPE9[%02u] desig=%a slot=%u bdf=%04x:%02x:%02x.%u max=Gen%u/x%u usage=%a status=%r\n",
      Idx,
      Merged.SlotDesignation,
      (UINT32)Merged.PhysicalSlotNumber,
      (UINT32)Merged.Segment,
      (UINT32)Merged.Bus,
      (UINT32)Merged.Device,
      (UINT32)Merged.Function,
      (UINT32)Merged.MaxSpeedGen,
      (UINT32)Merged.MaxLinkWidth,
      InUse ? "InUse" : "Available",
      Status
      ));
    if (!EFI_ERROR (Status)) {
      Added++;
    }
  }

  return Added;
}

STATIC
BOOLEAN
AmlContainsNameSeg (
  IN CONST UINT8  *Buf,
  IN UINT32       Len,
  IN CONST CHAR8  NameSeg[4]
  )
{
  UINT32  Idx;

  if (Buf == NULL || Len < 4U) {
    return FALSE;
  }
  for (Idx = 0U; Idx + 4U <= Len; Idx++) {
    if (Buf[Idx]     == (UINT8)NameSeg[0] &&
        Buf[Idx + 1] == (UINT8)NameSeg[1] &&
        Buf[Idx + 2] == (UINT8)NameSeg[2] &&
        Buf[Idx + 3] == (UINT8)NameSeg[3]) {
      return TRUE;
    }
  }
  return FALSE;
}

STATIC
VOID
PublishDynamicAcpi (
  IN CONST CHAR8  *PhaseLabel
  )
{
  EFI_STATUS                  Status;
  EFI_ACPI_TABLE_PROTOCOL     *AcpiTable;
  EFI_ACPI_SDT_PROTOCOL       *AcpiSdt;
  CONST UINT8                 *DsdtBuf;
  UINT32                      DsdtLen;
  UINT32                      LiveMcfgLen;
  UINT32                      LiveSratLen;
  UINT32                      LiveCedtLen;
  UINT8                       *SratBuf;
  UINT32                      SratLen;
  SFIStatus                   SratSt;
  OPENSFI_ACPI_SLOT_ENTRY     Slots[OPENSFI_MAX_POLICY_PORTS];
  UINT32                      SlotCount;
  UINT32                      Idx;
  UINT32                      MatchedIdx;
  UINT8                       *SsdtBuf;
  UINT32                      SsdtLen;
  SFIStatus                   SsdtSt;
  UINTN                       TableKey;
  UINT8                       ScopeStyle;

  if (mAcpiPublished || mSavedTl == NULL) {
    return;
  }

  Status = gBS->LocateProtocol (&gEfiAcpiTableProtocolGuid, NULL, (VOID **)&AcpiTable);
  if (EFI_ERROR (Status) || AcpiTable == NULL) {
    return;
  }
  mAcpiPublished = TRUE;

  /* 1. Audit live installed ACPI tables via SDT protocol */
  DsdtBuf     = NULL;
  DsdtLen     = 0U;
  LiveMcfgLen = 0U;
  LiveSratLen = 0U;
  LiveCedtLen = 0U;
  Status      = gBS->LocateProtocol (&gEfiAcpiSdtProtocolGuid, NULL, (VOID **)&AcpiSdt);
  if (!EFI_ERROR (Status) && AcpiSdt != NULL) {
    UINTN                   TblIdx;
    EFI_ACPI_SDT_HEADER     *Tbl;
    EFI_ACPI_TABLE_VERSION  Ver;
    UINTN                   Key;

    for (TblIdx = 0U; TblIdx < 64U; TblIdx++) {
      Tbl = NULL;
      if (EFI_ERROR (AcpiSdt->GetAcpiTable (TblIdx, &Tbl, &Ver, &Key)) || Tbl == NULL) {
        break;
      }
      if (Tbl->Signature == 0x54445344U) {
        DsdtBuf = (CONST UINT8 *)Tbl;
        DsdtLen = Tbl->Length;
      } else if (Tbl->Signature == 0x4746434DU) {
        LiveMcfgLen = Tbl->Length;
      } else if (Tbl->Signature == 0x54415253U) {
        LiveSratLen = Tbl->Length;
      } else if (Tbl->Signature == 0x54444543U) {
        LiveCedtLen = Tbl->Length;
      }
    }
  }

  /* 2. Synthesize & verify ACPI 6.4 SRAT from Transfer List */
  SratLen = 0U;
  SratSt  = SFI_STATUS_NOT_FOUND;
  SratBuf = (UINT8 *)AllocateZeroPool (16384U);
  if (SratBuf != NULL) {
    SratSt = OpenSfiBuildAcpiSratFromTl (mSavedTl, SratBuf, 16384U, &SratLen);
    FreePool (SratBuf);
  }
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] DYNAMIC_ACPI_AUDIT(%a): tl_srat=%a(%u B) live_srat=%u B live_mcfg=%u B live_cedt=%u B live_dsdt=%u B\n",
    PhaseLabel,
    (SratSt == SFI_SUCCESS) ? "PASS" : "SKIP",
    SratLen,
    LiveSratLen,
    LiveMcfgLen,
    LiveCedtLen,
    DsdtLen
    ));

  SsdtBuf = (UINT8 *)AllocateZeroPool (8192U);
  if (SsdtBuf == NULL) {
    return;
  }

  /* 3. Synthesize & install dynamic 'SFIPCIE ' SSDT when enabled */
  if (FixedPcdGetBool (PcdOpenSfiAcpiInstallPcieSsdt)) {
    ScopeStyle = FixedPcdGet8 (PcdOpenSfiAcpiScopeStyle);
    ZeroMem (Slots, sizeof (Slots));
    SlotCount = 0U;

    if (ScopeStyle == 1U) {
      /* Mode 1: \_SB.PC0<rb>.RP<dev><fn>, verified against live DSDT */
      STATIC CONST CHAR8  Hex[17] = "0123456789ABCDEF";

      for (Idx = 0U; Idx < mSavedLiveCount && SlotCount < OPENSFI_MAX_POLICY_PORTS; Idx++) {
        XFERLIST_PCIE_ROOT_PORT_DESC  Merged;
        UINT32                        RbIdx;
        UINT32                        PIdx;
        CHAR8                         RpSeg[5];

        CopyMem (&Merged, &mSavedLivePorts[Idx], sizeof (Merged));
        if (Merged.PhysicalSlotNumber == 0U || Merged.Device >= 16U || Merged.Function >= 8U) {
          continue;
        }
        RbIdx = (UINT32)Merged.Segment * 3U + ((UINT32)Merged.Bus >> 6);
        if (RbIdx > 5U) {
          continue;
        }

        RpSeg[0] = 'R';
        RpSeg[1] = 'P';
        RpSeg[2] = Hex[Merged.Device & 0x0FU];
        RpSeg[3] = Hex[Merged.Function & 0x0FU];
        RpSeg[4] = '\0';

        if (DsdtBuf != NULL && !AmlContainsNameSeg (DsdtBuf, DsdtLen, RpSeg)) {
          continue;
        }

        for (PIdx = 0U; PIdx < mSavedPolicyCount; PIdx++) {
          if (mSavedPolicyPorts[PIdx].PhysicalSlotNumber != 0U &&
              mSavedPolicyPorts[PIdx].PhysicalSlotNumber == Merged.PhysicalSlotNumber) {
            AsciiStrCpyS (
              Merged.SlotDesignation,
              sizeof (Merged.SlotDesignation),
              mSavedPolicyPorts[PIdx].SlotDesignation
              );
            Merged.MaxSpeedGen  = mSavedPolicyPorts[PIdx].MaxSpeedGen;
            Merged.MaxLinkWidth = mSavedPolicyPorts[PIdx].MaxLinkWidth;
            break;
          }
        }

        CopyMem (&Slots[SlotCount].Port, &Merged, sizeof (Merged));
        AsciiSPrint (
          Slots[SlotCount].ScopePath,
          sizeof (Slots[SlotCount].ScopePath),
          "\\_SB.PC0%u.%a",
          RbIdx,
          RpSeg
          );
        SlotCount++;
      }
    } else if (ScopeStyle == 2U) {
      /* Mode 1: \_SB.PC<sock><stack>.BRP<A..H> */
      for (Idx = 0U; Idx < mSavedPolicyCount && SlotCount < OPENSFI_MAX_POLICY_PORTS; Idx++) {
        XFERLIST_PCIE_ROOT_PORT_DESC  Merged;
        UINT32                        SlotNum;
        UINT32                        Sock;
        UINT32                        Stack;
        UINT8                         Dev;
        CHAR8                         BrpChar;

        CopyMem (&Merged, &mSavedPolicyPorts[Idx], sizeof (Merged));
        MatchedIdx = 0U;
        if (MatchLivePort (&Merged, mSavedLivePorts, mSavedLiveCount, &MatchedIdx)) {
          Merged.Segment          = mSavedLivePorts[MatchedIdx].Segment;
          Merged.Bus              = mSavedLivePorts[MatchedIdx].Bus;
          Merged.Device           = mSavedLivePorts[MatchedIdx].Device;
          Merged.Function         = mSavedLivePorts[MatchedIdx].Function;
          Merged.CurrentSpeedGen  = mSavedLivePorts[MatchedIdx].CurrentSpeedGen;
          Merged.CurrentLinkWidth = mSavedLivePorts[MatchedIdx].CurrentLinkWidth;
          if ((mSavedLivePorts[MatchedIdx].Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) {
            Merged.Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
          }
        }

        SlotNum = (UINT32)Merged.PhysicalSlotNumber;
        Sock    = SlotNum / 32U;
        Stack   = ((SlotNum % 32U) / 8U) + 1U;
        Dev     = Merged.Device;
        if (Sock > 1U || Stack < 1U || Stack > 6U || Dev < 1U || Dev > 8U) {
          continue;
        }
        BrpChar = (CHAR8)('A' + (Dev - 1U));

        CopyMem (&Slots[SlotCount].Port, &Merged, sizeof (Merged));
        AsciiSPrint (
          Slots[SlotCount].ScopePath,
          sizeof (Slots[SlotCount].ScopePath),
          "\\_SB.PC%u%u.BRP%c",
          Sock,
          Stack,
          BrpChar
          );
        SlotCount++;
      }
    } else if (ScopeStyle == 3U) {
      /* Mode 1: multi-segment \_SB.PCI<c>.RP00 / \_SB.PC<sock><c>.RP00 */
      for (Idx = 0U; Idx < mSavedPolicyCount && SlotCount < OPENSFI_MAX_POLICY_PORTS; Idx++) {
        XFERLIST_PCIE_ROOT_PORT_DESC  Merged;
        UINT32                        Seg;
        UINT32                        Sock;
        UINT32                        Ctrl;
        UINT32                        LIdx;
        BOOLEAN                       SegLive;

        CopyMem (&Merged, &mSavedPolicyPorts[Idx], sizeof (Merged));
        SegLive = FALSE;
        for (LIdx = 0U; LIdx < mSavedLiveCount; LIdx++) {
          if (mSavedLivePorts[LIdx].Segment == Merged.Segment &&
              mSavedLivePorts[LIdx].Bus == Merged.Bus &&
              mSavedLivePorts[LIdx].Device == Merged.Device &&
              mSavedLivePorts[LIdx].Function == Merged.Function) {
            Merged.CurrentSpeedGen  = mSavedLivePorts[LIdx].CurrentSpeedGen;
            Merged.CurrentLinkWidth = mSavedLivePorts[LIdx].CurrentLinkWidth;
            if ((mSavedLivePorts[LIdx].Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) {
              Merged.Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
            }
            SegLive = TRUE;
            break;
          }
        }
        if (!SegLive) {
          continue;
        }

        Seg  = (UINT32)Merged.Segment;
        Sock = (Seg >> 4) & 0x0FU;
        Ctrl = Seg & 0x0FU;
        CopyMem (&Slots[SlotCount].Port, &Merged, sizeof (Merged));
        if (Sock == 0U) {
          AsciiSPrint (
            Slots[SlotCount].ScopePath,
            sizeof (Slots[SlotCount].ScopePath),
            "\\_SB.PCI%X.RP00",
            Ctrl
            );
        } else {
          AsciiSPrint (
            Slots[SlotCount].ScopePath,
            sizeof (Slots[SlotCount].ScopePath),
            "\\_SB.PC%X%X.RP00",
            Sock,
            Ctrl
            );
        }
        SlotCount++;
      }
    } else if (ScopeStyle == 4U) {
      /* Mode 4: direct multi-root-bridge \_SB.PCI<idx> (Arm SgiPkg / RD-V3) */
      for (Idx = 0U; Idx < mSavedPolicyCount && SlotCount < OPENSFI_MAX_POLICY_PORTS; Idx++) {
        XFERLIST_PCIE_ROOT_PORT_DESC  Merged;

        CopyMem (&Merged, &mSavedPolicyPorts[Idx], sizeof (Merged));
        MatchedIdx = 0U;
        if (MatchLivePort (&Merged, mSavedLivePorts, mSavedLiveCount, &MatchedIdx)) {
          Merged.CurrentSpeedGen  = mSavedLivePorts[MatchedIdx].CurrentSpeedGen;
          Merged.CurrentLinkWidth = mSavedLivePorts[MatchedIdx].CurrentLinkWidth;
          if ((mSavedLivePorts[MatchedIdx].Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) {
            Merged.Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
          }
        }
        CopyMem (&Slots[SlotCount].Port, &Merged, sizeof (Merged));
        AsciiSPrint (
          Slots[SlotCount].ScopePath,
          sizeof (Slots[SlotCount].ScopePath),
          "\\_SB.PCI%u",
          (UINT32)SlotCount
          );
        SlotCount++;
      }
    } else {
      /* Mode 0: DEFINE_DEVICES under \_SB.PCI0 */
      for (Idx = 0U; Idx < mSavedPolicyCount && SlotCount < OPENSFI_MAX_POLICY_PORTS; Idx++) {
        XFERLIST_PCIE_ROOT_PORT_DESC  Merged;

        CopyMem (&Merged, &mSavedPolicyPorts[Idx], sizeof (Merged));
        MatchedIdx = 0U;
        if (MatchLivePort (&Merged, mSavedLivePorts, mSavedLiveCount, &MatchedIdx)) {
          Merged.CurrentSpeedGen  = mSavedLivePorts[MatchedIdx].CurrentSpeedGen;
          Merged.CurrentLinkWidth = mSavedLivePorts[MatchedIdx].CurrentLinkWidth;
          if ((mSavedLivePorts[MatchedIdx].Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) {
            Merged.Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
          }
        }
        CopyMem (&Slots[SlotCount].Port, &Merged, sizeof (Merged));
        SlotCount++;
      }
    }

    SsdtLen = 0U;
    SsdtSt  = OpenSfiBuildAcpiPcieSlotsSsdt (
                (ScopeStyle == 0U) ? "\\_SB.PCI0" : NULL,
                Slots,
                SlotCount,
                mHasSavedProv ? &mSavedProv : NULL,
                (ScopeStyle == 0U) ? OPENSFI_ACPI_SSDT_DEFINE_DEVICES : OPENSFI_ACPI_SSDT_EXTEND_EXISTING,
                SsdtBuf,
                8192U,
                &SsdtLen
                );
    if (SsdtSt == SFI_SUCCESS && SsdtLen > sizeof (OPENSFI_ACPI_HEADER)) {
      TableKey = 0U;
      Status   = AcpiTable->InstallAcpiTable (AcpiTable, SsdtBuf, SsdtLen, &TableKey);
      DEBUG ((
        DEBUG_ERROR,
        "[openSFI-HostFW] DYNAMIC_ACPI_SSDT(%a): installed 'SFIPCIE ' (%u B, style=%u, slots=%u, board=%a) -> key=0x%lx status=%r\n",
        PhaseLabel,
        SsdtLen,
        (UINT32)ScopeStyle,
        SlotCount,
        mHasSavedProv ? mSavedProv.BoardName : "none",
        (UINT64)TableKey,
        Status
        ));
      for (Idx = 0U; Idx < SlotCount; Idx++) {
        DEBUG ((
          DEBUG_ERROR,
          "[openSFI-HostFW]   %a _DSD(desig=%a slot=%u max=Gen%u/x%u cxl=%u)\n",
          (Slots[Idx].ScopePath[0] != '\0') ? Slots[Idx].ScopePath : "\\_SB.PCI0",
          Slots[Idx].Port.SlotDesignation,
          (UINT32)Slots[Idx].Port.PhysicalSlotNumber,
          (UINT32)Slots[Idx].Port.MaxSpeedGen,
          (UINT32)Slots[Idx].Port.MaxLinkWidth,
          ((Slots[Idx].Port.Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) ? 1U : 0U
          ));
      }
    } else {
      DEBUG ((
        DEBUG_ERROR,
        "[openSFI-HostFW] DYNAMIC_ACPI_SSDT(%a): skipped st=%d slots=%u\n",
        PhaseLabel,
        (INT32)SsdtSt,
        SlotCount
        ));
    }
  }

  /* 4. Synthesize & install dynamic 'SFIPERIP' SSDT (Board Peripherals + GPIO + Tier 1 VEXT) */
  if (FixedPcdGetBool (PcdOpenSfiAcpiInstallPeriphSsdt)) {
    ZeroMem (SsdtBuf, 8192U);
    SsdtLen = 0U;
    SsdtSt  = OpenSfiBuildAcpiBoardPeripheralsSsdt (mSavedTl, SsdtBuf, 8192U, &SsdtLen);
    if (SsdtSt == SFI_SUCCESS && SsdtLen > sizeof (OPENSFI_ACPI_HEADER)) {
      TableKey = 0U;
      Status   = AcpiTable->InstallAcpiTable (AcpiTable, SsdtBuf, SsdtLen, &TableKey);
      DEBUG ((
        DEBUG_ERROR,
        "[openSFI-HostFW] DYNAMIC_ACPI_PERIPH(%a): installed 'SFIPERIP' (%u B) -> key=0x%lx status=%r\n",
        PhaseLabel,
        SsdtLen,
        (UINT64)TableKey,
        Status
        ));
    } else {
      DEBUG ((
        DEBUG_ERROR,
        "[openSFI-HostFW] DYNAMIC_ACPI_PERIPH(%a): skipped st=%d\n",
        PhaseLabel,
        (INT32)SsdtSt
        ));
    }
  }

  FreePool (SsdtBuf);
}

STATIC
VOID
RunHostFwTransferListMerge (
  IN CONST CHAR8  *TriggerName
  )
{
  UINT64                          StartTicks;
  XFERLIST_HEADER                 *Tl;
  SFIStatus                       SfiSt;
  EFI_PEI_HOB_POINTERS            Hob;
  UINT32                          SysMemRegions;
  UINT32                          MmioRegions;
  UINT64                          TotalDramBytes;
  EFI_MP_SERVICES_PROTOCOL        *MpServices;
  UINTN                           NumProcs;
  UINTN                           NumEnabled;
  UINT32                          MaxPkg;
  UINTN                           HandleCount;
  EFI_HANDLE                      *Handles;
  UINT32                          TotalRp;
  UINT32                          ActiveRp;
  UINT32                          Gen5PlusRp;
  UINT32                          CxlRp;
  UINT32                          SegCount;
  UINT64                          CryptoStart;
  UINT64                          CryptoUs;
  UPCI_VERIFY_POLICY              Policy;
  const uint8_t                   *InnerWire;
  size_t                          InnerSize;
  bool                            AuthOk;
  UINT32                          RollbackVer;
  BOOLEAN                         ValidAccept;
  BOOLEAN                         TamperReject;
  BOOLEAN                         RollbackReject;
  UINT8                           TamperedBuf[sizeof (mSignedUpciProbe)];
  XFERLIST_UPCI_PROVENANCE_DESC   Prov;
  XFERLIST_ITERATOR               Iter;
  UINT32                          EntryCount;
  UINT32                          TagId;
  CONST VOID                      *Payload;
  UINT32                          PayloadSize;
  EFI_STATUS                      Status;
  XFERLIST_UPCI_PROVENANCE_DESC   HandoffProv;
  XFERLIST_PCIE_ROOT_PORT_DESC    HandoffPorts[OPENSFI_MAX_POLICY_PORTS];
  UINT32                          HandoffPortCount;
  BOOLEAN                         PolicyHandoffFound;
  BOOLEAN                         HaveProvInTl;
  BOOLEAN                         HaveResInTl;
  BOOLEAN                         HaveCpuInTl;
  XFERLIST_PCIE_ROOT_PORT_DESC    LiveAllPorts[OPENSFI_MAX_POLICY_PORTS];
  UINT32                          LiveAllCount;
  UINT32                          ActiveType9Added;

  if (mHostMerged) {
    return;
  }
  mHostMerged = TRUE;

  StartTicks         = GetPerformanceCounter ();
  HandoffPortCount   = 0U;
  PolicyHandoffFound = FALSE;
  HaveProvInTl       = FALSE;
  HaveResInTl        = FALSE;
  HaveCpuInTl        = FALSE;
  ZeroMem (LiveAllPorts, sizeof (LiveAllPorts));
  LiveAllCount       = 0U;
  ActiveType9Added   = 0U;

  Tl = mSavedTl;
  if (Tl == NULL) {
    Tl = (XFERLIST_HEADER *)AllocateRuntimeZeroPool (OPENSFI_HOST_TL_SIZE);
    if (Tl == NULL) {
      DEBUG ((DEBUG_ERROR, "[openSFI-HostFW] Failed to allocate Transfer List\n"));
      return;
    }
    SfiSt = XferListInit (Tl, OPENSFI_HOST_TL_SIZE);
    if (SFI_IS_ERROR (SfiSt)) {
      return;
    }
    XferListAddBootMode (Tl, (UINT32)GetBootModeHob ());
    XferListAddLog (Tl, 0U, "openSFI Generic HostFW (0 vendor headers)");
    mSavedTl = Tl;
  }

  /* 1. Check whether LIB_INIT (Co-Processor/Pre-AP) already populated TL */
  if (ExtractPolicyFromTransferList (
        Tl,
        OPENSFI_HOST_TL_SIZE,
        &HandoffProv,
        HandoffPorts,
        &HandoffPortCount
        )) {
    PolicyHandoffFound = TRUE;
    HaveProvInTl       = TRUE;
  } else {
    /* Otherwise consume PEI Transfer List GUID HOB (Host-Orchestrated profile) */
    EFI_HOB_GUID_TYPE      *PeiHob;
    CONST XFERLIST_HEADER  *PeiTl;
    XFERLIST_ITERATOR      PeiIter;
    UINT32                 PeiTag;
    CONST VOID             *PeiPay;
    UINT32                 PeiPaySz;

    PeiHob = GetFirstGuidHob (&gOpenSfiTransferListHobGuid);
    if (PeiHob != NULL) {
      PeiTl = (CONST XFERLIST_HEADER *)GET_GUID_HOB_DATA (PeiHob);
      if (ExtractPolicyFromTransferList (
            PeiTl,
            OPENSFI_PEI_TL_HOB_MAX,
            &HandoffProv,
            HandoffPorts,
            &HandoffPortCount
            )) {
        PolicyHandoffFound = TRUE;
      }
      if (PeiTl != NULL &&
          PeiTl->Signature == XFERLIST_SIGNATURE &&
          XferListValidate (PeiTl, OPENSFI_PEI_TL_HOB_MAX) == SFI_SUCCESS &&
          XferListIterInit (PeiTl, &PeiIter) == SFI_SUCCESS) {
        while (XferListIterNext (&PeiIter, &PeiTag, &PeiPay, &PeiPaySz)) {
          if (PeiTag == XFERLIST_TAG_STAGE_TELEMETRY ||
              PeiTag == XFERLIST_TAG_BOARD_PERIPHERAL ||
              PeiTag == XFERLIST_TAG_GPIO_MAP ||
              (PeiTag >= XFERLIST_TAG_VENDOR_MIN && PeiTag <= XFERLIST_TAG_VENDOR_MAX)) {
            XferListAppend (Tl, PeiTag, PeiPay, PeiPaySz);
          }
        }
      }
    }
  }

  HaveResInTl = (XferListFindFirst (Tl, XFERLIST_TAG_RESOURCE_DESCRIPTOR, &Payload, &PayloadSize) == SFI_SUCCESS);
  HaveCpuInTl = (XferListFindFirst (Tl, XFERLIST_TAG_CPU_TOPOLOGY, &Payload, &PayloadSize) == SFI_SUCCESS);

  /* 2. Harvest 0x1003 resources from PI HOBs if not pre-populated */
  SysMemRegions  = 0U;
  MmioRegions    = 0U;
  TotalDramBytes = 0ULL;
  if (!HaveResInTl) {
    for (Hob.Raw = GetFirstHob (EFI_HOB_TYPE_RESOURCE_DESCRIPTOR);
         Hob.Raw != NULL;
         Hob.Raw = GetNextHob (EFI_HOB_TYPE_RESOURCE_DESCRIPTOR, GET_NEXT_HOB (Hob))) {
      EFI_HOB_RESOURCE_DESCRIPTOR  *Res;

      Res = Hob.ResourceDescriptor;
      if (Res->ResourceType == EFI_RESOURCE_SYSTEM_MEMORY) {
        XFERLIST_NUMA_AFFINITY_DESC  NumaDesc;

        XferListAddResource (
          Tl,
          XferResourceSystemMemory,
          Res->PhysicalStart,
          Res->ResourceLength,
          (UINT32)Res->ResourceAttribute
          );
        if (SysMemRegions < 16U) {
          ZeroMem (&NumaDesc, sizeof (NumaDesc));
          NumaDesc.DomainType      = XFERLIST_NUMA_DOMAIN_MEMORY;
          NumaDesc.ProximityDomain = 0U;
          NumaDesc.BaseAddress     = Res->PhysicalStart;
          NumaDesc.Length          = Res->ResourceLength;
          XferListAppend (Tl, XFERLIST_TAG_NUMA_AFFINITY, &NumaDesc, (UINT32)sizeof (NumaDesc));
        }
        SysMemRegions++;
        TotalDramBytes += Res->ResourceLength;
      } else if (Res->ResourceType == EFI_RESOURCE_MEMORY_MAPPED_IO) {
        if (MmioRegions < 32U) {
          XferListAddResource (
            Tl,
            XferResourceMmio,
            Res->PhysicalStart,
            Res->ResourceLength,
            (UINT32)Res->ResourceAttribute
            );
        }
        MmioRegions++;
      } else if (Res->ResourceType == EFI_RESOURCE_MEMORY_RESERVED) {
        if (SysMemRegions + MmioRegions < 64U) {
          XferListAddResource (
            Tl,
            XferResourceReservedMemory,
            Res->PhysicalStart,
            Res->ResourceLength,
            (UINT32)Res->ResourceAttribute
            );
        }
      }
    }
  } else {
    if (XferListIterInit (Tl, &Iter) == SFI_SUCCESS) {
      while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
        if (TagId == XFERLIST_TAG_RESOURCE_DESCRIPTOR &&
            PayloadSize >= sizeof (XFERLIST_RESOURCE_DESCRIPTOR)) {
          CONST XFERLIST_RESOURCE_DESCRIPTOR  *R;

          R = (CONST XFERLIST_RESOURCE_DESCRIPTOR *)Payload;
          if (R->Type == XferResourceSystemMemory) {
            SysMemRegions++;
            TotalDramBytes += R->ResourceLength;
          } else if (R->Type == XferResourceMmio) {
            MmioRegions++;
          }
        }
      }
    }
  }

  /* 3. Harvest 0x1005 CPU topology from MP Services if not pre-populated */
  NumProcs   = 0U;
  NumEnabled = 0U;
  MaxPkg     = 0U;
  if (!HaveCpuInTl) {
    Status = gBS->LocateProtocol (&gEfiMpServiceProtocolGuid, NULL, (VOID **)&MpServices);
    if (!EFI_ERROR (Status) && MpServices != NULL) {
      Status = MpServices->GetNumberOfProcessors (MpServices, &NumProcs, &NumEnabled);
      if (!EFI_ERROR (Status) && NumProcs > 0U) {
        UINT32                        CpuPayloadBytes;
        VOID                          *CpuPayloadPtr;
        XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;
        UINTN                         Idx;

        CpuPayloadBytes = (UINT32)sizeof (CpuHdr) +
                          (UINT32)NumProcs * (UINT32)sizeof (XFERLIST_CPU_CORE_ENTRY);
        CpuPayloadPtr = NULL;
        SfiSt = XferListReserveEntry (
                  Tl,
                  XFERLIST_TAG_CPU_TOPOLOGY,
                  CpuPayloadBytes,
                  &CpuPayloadPtr
                  );
        if (!SFI_IS_ERROR (SfiSt) && CpuPayloadPtr != NULL) {
          UINT8  *EntryOut;

          EntryOut = (UINT8 *)CpuPayloadPtr + sizeof (CpuHdr);
          for (Idx = 0U; Idx < NumProcs; Idx++) {
            EFI_PROCESSOR_INFORMATION  ProcInfo;
            XFERLIST_CPU_CORE_ENTRY    CoreEntry;

            ZeroMem (&ProcInfo, sizeof (ProcInfo));
            ZeroMem (&CoreEntry, sizeof (CoreEntry));
            if (!EFI_ERROR (MpServices->GetProcessorInfo (MpServices, Idx, &ProcInfo))) {
              CoreEntry.HardwareID = ProcInfo.ProcessorId;
              CoreEntry.NumaNodeID = ProcInfo.Location.Package;
              if ((ProcInfo.StatusFlag & PROCESSOR_ENABLED_BIT) != 0U) {
                CoreEntry.Flags |= 0x01U;
              }
              if ((ProcInfo.StatusFlag & PROCESSOR_AS_BSP_BIT) != 0U) {
                CoreEntry.Flags |= 0x02U;
              }
              if (ProcInfo.Location.Package > MaxPkg) {
                MaxPkg = ProcInfo.Location.Package;
              }
            }
            CopyMem (EntryOut + Idx * sizeof (CoreEntry), &CoreEntry, sizeof (CoreEntry));
          }

          ZeroMem (&CpuHdr, sizeof (CpuHdr));
#if defined (MDE_CPU_AARCH64)
          CpuHdr.Arch          = XFERLIST_CPU_ARCH_ARM64;
#else
          CpuHdr.Arch          = XFERLIST_CPU_ARCH_X86_64;
#endif
          CpuHdr.NumCpus         = (UINT32)NumProcs;
          CpuHdr.Sockets         = MaxPkg + 1U;
          CpuHdr.Clusters        = CpuHdr.Sockets;
          CpuHdr.CoresPerCluster = (CpuHdr.Sockets > 0U) ? (CpuHdr.NumCpus / CpuHdr.Sockets) : CpuHdr.NumCpus;
          CpuHdr.ThreadsPerCore  = 1U;
          CopyMem (CpuPayloadPtr, &CpuHdr, sizeof (CpuHdr));
          XferListUpdateChecksum (Tl);
        }
      }
    }
  } else if (XferListFindFirst (Tl, XFERLIST_TAG_CPU_TOPOLOGY, &Payload, &PayloadSize) == SFI_SUCCESS &&
             PayloadSize >= sizeof (XFERLIST_CPU_TOPOLOGY_HEADER)) {
    CONST XFERLIST_CPU_TOPOLOGY_HEADER  *CpuHdr;

    CpuHdr     = (CONST XFERLIST_CPU_TOPOLOGY_HEADER *)Payload;
    NumProcs   = CpuHdr->NumCpus;
    NumEnabled = CpuHdr->NumCpus;
    MaxPkg     = (CpuHdr->Sockets > 0U) ? (CpuHdr->Sockets - 1U) : 0U;
  }

  /* 4. Scan live PCIe Root Bridges and Root Ports (read-only) */
  TotalRp     = 0U;
  ActiveRp    = 0U;
  Gen5PlusRp  = 0U;
  CxlRp       = 0U;
  SegCount    = 0U;
  HandleCount = 0U;
  Handles     = NULL;
  Status      = gBS->LocateHandleBuffer (
                       ByProtocol,
                       &gEfiPciRootBridgeIoProtocolGuid,
                       NULL,
                       &HandleCount,
                       &Handles
                       );
  if (!EFI_ERROR (Status) && Handles != NULL) {
    UINTN                         HIdx;
    XFERLIST_PCIE_ROOT_PORT_DESC  *SegPorts;

    SegPorts = (XFERLIST_PCIE_ROOT_PORT_DESC *)AllocateZeroPool (
                 OPENSFI_MAX_RP_PER_SEG * sizeof (XFERLIST_PCIE_ROOT_PORT_DESC)
                 );
    for (HIdx = 0U; HIdx < HandleCount && SegPorts != NULL; HIdx++) {
      EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL    *RbIo;
      EFI_ACPI_ADDRESS_SPACE_DESCRIPTOR  *Desc;
      UINT8                              StartBus;
      UINT8                              EndBus;
      UINT64                             Mmio32Base;
      UINT64                             Mmio32Size;
      UINT64                             Mmio64Base;
      UINT64                             Mmio64Size;
      UINT32                             PortCount;
      UINT8                              Dev;
      UINT8                              Func;
      XFERLIST_PCIE_TOPOLOGY_HEADER      PcieHdr;

      Status = gBS->HandleProtocol (Handles[HIdx], &gEfiPciRootBridgeIoProtocolGuid, (VOID **)&RbIo);
      if (EFI_ERROR (Status) || RbIo == NULL) {
        continue;
      }

      StartBus   = 0U;
      EndBus     = 0U;
      Mmio32Base = 0ULL;
      Mmio32Size = 0ULL;
      Mmio64Base = 0ULL;
      Mmio64Size = 0ULL;
      Desc       = NULL;
      if (!EFI_ERROR (RbIo->Configuration (RbIo, (VOID **)&Desc)) && Desc != NULL) {
        while (Desc->Desc != ACPI_END_TAG_DESCRIPTOR) {
          if (Desc->ResType == ACPI_ADDRESS_SPACE_TYPE_BUS) {
            StartBus = (UINT8)Desc->AddrRangeMin;
            EndBus   = (UINT8)Desc->AddrRangeMax;
          } else if (Desc->ResType == ACPI_ADDRESS_SPACE_TYPE_MEM) {
            if (Desc->AddrSpaceGranularity == 32U && Mmio32Size == 0ULL) {
              Mmio32Base = Desc->AddrRangeMin;
              Mmio32Size = Desc->AddrLen;
            } else if (Desc->AddrSpaceGranularity == 64U && Mmio64Size == 0ULL) {
              Mmio64Base = Desc->AddrRangeMin;
              Mmio64Size = Desc->AddrLen;
            }
          }
          Desc++;
        }
      }

      PortCount = 0U;
      for (Dev = 0U; Dev < 32U && PortCount < OPENSFI_MAX_RP_PER_SEG; Dev++) {
        for (Func = 0U; Func < 8U && PortCount < OPENSFI_MAX_RP_PER_SEG; Func++) {
          UINT32   VidDid;
          UINT32   HdrReg;
          UINT8    HdrType;
          UINT32   CapReg;
          UINT8    CapPtr;
          UINT8    Steps;
          BOOLEAN  IsMultiFunc;

          if (EFI_ERROR (ReadPciCfg32 (RbIo, StartBus, Dev, Func, 0x00U, &VidDid)) ||
              (VidDid & 0xFFFFU) == 0xFFFFU) {
            if (Func == 0U) {
              break;
            }
            continue;
          }

          if (EFI_ERROR (ReadPciCfg32 (RbIo, StartBus, Dev, Func, 0x0CU, &HdrReg))) {
            continue;
          }
          HdrType     = (UINT8)((HdrReg >> 16) & 0x7FU);
          IsMultiFunc = (((HdrReg >> 16) & 0x80U) != 0U);

          if (HdrType == 0x01U) {
            if (!EFI_ERROR (ReadPciCfg32 (RbIo, StartBus, Dev, Func, 0x34U, &CapReg))) {
              CapPtr = (UINT8)(CapReg & 0xFCU);
              for (Steps = 0U; Steps < 32U && CapPtr >= 0x40U; Steps++) {
                UINT32  CapHdr;

                if (EFI_ERROR (ReadPciCfg32 (RbIo, StartBus, Dev, Func, CapPtr, &CapHdr))) {
                  break;
                }
                if ((CapHdr & 0xFFU) == PCI_CAP_ID_EXP) {
                  UINT8  PortType;

                  PortType = (UINT8)((CapHdr >> 20) & 0x0FU);
                  if (PortType == 0x04U) {
                    UINT32                        LnkCap;
                    UINT32                        LnkSta;
                    UINT32                        SltCap;
                    XFERLIST_PCIE_ROOT_PORT_DESC  *P;
                    BOOLEAN                       HasCxl;

                    ReadPciCfg32 (RbIo, StartBus, Dev, Func, CapPtr + 0x0CU, &LnkCap);
                    ReadPciCfg32 (RbIo, StartBus, Dev, Func, CapPtr + 0x10U, &LnkSta);
                    ReadPciCfg32 (RbIo, StartBus, Dev, Func, CapPtr + 0x14U, &SltCap);
                    HasCxl = DetectCxlDvsec (RbIo, StartBus, Dev, Func);

                    P = &SegPorts[PortCount];
                    ZeroMem (P, sizeof (*P));
                    P->PortIndex          = (UINT16)TotalRp;
                    P->SocketID           = 0U;
                    P->Segment            = (UINT8)RbIo->SegmentNumber;
                    P->Bus                = StartBus;
                    P->Device             = Dev;
                    P->Function           = Func;
                    P->MaxSpeedGen        = (UINT8)(LnkCap & 0x0FU);
                    P->MaxLinkWidth       = (UINT8)((LnkCap >> 4) & 0x3FU);
                    P->CurrentSpeedGen    = (UINT8)((LnkSta >> 16) & 0x0FU);
                    P->CurrentLinkWidth   = (UINT8)((LnkSta >> 20) & 0x3FU);
                    P->PhysicalSlotNumber = (UINT16)((SltCap >> 19) & 0x1FFFU);
                    P->Flags              = XFERLIST_PCIE_PORT_FLAG_ENABLED;
                    if ((CapHdr & (1U << 24)) != 0U) {
                      P->Flags |= XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL;
                    }
                    if ((SltCap & (1U << 6)) != 0U) {
                      P->Flags |= XFERLIST_PCIE_PORT_FLAG_HOTPLUG;
                    }
                    if (HasCxl) {
                      P->Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
                      CxlRp++;
                    }
                    if (P->MaxSpeedGen >= 5U) {
                      Gen5PlusRp++;
                    }
                    if (P->CurrentLinkWidth > 0U && ((LnkSta >> 29) & 1U) != 0U) {
                      ActiveRp++;
                    }
                    AsciiSPrint (
                      P->SlotDesignation,
                      sizeof (P->SlotDesignation),
                      "S%u_B%02X_D%02X_F%u_SL%u",
                      (UINT32)RbIo->SegmentNumber,
                      (UINT32)StartBus,
                      (UINT32)Dev,
                      (UINT32)Func,
                      (UINT32)P->PhysicalSlotNumber
                      );

                    if (TotalRp < 16U || P->CurrentLinkWidth > 0U) {
                      DEBUG ((
                        DEBUG_ERROR,
                        "[openSFI-HostFW] RP[%02u] %04x:%02x:%02x.%u max=Gen%u/x%u cur=Gen%u/x%u slot=%u hp=%u cxl=%u\n",
                        TotalRp,
                        (UINT32)RbIo->SegmentNumber,
                        (UINT32)StartBus,
                        (UINT32)Dev,
                        (UINT32)Func,
                        (UINT32)P->MaxSpeedGen,
                        (UINT32)P->MaxLinkWidth,
                        (UINT32)P->CurrentSpeedGen,
                        (UINT32)P->CurrentLinkWidth,
                        (UINT32)P->PhysicalSlotNumber,
                        ((P->Flags & XFERLIST_PCIE_PORT_FLAG_HOTPLUG) != 0U) ? 1U : 0U,
                        HasCxl ? 1U : 0U
                        ));
                    }

                    PortCount++;
                    TotalRp++;
                    if (LiveAllCount < OPENSFI_MAX_POLICY_PORTS) {
                      CopyMem (&LiveAllPorts[LiveAllCount], P, sizeof (*P));
                      LiveAllCount++;
                    }
                  }
                  break;
                }
                CapPtr = (UINT8)((CapHdr >> 8) & 0xFCU);
              }
            }
          }

          if (Func == 0U && !IsMultiFunc) {
            break;
          }
        }
      }

      ZeroMem (&PcieHdr, sizeof (PcieHdr));
      PcieHdr.Segment    = (UINT16)RbIo->SegmentNumber;
      PcieHdr.StartBus   = StartBus;
      PcieHdr.EndBus     = EndBus;
      PcieHdr.PortCount  = PortCount;
      PcieHdr.Mmio32Base = Mmio32Base;
      PcieHdr.Mmio32Size = Mmio32Size;
      PcieHdr.Mmio64Base = Mmio64Base;
      PcieHdr.Mmio64Size = Mmio64Size;
      XferListAppendSplit (
        Tl,
        XFERLIST_TAG_PCIE_TOPOLOGY,
        &PcieHdr,
        (UINT32)sizeof (PcieHdr),
        SegPorts,
        PortCount * (UINT32)sizeof (XFERLIST_PCIE_ROOT_PORT_DESC)
        );
      SegCount++;
    }

    if (SegPorts != NULL) {
      FreePool (SegPorts);
    }
    FreePool (Handles);
  }

  /* 5. Freestanding Ed25519 self-check */
  ZeroMem (&Policy, sizeof (Policy));
  Policy.Ed25519PubKey      = gOpenSfiDemoEd25519PubKey;
  Policy.MinRollbackVersion = 1U;
  Policy.RequireSignature   = TRUE;

  InnerWire   = NULL;
  InnerSize   = 0U;
  AuthOk      = false;
  RollbackVer = 0U;
  CryptoStart = GetPerformanceCounter ();
  SfiSt       = UpciWireUnwrapAndValidate (
                  mSignedUpciProbe,
                  sizeof (mSignedUpciProbe),
                  &Policy,
                  &InnerWire,
                  &InnerSize,
                  &AuthOk,
                  &RollbackVer
                  );
  CryptoUs    = MeasureElapsedUs (CryptoStart);
  ValidAccept = (SfiSt == SFI_SUCCESS && AuthOk && RollbackVer == 1U);

  CopyMem (TamperedBuf, mSignedUpciProbe, sizeof (mSignedUpciProbe));
  TamperedBuf[sizeof (TamperedBuf) - 1U] ^= 0x01U;
  TamperReject = (UpciWireUnwrapAndValidate (
                    TamperedBuf,
                    sizeof (TamperedBuf),
                    &Policy,
                    &InnerWire,
                    &InnerSize,
                    &AuthOk,
                    &RollbackVer
                    ) == SFI_STATUS_SECURITY_VIOLATION);

  Policy.MinRollbackVersion = 2U;
  RollbackReject = (UpciWireUnwrapAndValidate (
                      mSignedUpciProbe,
                      sizeof (mSignedUpciProbe),
                      &Policy,
                      &InnerWire,
                      &InnerSize,
                      &AuthOk,
                      &RollbackVer
                      ) == SFI_STATUS_SECURITY_VIOLATION);

  if (PolicyHandoffFound) {
    CopyMem (&Prov, &HandoffProv, sizeof (Prov));
  } else {
    ZeroMem (&Prov, sizeof (Prov));
    Prov.PolicySource  = XFERLIST_UPCI_SOURCE_STATIC_FALLBACK;
    Prov.SchemaVersion = UPCI_WIRE_VERSION_2;
    Prov.WireCrc32     = 0x6B8B412FU;
    Prov.WireLength    = 84U;
    Prov.TagCount      = 1U;
    Prov.Flags         = ValidAccept ? XFERLIST_UPCI_FLAG_AUTHENTICATED : 0U;
    AsciiStrCpyS (Prov.BoardName, sizeof (Prov.BoardName), "opensfi-static-default");
  }
  if (!HaveProvInTl) {
    XferListAppend (Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Prov, (UINT32)sizeof (Prov));
  }

  mSavedTl          = Tl;
  CopyMem (&mSavedProv, &Prov, sizeof (Prov));
  mHasSavedProv     = TRUE;
  mSavedPolicyCount = HandoffPortCount;
  if (HandoffPortCount > 0U) {
    CopyMem (mSavedPolicyPorts, HandoffPorts, HandoffPortCount * sizeof (HandoffPorts[0]));
  }
  mSavedLiveCount   = LiveAllCount;
  if (LiveAllCount > 0U) {
    CopyMem (mSavedLivePorts, LiveAllPorts, LiveAllCount * sizeof (LiveAllPorts[0]));
  }

  if (FixedPcdGetBool (PcdOpenSfiSmbiosReplaceType9) &&
      PolicyHandoffFound &&
      HandoffPortCount > 0U) {
    ActiveType9Added = SynthesizeActiveSmbiosType9 (
                         HandoffPorts,
                         HandoffPortCount,
                         LiveAllPorts,
                         LiveAllCount
                         );
  }

  SfiSt      = XferListValidate (Tl, OPENSFI_HOST_TL_SIZE);
  EntryCount = 0U;
  if (XferListIterInit (Tl, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      EntryCount++;
    }
  }

  Status = gBS->InstallConfigurationTable (&gOpenSfiTransferListConfigTableGuid, Tl);
  AuditSmbiosSummary (TriggerName);

  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] ============================================================\n"
    ));
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] TRANSFER_LIST (%a): TL=0x%08x v%u used=%u/%u entries=%u validate=%a cfg_tbl=%r\n",
    TriggerName,
    Tl->Signature,
    Tl->Version,
    Tl->UsedSize,
    Tl->TotalSize,
    EntryCount,
    (SfiSt == SFI_SUCCESS) ? "PASS" : "FAIL",
    Status
    ));
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] SILICON: cpus=%lu/%lu sockets=%u dram_regions=%u dram_gib=%lu mmio_regions=%u\n",
    (UINT64)NumEnabled,
    (UINT64)NumProcs,
    MaxPkg + 1U,
    SysMemRegions,
    (UINT64)(TotalDramBytes / (1024ULL * 1024ULL * 1024ULL)),
    MmioRegions
    ));
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] POLICY_HANDOFF: found=%a mode=%a board=%a rollback=%u policy_ports=%u active_type9=%u\n",
    PolicyHandoffFound ? "YES" : "NO",
    PolicySourceStr (Prov.PolicySource),
    Prov.BoardName,
    (UINT32)(Prov.Flags & 0xFFU),
    HandoffPortCount,
    ActiveType9Added
    ));
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] PCIE: root_bridges=%u root_ports=%u link_up=%u gen5plus_cap=%u cxl_dvsec=%u\n",
    SegCount,
    TotalRp,
    ActiveRp,
    Gen5PlusRp,
    CxlRp
    ));
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] CRYPTO(Ed25519): verify_us=%lu valid=%a tamper_reject=%a rollback_reject=%a total_us=%lu\n",
    CryptoUs,
    ValidAccept ? "PASS" : "FAIL",
    TamperReject ? "PASS" : "FAIL",
    RollbackReject ? "PASS" : "FAIL",
    MeasureElapsedUs (StartTicks)
    ));
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] ============================================================\n"
    ));
}

STATIC
VOID
PrepareHostValEnvelopes (
  OUT SFI_INPUT_ENVELOPE   *InEnv,
  OUT SFI_OUTPUT_ENVELOPE  *OutEnv
  )
{
  ZeroMem (InEnv, sizeof (*InEnv));
  ZeroMem (OutEnv, sizeof (*OutEnv));
  InEnv->StructVersion     = SFI_ENVELOPE_VERSION_1;
  InEnv->TotalSize         = (uint32_t)sizeof (*InEnv);
  InEnv->OutputCapacity    = (uint32_t)sizeof (*OutEnv);
  InEnv->Flags             = SFI_INPUT_FLAG_ALLOW_FALLBACK;
  InEnv->VendorID          = SFI_VENDOR_GENERIC;
  InEnv->PayloadFormat     = SFI_PAYLOAD_FORMAT_UPCI_WIRE;
  InEnv->Iteration         = 1U;
  OutEnv->StructVersion    = SFI_ENVELOPE_VERSION_1;
  OutEnv->TotalSize        = (uint32_t)sizeof (*OutEnv);
  OutEnv->TransferListAddr = (UINT64)(UINTN)mSavedTl;
  OutEnv->TransferListSize = (mSavedTl != NULL) ? OPENSFI_HOST_TL_SIZE : 0U;
}

STATIC
VOID
LogValLifecycleSummary (
  VOID
  )
{
  XFERLIST_ITERATOR  Iter;
  UINT32             TagId;
  CONST VOID         *Payload;
  UINT32             PayloadSize;
  UINT32             StageCount;
  SFIStatus          ValidSt;

  if (mSavedTl == NULL) {
    return;
  }

  ValidSt    = XferListValidate (mSavedTl, OPENSFI_HOST_TL_SIZE);
  StageCount = 0U;
  if (XferListIterInit (mSavedTl, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      if (TagId == XFERLIST_TAG_STAGE_TELEMETRY &&
          PayloadSize >= sizeof (XFERLIST_STAGE_TELEMETRY_DESC)) {
        CONST XFERLIST_STAGE_TELEMETRY_DESC  *T;

        T = (CONST XFERLIST_STAGE_TELEMETRY_DESC *)Payload;
        DEBUG ((
          DEBUG_ERROR,
          "[openSFI-HostFW] TELEM[%u]: stage=%u status=0x%lx dur_us=%lu flags=0x%x tl_used=%uB\n",
          StageCount,
          T->StageID,
          (UINT64)T->Status,
          (UINT64)T->DurationUs,
          T->OutputFlags,
          T->TransferListUsedBytes
          ));
        StageCount++;
      }
    }
  }

  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] VAL LIFECYCLE COMPLETE: stages=%u tl_used=%u/%u valid=%a\n",
    StageCount,
    mSavedTl->UsedSize,
    mSavedTl->TotalSize,
    (ValidSt == SFI_SUCCESS) ? "PASS" : "FAIL"
    ));
}

STATIC
VOID
EFIAPI
OnPciEnumValNotify (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_STATUS           Status;
  VOID                 *Interface;
  SFI_INPUT_ENVELOPE   InEnv;
  SFI_OUTPUT_ENVELOPE  OutEnv;
  SFIStatus            SfiSt;

  Status = gBS->LocateProtocol (&gEfiPciEnumerationCompleteProtocolGuid, NULL, &Interface);
  if (EFI_ERROR (Status) || mValPostPciRan) {
    return;
  }
  mValPostPciRan = TRUE;

  PrepareHostValEnvelopes (&InEnv, &OutEnv);
  SfiSt = InitializeSilicon (&InEnv, &OutEnv, SFI_STAGE_POST_PCI_INIT);
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] Manifest stage POST_PCI_INIT -> status=0x%lx\n",
    (UINT64)SfiSt
    ));
  gBS->CloseEvent (Event);
}

STATIC
VOID
EFIAPI
OnPciEnumerationComplete (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_STATUS  Status;
  VOID        *Interface;

  Status = gBS->LocateProtocol (&gEfiPciEnumerationCompleteProtocolGuid, NULL, &Interface);
  if (EFI_ERROR (Status)) {
    return;
  }
  if (!mValPostPciRan) {
    SFI_INPUT_ENVELOPE   InEnv;
    SFI_OUTPUT_ENVELOPE  OutEnv;
    SFIStatus            SfiSt;

    mValPostPciRan = TRUE;
    PrepareHostValEnvelopes (&InEnv, &OutEnv);
    SfiSt = InitializeSilicon (&InEnv, &OutEnv, SFI_STAGE_POST_PCI_INIT);
    DEBUG ((
      DEBUG_ERROR,
      "[openSFI-HostFW] Manifest stage POST_PCI_INIT -> status=0x%lx\n",
      (UINT64)SfiSt
      ));
    if (SfiSt == SFI_STATUS_RESET_REQUIRED) {
      DEBUG ((
        DEBUG_ERROR,
        "[openSFI-HostFW] POST_PCI_INIT returned SFI_STATUS_RESET_REQUIRED -> issuing EfiResetCold\n"
        ));
      gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
    }
  }
  RunHostFwTransferListMerge ("PciEnumComplete");
}

STATIC
VOID
EFIAPI
OnReadyToBoot (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  SFI_INPUT_ENVELOPE   InEnv;
  SFI_OUTPUT_ENVELOPE  OutEnv;
  SFIStatus            SfiSt;
  SFIStatus            OpEopSt;
  SFIStatus            OpBadSt;
  SFIStatus            ExitSt;

  if (mReadyToBootRan) {
    return;
  }
  mReadyToBootRan = TRUE;

  if (!mHostMerged) {
    RunHostFwTransferListMerge ("ReadyToBoot");
  }

  PrepareHostValEnvelopes (&InEnv, &OutEnv);
  SfiSt   = InitializeSilicon (&InEnv, &OutEnv, SFI_STAGE_PREPARE_FOR_OS_HANDOFF);
  OpEopSt = ExecutePostSiliconInitOp (&InEnv, &OutEnv, SFI_POST_INIT_OP_END_OF_POST);
  OpBadSt = ExecutePostSiliconInitOp (&InEnv, &OutEnv, 0xFFFFU);
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] Manifest stage PREPARE_FOR_OS_HANDOFF=0x%lx PostOp(EOP)=0x%lx PostOp(Invalid)=%a\n",
    (UINT64)SfiSt,
    (UINT64)OpEopSt,
    (OpBadSt == SFI_STATUS_UNSUPPORTED_OP) ? "UNSUPPORTED_OP(PASS)" : "UNEXPECTED"
    ));

  PublishDynamicAcpi ("ReadyToBoot");
  if (FixedPcdGetBool (PcdOpenSfiSmbiosReplaceType9) &&
      mHasSavedProv &&
      mSavedPolicyCount > 0U) {
    UINT32  LateType9;

    LateType9 = SynthesizeActiveSmbiosType9 (
                  mSavedPolicyPorts,
                  mSavedPolicyCount,
                  mSavedLivePorts,
                  mSavedLiveCount
                  );
    DEBUG ((
      DEBUG_ERROR,
      "[openSFI-HostFW] SMBIOS Type9 ReadyToBoot sync: active_type9=%u\n",
      LateType9
      ));
  }
  if (!mSmbiosLateLogged) {
    mSmbiosLateLogged = TRUE;
    AuditSmbiosSummary ("ReadyToBoot");
  }

  PrepareHostValEnvelopes (&InEnv, &OutEnv);
  ExitSt = InitializeSilicon (&InEnv, &OutEnv, SFI_STAGE_EXIT_HOST_FW);
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] Manifest stage EXIT_HOST_FW=0x%lx locked=%u\n",
    (UINT64)ExitSt,
    ((OutEnv.Flags & SFI_OUTPUT_FLAG_HARDWARE_LOCKED) != 0U) ? 1U : 0U
    ));
  LogValLifecycleSummary ();
  gBS->CloseEvent (Event);
}

EFI_STATUS
EFIAPI
OpenSfiDxeEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  CONST SFI_STAGE_MANIFEST  *Manifest;
  SFI_INPUT_ENVELOPE        InEnv;
  SFI_OUTPUT_ENVELOPE       OutEnv;
  SFIStatus                 SfiSt;
  SFIStatus                 BoundsSt;
  UINT32                    Idx;
  EFI_EVENT                 PciValEvent;
  EFI_EVENT                 ReadyEvent;
  VOID                      *Interface;
  EFI_STATUS                Status;

  mSavedTl = (XFERLIST_HEADER *)AllocateRuntimeZeroPool (OPENSFI_HOST_TL_SIZE);
  if (mSavedTl != NULL) {
    if (XferListInit (mSavedTl, OPENSFI_HOST_TL_SIZE) == SFI_SUCCESS) {
      XferListAddBootMode (mSavedTl, (UINT32)GetBootModeHob ());
      XferListAddLog (mSavedTl, 0U, "openSFI Generic HostFW (0 vendor headers)");
    } else {
      mSavedTl = NULL;
    }
  }

  Manifest = GetSiliconStageManifest ();
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] Loaded generic OpenSfiDxe (0 vendor headers) VAL=%a profile=%u stages=%u\n",
    (Manifest != NULL && Manifest->TargetName != NULL) ? Manifest->TargetName : "unknown",
    (Manifest != NULL) ? Manifest->ExecutionProfile : 0U,
    (Manifest != NULL) ? Manifest->StageCount : 0U
    ));

  PrepareHostValEnvelopes (&InEnv, &OutEnv);
  InEnv.OutputCapacity = 4U;
  BoundsSt = InitializeSilicon (&InEnv, &OutEnv, SFI_INIT_STAGE_LIB_INIT);
  DEBUG ((
    DEBUG_ERROR,
    "[openSFI-HostFW] Envelope bounds guard: small_cap=%a\n",
    (BoundsSt == SFI_STATUS_BUFFER_TOO_SMALL) ? "BUFFER_TOO_SMALL(PASS)" : "FAIL"
    ));

  if (Manifest != NULL) {
    for (Idx = 0U; Idx < Manifest->StageCount; Idx++) {
      UINT32  StageId;

      StageId = Manifest->Stages[Idx].StageID;
      if (StageId == SFI_INIT_STAGE_LIB_INIT ||
          StageId == SFI_STAGE_MEM_INIT ||
          StageId == SFI_STAGE_SI_RECONFIG) {
        PrepareHostValEnvelopes (&InEnv, &OutEnv);
        SfiSt = InitializeSilicon (&InEnv, &OutEnv, StageId);
        DEBUG ((
          DEBUG_ERROR,
          "[openSFI-HostFW] Manifest[%u] %a (id=%u) -> %a (0x%lx)\n",
          Idx,
          Manifest->Stages[Idx].StageName,
          StageId,
          (SfiSt == SFI_SUCCESS)
            ? "OK"
            : ((SfiSt == SFI_STATUS_UNSUPPORTED_STAGE)
                 ? "SKIP(PRE_COMPLETED)"
                 : ((SfiSt == SFI_STATUS_RESET_REQUIRED) ? "RESET_REQUIRED" : "ERR")),
          (UINT64)SfiSt
          ));
        if (SfiSt == SFI_STATUS_RESET_REQUIRED) {
          DEBUG ((
            DEBUG_ERROR,
            "[openSFI-HostFW] Stage %a returned SFI_STATUS_RESET_REQUIRED -> issuing EfiResetCold\n",
            Manifest->Stages[Idx].StageName
            ));
          gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
        }
        if (StageId == SFI_INIT_STAGE_LIB_INIT && SFI_IS_ERROR (SfiSt)) {
          ASSERT (!SFI_IS_ERROR (SfiSt));
          return EFI_DEVICE_ERROR;
        }
      }
    }
  }

  Status = gBS->LocateProtocol (&gEfiPciEnumerationCompleteProtocolGuid, NULL, &Interface);
  if (!EFI_ERROR (Status)) {
    OnPciEnumerationComplete (NULL, NULL);
  } else {
    if (FixedPcdGetBool (PcdOpenSfiPciEnumValTplNotify)) {
      Status = gBS->CreateEvent (
                      EVT_NOTIFY_SIGNAL,
                      TPL_NOTIFY,
                      OnPciEnumValNotify,
                      NULL,
                      &PciValEvent
                      );
      ASSERT_EFI_ERROR (Status);
      Status = gBS->RegisterProtocolNotify (
                      &gEfiPciEnumerationCompleteProtocolGuid,
                      PciValEvent,
                      &mPciEnumValReg
                      );
      ASSERT_EFI_ERROR (Status);
    }

    EfiCreateProtocolNotifyEvent (
      &gEfiPciEnumerationCompleteProtocolGuid,
      TPL_CALLBACK,
      OnPciEnumerationComplete,
      NULL,
      &mPciEnumReg
      );
  }

  Status = EfiCreateEventReadyToBootEx (
             TPL_CALLBACK,
             OnReadyToBoot,
             NULL,
             &ReadyEvent
             );
  ASSERT_EFI_ERROR (Status);

  return EFI_SUCCESS;
}
