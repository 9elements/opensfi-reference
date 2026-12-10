/** @file
 *  openSFI FAS v0.5 Unified DXE Driver.
 *
 *  Consumes the Firmware Handoff v2 Transfer List produced by TF-A BL2 /
 *  OpenSfiPei, publishes ready SMBIOS Type 17 records via gEfiSmbiosProtocolGuid,
 *  audits ready ACPI tables, executes real PCIe SLTCAP hardware cross-checks
 *  at ReadyToBoot, and triggers EndOfDxe/ReadyToBoot Post-Silicon Init Ops.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <PiDxe.h>
#include <IndustryStandard/SmBios.h>
#include <IndustryStandard/Pci22.h>
#include <Guid/EventGroup.h>
#include <Protocol/Smbios.h>
#include <Protocol/AcpiTable.h>
#include <Protocol/PciRootBridgeIo.h>
#include <Protocol/OpenSfiProtocol.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>

STATIC CONST XFERLIST_HEADER  *mTransferList = NULL;
STATIC UINT32                 mTransferListSize = 0U;
STATIC BOOLEAN                mSmbiosPublished = FALSE;
STATIC VOID                   *mSmbiosReg = NULL;
STATIC BOOLEAN                mAcpiPublished = FALSE;
STATIC VOID                   *mAcpiReg = NULL;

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
TagNamespaceName (
  IN UINT32  TagId
  )
{
  if (TagId < XFERLIST_TAG_OPENSFI_MIN) {
    return "ArmFH";
  }
  if (TagId <= XFERLIST_TAG_OPENSFI_MAX) {
    return "openSFI";
  }
  if (TagId >= XFERLIST_TAG_VENDOR_MIN && TagId <= XFERLIST_TAG_VENDOR_MAX) {
    return "Vendor";
  }
  return "Other";
}

STATIC
CONST CHAR8 *
TagHumanName (
  IN UINT32  TagId
  )
{
  switch (TagId) {
    case XFERLIST_TAG_EMPTY:                return "EMPTY";
    case XFERLIST_TAG_FDT:                  return "FDT";
    case XFERLIST_TAG_HOB:                  return "HOB";
    case XFERLIST_TAG_HOB_LIST:             return "HOB_LIST";
    case XFERLIST_TAG_ACPI_TABLE_AGGREGATE: return "ACPI_TABLE_AGGREGATE";
    case XFERLIST_TAG_TPM_EVENT_LOG:        return "TPM_EVENT_LOG";
    case XFERLIST_TAG_TPM_CRB_BASE:         return "TPM_CRB_BASE";
    case XFERLIST_TAG_BOOT_MODE:            return "BOOT_MODE";
    case XFERLIST_TAG_LOG:                  return "LOG";
    case XFERLIST_TAG_RESOURCE_DESCRIPTOR:  return "RESOURCE_DESCRIPTOR";
    case XFERLIST_TAG_SMBIOS_RECORD:        return "SMBIOS_RECORD";
    case XFERLIST_TAG_CPU_TOPOLOGY:         return "CPU_TOPOLOGY";
    case XFERLIST_TAG_INTERRUPT_CTRL:       return "INTERRUPT_CTRL";
    case XFERLIST_TAG_PCIE_TOPOLOGY:        return "PCIE_TOPOLOGY";
    case XFERLIST_TAG_NUMA_AFFINITY:        return "NUMA_AFFINITY";
    case XFERLIST_TAG_UPCI_PROVENANCE:      return "UPCI_PROVENANCE";
    case XFERLIST_TAG_STAGE_TELEMETRY:      return "STAGE_TELEMETRY";
    case XFERLIST_TAG_BOARD_PERIPHERAL:     return "BOARD_PERIPHERAL";
    case XFERLIST_TAG_GPIO_MAP:             return "GPIO_MAP";
    default:                                return "CUSTOM_TAG";
  }
}

STATIC
CONST CHAR8 *
UpciSourceName (
  IN UINT32  Source
  )
{
  switch (Source) {
    case XFERLIST_UPCI_SOURCE_STATIC_FALLBACK:   return "STATIC_FALLBACK";
    case XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE:      return "DYNAMIC_WIRE";
    case XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK: return "DEGRADED_FALLBACK";
    default:                                     return "NONE";
  }
}

STATIC
CONST CHAR8 *
StageNameFromId (
  IN UINT32  StageId
  )
{
  switch (StageId) {
    case SFI_INIT_STAGE_LIB_INIT:          return "LIB_INIT";
    case SFI_STAGE_MEM_INIT:               return "OSIP.MIP (MEM_INIT)";
    case SFI_STAGE_SI_RECONFIG:            return "OSIP.ARP (SI_RECONFIG)";
    case SFI_STAGE_RESET_REQUEST:          return "OSIP.ARP (RESET_REQUEST)";
    case SFI_STAGE_POST_PCI_INIT:          return "OSIP.PPI (POST_PCI_INIT)";
    case SFI_STAGE_PREPARE_FOR_OS_HANDOFF: return "OSIP.OSL (PREPARE_OS)";
    case SFI_STAGE_EXIT_HOST_FW:           return "OSIP.OSL (EXIT_HOST_FW)";
    default:                               return "UNKNOWN_STAGE";
  }
}

STATIC
UINT8
ComputeSum8 (
  IN CONST UINT8  *Buf,
  IN UINT32       Len
  )
{
  UINT8   Sum;
  UINT32  Idx;

  Sum = 0U;
  for (Idx = 0U; Idx < Len; Idx++) {
    Sum = (UINT8)(Sum + Buf[Idx]);
  }
  return Sum;
}

STATIC
EFI_STATUS
EFIAPI
OpenSfiProtocolGetTransferList (
  IN  OPEN_SFI_PROTOCOL      *This,
  OUT CONST XFERLIST_HEADER  **TransferList,
  OUT UINT32                 *TransferListSize
  )
{
  (VOID)This;

  if (TransferList == NULL || mTransferList == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  *TransferList = mTransferList;
  if (TransferListSize != NULL) {
    *TransferListSize = mTransferList->UsedSize;
  }
  return EFI_SUCCESS;
}

STATIC OPEN_SFI_PROTOCOL  mOpenSfiProtocol = {
  OPEN_SFI_PROTOCOL_VERSION_1,
  OpenSfiProtocolGetTransferList
};

STATIC
VOID
AuditTransferList (
  IN CONST XFERLIST_HEADER  *Tl
  )
{
  XFERLIST_ITERATOR               Iter;
  UINT32                          TagId;
  CONST VOID                      *Payload;
  UINT32                          PayloadSize;
  UINT32                          EntryIdx;
  UINT32                          PcieIdx;
  CONST SFI_STAGE_MANIFEST        *Manifest;

  Manifest = GetSiliconStageManifest ();

  DEBUG ((DEBUG_INFO, "\n==================== [openSFI-DXE] TRANSFER LIST AUDIT ====================\n"));
  DEBUG ((
    DEBUG_INFO,
    "  Target=%a  Profile=%a  Sig=0x%08x  Ver=%u  Used=%u/%u B  Checksum=0x%02x (VALID)\n",
    (Manifest != NULL && Manifest->TargetName != NULL) ? Manifest->TargetName : "unknown",
    (Manifest != NULL && Manifest->ExecutionProfile == SFI_EXEC_PROFILE_COPROCESSOR_PRE_AP)
      ? "Co-Processor/Pre-AP" : "Host-Orchestrated",
    Tl->Signature,
    Tl->Version,
    Tl->UsedSize,
    Tl->TotalSize,
    Tl->Checksum
    ));
  DEBUG ((DEBUG_INFO, "  Idx  TagID   Namespace  Name                    Bytes\n"));
  DEBUG ((DEBUG_INFO, "  ---  ------  ---------  ----------------------  -----\n"));

  EntryIdx = 0U;
  if (XferListIterInit (Tl, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      DEBUG ((
        DEBUG_INFO,
        "  %3u  0x%04x  %-9a  %-22a  %5u\n",
        EntryIdx,
        TagId,
        TagNamespaceName (TagId),
        TagHumanName (TagId),
        PayloadSize
        ));
      EntryIdx++;
    }
  }

  /* Detailed decode pass */
  if (XferListIterInit (Tl, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      if (TagId == XFERLIST_TAG_UPCI_PROVENANCE &&
          PayloadSize >= sizeof (XFERLIST_UPCI_PROVENANCE_DESC)) {
        XFERLIST_UPCI_PROVENANCE_DESC  Prov;
        CONST CHAR8                    *RejectStr;
        UINT32                         KeyId;
        UINT32                         RbFloor;

        CopyMem (&Prov, Payload, sizeof (Prov));
        RejectStr = "";
        if ((Prov.Flags & XFERLIST_UPCI_FLAG_ROLLBACK_REJECT) != 0U) {
          RejectStr = " reject=ROLLBACK";
        } else if ((Prov.Flags & XFERLIST_UPCI_FLAG_REVOKED_KEY_REJECT) != 0U) {
          RejectStr = " reject=REVOKED_KEY";
        } else if ((Prov.Flags & XFERLIST_UPCI_FLAG_UNKNOWN_KEY_REJECT) != 0U) {
          RejectStr = " reject=UNKNOWN_KEY";
        } else if ((Prov.Flags & XFERLIST_UPCI_FLAG_UNSIGNED_REJECT) != 0U) {
          RejectStr = " reject=UNSIGNED";
        } else if ((Prov.Flags & XFERLIST_UPCI_FLAG_BAD_SIG_REJECT) != 0U) {
          RejectStr = " reject=BAD_SIG";
        }
        KeyId   = (Prov.Flags & XFERLIST_UPCI_KEY_ID_MASK) >> XFERLIST_UPCI_KEY_ID_SHIFT;
        RbFloor = (Prov.Flags & XFERLIST_UPCI_RB_FLOOR_MASK) >> XFERLIST_UPCI_RB_FLOOR_SHIFT;
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] UPCI Provenance: source=%a board=%a schema=0x%08x wire_bytes=%u tags=%u crc32=0x%08x auth=%a tier=%a%a",
          UpciSourceName (Prov.PolicySource),
          Prov.BoardName,
          Prov.SchemaVersion,
          Prov.WireLength,
          Prov.TagCount,
          Prov.WireCrc32,
          ((Prov.Flags & XFERLIST_UPCI_FLAG_AUTHENTICATED) != 0U) ? "ED25519" : "UNSIGNED",
          ((Prov.Flags & XFERLIST_UPCI_FLAG_TIER1_HYBRID) != 0U) ? "TIER1_HYBRID" : "TIER2_CANONICAL",
          RejectStr
          ));
        if (KeyId != 0U) {
          DEBUG ((DEBUG_INFO, " key_id=%u", KeyId));
        }
        if ((Prov.Flags & XFERLIST_UPCI_FLAG_NV_ROLLBACK_ACTIVE) != 0U) {
          DEBUG ((DEBUG_INFO, " nv_rb=ACTIVE(floor=%u)", RbFloor));
        }
        DEBUG ((DEBUG_INFO, "\n"));
      } else if (TagId == XFERLIST_TAG_NUMA_AFFINITY &&
                 PayloadSize >= sizeof (XFERLIST_NUMA_AFFINITY_DESC)) {
        XFERLIST_NUMA_AFFINITY_DESC  Numa;

        CopyMem (&Numa, Payload, sizeof (Numa));
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] NUMA Affinity: domain=%u type=%u base=0x%016lx len=0x%016lx (%lu MiB)\n",
          Numa.ProximityDomain,
          Numa.DomainType,
          Numa.BaseAddress,
          Numa.Length,
          Numa.Length / (1024ULL * 1024ULL)
          ));
      } else if (TagId == XFERLIST_TAG_LOG &&
                 PayloadSize > sizeof (XFERLIST_LOG_HEADER)) {
        XFERLIST_LOG_HEADER  LogHdr;
        CONST CHAR8          *LogMsg;

        CopyMem (&LogHdr, Payload, sizeof (LogHdr));
        LogMsg = (CONST CHAR8 *)Payload + sizeof (LogHdr);
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Log[%u]: %a\n",
          LogHdr.Instance,
          LogMsg
          ));
      } else if (TagId >= XFERLIST_TAG_VENDOR_MIN &&
                 TagId <= XFERLIST_TAG_VENDOR_MAX &&
                 PayloadSize >= sizeof (UPCI_WIRE_VENDOR_EXT_HEADER)) {
        UPCI_WIRE_VENDOR_EXT_HEADER  Vext;

        CopyMem (&Vext, Payload, sizeof (Vext));
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Vendor Extension (0x%04x): vendor_id=0x%04x subtype=%u payload_bytes=%u\n",
          TagId,
          Vext.PciVendorID,
          Vext.SubType,
          Vext.DataLength
          ));
      } else if (TagId == XFERLIST_TAG_RESOURCE_DESCRIPTOR &&
                 PayloadSize >= sizeof (XFERLIST_RESOURCE_DESCRIPTOR)) {
        XFERLIST_RESOURCE_DESCRIPTOR  Res;

        CopyMem (&Res, Payload, sizeof (Res));
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Resource: type=%u base=0x%016lx len=0x%016lx (%lu MiB) attr=0x%x\n",
          Res.Type,
          Res.PhysicalStart,
          Res.ResourceLength,
          Res.ResourceLength / (1024ULL * 1024ULL),
          Res.Attributes
          ));
      } else if (TagId == XFERLIST_TAG_CPU_TOPOLOGY &&
                 PayloadSize >= sizeof (XFERLIST_CPU_TOPOLOGY_HEADER)) {
        XFERLIST_CPU_TOPOLOGY_HEADER  Cpu;

        CopyMem (&Cpu, Payload, sizeof (Cpu));
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] CPU Topology: arch=%a cpus=%u sockets=%u clusters=%u cores=%u threads=%u\n",
          (Cpu.Arch == XFERLIST_CPU_ARCH_ARM64) ? "ARM64" : "x86_64",
          Cpu.NumCpus,
          Cpu.Sockets,
          Cpu.Clusters,
          Cpu.CoresPerCluster,
          Cpu.ThreadsPerCore
          ));
      } else if (TagId == XFERLIST_TAG_INTERRUPT_CTRL &&
                 PayloadSize >= sizeof (XFERLIST_INTERRUPT_CTRL_DESC)) {
        XFERLIST_INTERRUPT_CTRL_DESC  Intc;

        CopyMem (&Intc, Payload, sizeof (Intc));
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Interrupt Ctrl: type=%a ver=%u.%u base0=0x%lx base1=0x%lx base2=0x%lx\n",
          (Intc.ControllerType == XFERLIST_INTC_TYPE_GICV3) ? "GICv3" : "x86-APIC",
          Intc.VersionMajor,
          Intc.VersionMinor,
          Intc.BaseAddr0,
          Intc.BaseAddr1,
          Intc.BaseAddr2
          ));
      } else if (TagId == XFERLIST_TAG_PCIE_TOPOLOGY &&
                 PayloadSize >= sizeof (XFERLIST_PCIE_TOPOLOGY_HEADER)) {
        XFERLIST_PCIE_TOPOLOGY_HEADER  Pcie;
        CONST UINT8                    *PortBytes;

        CopyMem (&Pcie, Payload, sizeof (Pcie));
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] PCIe Topology: seg=%u bus=%u..%u ecam=0x%lx (0x%lx) ports=%u\n",
          Pcie.Segment,
          Pcie.StartBus,
          Pcie.EndBus,
          Pcie.EcamBase,
          Pcie.EcamSize,
          Pcie.PortCount
          ));
        PortBytes = (CONST UINT8 *)Payload + sizeof (Pcie);
        for (PcieIdx = 0U;
             PcieIdx < Pcie.PortCount &&
             sizeof (Pcie) + (PcieIdx + 1U) * sizeof (XFERLIST_PCIE_ROOT_PORT_DESC) <= PayloadSize;
             PcieIdx++) {
          XFERLIST_PCIE_ROOT_PORT_DESC  Port;

          CopyMem (&Port, PortBytes + PcieIdx * sizeof (Port), sizeof (Port));
          DEBUG ((
            DEBUG_INFO,
            "  Port[%u] %04x:%02x:%02x.%u name=%a slot=%u gen%u x%u pwr=%umW flags=0x%02x%a\n",
            Port.PortIndex,
            Port.Segment,
            Port.Bus,
            Port.Device,
            Port.Function,
            Port.SlotDesignation,
            Port.PhysicalSlotNumber,
            Port.MaxSpeedGen,
            Port.MaxLinkWidth,
            Port.SlotPowerLimitMw,
            Port.Flags,
            ((Port.Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) ? " [CXL]" : ""
            ));
        }
      } else if (TagId == XFERLIST_TAG_ACPI_TABLE_AGGREGATE &&
                 PayloadSize >= sizeof (OPENSFI_ACPI_HEADER)) {
        OPENSFI_ACPI_HEADER  Acpi;
        CHAR8                SigStr[5];
        CHAR8                OemStr[7];
        BOOLEAN              CsumOk;

        CopyMem (&Acpi, Payload, sizeof (Acpi));
        CopyMem (SigStr, &Acpi.Signature, 4U);
        SigStr[4] = '\0';
        CopyMem (OemStr, Acpi.OemId, 6U);
        OemStr[6] = '\0';
        CsumOk = (Acpi.Length <= PayloadSize) &&
                 (ComputeSum8 ((CONST UINT8 *)Payload, Acpi.Length) == 0U);
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Ready ACPI Table (0x0004): sig='%a' len=%u rev=%u oem='%a' checksum=%a\n",
          SigStr,
          Acpi.Length,
          Acpi.Revision,
          OemStr,
          CsumOk ? "VALID" : "INVALID"
          ));
      } else if (TagId == XFERLIST_TAG_STAGE_TELEMETRY &&
                 PayloadSize >= sizeof (XFERLIST_STAGE_TELEMETRY_DESC)) {
        XFERLIST_STAGE_TELEMETRY_DESC  Tel;

        CopyMem (&Tel, Payload, sizeof (Tel));
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Stage Telemetry: stage=%u (%a) iter=%u status=0x%lx elapsed=%lu us tl_used=%u B\n",
          Tel.StageID,
          StageNameFromId (Tel.StageID),
          Tel.Iteration,
          (UINT64)Tel.Status,
          Tel.DurationUs,
          Tel.TransferListUsedBytes
          ));
      } else if (TagId == XFERLIST_TAG_LOG &&
                 PayloadSize > sizeof (XFERLIST_LOG_HEADER)) {
        XFERLIST_LOG_HEADER  LogHdr;
        CONST CHAR8          *Msg;

        CopyMem (&LogHdr, Payload, sizeof (LogHdr));
        Msg = (CONST CHAR8 *)((CONST UINT8 *)Payload + sizeof (LogHdr));
        DEBUG ((DEBUG_INFO, "[openSFI-DXE] VAL Log[%u]: %a\n", LogHdr.Instance, Msg));
      }
    }
  }
  DEBUG ((DEBUG_INFO, "===========================================================================\n\n"));
}

STATIC
UINT16
FindType16Handle (
  IN EFI_SMBIOS_PROTOCOL  *Smbios
  )
{
  EFI_SMBIOS_HANDLE        Handle;
  EFI_SMBIOS_TYPE          Type;
  EFI_SMBIOS_TABLE_HEADER  *Record;
  EFI_STATUS               Status;

  Handle = SMBIOS_HANDLE_PI_RESERVED;
  Type   = EFI_SMBIOS_TYPE_PHYSICAL_MEMORY_ARRAY;
  Status = Smbios->GetNext (Smbios, &Handle, &Type, &Record, NULL);
  if (!EFI_ERROR (Status)) {
    return Handle;
  }
  return 0x0010U;
}

STATIC
VOID
PublishSmbiosRecords (
  IN EFI_SMBIOS_PROTOCOL  *Smbios
  )
{
  XFERLIST_ITERATOR        Iter;
  UINT32                   TagId;
  CONST VOID               *Payload;
  UINT32                   PayloadSize;
  UINT16                   ArrayHandle;
  UINT32                   PublishedCount;

  if (mSmbiosPublished || mTransferList == NULL || Smbios == NULL) {
    return;
  }

  ArrayHandle    = FindType16Handle (Smbios);
  PublishedCount = 0U;

  if (XferListIterInit (mTransferList, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      EFI_SMBIOS_TABLE_HEADER  *Copy;
      EFI_SMBIOS_HANDLE        Handle;
      EFI_STATUS               Status;

      if (TagId != XFERLIST_TAG_SMBIOS_RECORD ||
          PayloadSize < sizeof (OPENSFI_SMBIOS_HEADER) + 2U) {
        continue;
      }

      Copy = (EFI_SMBIOS_TABLE_HEADER *)AllocateCopyPool (PayloadSize, Payload);
      if (Copy == NULL) {
        DEBUG ((DEBUG_ERROR, "[openSFI-DXE] Out of memory copying SMBIOS record\n"));
        continue;
      }

      if (Copy->Type == EFI_SMBIOS_TYPE_MEMORY_DEVICE &&
          PayloadSize >= sizeof (OPENSFI_SMBIOS_TYPE17_BODY)) {
        OPENSFI_SMBIOS_TYPE17_BODY  *T17;

        T17                            = (OPENSFI_SMBIOS_TYPE17_BODY *)Copy;
        T17->PhysicalMemoryArrayHandle = ArrayHandle;
      }

      Handle = SMBIOS_HANDLE_PI_RESERVED;
      Status = Smbios->Add (Smbios, NULL, &Handle, Copy);
      if (!EFI_ERROR (Status)) {
        PublishedCount++;
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Published ready SMBIOS Type %u record (%u B) -> Handle 0x%04x (%r)\n",
          Copy->Type,
          PayloadSize,
          Handle,
          Status
          ));
      } else {
        DEBUG ((
          DEBUG_ERROR,
          "[openSFI-DXE] Failed to publish SMBIOS Type %u record: %r\n",
          Copy->Type,
          Status
          ));
      }
      FreePool (Copy);
    }
  }

  /* Synthesize SMBIOS Type 9 (System Slots) from semantic 0x1007 PCIe fragment */
  if (XferListIterInit (mTransferList, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      XFERLIST_PCIE_TOPOLOGY_HEADER  PcieHdr;
      CONST UINT8                    *PortBytes;
      UINT32                         PIdx;

      if (TagId != XFERLIST_TAG_PCIE_TOPOLOGY || PayloadSize < sizeof (PcieHdr)) {
        continue;
      }

      CopyMem (&PcieHdr, Payload, sizeof (PcieHdr));
      PortBytes = (CONST UINT8 *)Payload + sizeof (PcieHdr);
      for (PIdx = 0U;
           PIdx < PcieHdr.PortCount &&
           sizeof (PcieHdr) + (PIdx + 1U) * sizeof (XFERLIST_PCIE_ROOT_PORT_DESC) <= PayloadSize;
           PIdx++) {
        XFERLIST_PCIE_ROOT_PORT_DESC  Port;
        UINT8                         T9Buf[128];
        UINT32                        T9Len;
        EFI_SMBIOS_HANDLE             Handle;
        EFI_STATUS                    Status;

        CopyMem (&Port, PortBytes + PIdx * sizeof (Port), sizeof (Port));
        T9Len = 0U;
        if (OpenSfiBuildSmbiosType9FromPort (
              &Port,
              (UINT16)(0x0900U + PIdx),
              T9Buf,
              (UINT32)sizeof (T9Buf),
              &T9Len
              ) != SFI_SUCCESS) {
          continue;
        }

        Handle = SMBIOS_HANDLE_PI_RESERVED;
        Status = Smbios->Add (Smbios, NULL, &Handle, (EFI_SMBIOS_TABLE_HEADER *)T9Buf);
        if (!EFI_ERROR (Status)) {
          PublishedCount++;
          DEBUG ((
            DEBUG_INFO,
            "[openSFI-DXE] Synthesized SMBIOS Type 9 from 0x1007 (%a, slot=%u, %a) -> Handle 0x%04x (%r)\n",
            Port.SlotDesignation,
            Port.PhysicalSlotNumber,
            ((Port.Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U) ? "Available" : "Unavailable",
            Handle,
            Status
            ));
        }
      }
    }
  }

  mSmbiosPublished = TRUE;
  DEBUG ((DEBUG_INFO, "[openSFI-DXE] SMBIOS publication complete: %u record(s)\n", PublishedCount));
}

STATIC
VOID
PublishAcpiTables (
  IN EFI_ACPI_TABLE_PROTOCOL  *AcpiTable
  )
{
  XFERLIST_ITERATOR  Iter;
  UINT32             TagId;
  CONST VOID         *Payload;
  UINT32             PayloadSize;
  UINT32             InstalledCount;

  if (mAcpiPublished || mTransferList == NULL || AcpiTable == NULL) {
    return;
  }

  InstalledCount = 0U;
  if (XferListIterInit (mTransferList, &Iter) == SFI_SUCCESS) {
    while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
      OPENSFI_ACPI_HEADER  Acpi;
      CHAR8                SigStr[5];
      UINTN                TableKey;
      EFI_STATUS           Status;

      if (TagId != XFERLIST_TAG_ACPI_TABLE_AGGREGATE ||
          PayloadSize < sizeof (OPENSFI_ACPI_HEADER)) {
        continue;
      }

      CopyMem (&Acpi, Payload, sizeof (Acpi));
      if (Acpi.Length > PayloadSize ||
          ComputeSum8 ((CONST UINT8 *)Payload, Acpi.Length) != 0U) {
        continue;
      }

      /* Host firmware owns the primary MCFG table on QEMU platforms; install
       * supplemental silicon-owned ready ACPI tables (e.g., CXL CEDT). */
      if (Acpi.Signature == 0x4746434DU) {
        continue;
      }

      CopyMem (SigStr, &Acpi.Signature, 4U);
      SigStr[4] = '\0';
      TableKey  = 0U;
      Status    = AcpiTable->InstallAcpiTable (
                               AcpiTable,
                               (VOID *)Payload,
                               Acpi.Length,
                               &TableKey
                               );
      if (!EFI_ERROR (Status)) {
        InstalledCount++;
        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] Installed ready ACPI Table '%a' (%u B) -> Key 0x%lx (%r)\n",
          SigStr,
          Acpi.Length,
          (UINT64)TableKey,
          Status
          ));
      } else {
        DEBUG ((
          DEBUG_ERROR,
          "[openSFI-DXE] Failed to install ACPI Table '%a': %r\n",
          SigStr,
          Status
          ));
      }
    }
  }

  /* Synthesize dynamic ACPI AML SSDT ('SFIPCIE ') from 0x1007 + 0x1009 */
  {
    XFERLIST_UPCI_PROVENANCE_DESC  Prov;
    BOOLEAN                        HasProv;
    OPENSFI_ACPI_SLOT_ENTRY        Slots[16];
    UINT32                         SlotCount;
    UINT8                          *SsdtBuf;
    UINT32                         SsdtLen;
    SFIStatus                      SsdtSt;

    ZeroMem (&Prov, sizeof (Prov));
    HasProv   = FALSE;
    SlotCount = 0U;

    if (XferListIterInit (mTransferList, &Iter) == SFI_SUCCESS) {
      while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
        if (TagId == XFERLIST_TAG_UPCI_PROVENANCE &&
            PayloadSize >= sizeof (Prov)) {
          CopyMem (&Prov, Payload, sizeof (Prov));
          HasProv = TRUE;
        } else if (TagId == XFERLIST_TAG_PCIE_TOPOLOGY &&
                   PayloadSize >= sizeof (XFERLIST_PCIE_TOPOLOGY_HEADER)) {
          XFERLIST_PCIE_TOPOLOGY_HEADER  PcieHdr;
          CONST UINT8                    *PortBytes;
          UINT32                         PIdx;

          CopyMem (&PcieHdr, Payload, sizeof (PcieHdr));
          PortBytes = (CONST UINT8 *)Payload + sizeof (PcieHdr);
          for (PIdx = 0U;
               PIdx < PcieHdr.PortCount &&
               SlotCount < 16U &&
               sizeof (PcieHdr) + (PIdx + 1U) * sizeof (XFERLIST_PCIE_ROOT_PORT_DESC) <= PayloadSize;
               PIdx++) {
            XFERLIST_PCIE_ROOT_PORT_DESC  Port;

            CopyMem (&Port, PortBytes + PIdx * sizeof (Port), sizeof (Port));
            if (Port.Segment == 0U && Port.Bus == 0U) {
              ZeroMem (&Slots[SlotCount], sizeof (Slots[SlotCount]));
              CopyMem (&Slots[SlotCount].Port, &Port, sizeof (Port));
              SlotCount++;
            }
          }
        }
      }
    }

    SsdtBuf = (UINT8 *)AllocateZeroPool (8192U);
    if (SsdtBuf != NULL && (HasProv || SlotCount > 0U)) {
      SsdtLen = 0U;
      SsdtSt  = OpenSfiBuildAcpiPcieSlotsSsdt (
                  "\\_SB.PCI0",
                  Slots,
                  SlotCount,
                  HasProv ? &Prov : NULL,
                  OPENSFI_ACPI_SSDT_DEFINE_DEVICES,
                  SsdtBuf,
                  8192U,
                  &SsdtLen
                  );
      if (SsdtSt == SFI_SUCCESS && SsdtLen > sizeof (OPENSFI_ACPI_HEADER)) {
        UINTN       TableKey;
        EFI_STATUS  Status;

        TableKey = 0U;
        Status   = AcpiTable->InstallAcpiTable (AcpiTable, SsdtBuf, SsdtLen, &TableKey);
        if (!EFI_ERROR (Status)) {
          InstalledCount++;
          DEBUG ((
            DEBUG_INFO,
            "[openSFI-DXE] Synthesized & installed dynamic ACPI SSDT 'SFIPCIE ' (%u B, slots=%u) -> Key 0x%lx (%r)\n",
            SsdtLen,
            SlotCount,
            (UINT64)TableKey,
            Status
            ));
        } else {
          DEBUG ((
            DEBUG_ERROR,
            "[openSFI-DXE] Failed to install dynamic ACPI SSDT 'SFIPCIE ': %r\n",
            Status
            ));
        }
      }
      FreePool (SsdtBuf);
    }

    /* Synthesize dynamic ACPI AML SSDT ('SFIPERIP') from 0x100B + 0x100C + 0x2000+ */
    SsdtBuf = (UINT8 *)AllocateZeroPool (8192U);
    if (SsdtBuf != NULL) {
      SsdtLen = 0U;
      SsdtSt  = OpenSfiBuildAcpiBoardPeripheralsSsdt (
                  mTransferList,
                  SsdtBuf,
                  8192U,
                  &SsdtLen
                  );
      if (SsdtSt == SFI_SUCCESS && SsdtLen > sizeof (OPENSFI_ACPI_HEADER)) {
        UINTN       TableKey;
        EFI_STATUS  Status;

        TableKey = 0U;
        Status   = AcpiTable->InstallAcpiTable (AcpiTable, SsdtBuf, SsdtLen, &TableKey);
        if (!EFI_ERROR (Status)) {
          InstalledCount++;
          DEBUG ((
            DEBUG_INFO,
            "[openSFI-DXE] Synthesized & installed dynamic ACPI SSDT 'SFIPERIP' (%u B) -> Key 0x%lx (%r)\n",
            SsdtLen,
            (UINT64)TableKey,
            Status
            ));
        } else {
          DEBUG ((
            DEBUG_ERROR,
            "[openSFI-DXE] Failed to install dynamic ACPI SSDT 'SFIPERIP': %r\n",
            Status
            ));
        }
      }
      FreePool (SsdtBuf);
    }
  }

  mAcpiPublished = TRUE;
  DEBUG ((DEBUG_INFO, "[openSFI-DXE] ACPI ready-table publication complete: %u table(s)\n", InstalledCount));
}

STATIC
VOID
EFIAPI
OnAcpiTableProtocolReady (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_ACPI_TABLE_PROTOCOL  *AcpiTable;
  EFI_STATUS               Status;

  (VOID)Context;

  Status = gBS->LocateProtocol (&gEfiAcpiTableProtocolGuid, NULL, (VOID **)&AcpiTable);
  if (EFI_ERROR (Status)) {
    return;
  }

  PublishAcpiTables (AcpiTable);
  gBS->CloseEvent (Event);
}

STATIC
VOID
EFIAPI
OnSmbiosProtocolReady (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_SMBIOS_PROTOCOL  *Smbios;
  EFI_STATUS           Status;

  (VOID)Context;

  Status = gBS->LocateProtocol (&gEfiSmbiosProtocolGuid, NULL, (VOID **)&Smbios);
  if (EFI_ERROR (Status)) {
    return;
  }

  PublishSmbiosRecords (Smbios);
  gBS->CloseEvent (Event);
}

STATIC
VOID
CrossCheckPcieHardware (
  IN CONST XFERLIST_HEADER  *Tl
  )
{
  CONST VOID                      *PciePtr;
  UINT32                          PcieSize;
  XFERLIST_PCIE_TOPOLOGY_HEADER   PcieHdr;
  CONST UINT8                     *PortBytes;
  EFI_HANDLE                      *Handles;
  UINTN                           HandleCount;
  UINTN                           HIdx;
  UINT32                          PIdx;
  EFI_STATUS                      Status;
  UINT32                          VerifiedCount;
  UINT32                          MismatchCount;
  UINT32                          SkippedCount;

  PciePtr  = NULL;
  PcieSize = 0U;
  if (XferListFindFirst (Tl, XFERLIST_TAG_PCIE_TOPOLOGY, &PciePtr, &PcieSize) != SFI_SUCCESS ||
      PcieSize < sizeof (PcieHdr)) {
    return;
  }

  CopyMem (&PcieHdr, PciePtr, sizeof (PcieHdr));
  if (PcieHdr.PortCount == 0U) {
    return;
  }

  Handles     = NULL;
  HandleCount = 0U;
  Status      = gBS->LocateHandleBuffer (
                       ByProtocol,
                       &gEfiPciRootBridgeIoProtocolGuid,
                       NULL,
                       &HandleCount,
                       &Handles
                       );
  if (EFI_ERROR (Status) || HandleCount == 0U) {
    DEBUG ((DEBUG_INFO, "[openSFI-DXE] PCIe HW cross-check skipped: no PciRootBridgeIoProtocol\n"));
    return;
  }

  VerifiedCount = 0U;
  MismatchCount = 0U;
  SkippedCount  = 0U;
  PortBytes     = (CONST UINT8 *)PciePtr + sizeof (PcieHdr);

  for (PIdx = 0U;
       PIdx < PcieHdr.PortCount &&
       sizeof (PcieHdr) + (PIdx + 1U) * sizeof (XFERLIST_PCIE_ROOT_PORT_DESC) <= PcieSize;
       PIdx++) {
    XFERLIST_PCIE_ROOT_PORT_DESC     Port;
    EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL  *RbIo;
    UINT64                           Addr;
    UINT32                           VidDid;
    UINT32                           CapPtrVal;
    UINT8                            CapOffset;
    UINT8                            CapIter;
    BOOLEAN                          FoundPcieCap;

    CopyMem (&Port, PortBytes + PIdx * sizeof (Port), sizeof (Port));

    RbIo = NULL;
    for (HIdx = 0U; HIdx < HandleCount; HIdx++) {
      EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL  *Cand;

      if (!EFI_ERROR (gBS->HandleProtocol (Handles[HIdx], &gEfiPciRootBridgeIoProtocolGuid, (VOID **)&Cand)) &&
          Cand->SegmentNumber == Port.Segment) {
        RbIo = Cand;
        break;
      }
    }

    if (RbIo == NULL) {
      SkippedCount++;
      continue;
    }

    VidDid = 0xFFFFFFFFU;
    Addr   = EFI_PCI_ADDRESS (Port.Bus, Port.Device, Port.Function, 0x00U);
    Status = RbIo->Pci.Read (RbIo, EfiPciWidthUint32, Addr, 1U, &VidDid);
    if (EFI_ERROR (Status) || VidDid == 0xFFFFFFFFU || VidDid == 0U) {
      DEBUG ((
        DEBUG_INFO,
        "[openSFI-DXE] PCIe Audit %04x:%02x:%02x.%u (%a): device not present on host bus (skipped)\n",
        Port.Segment,
        Port.Bus,
        Port.Device,
        Port.Function,
        Port.SlotDesignation
        ));
      SkippedCount++;
      continue;
    }

    CapPtrVal = 0U;
    Addr      = EFI_PCI_ADDRESS (Port.Bus, Port.Device, Port.Function, 0x34U);
    (VOID)RbIo->Pci.Read (RbIo, EfiPciWidthUint32, Addr, 1U, &CapPtrVal);
    CapOffset    = (UINT8)(CapPtrVal & 0xFCU);
    FoundPcieCap = FALSE;

    for (CapIter = 0U; CapIter < 32U && CapOffset >= 0x40U; CapIter++) {
      UINT32  CapHdr;

      CapHdr = 0U;
      Addr   = EFI_PCI_ADDRESS (Port.Bus, Port.Device, Port.Function, CapOffset);
      if (EFI_ERROR (RbIo->Pci.Read (RbIo, EfiPciWidthUint32, Addr, 1U, &CapHdr))) {
        break;
      }

      if ((CapHdr & 0xFFU) == 0x10U) {
        UINT32   DevPortType;
        UINT32   SlotImpl;
        UINT32   LnkCap;
        UINT32   SltCtl;
        BOOLEAN  HwPwrOff;
        BOOLEAN  HwHotplugEn;
        BOOLEAN  PolicyEn;
        BOOLEAN  PolicyHotplug;
        BOOLEAN  Match;

        FoundPcieCap = TRUE;
        DevPortType  = (CapHdr >> 20) & 0x0FU;
        SlotImpl     = (CapHdr >> 24) & 0x01U;
        if (DevPortType != 4U || SlotImpl == 0U) {
          DEBUG ((
            DEBUG_INFO,
            "[openSFI-DXE] PCIe Audit %04x:%02x:%02x.%u (%a): VID:DID=%04x:%04x is not a slotted Root Port (type=%u, slot_impl=%u, skipped)\n",
            Port.Segment,
            Port.Bus,
            Port.Device,
            Port.Function,
            Port.SlotDesignation,
            VidDid & 0xFFFFU,
            (VidDid >> 16) & 0xFFFFU,
            DevPortType,
            SlotImpl
            ));
          SkippedCount++;
          break;
        }

        LnkCap = 0U;
        SltCtl = 0U;
        (VOID)RbIo->Pci.Read (
                RbIo,
                EfiPciWidthUint32,
                EFI_PCI_ADDRESS (Port.Bus, Port.Device, Port.Function, CapOffset + 0x0CU),
                1U,
                &LnkCap
                );
        (VOID)RbIo->Pci.Read (
                RbIo,
                EfiPciWidthUint32,
                EFI_PCI_ADDRESS (Port.Bus, Port.Device, Port.Function, CapOffset + 0x18U),
                1U,
                &SltCtl
                );

        HwPwrOff      = ((SltCtl >> 10) & 0x01U) != 0U;
        HwHotplugEn   = ((SltCtl & 0x0028U) == 0x0028U);
        PolicyEn      = ((Port.Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U);
        PolicyHotplug = PolicyEn && ((Port.Flags & XFERLIST_PCIE_PORT_FLAG_HOTPLUG) != 0U);
        Match         = (HwPwrOff == (!PolicyEn)) && (HwHotplugEn == PolicyHotplug);

        if (Match) {
          VerifiedCount++;
        } else {
          MismatchCount++;
        }

        DEBUG ((
          DEBUG_INFO,
          "[openSFI-DXE] PCIe HW Audit %04x:%02x:%02x.%u (%a) VID:DID=%04x:%04x LNKCAP=Gen%u/x%u SLTCTL_PCC=%u(en=%u) SLTCTL_HPIE=%u(hp=%u) [%a]\n",
          Port.Segment,
          Port.Bus,
          Port.Device,
          Port.Function,
          Port.SlotDesignation,
          VidDid & 0xFFFFU,
          (VidDid >> 16) & 0xFFFFU,
          LnkCap & 0x0FU,
          (LnkCap >> 4) & 0x3FU,
          HwPwrOff ? 1U : 0U,
          PolicyEn ? 1U : 0U,
          HwHotplugEn ? 1U : 0U,
          PolicyHotplug ? 1U : 0U,
          Match ? "VERIFIED" : "MISMATCH"
          ));
        break;
      }
      CapOffset = (UINT8)((CapHdr >> 8) & 0xFCU);
    }

    if (!FoundPcieCap) {
      SkippedCount++;
    }
  }

  FreePool (Handles);
  DEBUG ((
    DEBUG_INFO,
    "[openSFI-DXE] PCIe HW Cross-Check Summary: verified=%u mismatch=%u skipped=%u\n",
    VerifiedCount,
    MismatchCount,
    SkippedCount
    ));
}

STATIC
VOID
EFIAPI
OnEndOfDxe (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  UINT64     StartTicks;
  UINT64     ElapsedUs;
  SFIStatus  SfiRet;

  (VOID)Context;

  StartTicks = GetPerformanceCounter ();
  SfiRet     = ExecutePostSiliconInitOp (NULL, NULL, SFI_POST_INIT_OP_SMM_LOCK);
  ElapsedUs  = MeasureElapsedUs (StartTicks);

  DEBUG ((
    DEBUG_INFO,
    "[openSFI-DXE] EndOfDxe -> ExecutePostSiliconInitOp(SMM_LOCK): status=0x%lx (%lu us)\n",
    (UINT64)SfiRet,
    ElapsedUs
    ));
  gBS->CloseEvent (Event);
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
  UINT64               StartTicks;
  UINT64               ElapsedUs;
  SFIStatus            SfiRet;

  (VOID)Context;

  if (mTransferList != NULL) {
    CrossCheckPcieHardware (mTransferList);
  }

  ZeroMem (&InEnv, sizeof (InEnv));
  ZeroMem (&OutEnv, sizeof (OutEnv));
  InEnv.StructVersion  = SFI_ENVELOPE_VERSION_1;
  InEnv.TotalSize      = (UINT32)sizeof (InEnv);
  InEnv.OutputCapacity = (UINT32)sizeof (OutEnv);

  StartTicks = GetPerformanceCounter ();
  SfiRet     = InitializeSilicon (&InEnv, &OutEnv, SFI_STAGE_PREPARE_FOR_OS_HANDOFF);
  ElapsedUs  = MeasureElapsedUs (StartTicks);
  DEBUG ((
    DEBUG_INFO,
    "[openSFI-DXE] ReadyToBoot -> PREPARE_FOR_OS_HANDOFF: status=0x%lx (%lu us)\n",
    (UINT64)SfiRet,
    ElapsedUs
    ));

  StartTicks = GetPerformanceCounter ();
  SfiRet     = ExecutePostSiliconInitOp (NULL, NULL, SFI_POST_INIT_OP_END_OF_POST);
  ElapsedUs  = MeasureElapsedUs (StartTicks);
  DEBUG ((
    DEBUG_INFO,
    "[openSFI-DXE] ReadyToBoot -> ExecutePostSiliconInitOp(END_OF_POST): status=0x%lx (%lu us)\n",
    (UINT64)SfiRet,
    ElapsedUs
    ));

  gBS->CloseEvent (Event);
}

EFI_STATUS
EFIAPI
OpenSfiDxeEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_HOB_GUID_TYPE        *GuidHob;
  EFI_SMBIOS_PROTOCOL      *Smbios;
  EFI_ACPI_TABLE_PROTOCOL  *AcpiTable;
  EFI_EVENT                EndOfDxeEvent;
  EFI_EVENT                ReadyToBootEvent;
  EFI_STATUS               Status;

  (VOID)SystemTable;

  GuidHob = GetFirstGuidHob (&gOpenSfiTransferListHobGuid);
  if (GuidHob != NULL) {
    mTransferList     = (CONST XFERLIST_HEADER *)GET_GUID_HOB_DATA (GuidHob);
    mTransferListSize = GET_GUID_HOB_DATA_SIZE (GuidHob);
  } else {
    GuidHob = GetFirstGuidHob (&gOpenSfiArmTransferListHobGuid);
    if (GuidHob != NULL && GET_GUID_HOB_DATA_SIZE (GuidHob) >= sizeof (UINTN)) {
      UINTN  TlAddr;

      TlAddr            = *(CONST UINTN *)GET_GUID_HOB_DATA (GuidHob);
      mTransferList     = (CONST XFERLIST_HEADER *)TlAddr;
      mTransferListSize = (mTransferList != NULL) ? mTransferList->TotalSize : 0U;
    }
  }

  if (mTransferList == NULL) {
    DEBUG ((DEBUG_INFO, "[openSFI-DXE] No openSFI Transfer List HOB present; driver idle\n"));
    return EFI_SUCCESS;
  }

  if (XferListValidate (mTransferList, mTransferListSize) != SFI_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "[openSFI-DXE] Transfer List @ 0x%p failed integrity validation\n", mTransferList));
    mTransferList = NULL;
    return EFI_COMPROMISED_DATA;
  }

  AuditTransferList (mTransferList);

  Status = gBS->InstallMultipleProtocolInterfaces (
                  &ImageHandle,
                  &gOpenSfiProtocolGuid,
                  &mOpenSfiProtocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[openSFI-DXE] Failed to install gOpenSfiProtocolGuid: %r\n", Status));
  }

  Status = gBS->LocateProtocol (&gEfiSmbiosProtocolGuid, NULL, (VOID **)&Smbios);
  if (!EFI_ERROR (Status)) {
    PublishSmbiosRecords (Smbios);
  } else {
    EfiCreateProtocolNotifyEvent (
      &gEfiSmbiosProtocolGuid,
      TPL_CALLBACK,
      OnSmbiosProtocolReady,
      NULL,
      &mSmbiosReg
      );
  }

  Status = gBS->LocateProtocol (&gEfiAcpiTableProtocolGuid, NULL, (VOID **)&AcpiTable);
  if (!EFI_ERROR (Status)) {
    PublishAcpiTables (AcpiTable);
  } else {
    EfiCreateProtocolNotifyEvent (
      &gEfiAcpiTableProtocolGuid,
      TPL_CALLBACK,
      OnAcpiTableProtocolReady,
      NULL,
      &mAcpiReg
      );
  }

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  OnEndOfDxe,
                  NULL,
                  &gEfiEndOfDxeEventGroupGuid,
                  &EndOfDxeEvent
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "[openSFI-DXE] Failed to register EndOfDxe event: %r\n", Status));
  }

  Status = EfiCreateEventReadyToBootEx (
             TPL_CALLBACK,
             OnReadyToBoot,
             NULL,
             &ReadyToBootEvent
             );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "[openSFI-DXE] Failed to register ReadyToBoot event: %r\n", Status));
  }

  return EFI_SUCCESS;
}
